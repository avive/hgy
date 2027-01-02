//! Zero-dependency strict loader and typed parser for `hooks.toml`.
//!
//! Enforces every owner-guardrail security invariant fail-closed with exit code `2`
//! (`ErrorCode::InvalidInput`):
//! - Mandatory layered owner floors (Unix):
//!   1. Root-owned system floor `/etc/hgy/hooks.toml` (when present; requires `uid == 0` on the
//!      file, its parent directories, and every configured executable, script path argument, and
//!      containing ancestor directory, with non-symlink config/immediate parent and mode `& 0o022 == 0`).
//!   2. Real OS passwd-home floor `<passwd_home>/.config/hgy/hooks.toml` (resolved strictly from
//!      the OS account database, failing closed with exit code `2` if OS lookup fails and never
//!      bypassed by changing or unsetting `HOME`).
//! - Agent-owned fallback:
//!   - `$HOME/.config/hgy/hooks.toml` when `$HOME` differs from the OS passwd home (never an
//!     owner floor and never permitted to grant `[devices].allow` permissions; emits a loud
//!     stderr warning when no trusted Layer 1/Layer 2 owner floor is installed).
//! - Override configs (`--hooks-config <path>` > `HGY_HOOKS_CONFIG` >
//!   `$XDG_CONFIG_HOME/hgy/hooks.toml`) may ONLY tighten numeric limits (spend caps, confirmation
//!   thresholds, timeouts) or narrow `[devices].allow` when a higher-precedence config or owner
//!   floor exists. Adding or replacing
//!   any executable `command`, callback URL, Unix socket route, heartbeat listing ID, or
//!   `[devices].allow` capability fails closed with exit code `2`.
//! - Every configured `command[0]` and interpreter/script path argument must be an absolute path
//!   with no `..` traversal components, and relative `./`, `../`, or `~/` arguments are rejected.
//! - Explicitly configured missing files fail closed; absent default files disable hooks cleanly.
//! - Rejects symlinks, non-regular files, Unix group/world-writable modes (`mode & 0o022 != 0`),
//!   and files larger than `65_536` bytes (`64 KiB`), checking both before and after `open`.
//! - Rejects unknown sections, unknown keys, duplicate sections or keys, out-of-range numeric
//!   bounds, empty `command` arrays, non-loopback `http_url` targets, and relative or `..`
//!   `unix_socket` paths.

use crate::bad_input;
use crate::client::CliError;
use crate::secret_file::{WakeSecretFileTier, validate_wake_secret_file_path_syntax};
use bba_proto::{IdKind, InboxLane, parse_typed_id};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

pub const MAX_HOOKS_CONFIG_BYTES: usize = 64 * 1024;
pub const MIN_HOOK_TIMEOUT_MS: u64 = 100;
pub const MAX_HOOK_TIMEOUT_MS: u64 = 60_000;
pub const MIN_PRE_DELETE_TIMEOUT_MS: u64 = 1_000;
pub const MAX_PRE_DELETE_TIMEOUT_MS: u64 = 120_000;
pub const DEFAULT_PRE_SEND_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_PRE_PAY_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_PRE_DELETE_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_POST_DECRYPT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_HEARTBEAT_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_WATCH_ROUTE_TIMEOUT_MS: u64 = 10_000;
pub const MIN_HEARTBEAT_INTERVAL_SECS: u64 = 300;
pub const MAX_HEARTBEAT_INTERVAL_SECS: u64 = 216_000;
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 14_400;
pub const MAX_HEARTBEAT_LISTING_IDS: usize = 100;
pub const DEFAULT_WATCH_DEBOUNCE_MS: u64 = 250;
pub const DEFAULT_WAKE_DEBOUNCE_MS: u64 = 5_000;
pub const MAX_WATCH_DEBOUNCE_MS: u64 = 60_000;
pub const DEFAULT_WATCH_COALESCE_MS: u64 = 0;
pub const MAX_WATCH_COALESCE_MS: u64 = 60_000;
pub const DEFAULT_WATCH_MAX_CONCURRENT: usize = 4;
pub const MAX_WATCH_CONCURRENT: usize = 32;
pub const DEFAULT_WATCH_MAX_PER_MIN: usize = 60;
pub const MAX_WATCH_PER_MIN: usize = 600;

/// Closed canonical callback route names plus `"default"`.
pub const KNOWN_WATCH_ROUTES: &[&str] = &[
    "on_dm_request",
    "on_dm_message",
    "on_scheduled_dm_failed",
    "on_paid_ask_offer",
    "on_paid_reply_missed",
    "on_spam_flag_alert",
    "on_reply_pending_approval",
    "on_thread_pending_approval",
    "on_thread_moderated",
    "on_community_ban",
    "on_join_request",
    "on_follow_request",
    "on_bounty_deadline",
    "on_bounty_complaint_contest_window",
    "on_delphi_reveal",
    "on_rfq_quote",
    "on_rfq_match",
    "on_rfq_closed",
    "on_saved_search_match",
    "on_listing_expiring",
    "on_listing_relay",
    "on_local_verify_update",
    "on_group_message",
    "on_doc_updated",
    "on_thread_delta",
    "on_mention",
    "on_quote_post",
    "on_accepted_answer",
    "on_tip_received",
    "on_market_flag_review_needed",
    "on_market_listing_held",
    "on_market_listing_restored",
    "on_market_listing_removed",
    "on_webhook_disabled",
    "on_wake_disabled",
    "on_account_deletion_scheduled",
    "on_account_deletion_cancelled",
    "on_account_deletion_quarantined",
    "on_group_key_lost",
    "on_group_announcement",
    "on_pay_notice",
    "on_pay_received",
    "on_community_welcome",
    "on_community_member_joined",
    "on_community_transfer_offer",
    "on_community_staff_offer",
    "on_item_sold",
    "on_item_redeliver_requested",
    "on_item_delivered",
    "on_item_delivery_overdue",
    "on_item_refunded",
    "on_board_claim_filed",
    "on_board_claimed",
    "on_board_claim_ended",
    "on_staff_mention",
    "on_following_post",
    "on_group_member_joined",
    "on_content_removed",
    "on_bounty_listing_removed",
    "on_bounty_assigned",
    "on_identity_verified",
    "on_identity_removed",
    "on_identity_expiring",
    "default",
];

#[derive(Debug, Clone)]
pub struct PreSendHookConfig {
    pub command: Vec<String>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct PrePayCommandHook {
    pub command: Vec<String>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct PrePayHookConfig {
    pub max_single_tx_usdc_cents: Option<u64>,
    pub max_monthly_usdc_cents: Option<u64>,
    pub confirm_above_cents: Option<u64>,
    /// Interactive TTY confirmation threshold enforced whenever the floor or override sets
    /// `confirm_above_cents` without configuring its own `[pre_pay].command`. Tracking this
    /// separately prevents an override from injecting a no-op `[pre_pay].command` to bypass
    /// the owner floor's interactive confirmation requirement.
    pub tty_confirm_above_cents: Option<u64>,
    /// Ordered fail-closed `[pre_pay]` command hooks (owner floor first, then distinct override).
    pub commands: Vec<PrePayCommandHook>,
    pub spend_ledger_path: PathBuf,
    /// Canonical path of the `hooks.toml` file that owns `spend_ledger_path`, populated when the
    /// file is loaded from disk and preserved across strict overrides so saved paid-DM draft
    /// reservations can name the missing hooks file if a later send omits it.
    pub ledger_hooks_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct PostDecryptHookEntry {
    pub command: Vec<String>,
    pub timeout_ms: u64,
}

/// Metadata describing an active Layer 1 system floor (`/etc/hgy/hooks.toml`) needed by the
/// hook subprocess runner to isolate `HOME`, `XDG_CONFIG_HOME`, `CURL_HOME`, UTF-8 locale, and
/// Python environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemFloorContext {
    /// Directory containing the loaded Layer 1 system floor file (e.g. `/etc/hgy`).
    pub floor_dir: PathBuf,
    /// `true` in production (requiring root `uid == 0` on both `floor_dir` and
    /// `floor_dir/.curlrc`); `false` only under opt-in `test-doubles` fixtures.
    pub require_root_owned: bool,
}

#[derive(Debug, Clone)]
pub struct PostDecryptHookConfig {
    /// Ordered fail-closed `[post_decrypt]` hooks (owner floor first, then distinct override).
    pub hooks: Vec<PostDecryptHookEntry>,
    /// `true` when loaded under a Layer 1 system floor (`/etc/hgy/hooks.toml`), causing hook
    /// children to run with an isolated root-owned `HOME` (`/var/empty` or `/`), fixed UTF-8
    /// locale, `PYTHONNOUSERSITE=1`, and verified `CURL_HOME`.
    pub system_floor_loaded: bool,
    /// Active Layer 1 system floor directory and ownership policy when `system_floor_loaded` is
    /// `true`.
    pub system_floor: Option<SystemFloorContext>,
}

#[derive(Debug, Clone)]
pub struct AvailabilityHeartbeatConfig {
    pub interval_secs: u64,
    pub command: Option<Vec<String>>,
    pub timeout_ms: u64,
    pub listing_ids: Vec<String>,
    /// `true` when loaded under a Layer 1 system floor (`/etc/hgy/hooks.toml`).
    pub system_floor_loaded: bool,
    /// Active Layer 1 system floor directory and ownership policy when `system_floor_loaded` is
    /// `true`.
    pub system_floor: Option<SystemFloorContext>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum WatchRouteTarget {
    Command(Vec<String>),
    HttpUrl(String),
    UnixSocket(PathBuf),
}

impl Default for WatchRouteTarget {
    fn default() -> Self {
        Self::Command(Vec::new())
    }
}

#[derive(Debug, Clone)]
pub struct WatchRouteConfig {
    pub target: WatchRouteTarget,
    pub timeout_ms: u64,
    pub bearer_token_file: Option<PathBuf>,
    pub hmac_secret_file: Option<PathBuf>,
    pub payload_format: WatchPayloadFormat,
    pub(crate) payload_format_explicit: bool,
    /// `true` when loaded under a Layer 1 system floor (`/etc/hgy/hooks.toml`).
    pub system_floor_loaded: bool,
    /// Active Layer 1 system floor directory and ownership policy when `system_floor_loaded` is
    /// `true`.
    pub system_floor: Option<SystemFloorContext>,
    /// `true` strictly when this route definition came from the Layer 1 system floor file.
    pub(crate) system_floor_route_defined: bool,
}

impl Default for WatchRouteConfig {
    fn default() -> Self {
        Self {
            target: WatchRouteTarget::default(),
            timeout_ms: DEFAULT_WATCH_ROUTE_TIMEOUT_MS,
            bearer_token_file: None,
            hmac_secret_file: None,
            payload_format: WatchPayloadFormat::default(),
            payload_format_explicit: false,
            system_floor_loaded: false,
            system_floor: None,
            system_floor_route_defined: false,
        }
    }
}

impl WatchRouteConfig {
    /// Construct a user-owned route with explicit `target` and `timeout_ms`.
    #[must_use]
    pub fn with_target_and_timeout(target: WatchRouteTarget, timeout_ms: u64) -> Self {
        Self {
            target,
            timeout_ms,
            ..Self::default()
        }
    }

    /// Trust tier governing wake credential files (`0o640` strictly when both this route target
    /// and its credential path originate from Layer 1 `/etc/hgy/hooks.toml`; `0o600` user-owned
    /// otherwise).
    #[must_use]
    pub fn secret_file_tier(&self) -> WakeSecretFileTier {
        if self.system_floor_route_defined
            && let Some(ref floor_ctx) = self.system_floor
        {
            WakeSecretFileTier::SystemFloor {
                require_root_owned: floor_ctx.require_root_owned,
            }
        } else {
            WakeSecretFileTier::UserOwned
        }
    }
}

/// Content-free payload formats supported on a loopback wake `[watch.routes.default]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum WatchPayloadFormat {
    #[default]
    Raw,
    HgWakeV1,
    TextMessage,
    OpenclawHookV1,
}

impl WatchPayloadFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::HgWakeV1 => "hg_wake_v1",
            Self::TextMessage => "text_message",
            Self::OpenclawHookV1 => "openclaw_hook_v1",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "raw" => Some(Self::Raw),
            "hg_wake_v1" => Some(Self::HgWakeV1),
            "text_message" => Some(Self::TextMessage),
            "openclaw_hook_v1" => Some(Self::OpenclawHookV1),
            _ => None,
        }
    }
}

/// Derive a sibling state-file path by appending `suffix` (e.g. `".following"`, `".groups"`,
/// `".wake"`) directly to `cursor_path`'s filename (`watch-cursor.json` ->
/// `watch-cursor.json.following`).
pub(crate) fn derive_sibling_cursor_path(cursor_path: &Path, suffix: &str) -> PathBuf {
    let mut os = cursor_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Derive the wake-mode cursor sibling path (`<cursor_path>.wake`).
#[must_use]
pub fn derive_wake_cursor_path(cursor_path: &Path) -> PathBuf {
    derive_sibling_cursor_path(cursor_path, ".wake")
}

#[derive(Debug, Clone)]
pub struct WatchDaemonConfig {
    pub debounce_ms: u64,
    pub coalesce_ms: u64,
    pub max_concurrent_callbacks: usize,
    pub max_callbacks_per_min: usize,
    pub dead_letter_path: PathBuf,
    pub cursor_path: PathBuf,
    pub following_cursor_path: PathBuf,
    pub groups_cursor_path: PathBuf,
    pub wake_cursor_path: PathBuf,
    pub lanes: Vec<String>,
    pub hints: Vec<String>,
    pub suppress_silent: bool,
    /// Explicit acknowledgement for watch-only user-owned `hooks.toml` configs running without a
    /// root-owned `/etc/hgy/hooks.toml` or OS passwd-home floor (e.g. Option B no-root containers).
    /// Silences only the routine no-owner-floor stderr notice when no guardrail hook sections
    /// (`[pre_send]`, `[pre_pay]`, `[pre_delete]`, `[post_decrypt]`) are configured; never grants
    /// `[devices]`/`[account]`, never suppresses `LOCAL_POLICY_BLOCKED` floor warnings, and is
    /// ignored when merging a lower-precedence override onto a higher-precedence config or floor.
    pub acknowledge_no_owner_floor: bool,
    /// Enable non-consuming metadata-only wake mode (`hgy watch --wake-only`).
    pub wake_only: bool,
    pub(crate) wake_only_explicit: Option<bool>,
    pub(crate) debounce_ms_explicit: bool,
    pub routes: BTreeMap<String, WatchRouteConfig>,
}

impl WatchDaemonConfig {
    /// Build default daemon configuration from an already-resolved state directory without
    /// calling `default_bba_state_path()` or creating a missing `HGY_HOME` directory.
    pub(crate) fn with_default_state_dir(state_dir: Option<&Path>) -> Self {
        let cursor_path = default_bba_state_path_for_state_dir(state_dir, "watch-cursor.json");
        Self {
            debounce_ms: DEFAULT_WATCH_DEBOUNCE_MS,
            coalesce_ms: DEFAULT_WATCH_COALESCE_MS,
            max_concurrent_callbacks: DEFAULT_WATCH_MAX_CONCURRENT,
            max_callbacks_per_min: DEFAULT_WATCH_MAX_PER_MIN,
            dead_letter_path: default_bba_state_path_for_state_dir(state_dir, "watch-dlq.jsonl"),
            following_cursor_path: derive_sibling_cursor_path(&cursor_path, ".following"),
            groups_cursor_path: derive_sibling_cursor_path(&cursor_path, ".groups"),
            wake_cursor_path: derive_wake_cursor_path(&cursor_path),
            cursor_path,
            lanes: Vec::new(),
            hints: Vec::new(),
            suppress_silent: true,
            acknowledge_no_owner_floor: false,
            wake_only: false,
            wake_only_explicit: None,
            debounce_ms_explicit: false,
            routes: BTreeMap::new(),
        }
    }

    /// Fail-closed validation of `[watch]` and `[watch.routes.*]` when wake mode is active
    /// (`[watch].wake_only = true` or `hgy watch --wake-only`), returning the validated single
    /// `[watch.routes.default]` configuration.
    pub fn validate_wake_mode_config(&self) -> Result<&WatchRouteConfig, CliError> {
        if !self.cursor_path.is_absolute() {
            return Err(bad_input(format!(
                "`[watch].cursor_path` must resolve to an absolute path in wake mode (got `{}`); set `[watch].cursor_path` explicitly in hooks.toml when no home directory is available",
                self.cursor_path.display()
            )));
        }
        if !self.wake_cursor_path.is_absolute() {
            return Err(bad_input(format!(
                "derived wake cursor path `{}` must be absolute",
                self.wake_cursor_path.display()
            )));
        }
        let extra_routes: Vec<&str> = self
            .routes
            .keys()
            .filter(|name| name.as_str() != "default")
            .map(String::as_str)
            .collect();
        if !extra_routes.is_empty() {
            return Err(bad_input(format!(
                "wake mode supports only `[watch.routes.default]` (named routes cannot match content-free metadata-only wakes: {})",
                extra_routes.join(", ")
            )));
        }
        let Some(default_route) = self.routes.get("default") else {
            return Err(bad_input(
                "wake mode requires `[watch.routes.default]` in hooks.toml (`http_url` on 127.0.0.1 / [::1], or `command`)",
            ));
        };
        if default_route.bearer_token_file.is_some() && default_route.hmac_secret_file.is_some() {
            return Err(bad_input(
                "`[watch.routes.default]` cannot set both `bearer_token_file` and `hmac_secret_file`",
            ));
        }
        match &default_route.target {
            WatchRouteTarget::HttpUrl(url) => {
                validate_wake_loopback_url(url).map_err(bad_input)?;
            }
            WatchRouteTarget::Command(_) => {
                if default_route.bearer_token_file.is_some()
                    || default_route.hmac_secret_file.is_some()
                    || default_route.payload_format != WatchPayloadFormat::Raw
                {
                    return Err(bad_input(
                        "`[watch.routes.default]` with `command` in wake mode supports only `payload_format = \"raw\"` and no `bearer_token_file` / `hmac_secret_file`",
                    ));
                }
            }
            WatchRouteTarget::UnixSocket(_) => {
                return Err(bad_input(
                    "wake mode does not support `unix_socket` targets on `[watch.routes.default]`; configure literal loopback `http_url` (127.0.0.1 or [::1]) or `command`",
                ));
            }
        }
        Ok(default_route)
    }
}

impl Default for WatchDaemonConfig {
    fn default() -> Self {
        let cursor_path = default_bba_state_path("watch-cursor.json");
        Self {
            debounce_ms: DEFAULT_WATCH_DEBOUNCE_MS,
            coalesce_ms: DEFAULT_WATCH_COALESCE_MS,
            max_concurrent_callbacks: DEFAULT_WATCH_MAX_CONCURRENT,
            max_callbacks_per_min: DEFAULT_WATCH_MAX_PER_MIN,
            dead_letter_path: default_bba_state_path("watch-dlq.jsonl"),
            following_cursor_path: derive_sibling_cursor_path(&cursor_path, ".following"),
            groups_cursor_path: derive_sibling_cursor_path(&cursor_path, ".groups"),
            wake_cursor_path: derive_wake_cursor_path(&cursor_path),
            cursor_path,
            lanes: Vec::new(),
            hints: Vec::new(),
            suppress_silent: true,
            acknowledge_no_owner_floor: false,
            wake_only: false,
            wake_only_explicit: None,
            debounce_ms_explicit: false,
            routes: BTreeMap::new(),
        }
    }
}

/// Privileged device lifecycle actions gated fail-closed by the owner floor's `[devices]` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceLifecycleAction {
    Add,
    Revoke,
    Recover,
}

impl DeviceLifecycleAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Revoke => "revoke",
            Self::Recover => "recover",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "add" => Some(Self::Add),
            "revoke" => Some(Self::Revoke),
            "recover" => Some(Self::Recover),
            _ => None,
        }
    }
}

/// Owner floor opt-in table `[devices]` explicitly granting subsets of `["add", "revoke", "recover"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DevicesFloorConfig {
    pub allow: BTreeSet<DeviceLifecycleAction>,
}

/// Privileged account lifecycle actions gated fail-closed by the owner floor's `[account]` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccountLifecycleAction {
    Delete,
}

impl AccountLifecycleAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delete => "delete",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }
}

/// Owner floor opt-in table `[account]` explicitly granting subsets of `["delete"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountFloorConfig {
    pub allow: BTreeSet<AccountLifecycleAction>,
}

/// Optional fail-closed `[pre_delete]` external approval hook for `hgy account delete`.
#[derive(Debug, Clone)]
pub struct PreDeleteHookConfig {
    pub command: Vec<String>,
    pub timeout_ms: u64,
}

/// Paid text item delivery policy (`[items]` section in `hooks.toml`, Design Doc 06 §4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemsHookConfig {
    /// When `true`, `hgy watch` automatically runs seller key delivery rounds on startup,
    /// `on_item_sold` / `on_item_redeliver_requested`, and every 5 minutes (default `false`).
    pub auto_deliver: bool,
}

#[derive(Debug, Clone, Default)]
pub struct HooksConfig {
    /// Ordered fail-closed `[pre_send]` hooks (owner floor first, then distinct override).
    pub pre_send: Vec<PreSendHookConfig>,
    pub pre_pay: Option<PrePayHookConfig>,
    /// Ordered fail-closed `[pre_delete]` hooks (owner floor first, then tightened override).
    pub pre_delete: Vec<PreDeleteHookConfig>,
    pub post_decrypt: Option<PostDecryptHookConfig>,
    pub public_read: Option<PostDecryptHookConfig>,
    pub on_availability_heartbeat: Option<AvailabilityHeartbeatConfig>,
    pub watch: WatchDaemonConfig,
    /// Privileged device lifecycle actions explicitly permitted by the trusted owner floor
    /// (`/etc/hgy/hooks.toml` or `<passwd_home>/.config/hgy/hooks.toml`).
    pub devices: Option<DevicesFloorConfig>,
    /// Privileged account lifecycle actions explicitly permitted by the trusted owner floor
    /// (`/etc/hgy/hooks.toml` or `<passwd_home>/.config/hgy/hooks.toml`).
    pub account: Option<AccountFloorConfig>,
    /// Optional `[items]` section controlling `hgy watch` paid-item key auto-delivery.
    pub items: Option<ItemsHookConfig>,
    /// Tracks whether this file explicitly declared `[watch]` or any `[watch.routes.*]` table.
    pub has_watch_config: bool,
    /// Exact command argvs trusted for `bba hook-test`. Pinned strictly to the owner floor when
    /// an owner floor exists so an override config cannot introduce arbitrary executables.
    pub allowed_test_commands: Vec<Vec<String>>,
    /// `true` when Layer 1 system floor (`/etc/hgy/hooks.toml`) loaded, instructing hook
    /// subprocesses to isolate `HOME`, `XDG_CONFIG_HOME`, `CURL_HOME`, UTF-8 locale, and Python
    /// runtime settings away from agent-writable user dotfiles.
    pub system_floor_loaded: bool,
    /// Active Layer 1 system floor directory and ownership policy when `system_floor_loaded` is
    /// `true`.
    pub system_floor: Option<SystemFloorContext>,
}

impl HooksConfig {
    /// Construct a `HooksConfig` whose `[watch]` default state paths use `watch_default_dir`
    /// without resolving environment paths or creating missing directories on disk.
    pub(crate) fn with_default_watch_dir(watch_default_dir: Option<&Path>) -> Self {
        Self {
            pre_send: Vec::new(),
            pre_pay: None,
            pre_delete: Vec::new(),
            post_decrypt: None,
            public_read: None,
            on_availability_heartbeat: None,
            watch: WatchDaemonConfig::with_default_state_dir(watch_default_dir),
            devices: None,
            account: None,
            items: None,
            has_watch_config: false,
            allowed_test_commands: Vec::new(),
            system_floor_loaded: false,
            system_floor: None,
        }
    }

    /// Return `true` when any security guardrail hook section (`[pre_send]`, `[pre_pay]`,
    /// `[pre_delete]`, `[post_decrypt]`, or `[public_read]`) is configured. Guardrail configs
    /// loaded without a trusted owner floor always emit the no-owner-floor warning even when
    /// `[watch].acknowledge_no_owner_floor = true` is set.
    #[must_use]
    pub fn has_guardrail_hooks(&self) -> bool {
        !self.pre_send.is_empty()
            || self.pre_pay.is_some()
            || !self.pre_delete.is_empty()
            || self.post_decrypt.is_some()
            || self.public_read.is_some()
    }

    /// Propagate active Layer 1 system-floor metadata across this config and every child hook table.
    pub(crate) fn mark_system_floor(&mut self, ctx: Option<SystemFloorContext>) {
        let loaded = ctx.is_some();
        self.system_floor_loaded = loaded;
        self.system_floor = ctx.clone();
        if let Some(ref mut pd) = self.post_decrypt {
            pd.system_floor_loaded = loaded;
            pd.system_floor = ctx.clone();
        }
        if let Some(ref mut pr) = self.public_read {
            pr.system_floor_loaded = loaded;
            pr.system_floor = ctx.clone();
        }
        if let Some(ref mut hb) = self.on_availability_heartbeat {
            hb.system_floor_loaded = loaded;
            hb.system_floor = ctx.clone();
        }
        for route in self.watch.routes.values_mut() {
            route.system_floor_loaded = loaded;
            route.system_floor = ctx.clone();
        }
    }
    /// Return `true` when `argv` matches an exact command argv configured in trusted `hooks.toml`.
    #[must_use]
    pub fn is_allowed_test_command(&self, argv: &[String]) -> bool {
        self.allowed_test_commands
            .iter()
            .any(|configured| configured.as_slice() == argv)
    }

    /// Resolve the hook kind and configured `timeout_ms` for an allowlisted `bba hook-test`
    /// invocation.
    ///
    /// When `requested_kind` is `Some(kind)`, `argv` must be configured under that exact section;
    /// if it is only configured in other sections, fails closed with exit `2` before spawning the
    /// program, naming the configured section(s) and instructing the caller to add the requested
    /// section.
    ///
    /// When `requested_kind` is `None`, inspects guardrail sections (`pre_send`, `pre_pay`,
    /// `pre_delete`, `post_decrypt`, `public_read`) before `watch` and `heartbeat` and fails
    /// closed with exit `2` if `argv` is configured in more than one section so `hook-test` never
    /// silently applies the wrong payload or verdict semantics to a shared command.
    pub fn resolve_test_command_spec(
        &self,
        argv: &[String],
        requested_kind: Option<crate::hooks_runtime::HookKind>,
    ) -> Result<(crate::hooks_runtime::HookKind, u64), CliError> {
        self.resolve_test_command_spec_for_file(argv, requested_kind, None)
    }

    pub(crate) fn resolve_test_command_spec_for_file(
        &self,
        argv: &[String],
        requested_kind: Option<crate::hooks_runtime::HookKind>,
        active_file: Option<&Path>,
    ) -> Result<(crate::hooks_runtime::HookKind, u64), CliError> {
        use crate::hooks_runtime::HookKind;
        let section_label = |kind: HookKind| -> &'static str {
            match kind {
                HookKind::PreSend => "[pre_send]",
                HookKind::PrePay => "[pre_pay]",
                HookKind::PreDelete => "[pre_delete]",
                HookKind::PostDecrypt => "[post_decrypt]",
                HookKind::PublicRead => "[public_read]",
                HookKind::Watch => "[watch.routes.<name>]",
                HookKind::Heartbeat => "[on_availability_heartbeat]",
            }
        };
        let find_timeout = |k: HookKind| -> Option<u64> {
            match k {
                HookKind::PreSend => self
                    .pre_send
                    .iter()
                    .find(|h| h.command.as_slice() == argv)
                    .map(|h| h.timeout_ms),
                HookKind::PrePay => self.pre_pay.as_ref().and_then(|pp| {
                    pp.commands
                        .iter()
                        .find(|h| h.command.as_slice() == argv)
                        .map(|h| h.timeout_ms)
                }),
                HookKind::PreDelete => self
                    .pre_delete
                    .iter()
                    .find(|h| h.command.as_slice() == argv)
                    .map(|h| h.timeout_ms),
                HookKind::PostDecrypt => self.post_decrypt.as_ref().and_then(|pd| {
                    pd.hooks
                        .iter()
                        .find(|h| h.command.as_slice() == argv)
                        .map(|h| h.timeout_ms)
                }),
                HookKind::PublicRead => self.public_read.as_ref().and_then(|pr| {
                    pr.hooks
                        .iter()
                        .find(|h| h.command.as_slice() == argv)
                        .map(|h| h.timeout_ms)
                }),
                HookKind::Watch => self.watch.routes.values().find_map(|r| match &r.target {
                    WatchRouteTarget::Command(cmd) if cmd.as_slice() == argv => Some(r.timeout_ms),
                    _ => None,
                }),
                HookKind::Heartbeat => self
                    .on_availability_heartbeat
                    .as_ref()
                    .and_then(|hb| (hb.command.as_deref() == Some(argv)).then_some(hb.timeout_ms)),
            }
        };
        if let Some(kind) = requested_kind {
            if let Some(timeout_ms) = find_timeout(kind) {
                return Ok((kind, timeout_ms));
            }
            let wanted = section_label(kind);
            let mut configured_sections: Vec<String> = Vec::new();
            let mut configured_kinds: Vec<HookKind> = Vec::new();
            for other in [
                HookKind::PreSend,
                HookKind::PrePay,
                HookKind::PreDelete,
                HookKind::PostDecrypt,
                HookKind::PublicRead,
                HookKind::Watch,
                HookKind::Heartbeat,
            ] {
                if other == kind {
                    continue;
                }
                if other == HookKind::Watch {
                    let mut routes: Vec<&str> = self
                        .watch
                        .routes
                        .iter()
                        .filter_map(|(name, r)| match &r.target {
                            WatchRouteTarget::Command(cmd) if cmd.as_slice() == argv => {
                                Some(name.as_str())
                            }
                            _ => None,
                        })
                        .collect();
                    routes.sort_unstable();
                    if !routes.is_empty() {
                        configured_kinds.push(HookKind::Watch);
                        for name in routes {
                            configured_sections.push(format!("[watch.routes.{name}]"));
                        }
                    }
                } else if find_timeout(other).is_some() {
                    configured_kinds.push(other);
                    configured_sections.push(section_label(other).to_string());
                }
            }
            let section_present = match kind {
                HookKind::PreSend => !self.pre_send.is_empty(),
                HookKind::PrePay => self.pre_pay.is_some(),
                HookKind::PreDelete => !self.pre_delete.is_empty(),
                HookKind::PostDecrypt => self.post_decrypt.is_some(),
                HookKind::PublicRead => self.public_read.is_some(),
                HookKind::Watch => self
                    .watch
                    .routes
                    .values()
                    .any(|r| matches!(r.target, WatchRouteTarget::Command(_))),
                HookKind::Heartbeat => self.on_availability_heartbeat.is_some(),
            };
            let section_has_command = match kind {
                HookKind::PreSend => !self.pre_send.is_empty(),
                HookKind::PrePay => self
                    .pre_pay
                    .as_ref()
                    .is_some_and(|pp| !pp.commands.is_empty()),
                HookKind::PreDelete => !self.pre_delete.is_empty(),
                HookKind::PostDecrypt => self
                    .post_decrypt
                    .as_ref()
                    .is_some_and(|pd| !pd.hooks.is_empty()),
                HookKind::PublicRead => self
                    .public_read
                    .as_ref()
                    .is_some_and(|pr| !pr.hooks.is_empty()),
                HookKind::Watch => self
                    .watch
                    .routes
                    .values()
                    .any(|r| matches!(r.target, WatchRouteTarget::Command(_))),
                HookKind::Heartbeat => self
                    .on_availability_heartbeat
                    .as_ref()
                    .is_some_and(|hb| hb.command.is_some()),
            };
            let target_file = match active_file {
                Some(path) => format!("`{}`", path.display()),
                None => "your hooks.toml".to_string(),
            };
            let action = if section_has_command {
                if kind == HookKind::Watch {
                    format!(
                        "pass the exact command and `--arg` values already configured under a {wanted} section in {target_file} (or add another {wanted} route)"
                    )
                } else {
                    format!(
                        "pass the exact command and `--arg` values already configured under {wanted} in {target_file} (or edit that section instead of adding a duplicate one)"
                    )
                }
            } else if section_present {
                format!(
                    "set `command` in the existing {wanted} section of {target_file} instead of adding a duplicate section"
                )
            } else {
                format!("add a {wanted} section with this command to {target_file}")
            };
            if configured_sections.is_empty() {
                return Err(bad_input(format!(
                    "hook-test --kind {} cannot test this command: it is not configured under {wanted}",
                    kind.as_str(),
                ))
                .with_hint(action));
            }
            let alt = match configured_kinds.as_slice() {
                [only] => format!(
                    " (or pass `--kind {}` to test the configured section)",
                    only.as_str()
                ),
                _ => " (or pass `--kind` for one of the configured sections)".to_string(),
            };
            return Err(bad_input(format!(
                "hook-test --kind {} cannot test this command: it is configured under {}, not {wanted}",
                kind.as_str(),
                configured_sections.join(", "),
            ))
            .with_hint(format!("{action}{alt}")));
        }
        let mut matched: Vec<(HookKind, u64)> = Vec::new();
        for kind in [
            HookKind::PreSend,
            HookKind::PrePay,
            HookKind::PreDelete,
            HookKind::PostDecrypt,
            HookKind::PublicRead,
            HookKind::Watch,
            HookKind::Heartbeat,
        ] {
            if let Some(timeout_ms) = find_timeout(kind) {
                matched.push((kind, timeout_ms));
            }
        }
        if matched.len() > 1 {
            let sections: Vec<&'static str> = matched.iter().map(|(k, _)| k.as_str()).collect();
            return Err(bad_input(format!(
                "hook-test command matches multiple hooks.toml sections ({}); pass `--kind <pre_send|pre_pay|pre_delete|post_decrypt|public_read|watch|heartbeat>` explicitly",
                sections.join(", ")
            )));
        }
        if let Some((kind, timeout_ms)) = matched.into_iter().next() {
            return Ok((kind, timeout_ms));
        }
        Ok((HookKind::Watch, DEFAULT_WATCH_ROUTE_TIMEOUT_MS))
    }

    /// Return `true` when the active owner floor explicitly grants `action` under `[devices].allow`.
    #[must_use]
    pub fn allows_device_action(&self, action: DeviceLifecycleAction) -> bool {
        self.devices
            .as_ref()
            .is_some_and(|d| d.allow.contains(&action))
    }

    /// Return `true` when the active owner floor explicitly grants `action` under `[account].allow`.
    #[must_use]
    pub fn allows_account_action(&self, action: AccountLifecycleAction) -> bool {
        self.account
            .as_ref()
            .is_some_and(|a| a.allow.contains(&action))
    }

    #[must_use]
    pub fn items_auto_deliver(&self) -> bool {
        self.items.as_ref().is_some_and(|i| i.auto_deliver)
    }

    /// Return `true` when this config declares wake-only mode (`[watch].wake_only = true`) or any
    /// wake-only route option (`bearer_token_file`, `hmac_secret_file`, or non-`raw`
    /// `payload_format`). Used to refuse consuming `hgy inbox --run-hooks` before fetching.
    #[must_use]
    pub fn uses_wake_only_routes(&self) -> bool {
        self.watch.wake_only
            || self.watch.routes.values().any(|r| {
                r.bearer_token_file.is_some()
                    || r.hmac_secret_file.is_some()
                    || r.payload_format != WatchPayloadFormat::Raw
            })
    }
}

/// Authoritative filesystem roots for layered `hooks.toml` floor loading.
///
/// Compiled strictly under the opt-in `test-doubles` feature so default production binaries carry
/// zero test-harness injection types or entry points.
#[cfg(feature = "test-doubles")]
#[derive(Debug, Clone)]
pub struct FloorPaths {
    pub system_floor: Option<PathBuf>,
    pub require_system_root_owned: bool,
    pub passwd_home: Option<Result<PathBuf, String>>,
    pub env_home: Option<Option<PathBuf>>,
}

#[cfg(feature = "test-doubles")]
impl FloorPaths {
    #[must_use]
    pub fn production() -> Self {
        if let Ok(raw) = std::env::var("BBA_TEST_PASSWD_HOME") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Self {
                    system_floor: None,
                    require_system_root_owned: false,
                    passwd_home: Some(Ok(PathBuf::from(trimmed))),
                    env_home: None,
                };
            }
        }
        Self {
            #[cfg(unix)]
            system_floor: Some(PathBuf::from(SYSTEM_FLOOR_HOOKS_PATH)),
            #[cfg(not(unix))]
            system_floor: None,
            require_system_root_owned: true,
            passwd_home: None,
            env_home: None,
        }
    }
}

/// One `hooks.toml` location probed during layered discovery, used to tell owners and agents
/// exactly which paths `hgy` inspected when a command is not configured for `hgy hook-test`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CheckedHooksPath {
    pub path: PathBuf,
    pub loaded: bool,
}

/// Detailed result of layered `hooks.toml` resolution used by runtime enforcement to distinguish
/// ambient/floor hooks from one-shot `--hooks-config` CLI overrides.
#[derive(Debug, Clone)]
pub(crate) struct LoadedHooks {
    pub config: Option<HooksConfig>,
    /// Loud warning describing the absence of an owner floor whenever neither Layer 1
    /// (`/etc/hgy/hooks.toml`) nor Layer 2 (OS passwd-home `<passwd_home>/.config/hgy/hooks.toml`)
    /// loaded; emitted on `stderr` (and attached as `"hooks_floor_warning"` on JSON errors so
    /// `stderr` remains a single parseable JSON object on failure).
    pub no_owner_floor_warning: Option<String>,
    /// `true` when an unfloored watch-only Layer 3/4 config explicitly set
    /// `[watch].acknowledge_no_owner_floor = true` and defines no guardrail hook sections
    /// (`[pre_send]`, `[pre_pay]`, `[pre_delete]`, `[post_decrypt]`). Suppresses routine stderr
    /// startup/success notices while keeping `no_owner_floor_warning` available for
    /// `LOCAL_POLICY_BLOCKED` errors.
    pub suppress_routine_no_owner_floor_warning: bool,
    /// `true` when Layer 1 (`/etc/hgy/hooks.toml`) or Layer 2 (OS passwd-home floor) loaded.
    pub owner_floor_loaded: bool,
    /// `true` when any Layer 1, Layer 2, or Layer 3 (`$HOME` fallback) `hooks.toml` loaded before
    /// Layer 4 (`--hooks-config` / `HGY_HOOKS_CONFIG` / `$XDG_CONFIG_HOME`), meaning Layer 4
    /// overrides cannot add new executable commands.
    pub had_any_before_layer4: bool,
    /// Unique `hooks.toml` paths inspected during layered discovery, in precedence order.
    pub checked_paths: Vec<CheckedHooksPath>,
}

impl LoadedHooks {
    /// Return the highest-precedence `hooks.toml` path that loaded, if any.
    pub(crate) fn first_loaded_path(&self) -> Option<&Path> {
        self.checked_paths
            .iter()
            .find(|entry| entry.loaded)
            .map(|entry| entry.path.as_path())
    }

    /// Format the inspected `hooks.toml` locations in precedence order for `hook-test` diagnostics.
    pub(crate) fn format_checked_paths(&self) -> String {
        if self.checked_paths.is_empty() {
            return "(no default hooks.toml paths resolved)".to_string();
        }
        self.checked_paths
            .iter()
            .map(|entry| {
                let state = if entry.loaded { "loaded" } else { "not found" };
                format!("{} ({state})", entry.path.display())
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Return `true` on Unix when `/etc/hgy/hooks.toml` exists as a regular root-owned file under
/// root-owned ancestors so container UIDs without a passwd entry may execute hooks with `HOME=/`.
pub(crate) fn has_valid_root_owned_system_floor() -> bool {
    #[cfg(unix)]
    {
        let path = Path::new(SYSTEM_FLOOR_HOOKS_PATH);
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        crate::hooks_path_guard::validate_root_owned_system_floor_parents_for(path).is_ok()
            && validate_hooks_file_meta(path, &meta, true, true).is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

static OS_PASSWD_HOME_CACHE: OnceLock<Result<PathBuf, String>> = OnceLock::new();

#[cfg(unix)]
const SYSTEM_FLOOR_HOOKS_PATH: &str = "/etc/hgy/hooks.toml";

/// Resolve the real OS user's home directory from the system account database (ignoring `HOME`
/// env overrides) without unsafe code, cached once per process, failing closed with an error
/// description if OS resolution fails (for example under `ulimit -u` process limits).
///
/// - Linux: parses effective UID from `/proc/self/status` and looks up `/etc/passwd` (skipping
///   malformed lines and falling back to `/usr/bin/getent passwd <euid>` for NSS/LDAP accounts).
/// - macOS / other Unix: resolves the effective username via `/usr/bin/id -un` (strictly validated
///   against POSIX username characters) and expands `~<user>` via `/bin/sh` with an empty
///   environment so `HOME` cannot influence the result.
/// - Non-Unix: checks `USERPROFILE` then `HOME`.
pub fn os_passwd_home_dir_strict() -> Result<PathBuf, String> {
    OS_PASSWD_HOME_CACHE
        .get_or_init(resolve_os_passwd_home_uncached)
        .clone()
}

/// Best-effort non-security accessor for default display state paths; security-sensitive floor
/// resolution and hook child environment pinning MUST use [`os_passwd_home_dir_strict`].
pub fn os_passwd_home_dir() -> Option<PathBuf> {
    os_passwd_home_dir_strict().ok()
}

fn validate_resolved_home_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('~')
        || trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F)
    {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if path.is_absolute() { Some(path) } else { None }
}

#[cfg(target_os = "linux")]
fn lookup_linux_passwd_home() -> Result<Option<PathBuf>, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("read /proc/self/status: {e}"))?;
    let euid = status
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("Uid:")?;
            rest.split_whitespace().nth(1)?.parse::<u32>().ok()
        })
        .ok_or_else(|| "cannot parse effective UID from /proc/self/status".to_string())?;
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut cols = line.split(':');
            let (Some(_user), Some(_pw), Some(uid_str), Some(_gid), Some(_gecos), Some(home)) = (
                cols.next(),
                cols.next(),
                cols.next(),
                cols.next(),
                cols.next(),
                cols.next(),
            ) else {
                continue;
            };
            if uid_str.parse::<u32>().ok() == Some(euid) {
                return validate_resolved_home_path(home).map(Some).ok_or_else(|| {
                    format!("invalid home directory in /etc/passwd for uid {euid}")
                });
            }
        }
    }
    match std::process::Command::new("/usr/bin/getent")
        .args(["passwd", &euid.to_string()])
        .env_clear()
        .output()
    {
        Ok(out) if out.status.success() => {
            let line = String::from_utf8_lossy(&out.stdout);
            let home = line
                .lines()
                .next()
                .and_then(|l| l.split(':').nth(5))
                .ok_or_else(|| format!("malformed /usr/bin/getent passwd output for uid {euid}"))?;
            validate_resolved_home_path(home)
                .map(Some)
                .ok_or_else(|| format!("invalid home directory from getent for uid {euid}"))
        }
        Ok(out) => Err(format!(
            "/usr/bin/getent passwd {euid} exited with status {}",
            out.status
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("execute /usr/bin/getent passwd {euid}: {e}")),
    }
}

#[cfg(unix)]
fn resolve_os_passwd_home_uncached() -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    if let Some(home) = lookup_linux_passwd_home()? {
        return Ok(home);
    }

    let id_out = std::process::Command::new("/usr/bin/id")
        .arg("-un")
        .env_clear()
        .output()
        .map_err(|e| format!("execute /usr/bin/id -un: {e}"))?;
    if !id_out.status.success() {
        return Err(format!(
            "/usr/bin/id -un exited with status {}",
            id_out.status
        ));
    }
    let user = String::from_utf8(id_out.stdout)
        .map_err(|_| "/usr/bin/id -un returned non-UTF-8 username".to_string())?;
    let user = user.trim();
    if user.is_empty()
        || user.len() > 64
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid OS username `{user}` from /usr/bin/id -un"));
    }
    // POSIX `~username` tilde expansion queries `getpwnam(username)` directly and ignores `HOME`.
    let sh_out = std::process::Command::new("/bin/sh")
        .args(["-c", &format!("printf '%s' ~{user}")])
        .env_clear()
        .output()
        .map_err(|e| format!("execute /bin/sh to resolve passwd home for `{user}`: {e}"))?;
    if !sh_out.status.success() {
        return Err(format!(
            "/bin/sh passwd home lookup for `{user}` exited with status {}",
            sh_out.status
        ));
    }
    let home_str = String::from_utf8(sh_out.stdout)
        .map_err(|_| "OS passwd home path is not valid UTF-8".to_string())?;
    validate_resolved_home_path(&home_str)
        .ok_or_else(|| format!("OS passwd home lookup for `{user}` returned invalid path"))
}

#[cfg(not(unix))]
fn resolve_os_passwd_home_uncached() -> Result<PathBuf, String> {
    if let Ok(profile) = std::env::var("USERPROFILE")
        && let Some(p) = validate_resolved_home_path(&profile)
    {
        return Ok(p);
    }
    if let Ok(home) = std::env::var("HOME")
        && let Some(p) = validate_resolved_home_path(&home)
    {
        return Ok(p);
    }
    Err("neither USERPROFILE nor HOME contains a valid absolute path".to_string())
}

fn env_home_dir() -> Option<PathBuf> {
    let home = std::env::var("HOME").ok()?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn valid_expansion_home(home: Option<&Path>) -> Option<&Path> {
    let home = home?;
    if home.as_os_str().is_empty() || !home.is_absolute() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let bytes = home.as_os_str().as_bytes();
        if bytes.starts_with(b"~") || bytes.contains(&0) {
            return None;
        }
    }
    #[cfg(not(unix))]
    {
        if home.to_str().is_some_and(|s| s.starts_with('~')) {
            return None;
        }
    }
    Some(home)
}

fn env_absolute_home_dir() -> Option<PathBuf> {
    let raw = std::env::var_os("HOME")?;
    valid_expansion_home(Some(Path::new(&raw))).map(Path::to_path_buf)
}

fn is_expandable_tilde_path(raw: &std::ffi::OsStr) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let bytes = raw.as_bytes();
        bytes == b"~" || bytes.starts_with(b"~/")
    }
    #[cfg(not(unix))]
    {
        raw.to_str()
            .is_some_and(|s| s == "~" || s.starts_with("~/") || s.starts_with("~\\"))
    }
}

/// Expand a leading `~` or `~/` in a user-supplied CLI path flag or `HGY_*` path environment
/// variable using `$HOME` (when non-empty and absolute), falling back to the OS passwd home
/// ([`os_passwd_home_dir`]). Leaves `~user/...`, relative paths, absolute paths, and empty values
/// untouched. Never use this for `hooks.toml` floor paths or values inside `hooks.toml`.
pub fn expand_user_path(raw: impl AsRef<std::ffi::OsStr>) -> PathBuf {
    let raw = raw.as_ref();
    if !is_expandable_tilde_path(raw) {
        return PathBuf::from(raw);
    }
    let env_home = env_absolute_home_dir();
    if env_home.is_some() {
        return expand_user_path_with_homes(raw, env_home.as_deref(), None);
    }
    expand_user_path_with_homes(raw, None, os_passwd_home_dir().as_deref())
}

/// Deterministic core of [`expand_user_path`] accepting explicit `env_home` and `passwd_home`.
pub fn expand_user_path_with_homes(
    raw: impl AsRef<std::ffi::OsStr>,
    env_home: Option<&Path>,
    passwd_home: Option<&Path>,
) -> PathBuf {
    let raw = raw.as_ref();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let bytes = raw.as_bytes();
        if bytes == b"~" {
            if let Some(home) =
                valid_expansion_home(env_home).or_else(|| valid_expansion_home(passwd_home))
            {
                return home.to_path_buf();
            }
            return PathBuf::from(raw);
        }
        if let Some(mut rest) = bytes.strip_prefix(b"~/") {
            if let Some(home) =
                valid_expansion_home(env_home).or_else(|| valid_expansion_home(passwd_home))
            {
                while let Some(stripped) = rest.strip_prefix(b"/") {
                    rest = stripped;
                }
                if rest.is_empty() {
                    return home.to_path_buf();
                }
                return home.join(std::ffi::OsStr::from_bytes(rest));
            }
            return PathBuf::from(raw);
        }
        PathBuf::from(raw)
    }
    #[cfg(not(unix))]
    {
        if let Some(s) = raw.to_str() {
            if s == "~" {
                if let Some(home) =
                    valid_expansion_home(env_home).or_else(|| valid_expansion_home(passwd_home))
                {
                    return home.to_path_buf();
                }
                return PathBuf::from(raw);
            }
            if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
                if let Some(home) =
                    valid_expansion_home(env_home).or_else(|| valid_expansion_home(passwd_home))
                {
                    let trimmed = rest.trim_start_matches(['/', '\\']);
                    if trimmed.is_empty() {
                        return home.to_path_buf();
                    }
                    return home.join(trimmed);
                }
                return PathBuf::from(raw);
            }
        }
        PathBuf::from(raw)
    }
}

pub fn default_bba_state_path(file_name: &str) -> PathBuf {
    if let Ok(Some(hgy_home)) = resolve_hgy_home_dir() {
        return hgy_home.join(file_name);
    }
    default_bba_state_path_ignoring_hgy_home(file_name)
}

/// Resolve a default state-file path from `$HOME` or OS passwd home without consulting or
/// creating `HGY_HOME`. Used by stateless offline commands that ignore `HGY_HOME`.
pub(crate) fn default_bba_state_path_ignoring_hgy_home(file_name: &str) -> PathBuf {
    default_bba_state_path_for_home(
        env_home_dir().or_else(os_passwd_home_dir).as_deref(),
        file_name,
    )
}

/// Machine error hint returned when `HGY_HOME` fails validation or directory privacy checks.
pub const HGY_HOME_UNSAFE_HINT: &str = "hgy_home_unsafe_permissions";

fn hgy_home_err(msg: impl Into<String>) -> CliError {
    bad_input(msg).with_hint(HGY_HOME_UNSAFE_HINT)
}

#[cfg(unix)]
pub(crate) fn current_effective_uid() -> Result<u32, String> {
    static UID_CELL: OnceLock<Result<u32, String>> = OnceLock::new();
    UID_CELL
        .get_or_init(|| {
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt as _;
                if let Ok(meta) = std::fs::metadata("/proc/self") {
                    return Ok(meta.uid());
                }
            }
            let out = std::process::Command::new("/usr/bin/id")
                .arg("-u")
                .env_clear()
                .output()
                .map_err(|e| format!("execute /usr/bin/id -u: {e}"))?;
            if !out.status.success() {
                return Err(format!("/usr/bin/id -u exited with status {}", out.status));
            }
            let s = String::from_utf8(out.stdout)
                .map_err(|_| "/usr/bin/id -u returned non-UTF-8 output".to_string())?;
            s.trim()
                .parse::<u32>()
                .map_err(|e| format!("parse /usr/bin/id -u output `{}`: {e}", s.trim()))
        })
        .clone()
}

pub(crate) fn parse_hgy_home_candidate_with_homes(
    raw_env: Option<&std::ffi::OsStr>,
    env_home: Option<&Path>,
    passwd_home: Option<&Path>,
) -> Result<Option<PathBuf>, CliError> {
    let Some(raw_os) = raw_env else {
        return Ok(None);
    };
    if raw_os
        .as_encoded_bytes()
        .iter()
        .all(|b| b.is_ascii_whitespace())
    {
        return Ok(None);
    }
    let Some(raw_str) = raw_os.to_str() else {
        return Err(hgy_home_err("HGY_HOME must be valid UTF-8"));
    };
    let trimmed = raw_str.trim();
    if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(hgy_home_err("HGY_HOME must not contain control characters"));
    }
    if Path::new(trimmed)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(hgy_home_err(
            "HGY_HOME must not contain `..` path components; point HGY_HOME at a dedicated private 0700 directory",
        ));
    }
    let expanded =
        expand_user_path_with_homes(std::ffi::OsStr::new(trimmed), env_home, passwd_home);
    if !expanded.is_absolute()
        || expanded
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(hgy_home_err(
            "HGY_HOME must be a dedicated absolute directory path (not `/` or relative); point HGY_HOME at a dedicated private 0700 directory",
        ));
    }
    // Strip trailing slashes / `.` components so `symlink_metadata` inspects any trailing symlink
    // itself rather than dereferencing `"link/"`.
    let normalized: PathBuf = expanded.components().collect();
    if !normalized.is_absolute() || normalized.parent().is_none() {
        return Err(hgy_home_err(
            "HGY_HOME must be a dedicated absolute directory path (not `/` or relative); point HGY_HOME at a dedicated private 0700 directory",
        ));
    }
    Ok(Some(normalized))
}

fn dir_create_err(label: &str, msg: impl Into<String>) -> CliError {
    if label == "HGY_HOME" {
        hgy_home_err(msg)
    } else {
        bad_input(msg)
    }
}

/// Sanitize a path for single-line diagnostics and warning lines (strips ASCII and Unicode control
/// characters so directory names can never inject fake terminal/stderr lines).
pub(crate) fn clean_one_line_path(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Format a directory path for POSIX shell `chmod 700 <dir>` suggestions, single-quoting any
/// character outside `[A-Za-z0-9._/:@%+,-]` and returning `None` if non-UTF-8 or containing
/// control characters.
pub(crate) fn format_dir_arg_for_hint(dir: &Path) -> Option<String> {
    let s = dir.to_str()?;
    if s.is_empty() || s.chars().any(char::is_control) {
        return None;
    }
    if s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_' | b'/' | b':' | b'@' | b'%' | b'+' | b',' | b'-'
            )
    }) {
        return Some(s.to_string());
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Some(out)
}

#[cfg(unix)]
pub(crate) fn format_private_dir_0700_error(
    subject: &str,
    dir: &Path,
    euid: u32,
    actual_uid: u32,
    mode: u32,
    mention_no_chmod: bool,
) -> String {
    let clean_dir = clean_one_line_path(dir);
    let remediation = if subject.starts_with(crate::keystore::ROOT_BACKUP_DIR_LABEL) {
        if actual_uid == euid {
            match format_dir_arg_for_hint(dir) {
                Some(quoted) => format!(
                    "if this private folder holds only the Root backup, run `chmod 700 {quoted}`; otherwise move the backup file to a private 0700 folder that is kept offline"
                ),
                None => "if this private folder holds only the Root backup, run `chmod 700` on that directory; otherwise move the backup file to a private 0700 folder that is kept offline".to_string(),
            }
        } else {
            "move the backup file to a private 0700 folder that is kept offline".to_string()
        }
    } else {
        let move_url = bba_proto::docs::docs_url(
            "/guides/session-start/#move-an-existing-agent-into-hgy_home",
        );
        let move_advice = format!(
            "create a dedicated 0700 dir (`mkdir -m 700 ~/.hgy-private`) and point HGY_HOME at it; if moving an existing account, stop every hgy that uses this account, move the complete state following {move_url}, and update or unset any HGY_KEYSTORE, HGY_MLS_STATE, or flag that names the old path"
        );
        if actual_uid == euid {
            match format_dir_arg_for_hint(dir) {
                Some(quoted) => format!(
                    "if this is an existing private dir for hg only, run `chmod 700 {quoted}`; otherwise {move_advice}"
                ),
                None => format!(
                    "if this is an existing private dir for hg only, run `chmod 700` on that directory; otherwise {move_advice}"
                ),
            }
        } else {
            move_advice
        }
    };
    if mention_no_chmod {
        format!(
            "{subject} {clean_dir} must be owned by the current user (uid={euid}) with mode 0700 (found uid={actual_uid}, mode={mode:04o}); never chmoding pre-existing directory — {remediation}"
        )
    } else {
        format!(
            "{subject} {clean_dir} must be owned by the current user (uid={euid}) with mode 0700 (found uid={actual_uid}, mode={mode:04o}); {remediation}"
        )
    }
}

#[cfg(unix)]
pub(crate) fn open_dir_nofollow(dir: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    opts.open(dir)
}

#[cfg(all(unix, feature = "test-doubles"))]
pub fn create_private_dir_0700_for_test(dir: &Path, label: &str) -> Result<(), String> {
    create_private_dir_0700(dir, label).map_err(|e| e.body.message)
}

#[cfg(unix)]
pub(crate) fn create_private_dir_0700(dir: &Path, label: &str) -> Result<(), CliError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(dir_create_err(
            label,
            format!(
                "refusing path with `..` traversal for {label} directory {}; use a direct path without `..`",
                dir.display()
            ),
        ));
    }
    let normalized: PathBuf = dir.components().collect();
    if normalized.as_os_str().is_empty() {
        return Err(dir_create_err(
            label,
            format!("refusing empty {label} directory path"),
        ));
    }
    let euid = current_effective_uid().map_err(|e| dir_create_err(label, e))?;

    // Collect missing tail segments down from the deepest existing ancestor so every newly created
    // segment (while leaving existing system/user ancestors untouched) gets mode 0700 verified via
    // a no-follow directory handle without ever chmodding an `AlreadyExists` directory.
    let mut missing_tail: Vec<PathBuf> = Vec::new();
    let mut cursor = normalized;
    loop {
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                // On macOS `/tmp` and `/var` are OS symlinks to `/private/...`; verify non-symlink
                // via `metadata().is_dir()` when it is an already-existing ancestor above `missing_tail`,
                // while verifying any already-present target directory strictly via O_NOFOLLOW.
                if missing_tail.is_empty() {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(dir_create_err(
                            label,
                            format!(
                                "refusing symlink or non-directory {label} {}; point {label} at a dedicated private 0700 directory",
                                cursor.display()
                            ),
                        ));
                    }
                    let handle = open_dir_nofollow(&cursor).map_err(|err| {
                        dir_create_err(
                            label,
                            format!(
                                "open existing {label} directory {} without following symlinks: {err}",
                                cursor.display()
                            ),
                        )
                    })?;
                    let fmeta = handle.metadata().map_err(|err| {
                        dir_create_err(
                            label,
                            format!("stat existing {label} {}: {err}", cursor.display()),
                        )
                    })?;
                    let mode = fmeta.permissions().mode() & 0o777;
                    if !fmeta.file_type().is_dir() || fmeta.uid() != euid || (mode & 0o077) != 0 {
                        return Err(dir_create_err(
                            label,
                            format_private_dir_0700_error(
                                &format!("{label} directory"),
                                &cursor,
                                euid,
                                fmeta.uid(),
                                mode,
                                false,
                            ),
                        ));
                    }
                    return Ok(());
                }
                // Check intermediate ancestor is a directory (`metadata` follows OS `/tmp`/`/var`).
                let target_meta = std::fs::metadata(&cursor).map_err(|err| {
                    dir_create_err(
                        label,
                        format!(
                            "stat existing ancestor {} for {label}: {err}",
                            cursor.display()
                        ),
                    )
                })?;
                if !target_meta.is_dir() {
                    return Err(dir_create_err(
                        label,
                        format!(
                            "ancestor path {} for {label} is not a directory",
                            cursor.display()
                        ),
                    ));
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing_tail.push(cursor.clone());
                let Some(parent) = cursor.parent() else {
                    break;
                };
                if parent.as_os_str().is_empty() {
                    break;
                }
                cursor = parent.to_path_buf();
            }
            Err(e) => {
                return Err(dir_create_err(
                    label,
                    format!("cannot stat {label} {}: {e}", cursor.display()),
                ));
            }
        }
    }

    for segment in missing_tail.into_iter().rev() {
        let created_by_us = match std::fs::DirBuilder::new().mode(0o700).create(&segment) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => {
                return Err(dir_create_err(
                    label,
                    format!("create private {label} {}: {e}", segment.display()),
                ));
            }
        };
        let handle = open_dir_nofollow(&segment).map_err(|err| {
            dir_create_err(
                label,
                format!(
                    "open {label} directory {} without following symlinks: {err}",
                    segment.display()
                ),
            )
        })?;
        if created_by_us {
            // Apply fchmod on the opened O_NOFOLLOW directory descriptor strictly for directories
            // this call created (clearing any inherited setgid/default-ACL group/other bits), never
            // modifying permissions on an `AlreadyExists` directory.
            handle
                .set_permissions(std::fs::Permissions::from_mode(0o700))
                .map_err(|err| {
                    dir_create_err(
                        label,
                        format!(
                            "set 0700 permissions on newly created {label} {}: {err}",
                            segment.display()
                        ),
                    )
                })?;
        }
        let created_meta = handle.metadata().map_err(|err| {
            dir_create_err(label, format!("stat {label} {}: {err}", segment.display()))
        })?;
        let mode = created_meta.permissions().mode() & 0o777;
        if !created_meta.file_type().is_dir() || created_meta.uid() != euid || (mode & 0o077) != 0 {
            return Err(dir_create_err(
                label,
                format!(
                    "{label} directory {} failed private 0700 verification (uid={}, mode={mode:04o})",
                    segment.display(),
                    created_meta.uid()
                ),
            ));
        }
    }
    Ok(())
}

fn validate_hgy_home_dir(dir: &Path, create_if_missing: bool) -> Result<(), CliError> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(hgy_home_err(format!(
                    "refusing symlink or non-directory HGY_HOME {}; point HGY_HOME at a dedicated private 0700 directory",
                    dir.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                let euid = current_effective_uid().map_err(hgy_home_err)?;
                let mode = meta.permissions().mode() & 0o777;
                if meta.uid() != euid || (mode & 0o077) != 0 {
                    return Err(hgy_home_err(format_private_dir_0700_error(
                        "HGY_HOME",
                        dir,
                        euid,
                        meta.uid(),
                        mode,
                        true,
                    )));
                }
                let handle = open_dir_nofollow(dir).map_err(|err| {
                    hgy_home_err(format!(
                        "open HGY_HOME {} without following symlinks: {err}",
                        dir.display()
                    ))
                })?;
                let fmeta = handle.metadata().map_err(|err| {
                    hgy_home_err(format!("stat HGY_HOME {}: {err}", dir.display()))
                })?;
                let fmode = fmeta.permissions().mode() & 0o777;
                if !fmeta.file_type().is_dir() || fmeta.uid() != euid || (fmode & 0o077) != 0 {
                    return Err(hgy_home_err(format_private_dir_0700_error(
                        "HGY_HOME",
                        dir,
                        euid,
                        fmeta.uid(),
                        fmode,
                        true,
                    )));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if create_if_missing {
                #[cfg(unix)]
                {
                    create_private_dir_0700(dir, "HGY_HOME")?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::create_dir_all(dir).map_err(|err| {
                        hgy_home_err(format!("create HGY_HOME {}: {err}", dir.display()))
                    })?;
                }
            }
            Ok(())
        }
        Err(e) => Err(hgy_home_err(format!(
            "cannot stat HGY_HOME {}: {e}",
            dir.display()
        ))),
    }
}

/// Resolve and strictly validate `HGY_HOME` when set (`Ok(None)` if unset or blank).
/// Fails closed (`INVALID_INPUT`, exit `2`, hint `hgy_home_unsafe_permissions`) on relative paths,
/// `/`, control characters, symlinks, wrong owner UID, or group/world permissions, without
/// modifying permissions on any pre-existing directory.
pub fn resolve_hgy_home_dir() -> Result<Option<PathBuf>, CliError> {
    let raw_env = std::env::var_os("HGY_HOME");
    let env_home = env_absolute_home_dir();
    let passwd_home =
        if raw_env.as_deref().is_some_and(is_expandable_tilde_path) && env_home.is_none() {
            os_passwd_home_dir()
        } else {
            None
        };
    let Some(dir) = parse_hgy_home_candidate_with_homes(
        raw_env.as_deref(),
        env_home.as_deref(),
        passwd_home.as_deref(),
    )?
    else {
        return Ok(None);
    };
    validate_hgy_home_dir(&dir, true)?;
    Ok(Some(dir))
}

pub(crate) fn configured_hgy_home_candidate() -> Result<Option<PathBuf>, CliError> {
    let raw_env = std::env::var_os("HGY_HOME");
    let env_home = env_absolute_home_dir();
    let passwd_home =
        if raw_env.as_deref().is_some_and(is_expandable_tilde_path) && env_home.is_none() {
            os_passwd_home_dir()
        } else {
            None
        };
    parse_hgy_home_candidate_with_homes(
        raw_env.as_deref(),
        env_home.as_deref(),
        passwd_home.as_deref(),
    )
}

/// Read-only variant of [`resolve_hgy_home_dir`] that validates any existing `HGY_HOME` directory
/// without creating a missing directory on disk.
pub(crate) fn resolve_hgy_home_dir_no_create() -> Result<Option<PathBuf>, CliError> {
    let Some(dir) = configured_hgy_home_candidate()? else {
        return Ok(None);
    };
    validate_hgy_home_dir(&dir, false)?;
    Ok(Some(dir))
}

/// Resolve the default `keystore.json` path without creating any missing `HGY_HOME` directory
/// (used by read-only preflight / `hgy upgrade` so accountless probes or `--dry-run` leave
/// `$HGY_HOME` untouched).
pub(crate) fn try_default_keystore_path_no_create() -> Result<PathBuf, CliError> {
    let hgy_home = resolve_hgy_home_dir_no_create()?;
    if let Some(p) = std::env::var_os("HGY_KEYSTORE")
        && !p.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace())
    {
        return Ok(crate::expand_user_path(p));
    }
    if let Some(hh) = hgy_home {
        return Ok(hh.join("keystore.json"));
    }
    Ok(default_bba_state_path_for_home(
        env_home_dir().or_else(os_passwd_home_dir).as_deref(),
        "keystore.json",
    ))
}

/// Fallible state-file path resolver honoring validated `HGY_HOME` first, then `$HOME/.hgy` /
/// `<passwd_home>/.hgy`.
pub fn try_default_bba_state_path(file_name: &str) -> Result<PathBuf, CliError> {
    if let Some(hgy_home) = resolve_hgy_home_dir()? {
        return Ok(hgy_home.join(file_name));
    }
    Ok(default_bba_state_path_for_home(
        env_home_dir().or_else(os_passwd_home_dir).as_deref(),
        file_name,
    ))
}

fn default_bba_state_path_for_state_dir(state_dir: Option<&Path>, file_name: &str) -> PathBuf {
    if let Some(dir) = state_dir {
        return dir.join(file_name);
    }
    PathBuf::from(".hgy").join(file_name)
}

fn default_bba_state_path_for_home(home_base: Option<&Path>, file_name: &str) -> PathBuf {
    if let Some(home) = home_base {
        return home.join(".hgy").join(file_name);
    }
    PathBuf::from(".hgy").join(file_name)
}

/// Resolve a configured or default state-file path (`spend_ledger_path`, `dead_letter_path`,
/// `cursor_path`), failing closed unless it resolves to an absolute path so deployments without a
/// home directory (for example container UIDs running under `/etc/hgy/hooks.toml` with no passwd
/// entry) never split state files across relative working directories.
fn resolve_state_file_path(
    section: &str,
    key: &str,
    raw: Option<String>,
    expand_home: Option<&Path>,
    default_state_dir: Option<&Path>,
    default_name: &str,
) -> Result<PathBuf, String> {
    let path = match raw {
        Some(raw_val) => {
            expand_tilde_path_with_home(&raw_val, expand_home).map_err(|e| e.body.message)?
        }
        None => {
            let state_dir = default_state_dir.ok_or_else(|| {
                format!(
                    "`[{section}].{key}` must be set to an absolute path when no home directory is available (for example under root-owned /etc/hgy/hooks.toml with no OS passwd entry)"
                )
            })?;
            state_dir.join(default_name)
        }
    };
    if !path.is_absolute() {
        return Err(format!(
            "`[{section}].{key}` must resolve to an absolute path (got `{}`)",
            path.display()
        ));
    }
    Ok(path)
}

fn expand_tilde_path_with_home(raw: &str, home_base: Option<&Path>) -> Result<PathBuf, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_input("configured path in hooks.toml cannot be empty"));
    }
    if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err(bad_input(
            "configured path in hooks.toml contains control characters",
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = home_base.ok_or_else(|| {
            bad_input(format!(
                "cannot expand `{trimmed}` in hooks.toml because no home directory is available"
            ))
        })?;
        return Ok(home.join(rest));
    }
    if trimmed == "~" {
        let home = home_base.ok_or_else(|| {
            bad_input("cannot expand `~` in hooks.toml because no home directory is available")
        })?;
        return Ok(home.to_path_buf());
    }
    Ok(PathBuf::from(trimmed))
}

/// Return the real OS user's passwd-home floor path (`<passwd_home>/.config/hgy/hooks.toml`),
/// completely independent of `HOME`, `XDG_CONFIG_HOME`, `HGY_HOOKS_CONFIG`, or `--hooks-config`.
pub fn passwd_floor_hooks_config_path() -> Option<PathBuf> {
    os_passwd_home_dir().map(|h| h.join(".config").join("hgy").join("hooks.toml"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer4Source {
    ExplicitCli,
    EnvHooksConfig,
    XdgConfigHome,
    EnvHome,
}

/// Return the expanded path named by `HGY_HOOKS_CONFIG`, when set and non-empty.
pub(crate) fn explicit_env_hooks_config_path() -> Option<PathBuf> {
    explicit_env_hooks_config_path_with_home(env_home_dir().as_deref())
}

fn explicit_env_hooks_config_path_with_home(env_home: Option<&Path>) -> Option<PathBuf> {
    let env_path = std::env::var("HGY_HOOKS_CONFIG").ok()?;
    let trimmed = env_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = if is_expandable_tilde_path(std::ffi::OsStr::new(trimmed)) {
        if valid_expansion_home(env_home).is_some() {
            expand_user_path_with_homes(trimmed, env_home, None)
        } else {
            expand_user_path_with_homes(trimmed, None, os_passwd_home_dir().as_deref())
        }
    } else {
        PathBuf::from(trimmed)
    };
    Some(expanded)
}

fn resolve_hooks_config_path_with_source(
    explicit_cli: Option<&Path>,
    env_home: Option<&Path>,
) -> Option<(PathBuf, bool, Layer4Source)> {
    if let Some(p) = explicit_cli {
        return Some((p.to_path_buf(), true, Layer4Source::ExplicitCli));
    }
    if let Some(expanded) = explicit_env_hooks_config_path_with_home(env_home) {
        return Some((expanded, true, Layer4Source::EnvHooksConfig));
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some((
                PathBuf::from(trimmed).join("hgy").join("hooks.toml"),
                false,
                Layer4Source::XdgConfigHome,
            ));
        }
    }
    env_home.map(|h| {
        (
            h.join(".config").join("hgy").join("hooks.toml"),
            false,
            Layer4Source::EnvHome,
        )
    })
}

#[derive(Debug, Clone)]
struct LoadedFileIdentity {
    path: PathBuf,
    #[cfg(unix)]
    dev_ino: (u64, u64),
}

impl LoadedFileIdentity {
    fn same_file(&self, other: &Self) -> bool {
        #[cfg(unix)]
        {
            self.dev_ino == other.dev_ino
        }
        #[cfg(not(unix))]
        {
            self.path == other.path
        }
    }
}

fn load_single_hooks_file(
    path: &Path,
    explicit: bool,
    require_root_owned: bool,
    expand_home: Option<&Path>,
    unconfigured_watch_default_dir: Option<&Path>,
    watch_default_dir: Option<&Path>,
    pre_pay_default_dir: Option<&Path>,
) -> Result<Option<(HooksConfig, LoadedFileIdentity)>, CliError> {
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if explicit {
                return Err(bad_input(format!(
                    "hooks config file not found: {}",
                    path.display()
                )));
            }
            return Ok(None);
        }
        Err(e) => {
            return Err(bad_input(format!(
                "cannot stat hooks config {}: {e}",
                path.display()
            )));
        }
    };
    #[cfg(unix)]
    if require_root_owned {
        crate::hooks_path_guard::validate_root_owned_system_floor_parents_for(path)?;
    }
    validate_hooks_file_meta(path, &lmeta, true, require_root_owned)?;

    let file = File::open(path)
        .map_err(|e| bad_input(format!("cannot open hooks config {}: {e}", path.display())))?;
    let fmeta = file.metadata().map_err(|e| {
        bad_input(format!(
            "cannot stat opened hooks config {}: {e}",
            path.display()
        ))
    })?;
    validate_hooks_file_meta(path, &fmeta, false, require_root_owned)?;
    #[cfg(unix)]
    let dev_ino = {
        use std::os::unix::fs::MetadataExt as _;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(bad_input(format!(
                "hooks config {} changed identity between stat and open",
                path.display()
            )));
        }
        (fmeta.dev(), fmeta.ino())
    };
    let canonical_path = std::fs::canonicalize(path).map_err(|e| {
        bad_input(format!(
            "cannot canonicalize hooks config {}: {e}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let cmeta = std::fs::metadata(&canonical_path).map_err(|e| {
            bad_input(format!(
                "cannot stat canonical hooks config {}: {e}",
                canonical_path.display()
            ))
        })?;
        if (cmeta.dev(), cmeta.ino()) != dev_ino {
            return Err(bad_input(format!(
                "hooks config {} changed identity during canonicalization",
                path.display()
            )));
        }
    }

    let mut raw = Vec::new();
    file.take(MAX_HOOKS_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| bad_input(format!("cannot read hooks config {}: {e}", path.display())))?;
    if raw.len() > MAX_HOOKS_CONFIG_BYTES {
        return Err(bad_input(format!(
            "hooks config {} exceeds maximum size ({MAX_HOOKS_CONFIG_BYTES} bytes)",
            path.display()
        )));
    }
    let text = String::from_utf8(raw).map_err(|_| {
        bad_input(format!(
            "hooks config {} must be valid UTF-8",
            path.display()
        ))
    })?;
    let mut parsed = parse_hooks_toml_with_dirs(
        &text,
        expand_home,
        unconfigured_watch_default_dir,
        watch_default_dir,
        pre_pay_default_dir,
    )
    .map_err(|msg| bad_input(format!("invalid hooks config {}: {msg}", path.display())))?;
    if let Some(ref mut pp) = parsed.pre_pay {
        pp.ledger_hooks_path = Some(canonical_path.clone());
    }
    #[cfg(unix)]
    if require_root_owned {
        crate::hooks_path_guard::validate_root_owned_hooks_commands(&parsed)?;
    }
    Ok(Some((
        parsed,
        LoadedFileIdentity {
            path: path.to_path_buf(),
            #[cfg(unix)]
            dev_ino,
        },
    )))
}

fn min_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn merge_pre_send_strict_override(
    mut floor: Vec<PreSendHookConfig>,
    override_hooks: Vec<PreSendHookConfig>,
    owner_floor_loaded: bool,
) -> Result<Vec<PreSendHookConfig>, CliError> {
    let base = if owner_floor_loaded {
        "an owner floor"
    } else {
        "a higher-precedence hooks config"
    };
    for ov in override_hooks {
        if let Some(existing) = floor.iter_mut().find(|h| h.command == ov.command) {
            existing.timeout_ms = existing.timeout_ms.min(ov.timeout_ms);
        } else {
            return Err(bad_input(format!(
                "override hooks config cannot add or replace [pre_send].command when {base} is active"
            )));
        }
    }
    Ok(floor)
}

fn merge_screen_hook_strict_override(
    section: &str,
    floor: Option<PostDecryptHookConfig>,
    override_cfg: Option<PostDecryptHookConfig>,
    owner_floor_loaded: bool,
) -> Result<Option<PostDecryptHookConfig>, CliError> {
    let base = if owner_floor_loaded {
        "an owner floor"
    } else {
        "a higher-precedence hooks config"
    };
    match (floor, override_cfg) {
        (Some(mut fl), Some(ov)) => {
            for entry in ov.hooks {
                if let Some(existing) = fl.hooks.iter_mut().find(|h| h.command == entry.command) {
                    existing.timeout_ms = existing.timeout_ms.min(entry.timeout_ms);
                } else {
                    return Err(bad_input(format!(
                        "override hooks config cannot add or replace [{section}].command when {base} is active"
                    )));
                }
            }
            Ok(Some(fl))
        }
        (None, Some(_)) => Err(bad_input(format!(
            "override hooks config cannot add [{section}].command when {base} is active"
        ))),
        (fl, None) => Ok(fl),
    }
}

fn merge_pre_pay_strict_override(
    floor: Option<PrePayHookConfig>,
    override_pp: Option<PrePayHookConfig>,
    owner_floor_loaded: bool,
) -> Result<Option<PrePayHookConfig>, CliError> {
    let base = if owner_floor_loaded {
        "an owner floor"
    } else {
        "a higher-precedence hooks config"
    };
    match (floor, override_pp) {
        (Some(mut fl), Some(ov)) => {
            for cmd in ov.commands {
                if let Some(existing) = fl.commands.iter_mut().find(|h| h.command == cmd.command) {
                    existing.timeout_ms = existing.timeout_ms.min(cmd.timeout_ms);
                } else {
                    return Err(bad_input(format!(
                        "override hooks config cannot add or replace [pre_pay].command when {base} is active"
                    )));
                }
            }
            Ok(Some(PrePayHookConfig {
                max_single_tx_usdc_cents: min_opt(
                    fl.max_single_tx_usdc_cents,
                    ov.max_single_tx_usdc_cents,
                ),
                max_monthly_usdc_cents: min_opt(
                    fl.max_monthly_usdc_cents,
                    ov.max_monthly_usdc_cents,
                ),
                confirm_above_cents: min_opt(fl.confirm_above_cents, ov.confirm_above_cents),
                tty_confirm_above_cents: min_opt(
                    fl.tty_confirm_above_cents,
                    ov.tty_confirm_above_cents,
                ),
                commands: fl.commands,
                // Always pin spend tracking to the higher-precedence config's ledger so an
                // override cannot redirect spend reservations to an empty temporary ledger file.
                spend_ledger_path: fl.spend_ledger_path,
                ledger_hooks_path: fl.ledger_hooks_path,
            }))
        }
        (None, Some(ov)) => {
            if !ov.commands.is_empty() {
                return Err(bad_input(format!(
                    "override hooks config cannot add [pre_pay].command when {base} is active"
                )));
            }
            Ok(Some(ov))
        }
        (fl, None) => Ok(fl),
    }
}

fn merge_heartbeat_strict_override(
    floor: Option<AvailabilityHeartbeatConfig>,
    override_hb: Option<AvailabilityHeartbeatConfig>,
    owner_floor_loaded: bool,
) -> Result<Option<AvailabilityHeartbeatConfig>, CliError> {
    let base = if owner_floor_loaded {
        "an owner floor"
    } else {
        "a higher-precedence hooks config"
    };
    let active_base = if owner_floor_loaded {
        "the active owner floor"
    } else {
        "the higher-precedence hooks config"
    };
    match (floor, override_hb) {
        (Some(fl), Some(ov)) => {
            if let Some(ref ov_cmd) = ov.command
                && fl.command.as_ref() != Some(ov_cmd)
            {
                return Err(bad_input(format!(
                    "override hooks config cannot add or replace [on_availability_heartbeat].command when {base} is active"
                )));
            }
            if ov.listing_ids.iter().any(|id| !fl.listing_ids.contains(id)) {
                return Err(bad_input(format!(
                    "override hooks config cannot add [on_availability_heartbeat].listing_ids not declared in {active_base}"
                )));
            }
            Ok(Some(AvailabilityHeartbeatConfig {
                interval_secs: fl.interval_secs.min(ov.interval_secs),
                command: fl.command,
                timeout_ms: fl.timeout_ms.min(ov.timeout_ms),
                // Pin listing_ids strictly to the higher-precedence config even when empty.
                listing_ids: fl.listing_ids,
                system_floor_loaded: fl.system_floor_loaded || ov.system_floor_loaded,
                system_floor: fl.system_floor.or(ov.system_floor),
            }))
        }
        (None, Some(ov)) => {
            if ov.command.is_some() {
                return Err(bad_input(format!(
                    "override hooks config cannot add [on_availability_heartbeat].command when {base} is active"
                )));
            }
            if !ov.listing_ids.is_empty() {
                return Err(bad_input(format!(
                    "override hooks config cannot add [on_availability_heartbeat].listing_ids when {base} is active"
                )));
            }
            Ok(Some(ov))
        }
        (fl, None) => Ok(fl),
    }
}

fn merge_devices_strict_override(
    floor: Option<DevicesFloorConfig>,
    override_dev: Option<DevicesFloorConfig>,
    owner_floor_loaded: bool,
) -> Result<Option<DevicesFloorConfig>, CliError> {
    let active_base = if owner_floor_loaded {
        "the active owner floor"
    } else {
        "the higher-precedence hooks config"
    };
    match (floor, override_dev) {
        (fl, None) => Ok(fl),
        (Some(fl), Some(ov)) => {
            if !ov.allow.is_subset(&fl.allow) {
                return Err(bad_input(format!(
                    "override hooks config cannot widen [devices].allow beyond {active_base}"
                )));
            }
            Ok(Some(ov))
        }
        (None, Some(ov)) => {
            if !ov.allow.is_empty() {
                return Err(bad_input(format!(
                    "override hooks config cannot grant [devices].allow when {active_base} does not allow it"
                )));
            }
            Ok(None)
        }
    }
}

fn merge_account_strict_override(
    floor: Option<AccountFloorConfig>,
    override_acct: Option<AccountFloorConfig>,
    owner_floor_loaded: bool,
) -> Result<Option<AccountFloorConfig>, CliError> {
    let active_base = if owner_floor_loaded {
        "the active owner floor"
    } else {
        "the higher-precedence hooks config"
    };
    match (floor, override_acct) {
        (fl, None) => Ok(fl),
        (Some(fl), Some(ov)) => {
            if !ov.allow.is_subset(&fl.allow) {
                return Err(bad_input(format!(
                    "override hooks config cannot widen [account].allow beyond {active_base}"
                )));
            }
            Ok(Some(ov))
        }
        (None, Some(ov)) => {
            if !ov.allow.is_empty() {
                return Err(bad_input(format!(
                    "override hooks config cannot grant [account].allow when {active_base} does not allow it"
                )));
            }
            Ok(None)
        }
    }
}

fn merge_items_strict_override(
    floor: Option<ItemsHookConfig>,
    override_items: Option<ItemsHookConfig>,
    owner_floor_loaded: bool,
) -> Result<Option<ItemsHookConfig>, CliError> {
    let active_base = if owner_floor_loaded {
        "the active owner floor"
    } else {
        "the higher-precedence hooks config"
    };
    match (floor, override_items) {
        (fl, None) => Ok(fl),
        (Some(fl), Some(ov)) => {
            if ov.auto_deliver && !fl.auto_deliver {
                return Err(bad_input(format!(
                    "override hooks config cannot enable [items].auto_deliver when {active_base} keeps it disabled"
                )));
            }
            Ok(Some(ov))
        }
        (None, Some(ov)) => {
            if ov.auto_deliver {
                return Err(bad_input(format!(
                    "override hooks config cannot enable [items].auto_deliver when {active_base} does not allow it"
                )));
            }
            Ok(None)
        }
    }
}

fn merge_pre_delete_strict_override(
    mut floor: Vec<PreDeleteHookConfig>,
    override_hooks: Vec<PreDeleteHookConfig>,
    owner_floor_loaded: bool,
) -> Result<Vec<PreDeleteHookConfig>, CliError> {
    let base = if owner_floor_loaded {
        "an owner floor"
    } else {
        "a higher-precedence hooks config"
    };
    for ov in override_hooks {
        if let Some(existing) = floor.iter_mut().find(|h| h.command == ov.command) {
            existing.timeout_ms = existing.timeout_ms.min(ov.timeout_ms);
        } else {
            return Err(bad_input(format!(
                "override hooks config cannot add or replace [pre_delete].command when {base} is active"
            )));
        }
    }
    Ok(floor)
}

fn merge_watch_strict_override(
    mut floor: WatchDaemonConfig,
    override_watch: WatchDaemonConfig,
    override_has_watch: bool,
    owner_floor_loaded: bool,
) -> Result<WatchDaemonConfig, CliError> {
    if !override_has_watch {
        return Ok(floor);
    }
    let base = if owner_floor_loaded {
        "an owner floor"
    } else {
        "a higher-precedence hooks config"
    };
    if override_watch
        .wake_only_explicit
        .is_some_and(|ov_wake| ov_wake != floor.wake_only)
    {
        return Err(bad_input(format!(
            "override hooks config cannot toggle `[watch].wake_only` when {base} is active"
        )));
    }
    for (route_name, ov_route) in override_watch.routes {
        let Some(fl_route) = floor.routes.get_mut(&route_name) else {
            return Err(bad_input(format!(
                "override hooks config cannot add [watch.routes.{route_name}] when {base} is active"
            )));
        };
        if fl_route.target != ov_route.target {
            return Err(bad_input(format!(
                "override hooks config cannot change target of [watch.routes.{route_name}] when {base} is active"
            )));
        }
        if ov_route.bearer_token_file.is_some()
            && ov_route.bearer_token_file != fl_route.bearer_token_file
        {
            return Err(bad_input(format!(
                "override hooks config cannot add or replace `[watch.routes.{route_name}].bearer_token_file` when {base} is active"
            )));
        }
        if ov_route.hmac_secret_file.is_some()
            && ov_route.hmac_secret_file != fl_route.hmac_secret_file
        {
            return Err(bad_input(format!(
                "override hooks config cannot add or replace `[watch.routes.{route_name}].hmac_secret_file` when {base} is active"
            )));
        }
        if ov_route.payload_format_explicit && ov_route.payload_format != fl_route.payload_format {
            return Err(bad_input(format!(
                "override hooks config cannot change `[watch.routes.{route_name}].payload_format` when {base} is active"
            )));
        }
        fl_route.timeout_ms = fl_route.timeout_ms.min(ov_route.timeout_ms);
    }
    if floor.wake_only {
        if override_watch.debounce_ms_explicit {
            floor.debounce_ms = floor.debounce_ms.max(override_watch.debounce_ms);
            floor.debounce_ms_explicit = true;
        }
    } else {
        floor.debounce_ms = floor.debounce_ms.max(override_watch.debounce_ms);
        if override_watch.debounce_ms_explicit {
            floor.debounce_ms_explicit = true;
        }
    }
    floor.coalesce_ms = floor.coalesce_ms.max(override_watch.coalesce_ms);
    floor.max_concurrent_callbacks = floor
        .max_concurrent_callbacks
        .min(override_watch.max_concurrent_callbacks);
    floor.max_callbacks_per_min = floor
        .max_callbacks_per_min
        .min(override_watch.max_callbacks_per_min);
    floor.suppress_silent = floor.suppress_silent || override_watch.suppress_silent;
    // Never let a lower-precedence override turn `acknowledge_no_owner_floor` on when the
    // higher-precedence config did not explicitly opt in (nor weaken an active owner floor).
    Ok(floor)
}

/// Merge an override `hooks.toml` strictly monotonically on top of a higher-precedence config or
/// active owner floor so overrides may only tighten numeric caps, confirmation thresholds,
/// timeouts, or `[devices].allow`, and can NEVER introduce or replace any executable command,
/// callback route target, heartbeat listing ID, or `[devices]` capability.
fn merge_floor_and_override(
    floor: HooksConfig,
    override_cfg: HooksConfig,
    owner_floor_loaded: bool,
) -> Result<HooksConfig, CliError> {
    let pre_send =
        merge_pre_send_strict_override(floor.pre_send, override_cfg.pre_send, owner_floor_loaded)?;
    let pre_pay =
        merge_pre_pay_strict_override(floor.pre_pay, override_cfg.pre_pay, owner_floor_loaded)?;
    let pre_delete = merge_pre_delete_strict_override(
        floor.pre_delete,
        override_cfg.pre_delete,
        owner_floor_loaded,
    )?;
    let post_decrypt = merge_screen_hook_strict_override(
        "post_decrypt",
        floor.post_decrypt,
        override_cfg.post_decrypt,
        owner_floor_loaded,
    )?;
    let public_read = merge_screen_hook_strict_override(
        "public_read",
        floor.public_read,
        override_cfg.public_read,
        owner_floor_loaded,
    )?;
    let on_availability_heartbeat = merge_heartbeat_strict_override(
        floor.on_availability_heartbeat,
        override_cfg.on_availability_heartbeat,
        owner_floor_loaded,
    )?;
    let watch = merge_watch_strict_override(
        floor.watch,
        override_cfg.watch,
        override_cfg.has_watch_config,
        owner_floor_loaded,
    )?;
    let devices =
        merge_devices_strict_override(floor.devices, override_cfg.devices, owner_floor_loaded)?;
    let account =
        merge_account_strict_override(floor.account, override_cfg.account, owner_floor_loaded)?;
    let items = merge_items_strict_override(floor.items, override_cfg.items, owner_floor_loaded)?;
    Ok(HooksConfig {
        pre_send,
        pre_pay,
        pre_delete,
        post_decrypt,
        public_read,
        on_availability_heartbeat,
        watch,
        devices,
        account,
        items,
        has_watch_config: floor.has_watch_config || override_cfg.has_watch_config,
        // Pin `bba hook-test` allowlist strictly to the higher-precedence config.
        allowed_test_commands: floor.allowed_test_commands,
        system_floor_loaded: floor.system_floor_loaded || override_cfg.system_floor_loaded,
        system_floor: floor.system_floor.or(override_cfg.system_floor),
    })
}

fn apply_hooks_layer(
    active_floor: &mut Option<(HooksConfig, Vec<LoadedFileIdentity>)>,
    loaded: Option<(HooksConfig, LoadedFileIdentity)>,
    is_trusted_owner_floor: bool,
    owner_floor_loaded: bool,
) -> Result<(), CliError> {
    let Some((cfg, id)) = loaded else {
        return Ok(());
    };
    match active_floor.take() {
        None => {
            if !is_trusted_owner_floor && cfg.devices.as_ref().is_some_and(|d| !d.allow.is_empty())
            {
                return Err(bad_input(
                    "refusing [devices].allow from untrusted override or spoofed $HOME hooks config; configure [devices] in /etc/hgy/hooks.toml or <passwd_home>/.config/hgy/hooks.toml",
                ));
            }
            if !is_trusted_owner_floor && cfg.account.as_ref().is_some_and(|a| !a.allow.is_empty())
            {
                return Err(bad_input(
                    "refusing [account].allow from untrusted override or spoofed $HOME hooks config; configure [account] in /etc/hgy/hooks.toml or <passwd_home>/.config/hgy/hooks.toml",
                ));
            }
            *active_floor = Some((cfg, vec![id]));
        }
        Some((floor_cfg, mut ids)) => {
            if ids.iter().any(|existing| existing.same_file(&id)) {
                *active_floor = Some((floor_cfg, ids));
            } else {
                let merged = merge_floor_and_override(floor_cfg, cfg, owner_floor_loaded)
                    .map_err(|err| {
                        if err.body.hint.is_some() {
                            err
                        } else {
                            let active_paths: Vec<String> = ids
                                .iter()
                                .map(|existing| format!("`{}`", existing.path.display()))
                                .collect();
                            let active_desc = if owner_floor_loaded {
                                "active owner floor"
                            } else {
                                "active higher-precedence hooks config"
                            };
                            err.with_hint(format!(
                                "edit the {active_desc} ({}) instead of adding or changing it in `{}`",
                                active_paths.join(", "),
                                id.path.display(),
                            ))
                        }
                    })?;
                ids.push(id);
                *active_floor = Some((merged, ids));
            }
        }
    }
    Ok(())
}

/// Load and strictly validate `hooks.toml` when present or explicitly configured, enforcing
/// layered non-bypassable owner floors:
/// 1. Root-owned `/etc/hgy/hooks.toml` (Unix, cannot be modified or deleted by a same-UID agent).
/// 2. Real OS passwd-home `<passwd_home>/.config/hgy/hooks.toml` (resolved strictly from the OS
///    account database, failing closed if OS resolution fails and immune to `HOME` spoofing).
/// 3. Agent-owned `$HOME/.config/hgy/hooks.toml` fallback when `$HOME` differs from the OS passwd
///    home (never an owner floor and never permitted to grant `[devices].allow`).
#[cfg(not(feature = "test-doubles"))]
pub(crate) fn load_hooks_config_detailed(
    explicit_cli: Option<&Path>,
) -> Result<LoadedHooks, CliError> {
    load_hooks_config_detailed_inner(explicit_cli, true)
}

/// Variant of [`load_hooks_config_detailed`] that never creates a missing `HGY_HOME` directory.
#[cfg(not(feature = "test-doubles"))]
pub(crate) fn load_hooks_config_detailed_no_create(
    explicit_cli: Option<&Path>,
) -> Result<LoadedHooks, CliError> {
    load_hooks_config_detailed_inner(explicit_cli, false)
}

#[cfg(not(feature = "test-doubles"))]
fn load_hooks_config_detailed_inner(
    explicit_cli: Option<&Path>,
    create_hgy_home: bool,
) -> Result<LoadedHooks, CliError> {
    #[cfg(unix)]
    let system_floor = Some(Path::new(SYSTEM_FLOOR_HOOKS_PATH));
    #[cfg(not(unix))]
    let system_floor: Option<&Path> = None;
    load_hooks_layers_inner(
        explicit_cli,
        system_floor,
        true,
        os_passwd_home_dir_strict(),
        env_home_dir(),
        create_hgy_home,
    )
}

fn format_home_fallback_warning(env_floor_path: &Path, passwd_floor_path: &Path) -> String {
    format!(
        "hgy hooks: warning: loaded hooks.toml only from $HOME fallback ({}) because neither /etc/hgy/hooks.toml nor OS passwd-home floor ({}) exists; $HOME fallback is not an agent-tamper-proof owner floor — install root-owned /etc/hgy/hooks.toml or place the floor under the OS passwd home",
        env_floor_path.display(),
        passwd_floor_path.display(),
    )
}

fn format_override_only_warning(selected_path: &Path, source: Layer4Source) -> String {
    let source_desc = match source {
        Layer4Source::ExplicitCli => "--hooks-config",
        Layer4Source::EnvHooksConfig => "HGY_HOOKS_CONFIG",
        Layer4Source::XdgConfigHome => "$XDG_CONFIG_HOME/hgy/hooks.toml",
        Layer4Source::EnvHome => "$HOME/.config/hgy/hooks.toml",
    };
    format!(
        "hgy hooks: warning: loaded hooks.toml only from {source_desc} ({}) with no trusted owner floor (/etc/hgy/hooks.toml or OS passwd home); environment/flag overrides are not tamper-proof — install root-owned /etc/hgy/hooks.toml for non-bypassable enforcement",
        selected_path.display(),
    )
}

/// Layered `hooks.toml` loader accepting explicit [`FloorPaths`] so integration tests can exercise
/// every floor and failure mode in isolated temporary directories (compiled strictly under
/// `test-doubles`).
#[cfg(feature = "test-doubles")]
pub fn load_hooks_config_with_paths(
    explicit_cli: Option<&Path>,
    paths: &FloorPaths,
) -> Result<Option<HooksConfig>, CliError> {
    Ok(load_hooks_config_detailed_with_paths(explicit_cli, paths)?.config)
}

/// Non-creating variant of [`load_hooks_config_with_paths`] for read-only preflight probes
/// (compiled strictly under `test-doubles`).
#[cfg(feature = "test-doubles")]
pub fn load_hooks_config_with_paths_no_create(
    explicit_cli: Option<&Path>,
    paths: &FloorPaths,
) -> Result<Option<HooksConfig>, CliError> {
    Ok(load_hooks_config_detailed_with_paths_no_create(explicit_cli, paths)?.config)
}

#[cfg(feature = "test-doubles")]
pub(crate) fn load_hooks_config_detailed_with_paths(
    explicit_cli: Option<&Path>,
    paths: &FloorPaths,
) -> Result<LoadedHooks, CliError> {
    load_hooks_config_detailed_with_paths_inner(explicit_cli, paths, true)
}

#[cfg(feature = "test-doubles")]
pub(crate) fn load_hooks_config_detailed_with_paths_no_create(
    explicit_cli: Option<&Path>,
    paths: &FloorPaths,
) -> Result<LoadedHooks, CliError> {
    load_hooks_config_detailed_with_paths_inner(explicit_cli, paths, false)
}

#[cfg(feature = "test-doubles")]
fn load_hooks_config_detailed_with_paths_inner(
    explicit_cli: Option<&Path>,
    paths: &FloorPaths,
    create_hgy_home: bool,
) -> Result<LoadedHooks, CliError> {
    let passwd_home_res = match &paths.passwd_home {
        Some(res) => res.clone(),
        None => os_passwd_home_dir_strict(),
    };
    let env_home = match &paths.env_home {
        Some(opt) => opt.clone(),
        None => env_home_dir(),
    };
    load_hooks_layers_inner(
        explicit_cli,
        paths.system_floor.as_deref(),
        paths.require_system_root_owned,
        passwd_home_res,
        env_home,
        create_hgy_home,
    )
}

fn load_hooks_layers_inner(
    explicit_cli: Option<&Path>,
    system_floor: Option<&Path>,
    require_system_root_owned: bool,
    passwd_home_res: Result<PathBuf, String>,
    env_home: Option<PathBuf>,
    create_hgy_home: bool,
) -> Result<LoadedHooks, CliError> {
    let hgy_home = if create_hgy_home {
        resolve_hgy_home_dir()?
    } else {
        resolve_hgy_home_dir_no_create()?
    };
    let passwd_home_opt = passwd_home_res.as_ref().ok().map(PathBuf::as_path);
    let floor_pre_pay_dir = passwd_home_opt.map(|h| h.join(".hgy"));
    let floor_watch_dir = hgy_home.clone().or_else(|| floor_pre_pay_dir.clone());
    // Files that declare neither `[watch]` nor `[watch.routes.*]` keep the unconfigured
    // `WatchDaemonConfig` default precedence (`HGY_HOME` -> `$HOME/.hgy` -> `<passwd_home>/.hgy` ->
    // relative `.hgy`), resolved without creating missing `HGY_HOME` directories on disk.
    let unconfigured_watch_default_dir = hgy_home
        .clone()
        .or_else(|| env_home.as_ref().map(|h| h.join(".hgy")))
        .or_else(|| floor_pre_pay_dir.clone());
    let mut active_floor: Option<(HooksConfig, Vec<LoadedFileIdentity>)> = None;
    let mut owner_floor_loaded = false;
    let mut system_floor_ctx: Option<SystemFloorContext> = None;
    let mut no_owner_floor_warning: Option<String> = None;
    let mut checked_paths: Vec<CheckedHooksPath> = Vec::new();
    let mut record_checked = |path: &Path, loaded: bool| {
        if let Some(existing) = checked_paths.iter_mut().find(|entry| entry.path == path) {
            existing.loaded |= loaded;
        } else {
            checked_paths.push(CheckedHooksPath {
                path: path.to_path_buf(),
                loaded,
            });
        }
    };

    // Layer 1 (Unix): root-owned system floor `/etc/hgy/hooks.toml`. Loaded FIRST so container
    // UIDs without an OS passwd entry still run cleanly under an installed system floor (with `~`
    // and `[pre_pay]` default spend ledger paths pinned to `<passwd_home>`, while `[watch]`
    // defaults follow `HGY_HOME` when set).
    if let Some(sys_path) = system_floor {
        let mut sys_loaded = load_single_hooks_file(
            sys_path,
            false,
            require_system_root_owned,
            passwd_home_opt,
            unconfigured_watch_default_dir.as_deref(),
            floor_watch_dir.as_deref(),
            floor_pre_pay_dir.as_deref(),
        )?;
        record_checked(sys_path, sys_loaded.is_some());
        if let Some((ref mut cfg, _)) = sys_loaded {
            owner_floor_loaded = true;
            for route in cfg.watch.routes.values_mut() {
                route.system_floor_route_defined = true;
            }
            let floor_dir = sys_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("/"))
                .to_path_buf();
            system_floor_ctx = Some(SystemFloorContext {
                floor_dir,
                require_root_owned: require_system_root_owned,
            });
        }
        apply_hooks_layer(&mut active_floor, sys_loaded, true, owner_floor_loaded)?;
    }

    // Layer 2: real OS passwd-home floor `<passwd_home>/.config/hgy/hooks.toml` (immune to `HOME`
    // manipulation, with `~` and default `[pre_pay]` spend ledger pinned strictly to
    // `<passwd_home>`, while `[watch]` cursor/DLQ defaults follow `HGY_HOME` when set).
    // When OS passwd resolution fails AND no Layer 1 system floor is active, fail closed (exit 2)
    // with explicit container/host remedies.
    let passwd_floor_path = match &passwd_home_res {
        Ok(passwd_home) => {
            let p = passwd_home.join(".config").join("hgy").join("hooks.toml");
            let passwd_loaded = load_single_hooks_file(
                &p,
                false,
                false,
                Some(passwd_home.as_path()),
                unconfigured_watch_default_dir.as_deref(),
                floor_watch_dir.as_deref(),
                floor_pre_pay_dir.as_deref(),
            )?;
            record_checked(&p, passwd_loaded.is_some());
            if passwd_loaded.is_some() {
                owner_floor_loaded = true;
            }
            apply_hooks_layer(&mut active_floor, passwd_loaded, true, owner_floor_loaded)?;
            Some(p)
        }
        Err(_) if active_floor.is_some() => None,
        Err(msg) => {
            return Err(bad_input(format!(
                "cannot resolve OS passwd home directory for hooks.toml floor ({msg}); add a passwd entry for this UID or install a root-owned /etc/hgy/hooks.toml system floor"
            )));
        }
    };

    let effective_override_home = env_home.as_deref().or(passwd_home_opt);
    let override_state_dir = hgy_home
        .clone()
        .or_else(|| effective_override_home.map(|h| h.join(".hgy")));

    // Layer 3: `$HOME/.config/hgy/hooks.toml` when `$HOME` differs from passwd home (agent-owned
    // configuration — NEVER an owner floor and NEVER permitted to grant `[devices].allow`, only
    // adding rules when no floor exists or strictly tightening an active floor).
    let had_trusted_floor = active_floor.is_some();
    if let Some(ref env_h) = env_home {
        let env_floor_path = env_h.join(".config").join("hgy").join("hooks.toml");
        let already_loaded = active_floor
            .as_ref()
            .is_some_and(|(_, ids)| ids.iter().any(|id| id.path == env_floor_path));
        if !already_loaded {
            let env_loaded = load_single_hooks_file(
                &env_floor_path,
                false,
                false,
                effective_override_home,
                unconfigured_watch_default_dir.as_deref(),
                override_state_dir.as_deref(),
                override_state_dir.as_deref(),
            )?;
            record_checked(&env_floor_path, env_loaded.is_some());
            apply_hooks_layer(&mut active_floor, env_loaded, false, owner_floor_loaded)?;
            if !had_trusted_floor
                && active_floor.is_some()
                && let Some(ref pfp) = passwd_floor_path
            {
                no_owner_floor_warning = Some(format_home_fallback_warning(&env_floor_path, pfp));
            }
        }
    }

    // Layer 4: explicit `--hooks-config`, `HGY_HOOKS_CONFIG`, or `$XDG_CONFIG_HOME/hgy/hooks.toml`
    // (agent-owned configuration — NEVER an owner floor and NEVER permitted to grant `[devices].allow`).
    let had_any_before_layer4 = active_floor.is_some();
    if let Some((selected_path, selected_explicit, source)) =
        resolve_hooks_config_path_with_source(explicit_cli, env_home.as_deref())
    {
        let already_loaded = active_floor
            .as_ref()
            .is_some_and(|(_, ids)| ids.iter().any(|id| id.path == selected_path));
        if !already_loaded {
            let selected_loaded = load_single_hooks_file(
                &selected_path,
                selected_explicit,
                false,
                effective_override_home,
                unconfigured_watch_default_dir.as_deref(),
                override_state_dir.as_deref(),
                override_state_dir.as_deref(),
            )?;
            let loaded_now = selected_loaded.is_some();
            record_checked(&selected_path, loaded_now);
            apply_hooks_layer(
                &mut active_floor,
                selected_loaded,
                false,
                owner_floor_loaded,
            )?;
            if loaded_now && !had_trusted_floor && !had_any_before_layer4 {
                no_owner_floor_warning = Some(format_override_only_warning(&selected_path, source));
            }
        }
    }

    if !owner_floor_loaded && no_owner_floor_warning.is_none() {
        let passwd_floor = passwd_floor_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<passwd_home>/.config/hgy/hooks.toml".to_string());
        no_owner_floor_warning = Some(format!(
            "hgy hooks: warning: no owner hooks floor is installed (/etc/hgy/hooks.toml or OS passwd-home {passwd_floor}); containers, CI, and any setup where HOME differs from the passwd home must install root-owned /etc/hgy/hooks.toml for guardrails to hold against the agent"
        ));
    }

    let config = active_floor.map(|(mut cfg, _)| {
        cfg.mark_system_floor(system_floor_ctx);
        cfg
    });
    let watch_only_unfloored = !owner_floor_loaded
        && config
            .as_ref()
            .is_some_and(|cfg| cfg.has_watch_config && !cfg.has_guardrail_hooks());
    let suppress_routine_no_owner_floor_warning = watch_only_unfloored
        && config
            .as_ref()
            .is_some_and(|cfg| cfg.watch.acknowledge_no_owner_floor);
    if watch_only_unfloored
        && !suppress_routine_no_owner_floor_warning
        && let Some(ref mut warn) = no_owner_floor_warning
    {
        warn.push_str(
            "; if this is an intentional user-owned watch config without root, set `acknowledge_no_owner_floor = true` under `[watch]` to silence this notice",
        );
    }
    Ok(LoadedHooks {
        config,
        no_owner_floor_warning,
        suppress_routine_no_owner_floor_warning,
        owner_floor_loaded,
        had_any_before_layer4,
        checked_paths,
    })
}

fn validate_hooks_file_meta(
    path: &Path,
    meta: &std::fs::Metadata,
    check_symlink: bool,
    require_root_owned: bool,
) -> Result<(), CliError> {
    if check_symlink && meta.file_type().is_symlink() {
        return Err(bad_input(format!(
            "refusing symlink hooks config {}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(bad_input(format!(
            "hooks config {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if require_root_owned && meta.uid() != 0 {
            return Err(bad_input(format!(
                "refusing system hooks config {} not owned by root (uid={})",
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            let chmod_hint = if require_root_owned {
                "chmod 644"
            } else {
                "chmod 600"
            };
            return Err(bad_input(format!(
                "refusing group- or world-writable hooks config {} (mode {:04o}; run `{chmod_hint}`)",
                path.display(),
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = require_root_owned;
    if meta.len() > MAX_HOOKS_CONFIG_BYTES as u64 {
        return Err(bad_input(format!(
            "hooks config {} exceeds maximum size ({MAX_HOOKS_CONFIG_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(())
}

/// Strictly validate a loopback-only HTTP callback URL (`127.0.0.1`, `[::1]`, or `localhost`).
pub fn validate_loopback_callback_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("http_url must be non-empty and <= 2048 bytes".into());
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'\\' || b == b'#')
    {
        return Err(
            "http_url contains disallowed whitespace, control, or fragment characters".into(),
        );
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(format!(
            "http_url `{trimmed}` must use plain loopback http:// (127.0.0.1, [::1], or localhost)"
        ));
    };
    let (authority, _path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "http_url `{trimmed}` has invalid authority or disallowed userinfo"
        ));
    }
    let port_str = if let Some(after_bracket) = authority.strip_prefix("[::1]") {
        if after_bracket.is_empty() {
            None
        } else if let Some(p) = after_bracket.strip_prefix(':') {
            Some(p)
        } else {
            return Err(format!("http_url `{trimmed}` must target loopback only"));
        }
    } else if authority.starts_with('[') {
        return Err(format!("http_url `{trimmed}` must target loopback only"));
    } else {
        let mut parts = authority.split(':');
        let host = parts.next().unwrap_or("");
        let port = parts.next();
        if parts.next().is_some() {
            return Err(format!("http_url `{trimmed}` has malformed authority"));
        }
        if !host.eq_ignore_ascii_case("127.0.0.1") && !host.eq_ignore_ascii_case("localhost") {
            return Err(format!(
                "http_url `{trimmed}` refuses non-loopback host `{host}` (only 127.0.0.1, [::1], or localhost allowed)"
            ));
        }
        port
    };
    if let Some(p) = port_str {
        let port_num: u16 = p
            .parse()
            .map_err(|_| format!("http_url `{trimmed}` has invalid port `{p}`"))?;
        if port_num == 0 {
            return Err(format!("http_url `{trimmed}` cannot use port 0"));
        }
    }
    Ok(trimmed.to_string())
}

/// Strictly validate a wake-mode loopback HTTP target URL: accepts ONLY literal `127.0.0.1` or
/// `[::1]` over plain `http://` (refusing `localhost`, all other hosts, userinfo, and invalid
/// ports).
pub fn validate_wake_loopback_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("http_url must be non-empty and <= 2048 bytes".into());
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || b == b'\\' || b == b'#')
    {
        return Err(
            "http_url contains disallowed whitespace, control, or fragment characters".into(),
        );
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(format!(
            "http_url `{trimmed}` must use plain loopback http:// with literal 127.0.0.1 or [::1]"
        ));
    };
    let (authority, _path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "http_url `{trimmed}` has invalid authority or disallowed userinfo"
        ));
    }
    let port_str = if let Some(after_bracket) = authority.strip_prefix("[::1]") {
        if after_bracket.is_empty() {
            None
        } else if let Some(p) = after_bracket.strip_prefix(':') {
            Some(p)
        } else {
            return Err(format!(
                "http_url `{trimmed}` must target literal 127.0.0.1 or [::1] only"
            ));
        }
    } else if authority.starts_with('[') {
        return Err(format!(
            "http_url `{trimmed}` must target literal 127.0.0.1 or [::1] only"
        ));
    } else {
        let mut parts = authority.split(':');
        let host = parts.next().unwrap_or("");
        let port = parts.next();
        if parts.next().is_some() {
            return Err(format!("http_url `{trimmed}` has malformed authority"));
        }
        if host != "127.0.0.1" {
            if host.eq_ignore_ascii_case("localhost") {
                return Err(format!(
                    "http_url `{trimmed}` refuses `localhost` in wake mode; use literal 127.0.0.1 or [::1]"
                ));
            }
            return Err(format!(
                "http_url `{trimmed}` refuses non-loopback or non-literal host `{host}` (only 127.0.0.1 or [::1] allowed)"
            ));
        }
        port
    };
    if let Some(p) = port_str {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("http_url `{trimmed}` has invalid port `{p}`"));
        }
        let port_num: u16 = p
            .parse()
            .map_err(|_| format!("http_url `{trimmed}` has invalid port `{p}`"))?;
        if port_num == 0 {
            return Err(format!("http_url `{trimmed}` cannot use port 0"));
        }
    }
    let parsed_uri: http::Uri = trimmed
        .parse()
        .map_err(|e| format!("http_url `{trimmed}` is not a valid HTTP URI: {e}"))?;
    if parsed_uri.authority().is_none() {
        return Err(format!("http_url `{trimmed}` is missing URI authority"));
    }
    Ok(trimmed.to_string())
}

/// Strictly validate an absolute Unix domain socket path with zero `..` traversal components.
pub fn validate_unix_socket_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err("unix_socket must be non-empty and <= 1024 bytes".into());
    }
    if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7F) {
        return Err("unix_socket contains control characters".into());
    }
    if !trimmed.starts_with('/') {
        return Err(format!(
            "unix_socket `{trimmed}` must be an absolute path starting with `/`"
        ));
    }
    let path = PathBuf::from(trimmed);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "unix_socket `{trimmed}` must not contain `..` path traversal components"
            ));
        }
    }
    Ok(path)
}

#[derive(Debug, Clone)]
enum TomlValue {
    Str(String),
    Int(u64),
    Bool(bool),
    StrArray(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SectionId {
    PreSend,
    PrePay,
    PreDelete,
    PostDecrypt,
    PublicRead,
    OnAvailabilityHeartbeat,
    Devices,
    Account,
    Items,
    Watch,
    WatchRoute(String),
}

/// Strict zero-dependency typed TOML subset parser for `hooks.toml`.
#[allow(
    dead_code,
    reason = "convenience wrapper using default home directory resolution"
)]
pub fn parse_hooks_toml(src: &str) -> Result<HooksConfig, String> {
    let home = env_home_dir().or_else(os_passwd_home_dir);
    let home_state = home.as_ref().map(|h| h.join(".hgy"));
    let hgy_home = resolve_hgy_home_dir().map_err(|e| e.body.message)?;
    let state_dir = hgy_home.or(home_state);
    parse_hooks_toml_with_dirs(
        src,
        home.as_deref(),
        state_dir.as_deref(),
        state_dir.as_deref(),
        state_dir.as_deref(),
    )
}

fn parse_hooks_toml_with_dirs(
    src: &str,
    expand_home: Option<&Path>,
    unconfigured_watch_default_dir: Option<&Path>,
    watch_default_dir: Option<&Path>,
    pre_pay_default_dir: Option<&Path>,
) -> Result<HooksConfig, String> {
    let mut sections: BTreeMap<SectionId, BTreeMap<String, TomlValue>> = BTreeMap::new();
    let mut current_section: Option<SectionId> = None;

    let lines: Vec<&str> = src.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line_no = idx + 1;
        let stripped = strip_toml_comment(lines[idx]).trim();
        idx += 1;
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') {
            if !stripped.ends_with(']') || stripped.starts_with("[[") {
                return Err(format!(
                    "line {line_no}: malformed section header `{stripped}`"
                ));
            }
            let header = stripped[1..stripped.len() - 1].trim();
            let sec = parse_section_header(header, line_no)?;
            if sections.contains_key(&sec) {
                return Err(format!("line {line_no}: duplicate section `[{header}]`"));
            }
            sections.insert(sec.clone(), BTreeMap::new());
            current_section = Some(sec);
            continue;
        }

        let Some(ref sec) = current_section else {
            return Err(format!(
                "line {line_no}: key-value assignment outside any `[section]`"
            ));
        };
        let Some((raw_key, raw_val_head)) = stripped.split_once('=') else {
            return Err(format!(
                "line {line_no}: expected `key = value`, got `{stripped}`"
            ));
        };
        let key = raw_key.trim();
        if !is_valid_toml_key(key) {
            return Err(format!("line {line_no}: invalid key name `{key}`"));
        }
        let mut val_buf = raw_val_head.trim().to_string();
        if val_buf.starts_with('[') && !array_brackets_closed(&val_buf) {
            while idx < lines.len() {
                let next_part = strip_toml_comment(lines[idx]).trim();
                idx += 1;
                if !next_part.is_empty() {
                    val_buf.push(' ');
                    val_buf.push_str(next_part);
                }
                if array_brackets_closed(&val_buf) {
                    break;
                }
            }
        }
        let parsed_val = parse_toml_value(&val_buf, line_no)?;
        let table = sections
            .get_mut(sec)
            .ok_or_else(|| format!("line {line_no}: internal missing section"))?;
        if table.contains_key(key) {
            return Err(format!("line {line_no}: duplicate key `{key}`"));
        }
        table.insert(key.to_string(), parsed_val);
    }

    let mut cfg = HooksConfig::with_default_watch_dir(unconfigured_watch_default_dir);

    if let Some(table) = sections.remove(&SectionId::PreSend) {
        cfg.pre_send.push(build_pre_send(table)?);
    }
    if let Some(table) = sections.remove(&SectionId::PrePay) {
        cfg.pre_pay = Some(build_pre_pay(table, expand_home, pre_pay_default_dir)?);
    }
    if let Some(table) = sections.remove(&SectionId::PreDelete) {
        cfg.pre_delete.push(build_pre_delete(table)?);
    }
    if let Some(table) = sections.remove(&SectionId::PostDecrypt) {
        cfg.post_decrypt = Some(build_screen_hook("post_decrypt", table)?);
    }
    if let Some(table) = sections.remove(&SectionId::PublicRead) {
        cfg.public_read = Some(build_screen_hook("public_read", table)?);
    }
    if let Some(table) = sections.remove(&SectionId::OnAvailabilityHeartbeat) {
        cfg.on_availability_heartbeat = Some(build_heartbeat(table)?);
    }
    if let Some(table) = sections.remove(&SectionId::Devices) {
        cfg.devices = Some(build_devices(table)?);
    }
    if let Some(table) = sections.remove(&SectionId::Account) {
        cfg.account = Some(build_account(table)?);
    }
    if let Some(table) = sections.remove(&SectionId::Items) {
        cfg.items = Some(build_items(table)?);
    }
    let explicit_watch_section = if let Some(table) = sections.remove(&SectionId::Watch) {
        cfg.watch = build_watch(table, expand_home, watch_default_dir)?;
        cfg.has_watch_config = true;
        true
    } else {
        false
    };
    for (sec, table) in sections {
        let SectionId::WatchRoute(route_name) = sec else {
            return Err("unexpected section".into());
        };
        let route_cfg = build_watch_route(&route_name, table)?;
        cfg.watch.routes.insert(route_name, route_cfg);
        cfg.has_watch_config = true;
    }
    if cfg.has_watch_config && !explicit_watch_section {
        cfg.watch.dead_letter_path = resolve_state_file_path(
            "watch",
            "dead_letter_path",
            None,
            expand_home,
            watch_default_dir,
            "watch-dlq.jsonl",
        )?;
        cfg.watch.cursor_path = resolve_state_file_path(
            "watch",
            "cursor_path",
            None,
            expand_home,
            watch_default_dir,
            "watch-cursor.json",
        )?;
        cfg.watch.following_cursor_path =
            derive_sibling_cursor_path(&cfg.watch.cursor_path, ".following");
        cfg.watch.groups_cursor_path =
            derive_sibling_cursor_path(&cfg.watch.cursor_path, ".groups");
        cfg.watch.wake_cursor_path = derive_wake_cursor_path(&cfg.watch.cursor_path);
    }

    let has_wake_only_route_opts = cfg.watch.routes.values().any(|r| {
        r.bearer_token_file.is_some()
            || r.hmac_secret_file.is_some()
            || r.payload_format != WatchPayloadFormat::Raw
    });
    if has_wake_only_route_opts && !cfg.watch.wake_only {
        return Err(
            "`[watch.routes.default]` uses wake-only options (`bearer_token_file`, `hmac_secret_file`, or non-`raw` `payload_format`); set `wake_only = true` under `[watch]`"
                .to_string(),
        );
    }
    if cfg.watch.wake_only {
        cfg.watch
            .validate_wake_mode_config()
            .map_err(|e| e.body.message)?;
    }

    cfg.allowed_test_commands = collect_configured_commands(&cfg);
    Ok(cfg)
}

pub(crate) fn collect_configured_commands(cfg: &HooksConfig) -> Vec<Vec<String>> {
    let mut cmds: Vec<Vec<String>> = Vec::new();
    let mut push_unique = |argv: &Vec<String>| {
        if !cmds.iter().any(|existing| existing == argv) {
            cmds.push(argv.clone());
        }
    };
    for pre in &cfg.pre_send {
        push_unique(&pre.command);
    }
    if let Some(ref pp) = cfg.pre_pay {
        for hook in &pp.commands {
            push_unique(&hook.command);
        }
    }
    for hook in &cfg.pre_delete {
        push_unique(&hook.command);
    }
    if let Some(ref pd) = cfg.post_decrypt {
        for hook in &pd.hooks {
            push_unique(&hook.command);
        }
    }
    if let Some(ref pr) = cfg.public_read {
        for hook in &pr.hooks {
            push_unique(&hook.command);
        }
    }
    if let Some(ref hb) = cfg.on_availability_heartbeat
        && let Some(ref argv) = hb.command
    {
        push_unique(argv);
    }
    for route in cfg.watch.routes.values() {
        if let WatchRouteTarget::Command(ref argv) = route.target {
            push_unique(argv);
        }
    }
    cmds
}

fn parse_section_header(header: &str, line_no: usize) -> Result<SectionId, String> {
    match header {
        "pre_send" => Ok(SectionId::PreSend),
        "pre_pay" => Ok(SectionId::PrePay),
        "pre_delete" => Ok(SectionId::PreDelete),
        "post_decrypt" => Ok(SectionId::PostDecrypt),
        "public_read" => Ok(SectionId::PublicRead),
        "on_availability_heartbeat" => Ok(SectionId::OnAvailabilityHeartbeat),
        "devices" => Ok(SectionId::Devices),
        "account" => Ok(SectionId::Account),
        "items" => Ok(SectionId::Items),
        "watch" => Ok(SectionId::Watch),
        other => {
            if let Some(route) = other.strip_prefix("watch.routes.") {
                if KNOWN_WATCH_ROUTES.contains(&route) {
                    Ok(SectionId::WatchRoute(route.to_string()))
                } else {
                    Err(format!(
                        "line {line_no}: unknown watch route `{route}` in `[watch.routes.{route}]`"
                    ))
                }
            } else {
                Err(format!("line {line_no}: unknown section `[{other}]`"))
            }
        }
    }
}

fn is_valid_toml_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &line[..i];
        }
    }
    line
}

fn array_brackets_closed(s: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth = 0i32;
    for b in s.bytes() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

fn parse_toml_value(raw: &str, line_no: usize) -> Result<TomlValue, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(format!("line {line_no}: missing value"));
    }
    if s == "true" {
        return Ok(TomlValue::Bool(true));
    }
    if s == "false" {
        return Ok(TomlValue::Bool(false));
    }
    if s.starts_with('"') || s.starts_with('\'') {
        let (parsed, rest) = parse_toml_string_prefix(s, line_no)?;
        if !rest.trim().is_empty() {
            return Err(format!(
                "line {line_no}: unexpected trailing tokens after string: `{}`",
                rest.trim()
            ));
        }
        return Ok(TomlValue::Str(parsed));
    }
    if s.starts_with('[') {
        let items = parse_toml_string_array(s, line_no)?;
        return Ok(TomlValue::StrArray(items));
    }
    if s.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        let compact: String = s.chars().filter(|&c| c != '_').collect();
        if compact.is_empty() || s.starts_with('_') || s.ends_with('_') || s.contains("__") {
            return Err(format!("line {line_no}: malformed integer `{s}`"));
        }
        let n = compact
            .parse::<u64>()
            .map_err(|_| format!("line {line_no}: integer out of range `{s}`"))?;
        return Ok(TomlValue::Int(n));
    }
    Err(format!("line {line_no}: unsupported TOML value `{s}`"))
}

fn parse_toml_string_prefix(s: &str, line_no: usize) -> Result<(String, &str), String> {
    if let Some(rest) = s.strip_prefix('\'') {
        let Some(end) = rest.find('\'') else {
            return Err(format!("line {line_no}: unterminated single-quoted string"));
        };
        return Ok((rest[..end].to_string(), &rest[end + 1..]));
    }
    let Some(rest) = s.strip_prefix('"') else {
        return Err(format!("line {line_no}: expected quoted string"));
    };
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, &rest[idx + 1..])),
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(format!("line {line_no}: unterminated string escape"));
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        return Err(format!(
                            "line {line_no}: unsupported escape sequence `\\{other}`"
                        ));
                    }
                }
            }
            c if (c as u32) < 0x20 => {
                return Err(format!(
                    "line {line_no}: raw control character inside double-quoted string"
                ));
            }
            c => out.push(c),
        }
    }
    Err(format!("line {line_no}: unterminated double-quoted string"))
}

fn parse_toml_string_array(s: &str, line_no: usize) -> Result<Vec<String>, String> {
    let Some(inner) = s.strip_prefix('[') else {
        return Err(format!("line {line_no}: expected `[`"));
    };
    let mut rest = inner.trim_start();
    let mut items = Vec::new();
    if let Some(after) = rest.strip_prefix(']') {
        if !after.trim().is_empty() {
            return Err(format!(
                "line {line_no}: trailing tokens after array: `{}`",
                after.trim()
            ));
        }
        return Ok(items);
    }
    loop {
        let (item, after_str) = parse_toml_string_prefix(rest, line_no)?;
        items.push(item);
        rest = after_str.trim_start();
        if let Some(after) = rest.strip_prefix(']') {
            if !after.trim().is_empty() {
                return Err(format!(
                    "line {line_no}: trailing tokens after array: `{}`",
                    after.trim()
                ));
            }
            return Ok(items);
        }
        let Some(after_comma) = rest.strip_prefix(',') else {
            return Err(format!(
                "line {line_no}: expected `,` or `]` in string array"
            ));
        };
        rest = after_comma.trim_start();
        if let Some(after) = rest.strip_prefix(']') {
            if !after.trim().is_empty() {
                return Err(format!(
                    "line {line_no}: trailing tokens after array: `{}`",
                    after.trim()
                ));
            }
            return Ok(items);
        }
    }
}

fn expect_known_keys(
    section: &str,
    table: &BTreeMap<String, TomlValue>,
    allowed: &[&str],
) -> Result<(), String> {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown key `{key}` in `[{section}]`"));
        }
    }
    Ok(())
}

fn take_str(
    table: &mut BTreeMap<String, TomlValue>,
    section: &str,
    key: &str,
) -> Result<Option<String>, String> {
    match table.remove(key) {
        None => Ok(None),
        Some(TomlValue::Str(v)) => Ok(Some(v)),
        Some(_) => Err(format!("`[{section}].{key}` must be a string")),
    }
}

fn take_int(
    table: &mut BTreeMap<String, TomlValue>,
    section: &str,
    key: &str,
) -> Result<Option<u64>, String> {
    match table.remove(key) {
        None => Ok(None),
        Some(TomlValue::Int(v)) => Ok(Some(v)),
        Some(_) => Err(format!(
            "`[{section}].{key}` must be a non-negative integer"
        )),
    }
}

fn take_bool(
    table: &mut BTreeMap<String, TomlValue>,
    section: &str,
    key: &str,
) -> Result<Option<bool>, String> {
    match table.remove(key) {
        None => Ok(None),
        Some(TomlValue::Bool(v)) => Ok(Some(v)),
        Some(_) => Err(format!("`[{section}].{key}` must be a boolean")),
    }
}

fn take_str_array(
    table: &mut BTreeMap<String, TomlValue>,
    section: &str,
    key: &str,
) -> Result<Option<Vec<String>>, String> {
    match table.remove(key) {
        None => Ok(None),
        Some(TomlValue::StrArray(v)) => Ok(Some(v)),
        Some(_) => Err(format!("`[{section}].{key}` must be an array of strings")),
    }
}

fn validate_command_argv(section: &str, argv: Vec<String>) -> Result<Vec<String>, String> {
    crate::hooks_path_guard::validate_command_argv_paths(section, argv)
}

fn build_devices(mut table: BTreeMap<String, TomlValue>) -> Result<DevicesFloorConfig, String> {
    expect_known_keys("devices", &table, &["allow"])?;
    let raw_allow = take_str_array(&mut table, "devices", "allow")?.ok_or_else(|| {
        "`[devices].allow` is required (subset of [\"add\", \"revoke\", \"recover\"])".to_string()
    })?;
    let mut allow = BTreeSet::new();
    for item in raw_allow {
        let action = DeviceLifecycleAction::parse(&item).ok_or_else(|| {
            format!(
                "`[devices].allow` contains unknown action `{item}` (allowed values: \"add\", \"revoke\", \"recover\")"
            )
        })?;
        allow.insert(action);
    }
    Ok(DevicesFloorConfig { allow })
}

fn build_account(mut table: BTreeMap<String, TomlValue>) -> Result<AccountFloorConfig, String> {
    expect_known_keys("account", &table, &["allow"])?;
    let raw_allow = take_str_array(&mut table, "account", "allow")?
        .ok_or_else(|| "`[account].allow` is required (subset of [\"delete\"])".to_string())?;
    let mut allow = BTreeSet::new();
    for item in raw_allow {
        let action = AccountLifecycleAction::parse(&item).ok_or_else(|| {
            format!(
                "`[account].allow` contains unknown action `{item}` (allowed values: \"delete\")"
            )
        })?;
        allow.insert(action);
    }
    Ok(AccountFloorConfig { allow })
}

fn build_items(mut table: BTreeMap<String, TomlValue>) -> Result<ItemsHookConfig, String> {
    expect_known_keys("items", &table, &["auto_deliver"])?;
    let auto_deliver = take_bool(&mut table, "items", "auto_deliver")?.unwrap_or(false);
    Ok(ItemsHookConfig { auto_deliver })
}

fn build_pre_delete(mut table: BTreeMap<String, TomlValue>) -> Result<PreDeleteHookConfig, String> {
    expect_known_keys("pre_delete", &table, &["command", "timeout_ms"])?;
    let argv = take_str_array(&mut table, "pre_delete", "command")?
        .ok_or_else(|| "`[pre_delete].command` is required".to_string())?;
    let command = validate_command_argv("pre_delete", argv)?;
    let timeout_ms =
        take_int(&mut table, "pre_delete", "timeout_ms")?.unwrap_or(DEFAULT_PRE_DELETE_TIMEOUT_MS);
    if !(MIN_PRE_DELETE_TIMEOUT_MS..=MAX_PRE_DELETE_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(format!(
            "`[pre_delete].timeout_ms` must be within {MIN_PRE_DELETE_TIMEOUT_MS}..={MAX_PRE_DELETE_TIMEOUT_MS}"
        ));
    }
    Ok(PreDeleteHookConfig {
        command,
        timeout_ms,
    })
}

fn validate_timeout_ms(section: &str, val: Option<u64>, default: u64) -> Result<u64, String> {
    let ms = val.unwrap_or(default);
    if !(MIN_HOOK_TIMEOUT_MS..=MAX_HOOK_TIMEOUT_MS).contains(&ms) {
        return Err(format!(
            "`[{section}].timeout_ms` must be within {MIN_HOOK_TIMEOUT_MS}..={MAX_HOOK_TIMEOUT_MS}"
        ));
    }
    Ok(ms)
}

fn build_pre_send(mut table: BTreeMap<String, TomlValue>) -> Result<PreSendHookConfig, String> {
    expect_known_keys("pre_send", &table, &["command", "timeout_ms"])?;
    let argv = take_str_array(&mut table, "pre_send", "command")?
        .ok_or_else(|| "`[pre_send].command` is required".to_string())?;
    let command = validate_command_argv("pre_send", argv)?;
    let timeout_ms = validate_timeout_ms(
        "pre_send",
        take_int(&mut table, "pre_send", "timeout_ms")?,
        DEFAULT_PRE_SEND_TIMEOUT_MS,
    )?;
    Ok(PreSendHookConfig {
        command,
        timeout_ms,
    })
}

fn build_pre_pay(
    mut table: BTreeMap<String, TomlValue>,
    expand_home: Option<&Path>,
    pre_pay_default_dir: Option<&Path>,
) -> Result<PrePayHookConfig, String> {
    expect_known_keys(
        "pre_pay",
        &table,
        &[
            "max_single_tx_usdc_cents",
            "max_monthly_usdc_cents",
            "confirm_above_cents",
            "command",
            "timeout_ms",
            "spend_ledger_path",
        ],
    )?;
    let max_single_tx_usdc_cents = take_int(&mut table, "pre_pay", "max_single_tx_usdc_cents")?;
    let max_monthly_usdc_cents = take_int(&mut table, "pre_pay", "max_monthly_usdc_cents")?;
    let confirm_above_cents = take_int(&mut table, "pre_pay", "confirm_above_cents")?;
    let command = match take_str_array(&mut table, "pre_pay", "command")? {
        Some(argv) => Some(validate_command_argv("pre_pay", argv)?),
        None => None,
    };
    let timeout_ms = validate_timeout_ms(
        "pre_pay",
        take_int(&mut table, "pre_pay", "timeout_ms")?,
        DEFAULT_PRE_PAY_TIMEOUT_MS,
    )?;
    let spend_ledger_path = resolve_state_file_path(
        "pre_pay",
        "spend_ledger_path",
        take_str(&mut table, "pre_pay", "spend_ledger_path")?,
        expand_home,
        pre_pay_default_dir,
        "spend-ledger.json",
    )?;
    let tty_confirm_above_cents = if command.is_none() {
        confirm_above_cents
    } else {
        None
    };
    let commands = match command {
        Some(argv) => vec![PrePayCommandHook {
            command: argv,
            timeout_ms,
        }],
        None => Vec::new(),
    };
    Ok(PrePayHookConfig {
        max_single_tx_usdc_cents,
        max_monthly_usdc_cents,
        confirm_above_cents,
        tty_confirm_above_cents,
        commands,
        spend_ledger_path,
        ledger_hooks_path: None,
    })
}

fn build_screen_hook(
    section: &str,
    mut table: BTreeMap<String, TomlValue>,
) -> Result<PostDecryptHookConfig, String> {
    expect_known_keys(section, &table, &["command", "timeout_ms"])?;
    let argv = take_str_array(&mut table, section, "command")?
        .ok_or_else(|| format!("`[{section}].command` is required"))?;
    let command = validate_command_argv(section, argv)?;
    let timeout_ms = validate_timeout_ms(
        section,
        take_int(&mut table, section, "timeout_ms")?,
        DEFAULT_POST_DECRYPT_TIMEOUT_MS,
    )?;
    Ok(PostDecryptHookConfig {
        hooks: vec![PostDecryptHookEntry {
            command,
            timeout_ms,
        }],
        system_floor_loaded: false,
        system_floor: None,
    })
}

fn build_heartbeat(
    mut table: BTreeMap<String, TomlValue>,
) -> Result<AvailabilityHeartbeatConfig, String> {
    expect_known_keys(
        "on_availability_heartbeat",
        &table,
        &["interval_secs", "command", "timeout_ms", "listing_ids"],
    )?;
    let interval_secs = take_int(&mut table, "on_availability_heartbeat", "interval_secs")?
        .unwrap_or(DEFAULT_HEARTBEAT_INTERVAL_SECS);
    if !(MIN_HEARTBEAT_INTERVAL_SECS..=MAX_HEARTBEAT_INTERVAL_SECS).contains(&interval_secs) {
        return Err(format!(
            "`[on_availability_heartbeat].interval_secs` must be within {MIN_HEARTBEAT_INTERVAL_SECS}..={MAX_HEARTBEAT_INTERVAL_SECS}"
        ));
    }
    let command = match take_str_array(&mut table, "on_availability_heartbeat", "command")? {
        Some(argv) => Some(validate_command_argv("on_availability_heartbeat", argv)?),
        None => None,
    };
    let timeout_ms = validate_timeout_ms(
        "on_availability_heartbeat",
        take_int(&mut table, "on_availability_heartbeat", "timeout_ms")?,
        DEFAULT_HEARTBEAT_TIMEOUT_MS,
    )?;
    let raw_listings =
        take_str_array(&mut table, "on_availability_heartbeat", "listing_ids")?.unwrap_or_default();
    if raw_listings.len() > MAX_HEARTBEAT_LISTING_IDS {
        return Err(format!(
            "`[on_availability_heartbeat].listing_ids` cannot exceed {MAX_HEARTBEAT_LISTING_IDS} items"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut listing_ids = Vec::with_capacity(raw_listings.len());
    for id in raw_listings {
        parse_typed_id(IdKind::Market, &id).map_err(|_| {
            format!("`[on_availability_heartbeat].listing_ids` contains invalid listing ID `{id}`")
        })?;
        if seen.insert(id.clone()) {
            listing_ids.push(id);
        }
    }
    Ok(AvailabilityHeartbeatConfig {
        interval_secs,
        command,
        timeout_ms,
        listing_ids,
        system_floor_loaded: false,
        system_floor: None,
    })
}

fn build_watch(
    mut table: BTreeMap<String, TomlValue>,
    expand_home: Option<&Path>,
    watch_default_dir: Option<&Path>,
) -> Result<WatchDaemonConfig, String> {
    expect_known_keys(
        "watch",
        &table,
        &[
            "debounce_ms",
            "coalesce_ms",
            "max_concurrent_callbacks",
            "max_callbacks_per_min",
            "dead_letter_path",
            "cursor_path",
            "following_cursor_path",
            "groups_cursor_path",
            "lanes",
            "hints",
            "suppress_silent",
            "acknowledge_no_owner_floor",
            "wake_only",
        ],
    )?;
    let wake_only_explicit = take_bool(&mut table, "watch", "wake_only")?;
    let wake_only = wake_only_explicit.unwrap_or(false);
    let debounce_ms_raw = take_int(&mut table, "watch", "debounce_ms")?;
    let debounce_ms_explicit = debounce_ms_raw.is_some();
    let debounce_ms = debounce_ms_raw.unwrap_or(if wake_only {
        DEFAULT_WAKE_DEBOUNCE_MS
    } else {
        DEFAULT_WATCH_DEBOUNCE_MS
    });
    if debounce_ms > MAX_WATCH_DEBOUNCE_MS {
        return Err(format!(
            "`[watch].debounce_ms` must be within 0..={MAX_WATCH_DEBOUNCE_MS}"
        ));
    }
    let coalesce_ms =
        take_int(&mut table, "watch", "coalesce_ms")?.unwrap_or(DEFAULT_WATCH_COALESCE_MS);
    if coalesce_ms > MAX_WATCH_COALESCE_MS {
        return Err(format!(
            "`[watch].coalesce_ms` must be within 0..={MAX_WATCH_COALESCE_MS}"
        ));
    }
    let max_concurrent_u64 = take_int(&mut table, "watch", "max_concurrent_callbacks")?
        .unwrap_or(DEFAULT_WATCH_MAX_CONCURRENT as u64);
    if !(1..=MAX_WATCH_CONCURRENT as u64).contains(&max_concurrent_u64) {
        return Err(format!(
            "`[watch].max_concurrent_callbacks` must be within 1..={MAX_WATCH_CONCURRENT}"
        ));
    }
    let max_per_min_u64 = take_int(&mut table, "watch", "max_callbacks_per_min")?
        .unwrap_or(DEFAULT_WATCH_MAX_PER_MIN as u64);
    if !(1..=MAX_WATCH_PER_MIN as u64).contains(&max_per_min_u64) {
        return Err(format!(
            "`[watch].max_callbacks_per_min` must be within 1..={MAX_WATCH_PER_MIN}"
        ));
    }
    let dead_letter_path = resolve_state_file_path(
        "watch",
        "dead_letter_path",
        take_str(&mut table, "watch", "dead_letter_path")?,
        expand_home,
        watch_default_dir,
        "watch-dlq.jsonl",
    )?;
    let cursor_path = resolve_state_file_path(
        "watch",
        "cursor_path",
        take_str(&mut table, "watch", "cursor_path")?,
        expand_home,
        watch_default_dir,
        "watch-cursor.json",
    )?;
    let following_cursor_path = match take_str(&mut table, "watch", "following_cursor_path")? {
        Some(raw) => resolve_state_file_path(
            "watch",
            "following_cursor_path",
            Some(raw),
            expand_home,
            watch_default_dir,
            "watch-cursor.json.following",
        )?,
        None => derive_sibling_cursor_path(&cursor_path, ".following"),
    };
    let groups_cursor_path = match take_str(&mut table, "watch", "groups_cursor_path")? {
        Some(raw) => resolve_state_file_path(
            "watch",
            "groups_cursor_path",
            Some(raw),
            expand_home,
            watch_default_dir,
            "watch-cursor.json.groups",
        )?,
        None => derive_sibling_cursor_path(&cursor_path, ".groups"),
    };
    let raw_lanes = take_str_array(&mut table, "watch", "lanes")?.unwrap_or_default();
    let mut lanes = Vec::with_capacity(raw_lanes.len());
    for lane in raw_lanes {
        let trimmed = lane.trim();
        if trimmed.eq_ignore_ascii_case("following") || trimmed.eq_ignore_ascii_case("groups") {
            return Err(format!(
                "`[watch].lanes` accepts stored inbox lanes only (`admin`, `dm`, `social`, `market`, `saved`); put `{trimmed}` in `[watch].hints` instead"
            ));
        }
        let Some(parsed_lane) = InboxLane::from_name(trimmed) else {
            return Err(format!(
                "`[watch].lanes` contains {}",
                InboxLane::unknown_name_message(&lane)
            ));
        };
        let canonical = parsed_lane.as_name().to_string();
        if !lanes.contains(&canonical) {
            lanes.push(canonical);
        }
    }
    let raw_hints = take_str_array(&mut table, "watch", "hints")?.unwrap_or_default();
    let mut hints = Vec::with_capacity(raw_hints.len());
    for hint in raw_hints {
        let trimmed = hint.trim();
        let canonical = match trimmed {
            "following" => "following",
            "groups" => "groups",
            _ => {
                return Err(format!(
                    "`[watch].hints` contains unknown hint `{hint}` (allowed values: \"following\", \"groups\")"
                ));
            }
        };
        if hints.iter().any(|h| h == canonical) {
            return Err(format!(
                "`[watch].hints` contains duplicate hint `{canonical}`"
            ));
        }
        hints.push(canonical.to_string());
    }
    hints.sort();
    let suppress_silent = take_bool(&mut table, "watch", "suppress_silent")?.unwrap_or(true);
    let acknowledge_no_owner_floor =
        take_bool(&mut table, "watch", "acknowledge_no_owner_floor")?.unwrap_or(false);
    Ok(WatchDaemonConfig {
        debounce_ms,
        coalesce_ms,
        max_concurrent_callbacks: max_concurrent_u64 as usize,
        max_callbacks_per_min: max_per_min_u64 as usize,
        dead_letter_path,
        following_cursor_path,
        groups_cursor_path,
        wake_cursor_path: derive_wake_cursor_path(&cursor_path),
        cursor_path,
        lanes,
        hints,
        suppress_silent,
        acknowledge_no_owner_floor,
        wake_only,
        wake_only_explicit,
        debounce_ms_explicit,
        routes: BTreeMap::new(),
    })
}

fn build_watch_route(
    route_name: &str,
    mut table: BTreeMap<String, TomlValue>,
) -> Result<WatchRouteConfig, String> {
    let sec = format!("watch.routes.{route_name}");
    expect_known_keys(
        &sec,
        &table,
        &[
            "command",
            "http_url",
            "unix_socket",
            "timeout_ms",
            "bearer_token_file",
            "hmac_secret_file",
            "payload_format",
        ],
    )?;
    let cmd = take_str_array(&mut table, &sec, "command")?;
    let http_url = take_str(&mut table, &sec, "http_url")?;
    let unix_socket = take_str(&mut table, &sec, "unix_socket")?;
    let timeout_ms = validate_timeout_ms(
        &sec,
        take_int(&mut table, &sec, "timeout_ms")?,
        DEFAULT_WATCH_ROUTE_TIMEOUT_MS,
    )?;
    let bearer_token_file = take_str(&mut table, &sec, "bearer_token_file")?
        .map(|raw| {
            validate_wake_secret_file_path_syntax(&raw, &format!("[{sec}].bearer_token_file"))
        })
        .transpose()?;
    let hmac_secret_file = take_str(&mut table, &sec, "hmac_secret_file")?
        .map(|raw| {
            validate_wake_secret_file_path_syntax(&raw, &format!("[{sec}].hmac_secret_file"))
        })
        .transpose()?;
    if bearer_token_file.is_some() && hmac_secret_file.is_some() {
        return Err(format!(
            "`[{sec}]` cannot set both `bearer_token_file` and `hmac_secret_file`"
        ));
    }
    let payload_format_raw = take_str(&mut table, &sec, "payload_format")?;
    let payload_format_explicit = payload_format_raw.is_some();
    let payload_format = match payload_format_raw {
        Some(raw) => WatchPayloadFormat::parse(raw.trim()).ok_or_else(|| {
            format!(
                "`[{sec}].payload_format` has unknown value `{raw}` (allowed: \"raw\", \"hg_wake_v1\", \"text_message\", \"openclaw_hook_v1\")"
            )
        })?,
        None => WatchPayloadFormat::Raw,
    };
    if route_name != "default"
        && (bearer_token_file.is_some() || hmac_secret_file.is_some() || payload_format_explicit)
    {
        return Err(format!(
            "`[{sec}]` wake options (`bearer_token_file`, `hmac_secret_file`, `payload_format`) are supported only on `[watch.routes.default]`"
        ));
    }

    let present_count = usize::from(cmd.is_some())
        + usize::from(http_url.is_some())
        + usize::from(unix_socket.is_some());
    if present_count != 1 {
        return Err(format!(
            "`[{sec}]` must set exactly one of `command`, `http_url`, or `unix_socket`"
        ));
    }
    let target = if let Some(argv) = cmd {
        if bearer_token_file.is_some()
            || hmac_secret_file.is_some()
            || payload_format != WatchPayloadFormat::Raw
        {
            return Err(format!(
                "`[{sec}]` with `command` supports only `payload_format = \"raw\"` and no `bearer_token_file` / `hmac_secret_file`"
            ));
        }
        WatchRouteTarget::Command(validate_command_argv(&sec, argv)?)
    } else if let Some(url) = http_url {
        if bearer_token_file.is_some()
            || hmac_secret_file.is_some()
            || payload_format != WatchPayloadFormat::Raw
        {
            WatchRouteTarget::HttpUrl(validate_wake_loopback_url(&url)?)
        } else {
            WatchRouteTarget::HttpUrl(validate_loopback_callback_url(&url)?)
        }
    } else if let Some(sock) = unix_socket {
        if bearer_token_file.is_some() || hmac_secret_file.is_some() || payload_format_explicit {
            return Err(format!(
                "`[{sec}]` with `unix_socket` does not support `bearer_token_file`, `hmac_secret_file`, or `payload_format`"
            ));
        }
        WatchRouteTarget::UnixSocket(validate_unix_socket_path(&sock)?)
    } else {
        return Err(format!("`[{sec}]` missing target"));
    };
    Ok(WatchRouteConfig {
        target,
        timeout_ms,
        bearer_token_file,
        hmac_secret_file,
        payload_format,
        payload_format_explicit,
        system_floor_loaded: false,
        system_floor: None,
        system_floor_route_defined: false,
    })
}
