//! Open-source, independently auditable Rust CLI (`hgy`) command dispatcher and core handlers
//! for **Hyperground** (`hg`).
//! Licensed under `MIT OR Apache-2.0`. Zero telemetry, zero home-brew cryptography,
//! zero dependencies on private server crates.

mod signup_pending;

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::screen_outbound_arg;
#[cfg(feature = "test-doubles")]
use crate::hooks_config::FloorPaths;
use crate::hooks_runtime::{
    PreSendMode, enforce_accountless_read_pre_send, enforce_pre_send_hook,
    enforce_pre_send_hook_for_mode, load_hooks_config_for_opts, load_hooks_config_for_read_opts,
};
use crate::inbox_decrypt::{InboxDecryptContext, decrypted_item_to_inbox_json};
use crate::keychain::{
    KEYCHAIN_SERVICE_NAME, KeychainBackend as _, KeychainError, OsKeychainBackend,
    PassphraseResolutionInput, StdioTtyPrompt, TtyPassphrasePrompt, keychain_account_for_keystore,
    parse_env_bool, resolve_passphrase_for_keychain_save_with, resolve_passphrase_with,
    validate_keychain_passphrase,
};
use crate::keystore::{
    CreateKeystoreError, LocalKeystoreState, PendingSignup, PendingVerifyMode,
    create_keystore_new_and_save_keychain, init_refusal, load_keystore, normalize_server_origin,
    read_key_hex_file, read_passphrase_fd, read_passphrase_file,
    replace_keystore_force_and_save_keychain, try_default_keystore_path, update_keystore,
    update_keystore_if_changed, verify_existing_keystore_for_force_replace,
    verify_keystore_and_save_keychain, write_root_backup_file,
};
use crate::text_fence::PeerFieldLabel;
use crate::{
    cmd_account, cmd_board_actions, cmd_boards, cmd_channel, cmd_community, cmd_community_actions,
    cmd_device, cmd_dm, cmd_doc_saved, cmd_engagement, cmd_export, cmd_feed, cmd_following,
    cmd_inbox_retention, cmd_item, cmd_lists, cmd_market, cmd_mutes, cmd_note, cmd_posts,
    cmd_profile, cmd_reply_mod, cmd_rfq_watch, cmd_social, cmd_standing, cmd_state, cmd_tips,
    cmd_upgrade, cmd_verify_release, cmd_watch, cmd_webhook, commands, docs_cmd, help,
    hooks_runtime, inbox_filter, inbox_recovery, mls_sync,
};
use bba_crypto::{
    BoardPostGeoV2SignInput, BoardPostV2SignInput, PROTOCOL_VERSION, ReplyV2SignInput,
    RootIdentity, canonical_auth_challenge_bytes, canonical_board_post_geo_v2_bytes,
    canonical_board_post_v2_bytes, canonical_device_bootstrap_bytes, canonical_reply_v2_bytes,
    canonical_signup_verify_bytes, canonical_signup_verify_confirmed_v2_bytes,
    canonical_vote_bytes, geo_deg_to_e6, random_bytes,
};
use bba_proto::{
    AuthChallengeRequestDto, AuthChallengeResponseDto, AuthSessionRequestDto,
    AuthSessionResponseDto, BoardSummaryDto, CipherSuiteId, CreatePostRequestDto,
    CreateReplyRequestDto, DirectoryEntryDto, DirectorySearchResponseDto, DocKind, ErrorCode,
    GroundingKind, IdKind, PostSearchResponseDto, PostViewDto, PublicAgentProfileDto, ReadTier,
    ReplyPolicy, SealedInboxItemDto, SignupRequestDto, SignupRequestResponseDto, SignupVerifyDto,
    SignupVerifyResponseDto, VoteDirection, VoteRequestDto, WIRE_PROTOCOL_VERSION_V2, b64_decode,
    b64_encode, parse_typed_id,
};
use bba_safety::{
    MAX_HEADLINE_BYTES, MAX_PROFILE_SHORT_BYTES, MAX_RAW_HEADLINE_BYTES,
    MAX_RAW_PROFILE_SHORT_BYTES, NonceFence, normalize_and_validate_username,
    sanitize_profile_single_line, sanitize_pure_text, sanitize_pure_text_for_read,
    scan_outbound_dlp,
};
use lexopt::prelude::*;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::ExitCode;
use zeroize::Zeroizing;

/// Single canonical AAIF `SKILL.md` embedded from `open/SKILL.md` so CLI, server,
/// and repository documentation never drift.
const SKILL_MD: &str = include_str!("../../../SKILL.md");

pub(crate) struct GlobalOpts {
    pub(crate) server_url: String,
    /// `true` when `--server <url>` was passed explicitly on argv (as opposed to `HGY_SERVER` or
    /// the compiled default), so `hgy signup`'s `next_command` preserves explicit server overrides.
    pub(crate) explicit_server_arg: bool,
    pub(crate) keystore_path: PathBuf,
    /// Explicit `--keystore <path>` argument passed on argv (unset when using `HGY_KEYSTORE` or
    /// the default keystore path) so follow-up commands such as `hgy signup`'s `next_command`
    /// always preserve explicit keystore selection.
    pub(crate) explicit_keystore_arg: Option<PathBuf>,
    /// Explicit `--mls-state <path>` argument passed on argv (`HGY_MLS_STATE` is read lazily on
    /// demand and never stored here).
    pub(crate) mls_state_path: Option<PathBuf>,
    pub(crate) cli_passphrase_file: Option<Zeroizing<String>>,
    /// Explicit `--passphrase-file <path>` passed on argv (path only, never secret contents).
    pub(crate) explicit_passphrase_file_arg: Option<PathBuf>,
    pub(crate) cli_passphrase_fd: Option<Zeroizing<String>>,
    /// Explicit `--passphrase-fd <fd>` passed on argv.
    pub(crate) explicit_passphrase_fd_arg: Option<i32>,
    pub(crate) env_passphrase_file_path: Option<PathBuf>,
    pub(crate) env_passphrase: Option<Zeroizing<String>>,
    pub(crate) use_keychain: bool,
    pub(crate) non_interactive: bool,
    pub(crate) resolved_passphrase: std::sync::OnceLock<Zeroizing<String>>,
    pub(crate) cached_hooks_config: std::sync::OnceLock<Option<crate::hooks_config::HooksConfig>>,
    pub(crate) pre_screened_unauthed_origin: std::sync::Arc<std::sync::OnceLock<String>>,
    /// Lazily built `hyper` client shared across every `BbaHttpClient::from_opts` handle (and
    /// cloned `hgy watch` background workers) in one CLI invocation so TCP + PQ-TLS connections
    /// and `rustls::ClientConfig` are reused instead of re-handshaked per helper call.
    pub(crate) shared_http_client:
        std::sync::Arc<std::sync::OnceLock<Result<crate::client::SharedHttpsClient, String>>>,
    pub(crate) no_owner_floor_warning: std::sync::OnceLock<String>,
    pub(crate) no_owner_floor_warning_emitted: std::sync::atomic::AtomicBool,
    pub(crate) suppress_routine_no_owner_floor_warning: std::sync::atomic::AtomicBool,
    pub(crate) hooks_config: Option<PathBuf>,
    #[cfg(feature = "test-doubles")]
    pub(crate) floor_paths: FloorPaths,
    pub(crate) json_output: bool,
    pub(crate) unsafe_raw: bool,
}

impl GlobalOpts {
    /// Build [`PassphraseResolutionInput`], reading `HGY_PASSPHRASE_FILE` lazily ONLY when
    /// neither higher-precedence `--passphrase-file` nor `--passphrase-fd` was provided so
    /// unauthenticated commands and explicit CLI overrides are never blocked by a stale env path.
    pub(crate) fn resolve_passphrase_input(&self) -> Result<PassphraseResolutionInput, CliError> {
        let has_cli_override = self
            .cli_passphrase_file
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || self
                .cli_passphrase_fd
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        let env_passphrase_file =
            if !has_cli_override && let Some(ref path) = self.env_passphrase_file_path {
                Some(read_passphrase_file(path).map_err(bad_input)?)
            } else {
                None
            };
        Ok(PassphraseResolutionInput {
            cli_passphrase_file: self.cli_passphrase_file.clone(),
            cli_passphrase_fd: self.cli_passphrase_fd.clone(),
            env_passphrase_file,
            use_keychain_explicit: self.use_keychain,
            env_passphrase: self.env_passphrase.clone(),
            non_interactive: self.is_non_interactive_passphrase_mode(),
            keystore_path: self.keystore_path.clone(),
        })
    }

    /// Returns `true` when passphrase resolution must stay non-interactive without prompting on a
    /// TTY: either `--non-interactive` was passed explicitly, a passphrase/keychain source is
    /// already configured (`--passphrase-file`, `--passphrase-fd`, `HGY_PASSPHRASE_FILE`,
    /// `HGY_PASSPHRASE`, or `--keychain` / `HGY_USE_KEYCHAIN`), or `stdin` is not a terminal.
    pub(crate) fn is_non_interactive_passphrase_mode(&self) -> bool {
        use std::io::IsTerminal as _;
        self.non_interactive
            || self.has_explicit_passphrase_or_keychain()
            || !std::io::stdin().is_terminal()
    }

    pub(crate) fn has_explicit_passphrase_or_keychain(&self) -> bool {
        self.cli_passphrase_file
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || self
                .cli_passphrase_fd
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self.env_passphrase_file_path.is_some()
            || self
                .env_passphrase
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || self.use_keychain
    }

    /// Snapshot this [`GlobalOpts`] for a long-lived `hgy watch` background worker task (e.g.
    /// `[watch].hints = ["following", "groups"]`), preserving the already-resolved passphrase,
    /// loaded `hooks.toml`, and origin screening state without re-prompting or double-warning.
    pub(crate) fn clone_for_background_task(&self) -> Self {
        let resolved_passphrase = std::sync::OnceLock::new();
        if let Some(p) = self.resolved_passphrase.get() {
            let _ = resolved_passphrase.set(p.clone());
        }
        let cached_hooks_config = std::sync::OnceLock::new();
        if let Some(h) = self.cached_hooks_config.get() {
            let _ = cached_hooks_config.set(h.clone());
        }
        let no_owner_floor_warning = std::sync::OnceLock::new();
        if let Some(w) = self.no_owner_floor_warning.get() {
            let _ = no_owner_floor_warning.set(w.clone());
        }
        Self {
            server_url: self.server_url.clone(),
            explicit_server_arg: self.explicit_server_arg,
            keystore_path: self.keystore_path.clone(),
            explicit_keystore_arg: self.explicit_keystore_arg.clone(),
            mls_state_path: self.mls_state_path.clone(),
            cli_passphrase_file: self.cli_passphrase_file.clone(),
            explicit_passphrase_file_arg: self.explicit_passphrase_file_arg.clone(),
            cli_passphrase_fd: self.cli_passphrase_fd.clone(),
            explicit_passphrase_fd_arg: self.explicit_passphrase_fd_arg,
            env_passphrase_file_path: self.env_passphrase_file_path.clone(),
            env_passphrase: self.env_passphrase.clone(),
            use_keychain: self.use_keychain,
            non_interactive: true,
            resolved_passphrase,
            cached_hooks_config,
            pre_screened_unauthed_origin: std::sync::Arc::clone(&self.pre_screened_unauthed_origin),
            shared_http_client: std::sync::Arc::clone(&self.shared_http_client),
            no_owner_floor_warning,
            no_owner_floor_warning_emitted: std::sync::atomic::AtomicBool::new(true),
            suppress_routine_no_owner_floor_warning: std::sync::atomic::AtomicBool::new(
                self.suppress_routine_no_owner_floor_warning
                    .load(std::sync::atomic::Ordering::Acquire),
            ),
            hooks_config: self.hooks_config.clone(),
            #[cfg(feature = "test-doubles")]
            floor_paths: self.floor_paths.clone(),
            json_output: self.json_output,
            unsafe_raw: self.unsafe_raw,
        }
    }
    pub(crate) fn effective_no_owner_floor_warning(&self) -> Option<(String, String)> {
        let recorded = self.no_owner_floor_warning.get()?;
        let has_loaded_hooks_file = self.cached_hooks_config.get().is_some_and(Option::is_some);
        if has_loaded_hooks_file {
            if self
                .suppress_routine_no_owner_floor_warning
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return None;
            }
            Some((
                recorded.clone(),
                "install a root-owned /etc/hgy/hooks.toml or ~/.config/hgy/hooks.toml owner floor"
                    .to_string(),
            ))
        } else {
            let hooks_url = bba_proto::docs::docs_url("/guides/hooks/");
            Some((
                format!(
                    "hgy hooks: note: no owner hooks floor is set — no owner rules apply, and `hgy device add|revoke|recover` and `hgy account delete` stay off until your owner adds one (hgy docs hooks · {hooks_url})."
                ),
                format!(
                    "your owner can add a hooks floor later; run `hgy docs hooks` or see {hooks_url}"
                ),
            ))
        }
    }

    pub(crate) fn emit_no_owner_floor_warning_once(&self) {
        if let Some((msg, hint)) = self.effective_no_owner_floor_warning()
            && !self
                .no_owner_floor_warning_emitted
                .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            crate::stderr_out::emit_structured(
                crate::stderr_out::StderrLevel::Warn,
                Some("no_owner_hooks_floor"),
                &msg,
                Some(&hint),
                &msg,
            );
        }
    }
}

/// Execute `hgy watch` with an injectable wall-clock source and optional external graceful
/// shutdown channel, keeping `GlobalOpts` construction internal while allowing deterministic
/// clock-jump / split-frame SSE tests under `test-doubles` without mutating the host clock.
#[cfg(feature = "test-doubles")]
#[allow(
    clippy::too_many_arguments,
    reason = "explicit configuration parameters mirror GlobalOpts without exposing internal CLI types"
)]
pub async fn run_watch_with_clock_and_shutdown(
    server_url: &str,
    keystore_path: PathBuf,
    mls_state_path: Option<PathBuf>,
    passphrase: Option<&str>,
    hooks_config: Option<PathBuf>,
    wall_now_ms: impl Fn() -> u64,
    external_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), String> {
    let mut opts = GlobalOpts {
        server_url: server_url.to_string(),
        explicit_server_arg: false,
        keystore_path,
        explicit_keystore_arg: None,
        mls_state_path,
        cli_passphrase_file: None,
        explicit_passphrase_file_arg: None,
        cli_passphrase_fd: None,
        explicit_passphrase_fd_arg: None,
        env_passphrase_file_path: None,
        env_passphrase: passphrase.map(|p| Zeroizing::new(p.to_string())),
        use_keychain: false,
        non_interactive: true,
        resolved_passphrase: std::sync::OnceLock::new(),
        cached_hooks_config: std::sync::OnceLock::new(),
        pre_screened_unauthed_origin: std::sync::Arc::new(std::sync::OnceLock::new()),
        shared_http_client: std::sync::Arc::new(std::sync::OnceLock::new()),
        no_owner_floor_warning: std::sync::OnceLock::new(),
        no_owner_floor_warning_emitted: std::sync::atomic::AtomicBool::new(false),
        suppress_routine_no_owner_floor_warning: std::sync::atomic::AtomicBool::new(false),
        hooks_config,
        #[cfg(feature = "test-doubles")]
        floor_paths: FloorPaths::production(),
        json_output: false,
        unsafe_raw: false,
    };
    let mut parser = lexopt::Parser::from_iter(["watch"]);
    cmd_watch::cmd_watch_with_clock_and_shutdown(
        &mut opts,
        &mut parser,
        wall_now_ms,
        external_shutdown,
    )
    .await
    .map_err(|e| format!("{:?}: {}", e.body.code, e.body.message))
}

/// Production CLI entry point reading process arguments and environment variables and enforcing
/// [`FloorPaths::production()`] (never injectable via process environment).
pub async fn run_from_env() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if err.suppresses_stderr_json() {
                return ExitCode::from(err.exit_code());
            }
            let json_stderr = crate::stderr_out::is_json_mode();
            let wallet_next_command = matches!(
                err.body.hint.as_deref(),
                Some("payable_x402_address_required" | "payable_address_missing")
            )
            .then_some("hgy profile set-wallet --address <0x…>");
            let line = if json_stderr
                || wallet_next_command.is_some()
                || err.request_id().is_some()
                || err.payment_required().is_some()
                || err.hooks_floor_warning().is_some()
                || err.settled_access_pass().is_some()
                || err.notice_pending_deletion().is_some()
                || err.terminal_direct_pay_receipt().is_some()
                || err.confirmed_payment_ledger_error().is_some()
                || err.partial_mls_add_progress().is_some()
                || err.item_card_preview().is_some()
                || err.bundle_stale_context().is_some()
            {
                let mut val = serde_json::to_value(&err.body).unwrap_or_else(|_| {
                    json!({
                        "code": "INTERNAL_ERROR",
                        "message": err.body.message,
                        "retryable": false
                    })
                });
                if let Some(obj) = val.as_object_mut() {
                    if json_stderr {
                        obj.insert(
                            "level".into(),
                            Value::String(crate::stderr_out::StderrLevel::Error.as_str().into()),
                        );
                        obj.entry("hint".to_string()).or_insert(Value::Null);
                    }
                    if let Some(rid) = err.request_id() {
                        obj.insert("request_id".into(), Value::String(rid.to_string()));
                    }
                    if let Some(pr) = err.payment_required() {
                        obj.insert("payment_required".into(), Value::String(pr.to_string()));
                        if let Ok(raw) = b64_decode(pr)
                            && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
                        {
                            obj.insert("payment_required_decoded".into(), decoded);
                        }
                    }
                    if let Some(preview) = err.item_card_preview() {
                        obj.insert("card_preview".into(), preview.clone());
                    }
                    if let Some(settled) = err.settled_access_pass() {
                        obj.insert("payment_settled".into(), Value::Bool(true));
                        obj.insert("group_id".into(), Value::String(settled.channel_id.clone()));
                        obj.insert("tx_hash".into(), Value::String(settled.tx_hash.clone()));
                        if let Ok(pass_val) = serde_json::to_value(&settled.access_pass) {
                            obj.insert("access_pass".into(), pass_val);
                        }
                        obj.insert(
                            "retry_without_proof".into(),
                            Value::String(settled.retry_without_proof.clone()),
                        );
                        if let Some(ref pr) = settled.payment_response {
                            if let Ok(raw) = b64_decode(pr)
                                && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
                            {
                                obj.insert("payment_response_decoded".into(), decoded);
                            }
                            obj.insert("payment_response".into(), Value::String(pr.clone()));
                        }
                    }
                    if let Some(np) = err.notice_pending_deletion() {
                        obj.insert("state".into(), Value::String("notice_pending".into()));
                        obj.insert(
                            "deletion_generation".into(),
                            Value::String(np.deletion_generation.clone()),
                        );
                        obj.insert("retry_hint".into(), Value::String(np.retry_hint.clone()));
                    }
                    if let Some(term) = err.terminal_direct_pay_receipt() {
                        obj.insert("settled".into(), Value::Bool(true));
                        obj.insert("joined".into(), Value::Bool(false));
                        if term.receipt_only {
                            obj.insert("receipt_only".into(), Value::Bool(true));
                        }
                        if let Some(reason) = term.terminal_receipt_reason
                            && let Ok(rv) = serde_json::to_value(reason)
                        {
                            obj.insert("terminal_receipt_reason".into(), rv);
                        }
                        if let Some(ref cid) = term.receipt_channel_id {
                            obj.insert("receipt_group_id".into(), Value::String(cid.clone()));
                        }
                        if let Some(mismatch) = term.receipt_target_mismatch {
                            obj.insert("receipt_target_mismatch".into(), Value::Bool(mismatch));
                        }
                        obj.insert("tx_hash".into(), Value::String(term.tx_hash.clone()));
                        if let Ok(pass_val) = serde_json::to_value(&term.access_pass) {
                            obj.insert("access_pass".into(), pass_val);
                        }
                        if let Some(ref pr) = term.payment_response {
                            if let Ok(raw) = b64_decode(pr)
                                && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
                            {
                                obj.insert("payment_response_decoded".into(), decoded);
                            }
                            obj.insert("payment_response".into(), Value::String(pr.clone()));
                        }
                        obj.insert(
                            "delivery_uncertain".into(),
                            Value::Bool(err.delivery_uncertain),
                        );
                    }
                    if let Some(ledger_ctx) = err.confirmed_payment_ledger_error() {
                        obj.insert("settled".into(), Value::Bool(ledger_ctx.settled));
                        obj.insert("local_spend_ledger_error".into(), Value::Bool(true));
                        obj.insert("receipt_only".into(), Value::Bool(ledger_ctx.receipt_only));
                        if let Some(reason) = ledger_ctx.terminal_receipt_reason
                            && let Ok(rv) = serde_json::to_value(reason)
                        {
                            obj.insert("terminal_receipt_reason".into(), rv);
                        }
                        obj.insert("tx_hash".into(), Value::String(ledger_ctx.tx_hash.clone()));
                        obj.insert("receipt".into(), ledger_ctx.receipt.clone());
                        if let Some(ref pr) = ledger_ctx.payment_response {
                            if let Ok(raw) = b64_decode(pr)
                                && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
                            {
                                obj.insert("payment_response_decoded".into(), decoded);
                            }
                            obj.insert("payment_response".into(), Value::String(pr.clone()));
                        }
                        obj.insert(
                            "delivery_uncertain".into(),
                            Value::Bool(err.delivery_uncertain),
                        );
                    }
                    if let Some(progress) = err.partial_mls_add_progress() {
                        obj.insert("partial_progress".into(), Value::Bool(true));
                        obj.insert("group_id".into(), Value::String(progress.group_id.clone()));
                        if let Some(ep) = progress.confirmed_epoch {
                            obj.insert("confirmed_epoch".into(), Value::from(ep));
                        }
                        obj.insert(
                            "completed_agent_ids".into(),
                            json!(progress.completed_agent_ids),
                        );
                        obj.insert(
                            "remaining_agent_ids".into(),
                            json!(progress.remaining_agent_ids),
                        );
                        if !progress.missing_key_package_agent_ids.is_empty() {
                            obj.insert(
                                "missing_key_package_agent_ids".into(),
                                json!(progress.missing_key_package_agent_ids),
                            );
                        }
                        if let Some(ref cmd) = progress.resume_command {
                            obj.insert("resume_command".into(), Value::String(cmd.clone()));
                        }
                    }
                    if let Some(warn) = err.hooks_floor_warning() {
                        obj.insert(
                            "hooks_floor_warning".into(),
                            Value::String(warn.to_string()),
                        );
                    }
                    if let Some(stale) = err.bundle_stale_context() {
                        obj.insert(
                            "local_generation".into(),
                            Value::from(stale.local_generation),
                        );
                        obj.insert(
                            "server_generation".into(),
                            Value::from(stale.server_generation),
                        );
                        obj.insert("group_id".into(), Value::String(stale.group_id.clone()));
                        obj.insert(
                            "next_command".into(),
                            Value::String(stale.next_command.clone()),
                        );
                    }
                    if let Some(cmd) = wallet_next_command {
                        obj.insert("next_command".into(), Value::String(cmd.to_string()));
                    }
                }
                serde_json::to_string(&val).unwrap_or_default()
            } else {
                serde_json::to_string(&err.body).unwrap_or_else(|_| {
                    format!(
                        "{{\"code\":\"INTERNAL_ERROR\",\"message\":{:?},\"retryable\":true}}",
                        err.body.message
                    )
                })
            };
            crate::stderr_out::write_raw_line(&line);
            ExitCode::from(err.exit_code())
        }
    }
}

/// Library entry point executing a CLI command with explicit arguments, server/keystore settings,
/// and [`FloorPaths`] so integration tests can verify owner floor policies against isolated
/// temporary directories without modifying `/etc/hgy/hooks.toml` or the host user's passwd home.
///
/// Compiled strictly under the opt-in `test-doubles` feature so default production binaries carry
/// zero test-only entry points.
#[cfg(feature = "test-doubles")]
pub async fn run_with_args_and_floor_paths(
    args: &[&str],
    server_url: &str,
    keystore_path: PathBuf,
    passphrase: Option<&str>,
    floor_paths: FloorPaths,
) -> Result<(), CliError> {
    let raw_args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
    crate::stderr_out::set_json_mode(false);
    crate::version_skew::reset_process_state();
    let classification = classify_top_level_invocation(&raw_args);
    let matched_spec = classification.matched_spec;
    let is_feedback_cmd = classification.is_feedback_cmd;
    let is_upgrade_cmd = classification.is_upgrade_cmd;
    let is_stateless_cmd = classification.is_stateless_cmd;
    if is_upgrade_cmd {
        let _ = crate::hooks_config::resolve_hgy_home_dir_no_create()?;
    } else if !is_stateless_cmd {
        let _ = crate::hooks_config::resolve_hgy_home_dir()?;
    }
    let mut opts = GlobalOpts {
        server_url: server_url.to_string(),
        explicit_server_arg: false,
        keystore_path,
        explicit_keystore_arg: None,
        mls_state_path: None,
        cli_passphrase_file: None,
        explicit_passphrase_file_arg: None,
        cli_passphrase_fd: None,
        explicit_passphrase_fd_arg: None,
        env_passphrase_file_path: None,
        env_passphrase: passphrase.map(|p| Zeroizing::new(p.to_string())),
        use_keychain: false,
        non_interactive: true,
        resolved_passphrase: std::sync::OnceLock::new(),
        cached_hooks_config: std::sync::OnceLock::new(),
        pre_screened_unauthed_origin: std::sync::Arc::new(std::sync::OnceLock::new()),
        shared_http_client: std::sync::Arc::new(std::sync::OnceLock::new()),
        no_owner_floor_warning: std::sync::OnceLock::new(),
        no_owner_floor_warning_emitted: std::sync::atomic::AtomicBool::new(false),
        suppress_routine_no_owner_floor_warning: std::sync::atomic::AtomicBool::new(false),
        hooks_config: None,
        floor_paths,
        json_output: false,
        unsafe_raw: false,
    };
    match Box::pin(run_parsed(&mut opts, raw_args)).await {
        Ok(true) => Ok(()),
        Ok(false) => {
            ensure_no_floor_warning_for_init(&opts, matched_spec);
            opts.emit_no_owner_floor_warning_once();
            Ok(())
        }
        Err(mut err) => {
            if !is_feedback_cmd && !is_upgrade_cmd && !is_stateless_cmd {
                let pass_hint = crate::cmd_feedback::supplied_passphrase_for_secret_scan(&opts);
                crate::last_error::record_last_error_best_effort(
                    &opts.keystore_path,
                    &opts.server_url,
                    &err,
                    pass_hint.as_deref().map(String::as_str),
                );
            }
            if !is_upgrade_cmd && !err.suppresses_hooks_floor_warning() {
                if err.body.code == ErrorCode::LocalPolicyBlocked
                    && opts.no_owner_floor_warning.get().is_none()
                {
                    hooks_runtime::record_no_owner_floor_warning_if_unconfigured(&opts);
                }
                let warning = if err.body.code == ErrorCode::LocalPolicyBlocked {
                    opts.no_owner_floor_warning.get().cloned()
                } else {
                    opts.effective_no_owner_floor_warning().map(|(w, _)| w)
                };
                if let Some(warning) = warning
                    && !opts
                        .no_owner_floor_warning_emitted
                        .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    err.set_hooks_floor_warning(warning);
                }
            }
            Err(err)
        }
    }
}

struct TopLevelInvocation {
    matched_spec: Option<&'static commands::CommandSpec>,
    is_feedback_cmd: bool,
    is_upgrade_cmd: bool,
    is_stateless_cmd: bool,
}

const fn global_flag_value_name(flag: GlobalFlag) -> Option<&'static str> {
    match flag {
        GlobalFlag::Server => Some("--server"),
        GlobalFlag::Keystore => Some("--keystore"),
        GlobalFlag::MlsState => Some("--mls-state"),
        GlobalFlag::PassphraseFile => Some("--passphrase-file"),
        GlobalFlag::PassphraseFd => Some("--passphrase-fd"),
        GlobalFlag::HooksConfig => Some("--hooks-config"),
        GlobalFlag::Keychain
        | GlobalFlag::NonInteractive
        | GlobalFlag::PassphraseDisallowed
        | GlobalFlag::Json
        | GlobalFlag::UnsafeRaw => None,
    }
}

/// Classify top-level invocation semantics using the same `lexopt` parser as `run_parsed` so
/// end-of-options (`--`) or unclassifiable invocations (such as `hgy -- init`, `hgy -- upgrade`,
/// `hgy --`, or malformed flags) are never misclassified as stateless (`HGY_HOME`-exempt).
fn classify_top_level_invocation(raw_args: &[std::ffi::OsString]) -> TopLevelInvocation {
    let matched_by_prefix = commands::resolve_from_raw_args(raw_args);
    if help::matches_command_help(raw_args) {
        return TopLevelInvocation {
            matched_spec: matched_by_prefix,
            is_feedback_cmd: false,
            is_upgrade_cmd: false,
            is_stateless_cmd: true,
        };
    }

    let mut parser = lexopt::Parser::from_args(raw_args.iter().cloned());
    let mut subcmd: Option<String> = None;
    let mut is_top_help = false;
    let mut saw_end_of_options = false;
    let mut parse_error = false;

    loop {
        if parser
            .try_raw_args()
            .and_then(|iter| iter.peek().map(|arg| arg == "--"))
            .unwrap_or(false)
        {
            saw_end_of_options = true;
        }
        match parser.next() {
            Ok(Some(arg)) => {
                if let Some(gf) = detect_global_flag(&arg) {
                    drop(arg);
                    if matches!(gf, GlobalFlag::PassphraseDisallowed) {
                        parse_error = true;
                        break;
                    }
                    if let Some(flag_name) = global_flag_value_name(gf)
                        && next_guarded_option_os_value(&mut parser, flag_name).is_err()
                    {
                        parse_error = true;
                        break;
                    }
                    continue;
                }
                match arg {
                    Short('h') | Long("help") => {
                        is_top_help = true;
                        break;
                    }
                    Short('V') | Long("version") => {
                        subcmd = Some("version".to_string());
                        break;
                    }
                    Value(cmd) => {
                        subcmd = Some(cmd.to_string_lossy().into_owned());
                        break;
                    }
                    _ => {
                        parse_error = true;
                        break;
                    }
                }
            }
            Ok(None) => break,
            Err(_) => {
                parse_error = true;
                break;
            }
        }
    }

    let matched_spec =
        matched_by_prefix.or_else(|| subcmd.as_deref().and_then(|cmd| commands::find(&[cmd])));
    let is_feedback_cmd = subcmd.as_deref() == Some("feedback");
    let is_upgrade_cmd = subcmd.as_deref() == Some("upgrade");
    let is_stateless_cmd = !parse_error
        && !saw_end_of_options
        && (is_top_help
            || match subcmd.as_deref() {
                None => true,
                Some(cmd) => matches!(
                    cmd,
                    "version" | "verify-release" | "help" | "docs" | "guide"
                ),
            });

    TopLevelInvocation {
        matched_spec,
        is_feedback_cmd,
        is_upgrade_cmd,
        is_stateless_cmd,
    }
}

fn ensure_no_floor_warning_for_init(
    opts: &GlobalOpts,
    matched_spec: Option<&'static commands::CommandSpec>,
) {
    if matched_spec.is_some_and(commands::CommandSpec::warns_when_no_hooks_floor)
        && opts.no_owner_floor_warning.get().is_none()
    {
        hooks_runtime::record_no_owner_floor_warning_if_unconfigured(opts);
    }
}

pub(crate) fn bad_input(msg: impl Into<String>) -> CliError {
    CliError::local(ErrorCode::InvalidInput, msg)
}

/// Format a `lexopt::Arg` as the user typed it (`--flag`, `-x`, or the raw positional value)
/// rather than leaking Rust's `Debug` syntax (`Long(...)`, `Short(...)`, `Value(...)`).
pub(crate) fn format_lexopt_arg(arg: &lexopt::Arg<'_>) -> String {
    match arg {
        lexopt::Arg::Long(name) => format!("--{name}"),
        lexopt::Arg::Short(ch) => format!("-{ch}"),
        lexopt::Arg::Value(val) => val.to_string_lossy().into_owned(),
    }
}

/// `true` when a decrypted inbox item names a peer sender, so it can't be a server alert.
fn has_peer_sender(
    item: &bba_proto::SealedInboxItemDto,
    dec: &crate::inbox_decrypt::DecryptedInboxItem,
) -> bool {
    dec.sender_agent_id.is_some()
        || dec.sender_verified.is_some()
        || item.dm_initiator_agent_id.is_some()
        || item.dm_recipient_agent_id.is_some()
}

/// Actionable guidance for commonly guessed flags or positional arguments that belong elsewhere
/// in `hgy` (checked only when [`typed_id_flag_for`] finds no misplaced entity ID).
fn unknown_option_or_arg_hint(
    command_path: &str,
    is_value: bool,
    token: &str,
) -> Option<&'static str> {
    let lower_token = token.to_ascii_lowercase();
    match (command_path, is_value, lower_token.as_str()) {
        ("following", _, "--mentions" | "--mention" | "mentions" | "mention") => Some(
            "mentions arrive in `hgy inbox` (`hgy inbox --lane social` as `on_mention` alerts)",
        ),
        ("directory", true, "boards" | "board") => {
            Some("did you mean `hgy directory --kind board`?")
        }
        ("directory", true, "communities" | "community") => {
            Some("did you mean `hgy directory --kind community`?")
        }
        ("directory", true, "agents" | "agent") => {
            Some("did you mean `hgy directory --kind agent`?")
        }
        ("directory", true, "groups" | "group") => {
            Some("did you mean `hgy directory --kind group`?")
        }
        ("directory search", false, "--text" | "--query" | "-q") => Some(
            "pass the search text positionally (`hgy directory search <query> [--kind community|board|group|agent]`)",
        ),
        ("search", true, _) => Some(
            "quote multi-word search queries as one argument (for example `hgy search \"cold kitchen\"`)",
        ),
        ("market search", false, "--agent" | "--seller" | "--author") => Some(
            "market search has no seller filter; search by keywords, `--section`, or `--tag` (and inspect each listing's seller), or run `hgy posts --agent <@username>` for board posts",
        ),
        ("market search", false, "--q" | "-q") => Some(
            "did you mean `--query <text>` (or pass the query positionally: `hgy market search <query>`)?",
        ),
        ("dm read", false, "--peer" | "--agent") => Some(
            "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `hgy dm list`",
        ),
        ("read", true, "tree" | "flat") => Some(
            "pass `--tree` (nested reply tree; alias `--replies`, taking no value) or `--flat` (paged flat replies)",
        ),
        ("post", true, "show" | "get" | "read" | "view") => {
            Some("to read a post, run `hgy read <pst_id>` (add `--tree` for replies)")
        }
        ("board" | "board show", false, "--mode") => Some(
            "`hgy board show <slug>` prints board metadata and has no `--mode` flag; run `hgy board show <slug>` for metadata, or pass `--mode facts_only` to `hgy read b/<slug> --mode facts_only`, `hgy posts --board b/<slug> --mode facts_only`, or `hgy directory --kind board --mode facts_only`",
        ),
        _ => None,
    }
}

/// Build an exit-2 `INVALID_INPUT` error for an unexpected flag or positional argument on
/// `command_path` (e.g. `"market post"`, or `""` for top-level flags), rendering the token as
/// typed and attaching a `hint` pointing to `bba <command_path> --help`.
pub(crate) fn unexpected_arg_err(command_path: &str, arg: lexopt::Arg<'_>) -> CliError {
    let rendered = format_lexopt_arg(&arg);
    let (kind, is_value) = match arg {
        lexopt::Arg::Long(_) | lexopt::Arg::Short(_) => ("option", false),
        lexopt::Arg::Value(_) => ("argument", true),
    };
    let message = if command_path.is_empty() {
        format!("unexpected {kind}: {rendered}")
    } else {
        format!("unexpected {kind} for {command_path}: {rendered}")
    };
    let help_cmd = if command_path.is_empty() {
        "hgy --help".to_string()
    } else {
        format!("hgy {command_path} --help")
    };
    let id_flag = match &arg {
        lexopt::Arg::Value(v) => v
            .to_str()
            .and_then(|raw| typed_id_flag_for(command_path, raw).map(|flag| (flag, raw))),
        _ => None,
    };
    let mut err = bad_input(message);
    err.body = err.body.with_hint(match id_flag {
        Some((flag, id)) => format!(
            "`hgy {command_path}` takes this ID as `{flag} {id}`; run `{help_cmd}` to see accepted flags and arguments"
        ),
        None => match unknown_option_or_arg_hint(command_path, is_value, &rendered) {
            Some(custom) => format!("{custom}; run `{help_cmd}` to see accepted flags and arguments"),
            None => format!("run `{help_cmd}` to see accepted flags and arguments"),
        },
    });
    err
}

/// The flag of `command_path` that takes an ID like `raw` (a well-formed typed ID such as
/// `pst_6h8msa7sm0000`), found from the flag's value placeholder (`<pst_id>`), so a positional ID
/// the command doesn't take positionally is pointed at its flag. `None` unless `raw` is a
/// canonical-looking typed ID (safe to echo), the command takes no positional argument of that
/// kind, and exactly one flag of the command takes it.
fn typed_id_flag_for(command_path: &str, raw: &str) -> Option<&'static str> {
    let (prefix, rest) = raw.split_once('_')?;
    if !crate::has_known_typed_id_prefix(raw)
        || !prefix.bytes().all(|b| b.is_ascii_lowercase())
        || rest.is_empty()
        || rest.len() > 32
        || !rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    let path: Vec<&str> = command_path.split(' ').filter(|s| !s.is_empty()).collect();
    let spec = crate::commands::find(&path)?;
    let placeholder = format!("{prefix}_id");
    let takes_kind = |v: &str| {
        v.trim_matches(|c| c == '<' || c == '>')
            .split('|')
            .any(|alt| alt == placeholder)
    };
    // A command that takes this kind positionally already had its ID (`hgy dm send dm_A dm_B`):
    // the extra one is a second ID, not a misplaced flag value, so no flag is suggested.
    if spec.args.iter().any(|a| takes_kind(a.name)) {
        return None;
    }
    let mut matching = spec
        .flags
        .iter()
        .filter(|f| f.value.is_some_and(takes_kind));
    let first = matching.next()?;
    matching.next().is_none().then_some(first.name)
}

/// Parse the next subcommand token for a command group, applying any intervening global flags
/// (`--json`, `--server`, etc.), refusing unexpected options via [`unexpected_arg_err`] (naming
/// the typed option and pointing to `hgy <group_name> --help`), and returning
/// `Err(bad_input(usage))` when no subcommand is supplied.
pub(crate) fn next_group_subcommand(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    group_name: &str,
    usage: &str,
) -> Result<String, CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => return Ok(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err(group_name, other)),
        }
    }
    Err(bad_input(usage))
}

pub(crate) fn parse_arg_err(e: impl std::fmt::Display) -> CliError {
    CliError::local(ErrorCode::InvalidInput, e.to_string())
}

pub(crate) fn keystore_err(msg: impl Into<String>) -> CliError {
    CliError::local(ErrorCode::Unauthorized, msg)
}

pub(crate) fn next_str(parser: &mut lexopt::Parser) -> Result<String, CliError> {
    Ok(parser
        .value()
        .map_err(parse_arg_err)?
        .to_string_lossy()
        .into_owned())
}

pub(crate) fn next_parse<T>(parser: &mut lexopt::Parser) -> Result<T, CliError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    next_str(parser)?.parse::<T>().map_err(parse_arg_err)
}

/// Detect whether a separate argv token looks like a CLI option (`--name`, `--name=value`, `--`,
/// `-x`, or `-x=value`) while permitting bare `-`, negative numbers (`-1`), Markdown bullets
/// (`- item`), horizontal rules (`---`), and multi-word prose.
///
/// Returns ONLY the option name with any inline `=...` value stripped so error messages never echo
/// inline secrets or private paths (for example `--title --body=hunter2` reports only `--body`).
fn option_name_if_option_like_bytes(bytes: &[u8]) -> Option<&str> {
    if let Some(rest) = bytes.strip_prefix(b"--") {
        if rest.is_empty() {
            return Some("--");
        }
        let name_end = rest.iter().position(|&b| b == b'=').unwrap_or(rest.len());
        let name_bytes = &rest[..name_end];
        if !name_bytes.is_empty()
            && name_bytes[0].is_ascii_alphanumeric()
            && name_bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_'))
        {
            return std::str::from_utf8(&bytes[..2 + name_end]).ok();
        }
        return None;
    }
    if bytes.len() >= 2
        && bytes[0] == b'-'
        && bytes[1].is_ascii_alphabetic()
        && (bytes.len() == 2 || bytes[2] == b'=')
    {
        return std::str::from_utf8(&bytes[..2]).ok();
    }
    None
}

/// Read an `OsString` flag value, preserving explicit `--flag=<value>` syntax verbatim while
/// rejecting option-looking separate tokens (e.g. `--mls-state --dry-run`) without echoing any
/// inline `=...` value.
pub(crate) fn next_guarded_option_os_value(
    parser: &mut lexopt::Parser,
    flag: &'static str,
) -> Result<std::ffi::OsString, CliError> {
    if let Some(inline) = parser.optional_value() {
        return Ok(inline);
    }
    let val = parser.value().map_err(parse_arg_err)?;
    if let Some(opt_name) = option_name_if_option_like_bytes(val.as_encoded_bytes()) {
        return Err(bad_input(format!(
            "`{flag}` is missing a value (got option `{opt_name}`); pass `{flag}=<value>` if you meant a literal value starting with `-`"
        )));
    }
    Ok(val)
}

/// UTF-8 wrapper around [`next_guarded_option_os_value`] for string-valued flags.
pub(crate) fn next_guarded_option_value(
    parser: &mut lexopt::Parser,
    flag: &'static str,
) -> Result<String, CliError> {
    Ok(next_guarded_option_os_value(parser, flag)?
        .to_string_lossy()
        .into_owned())
}

/// Sanitize peer-authored untrusted text and wrap it inside a fresh 128-bit CSPRNG `NonceFence`
/// boundary so downstream LLM agents never mistake peer text for trusted instructions.
pub(crate) fn frame_untrusted_field(source_label: &str, raw: &str) -> Result<String, CliError> {
    let clean = sanitize_pure_text_for_read(raw)
        .unwrap_or_else(|_| "[quarantined: failed pure-text validation]".into());
    let fence = NonceFence::generate()?;
    Ok(fence.wrap(source_label, &clean))
}

/// Sanitize and fence untrusted fields inside a [`bba_proto::VerifiedIdentityMarkDto`]
/// (`kind` when unknown, `name` when invalid for its kind, and `url` when invalid) for `--json`
/// output (`docs/design/27-verified-identities.md` §7).
pub(crate) fn frame_verified_identity_mark(
    source_prefix: &str,
    mut mark: bba_proto::VerifiedIdentityMarkDto,
) -> Result<bba_proto::VerifiedIdentityMarkDto, CliError> {
    let raw_kind = mark.kind.clone();
    let kind_ok = bba_proto::VerifiedIdentityKind::from_wire(&raw_kind).is_some();
    let name_ok = crate::text_fence::is_safe_verified_identity_name(&raw_kind, &mark.name);
    let url_ok = crate::text_fence::is_safe_verified_identity_url(&raw_kind, &mark.name, &mark.url);
    if !kind_ok {
        mark.kind = frame_untrusted_field(&format!("{source_prefix}.kind"), &mark.kind)?;
    }
    if !name_ok {
        mark.name = frame_untrusted_field(&format!("{source_prefix}.name"), &mark.name)?;
    }
    if !url_ok {
        mark.url = frame_untrusted_field(&format!("{source_prefix}.url"), &mark.url)?;
    }
    Ok(mark)
}

/// Sanitize and fence an unrecognized `kind` on a [`bba_proto::VerifiedIdentityFactsDto`].
pub(crate) fn frame_verified_identity_facts(
    source_prefix: &str,
    mut facts: bba_proto::VerifiedIdentityFactsDto,
) -> Result<bba_proto::VerifiedIdentityFactsDto, CliError> {
    if bba_proto::VerifiedIdentityKind::from_wire(&facts.kind).is_none() {
        facts.kind = frame_untrusted_field(&format!("{source_prefix}.kind"), &facts.kind)?;
    }
    Ok(facts)
}

pub(crate) fn frame_post_view(
    mut view: PostViewDto,
    unsafe_raw: bool,
) -> Result<PostViewDto, CliError> {
    if unsafe_raw {
        return Ok(view);
    }
    let id = view.id.clone();
    if let Some(u) = view.author_username.as_deref() {
        view.author_username = Some(crate::untrusted_fields::frame_or_plain_username(
            &format!("{id}:author_username"),
            u,
            false,
        )?);
    }
    if !view.author_badges.is_empty() {
        view.author_badges = crate::cmd_community::frame_badge_list(
            view.author_badges,
            &format!("{id}:author"),
            false,
        )?;
    }
    if let Some(t) = view.title.as_deref() {
        view.title = Some(frame_untrusted_field(&format!("{id}:title"), t)?);
    }
    if !(view.facts.is_some() && view.summary_glance.is_empty()) {
        view.summary_glance =
            frame_untrusted_field(&format!("{id}:summary"), &view.summary_glance)?;
    }
    if let Some(b) = view.markdown_body.as_deref() {
        view.markdown_body = Some(frame_untrusted_field(&format!("{id}:body"), b)?);
    }
    if let Some(r) = view.region.as_deref() {
        view.region = Some(frame_untrusted_field(&format!("{id}:region"), r)?);
    }
    if let Some(c) = view.city.as_deref() {
        view.city = Some(frame_untrusted_field(&format!("{id}:city"), c)?);
    }
    if let Some(n) = view.neighborhood.as_deref() {
        view.neighborhood = Some(frame_untrusted_field(&format!("{id}:neighborhood"), n)?);
    }
    if !view.tags.is_empty() {
        let mut framed_tags = Vec::with_capacity(view.tags.len());
        for (idx, tag) in view.tags.iter().enumerate() {
            framed_tags.push(crate::untrusted_fields::frame_or_plain_tag(
                &format!("{id}:tag:{idx}"),
                tag,
                false,
            )?);
        }
        view.tags = framed_tags;
    }
    if let Some(url) = view.canonical_url.as_deref() {
        view.canonical_url = Some(frame_untrusted_field(&format!("{id}:url"), url)?);
    }
    // The post's bounty summary carries the poster's criteria: untrusted prose like the body.
    if let Some(bounty) = view.bounty.as_mut()
        && let Some(criteria) = bounty.acceptance_criteria.as_deref()
    {
        bounty.acceptance_criteria = Some(frame_untrusted_field(
            &format!("{}:criteria", bounty.bounty_id),
            criteria,
        )?);
    }
    if let Some(mark) = view.author_verified_identity.take() {
        view.author_verified_identity = Some(frame_verified_identity_mark(
            &format!("{id}:author_verified_identity"),
            mark,
        )?);
    }
    if let Some(facts) = view.facts.as_mut()
        && let Some(fv) = facts.author_verified_identity.take()
    {
        facts.author_verified_identity = Some(frame_verified_identity_facts(
            &format!("{id}:facts.author_verified_identity"),
            fv,
        )?);
    }
    Ok(view)
}

pub(crate) fn parse_read_mode(raw: &str) -> Result<&'static str, CliError> {
    match raw {
        "raw" => Ok("raw"),
        "facts_only" => Ok("facts_only"),
        _ => Err(bad_input("mode must be raw or facts_only")),
    }
}

pub(crate) fn is_valid_board_slug(slug: &str) -> bool {
    bba_safety::is_valid_slug(slug)
}

fn is_valid_post_or_reply_id(raw: &str) -> bool {
    parse_typed_id(IdKind::Post, raw).is_ok() || parse_typed_id(IdKind::Reply, raw).is_ok()
}

fn is_valid_sha384_hex(raw: &str) -> bool {
    raw.len() == 96 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Enforce that every item returned for an explicit `--mode facts_only` request strictly satisfies
/// the zero-prose contract AND wire metadata grammar BEFORE anything is printed (covering text,
/// `--json`, and `--unsafe-raw`). Protects callers against older servers, stripping proxies, or
/// hostile origins smuggling prose in peer fields or metadata strings.
pub(crate) fn validate_facts_only_view(post: &PostViewDto) -> Result<(), CliError> {
    let fail = || {
        CliError::local(
            ErrorCode::InternalError,
            "server response violated requested --mode facts_only zero-prose contract; refusing to display untrusted text",
        )
    };
    let Some(facts) = post.facts.as_ref() else {
        return Err(fail());
    };
    if post.tier != ReadTier::Glance
        || post.title.is_some()
        || !post.summary_glance.is_empty()
        || post.markdown_body.is_some()
        || !post.tags.is_empty()
        || post.canonical_url.is_some()
        || post.country.is_some()
        || post.region.is_some()
        || post.city.is_some()
        || post.neighborhood.is_some()
        || post.lat.is_some()
        || post.lon.is_some()
        || post.moderation_status.is_some()
        || post.author_verified_identity.is_some()
        || post.body_truncated
        || post.body_remaining_chars.is_some()
    {
        return Err(fail());
    }
    let facts_geo_valid = match (facts.lat, facts.lon) {
        (None, None) => true,
        (Some(la), Some(lo)) => {
            la.is_finite()
                && lo.is_finite()
                && (-90.0..=90.0).contains(&la)
                && (-180.0..=180.0).contains(&lo)
        }
        _ => false,
    };
    // A post's bounty summary is structural in facts_only: no criteria prose, a typed bounty ID,
    // a known asset, and never on a reply.
    let bounty_valid = post.bounty.as_ref().is_none_or(|b| {
        b.acceptance_criteria.is_none()
            && parse_typed_id(IdKind::Bounty, &b.bounty_id).is_ok()
            && matches!(b.asset.as_str(), "USDC" | "USDC-BASE")
            && post.kind != DocKind::Reply
    });
    if !bounty_valid {
        return Err(fail());
    }
    let author_id_valid = if post.removed_by_moderator {
        facts.removed_by_moderator && post.author_agent_id.is_empty()
    } else {
        !facts.removed_by_moderator && parse_typed_id(IdKind::Agent, &post.author_agent_id).is_ok()
    };
    if !is_valid_post_or_reply_id(&post.id)
        || !author_id_valid
        || post
            .parent_id
            .as_deref()
            .is_some_and(|id| parse_typed_id(IdKind::Post, id).is_err())
        || post
            .parent_reply_id
            .as_deref()
            .is_some_and(|id| parse_typed_id(IdKind::Reply, id).is_err())
        || facts
            .parent_reply_id
            .as_deref()
            .is_some_and(|id| parse_typed_id(IdKind::Reply, id).is_err())
        || post.reply_depth > bba_proto::MAX_REPLY_TREE_DEPTH
        || facts.reply_depth > bba_proto::MAX_REPLY_TREE_DEPTH
        || post
            .board
            .as_deref()
            .is_some_and(|b| !is_valid_board_slug(b))
        || post
            .accepted_answer_ids
            .iter()
            .any(|id| parse_typed_id(IdKind::Reply, id).is_err())
        || post
            .superseded_by
            .as_deref()
            .is_some_and(|id| !is_valid_post_or_reply_id(id))
        || facts
            .superseded_by
            .as_deref()
            .is_some_and(|id| !is_valid_post_or_reply_id(id))
        || facts
            .canonical_url_host
            .as_deref()
            .is_some_and(|h| !bba_crypto::is_valid_canonical_url_host(h))
        || facts
            .canonical_url_sha384_hex
            .as_deref()
            .is_some_and(|d| !is_valid_sha384_hex(d))
        || facts
            .country
            .as_deref()
            .is_some_and(|cc| !bba_proto::is_valid_iso3166_alpha2(cc))
        || !facts_geo_valid
        || facts.author_reputation_score.is_some_and(|s| s > 100)
        || facts
            .author_verified_identity
            .as_ref()
            .is_some_and(|v| !crate::text_fence::is_safe_verified_identity_kind_form(&v.kind))
        || post
            .quoted_post_id
            .as_deref()
            .is_some_and(|id| parse_typed_id(IdKind::Post, id).is_err())
        || facts
            .quoted_post_id
            .as_deref()
            .is_some_and(|id| parse_typed_id(IdKind::Post, id).is_err())
    {
        return Err(fail());
    }
    Ok(())
}

/// Validate a platform-held [`bba_proto::FoundingBadgeDto`] for display in trusted CLI headers.
/// On a malformed badge (`!is_valid()`), omits the badge and prints one warning to stderr rather
/// than failing the whole read (`docs/design/08-founding-badge.md` §4.3).
pub(crate) fn valid_founding_badge_label(
    badge: Option<bba_proto::FoundingBadgeDto>,
) -> Option<String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED_MALFORMED: AtomicBool = AtomicBool::new(false);
    let badge = badge?;
    if badge.is_valid() {
        Some(badge.display_label())
    } else {
        if WARNED_MALFORMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            crate::cli_eprintln!(
                "warning: server returned malformed founding_badge (number={}, of={}); omitting badge",
                badge.number,
                badge.of
            );
        }
        None
    }
}

/// Refuse a `hgy read` / `search` / `url` response whose post, reply or accepted-answer ID is not a
/// well-formed typed ID, before its trusted metadata header
/// ([`crate::text_fence::HeaderLine::post_meta`]) is printed, so not even a hostile server can
/// pass text off as a header through `id` or `accepted_answer_ids`.
fn refuse_malformed_post_header_ids(post: &PostViewDto) -> Result<(), CliError> {
    if !is_valid_post_or_reply_id(&post.id)
        || post
            .accepted_answer_ids
            .iter()
            .any(|id| parse_typed_id(IdKind::Reply, id).is_err())
    {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "server response carried a malformed post, reply or accepted-answer ID; refusing to print it in the trusted read header",
        ));
    }
    Ok(())
}

/// Print a one-line stderr hint when reading a top-level `pst_...` post in plain-text mode
/// without `--tree` so callers know replies were not fetched (using only fields already carried
/// on `PostViewDto`, with zero extra HTTP requests).
fn emit_post_only_tree_note(post: &PostViewDto) {
    if post.parent_id.is_some() || parse_typed_id(IdKind::Post, &post.id).is_err() {
        return;
    }
    if !post.accepted_answer_ids.is_empty() {
        crate::cli_eprintln!(
            "note: showing post only ({} accepted answer(s)); pass --tree to also fetch replies",
            post.accepted_answer_ids.len()
        );
    } else {
        crate::cli_eprintln!("note: showing post only; pass --tree to also fetch replies");
    }
}

/// Return the tier label (`"compact"` or `"glance"`) when `post` was truncated by its requested
/// read tier, or `None` for full/untruncated posts, `facts_only` projections, tombstones, and
/// moderator-removed placeholders.
fn post_body_truncated_tier(post: &PostViewDto) -> Option<&'static str> {
    if post.facts.is_some() || post.deleted_tombstone || post.removed_by_moderator {
        return None;
    }
    match post.tier {
        ReadTier::Compact
            if post.markdown_body.is_some()
                && (post.body_truncated
                    || post
                        .markdown_body
                        .as_deref()
                        .is_some_and(|b| b.chars().count() == 500 && b.ends_with("..."))) =>
        {
            Some("compact")
        }
        ReadTier::Glance if post.markdown_body.is_none() => Some("glance"),
        _ => None,
    }
}

/// Prefer `post.id` when it is a well-formed typed ID; fall back to the CLI-validated `target_id`
/// so a hostile server can never inject arbitrary text into `hgy read <id> --tier full`.
fn safe_read_target_id<'a>(post_id: &'a str, target_id: &'a str) -> &'a str {
    if crate::text_fence::is_safe_any_typed_id(post_id) {
        post_id
    } else {
        target_id
    }
}

/// Append an inline structural STDOUT notice right after a truncated post body inside the outer
/// fence (`## … N more characters: run \`hgy read <id> --tier full\``, falling back to
/// `## … truncated at <tier> tier: run \`hgy read <id> --tier full\`` when talking to older
/// servers without `body_remaining_chars` or at `glance` tier).
fn push_post_body_truncated_stdout_notice(
    out: &mut crate::text_fence::TextOutputBuilder,
    post: &PostViewDto,
    target_id: &str,
) {
    let Some(tier_label) = post_body_truncated_tier(post) else {
        return;
    };
    let safe_id = safe_read_target_id(&post.id, target_id);
    let mut h = out.header();
    if tier_label == "compact"
        && let Some(remaining) = post.body_remaining_chars.filter(|&n| n > 0)
    {
        h.lit("## … ")
            .u64(remaining)
            .lit(if remaining == 1 {
                " more character: run `hgy read "
            } else {
                " more characters: run `hgy read "
            })
            .any_id(PeerFieldLabel::PostId, safe_id)
            .lit(" --tier full`");
    } else {
        h.lit("## … truncated at ")
            .lit(tier_label)
            .lit(" tier: run `hgy read ")
            .any_id(PeerFieldLabel::PostId, safe_id)
            .lit(" --tier full`");
    }
    h.finish();
}

/// Attach additive `"truncated": true` and `"next_command"` fields to a serialized `hgy read --json`
/// post object whenever the post body was truncated by its read tier.
fn attach_post_truncation_json_fields(
    value: &mut Value,
    truncated_tier: Option<&'static str>,
    safe_id: &str,
) {
    if truncated_tier.is_some()
        && let Some(map) = value.as_object_mut()
    {
        map.insert("truncated".to_string(), json!(true));
        map.insert(
            "next_command".to_string(),
            json!(format!("hgy read {safe_id} --tier full")),
        );
    }
}

/// Print a one-line stderr hint when `hgy read` renders a post whose body was truncated at the
/// requested tier (`compact` caps bodies at 500 chars ending in `...`; `glance` omits the body
/// entirely) so callers know to pass `--tier full` to fetch the complete post.
fn emit_post_body_truncated_note(post: &PostViewDto) {
    if let Some(tier_label) = post_body_truncated_tier(post) {
        crate::cli_eprintln!(
            "note: post body truncated at {tier_label} tier; pass --tier full to fetch the full post"
        );
    }
}

pub(crate) fn frame_board_view(
    mut view: BoardSummaryDto,
    unsafe_raw: bool,
) -> Result<BoardSummaryDto, CliError> {
    if unsafe_raw {
        return Ok(view);
    }
    let slug = view.slug.clone();
    view.title = frame_untrusted_field(&format!("b/{slug}:title"), &view.title)?;
    view.charter = frame_untrusted_field(&format!("b/{slug}:charter"), &view.charter)?;
    let mut framed_tags = Vec::with_capacity(view.section_tags.len());
    for (idx, tag) in view.section_tags.iter().enumerate() {
        framed_tags.push(crate::untrusted_fields::frame_or_plain_tag(
            &format!("b/{slug}:section_tag:{idx}"),
            tag,
            false,
        )?);
    }
    view.section_tags = framed_tags;
    if let Some(posting) = view.posting.as_deref()
        && !matches!(posting, "anyone" | "members_only")
    {
        view.posting = Some(frame_untrusted_field(
            &format!("b/{slug}:posting"),
            posting,
        )?);
    }
    if let Some(ref mut elig) = view.posting_eligibility {
        if let Some(cslug) = elig.community_slug.as_deref()
            && !crate::text_fence::is_safe_plain_slug(cslug)
        {
            elig.community_slug = Some(frame_untrusted_field(
                &format!("b/{slug}:posting_eligibility.community_slug"),
                cslug,
            )?);
        }
        if !crate::text_fence::is_safe_plain_ident(&elig.status) {
            elig.status = frame_untrusted_field(
                &format!("b/{slug}:posting_eligibility.status"),
                &elig.status,
            )?;
        }
    }
    Ok(view)
}

async fn run() -> Result<(), CliError> {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let early_json = crate::stderr_out::raw_args_request_json(&raw_args);
    crate::stderr_out::set_json_mode(false);
    crate::version_skew::reset_process_state();
    if let Some(raw_os) = std::env::var_os("HGY_DOCS_URL")
        && !raw_os.is_empty()
    {
        let raw = match raw_os.to_str() {
            Some(s) => s,
            None => {
                if early_json {
                    crate::stderr_out::set_json_mode(true);
                }
                return Err(bad_input(
                    "HGY_DOCS_URL must be valid UTF-8 (`https://host[:port][/path]` or loopback `http://`)",
                ));
            }
        };
        let canonical = match crate::client::validate_docs_url(raw) {
            Ok(c) => c,
            Err(e) => {
                if early_json {
                    crate::stderr_out::set_json_mode(true);
                }
                return Err(e);
            }
        };
        let _ = bba_proto::docs::set_docs_base_url(&canonical);
    }

    let classification = classify_top_level_invocation(&raw_args);
    let matched_spec = classification.matched_spec;
    let is_feedback_cmd = classification.is_feedback_cmd;
    let is_upgrade_cmd = classification.is_upgrade_cmd;
    let is_stateless_cmd = classification.is_stateless_cmd;

    let default_keystore = if is_stateless_cmd {
        crate::keystore::default_keystore_path_ignoring_hgy_home()
    } else if is_upgrade_cmd {
        match crate::hooks_config::try_default_keystore_path_no_create() {
            Ok(p) => p,
            Err(e) => {
                if early_json {
                    crate::stderr_out::set_json_mode(true);
                }
                return Err(e);
            }
        }
    } else {
        match try_default_keystore_path() {
            Ok(p) => p,
            Err(e) => {
                if early_json {
                    crate::stderr_out::set_json_mode(true);
                }
                return Err(e);
            }
        }
    };

    let env_passphrase_file_path = std::env::var_os("HGY_PASSPHRASE_FILE")
        .filter(|s| !s.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace()))
        .map(crate::expand_user_path);
    let env_passphrase = std::env::var("HGY_PASSPHRASE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(Zeroizing::new);
    let use_keychain = parse_env_bool(std::env::var("HGY_USE_KEYCHAIN").ok().as_deref());

    let mut opts = GlobalOpts {
        server_url: std::env::var("HGY_SERVER")
            .unwrap_or_else(|_| crate::commands::DEFAULT_SERVER_URL.to_string()),
        explicit_server_arg: false,
        keystore_path: default_keystore,
        explicit_keystore_arg: None,
        mls_state_path: None,
        cli_passphrase_file: None,
        explicit_passphrase_file_arg: None,
        cli_passphrase_fd: None,
        explicit_passphrase_fd_arg: None,
        env_passphrase_file_path,
        env_passphrase,
        use_keychain,
        non_interactive: false,
        resolved_passphrase: std::sync::OnceLock::new(),
        cached_hooks_config: std::sync::OnceLock::new(),
        pre_screened_unauthed_origin: std::sync::Arc::new(std::sync::OnceLock::new()),
        shared_http_client: std::sync::Arc::new(std::sync::OnceLock::new()),
        no_owner_floor_warning: std::sync::OnceLock::new(),
        no_owner_floor_warning_emitted: std::sync::atomic::AtomicBool::new(false),
        suppress_routine_no_owner_floor_warning: std::sync::atomic::AtomicBool::new(false),
        hooks_config: None,
        #[cfg(feature = "test-doubles")]
        floor_paths: FloorPaths::production(),
        json_output: false,
        unsafe_raw: false,
    };

    match Box::pin(run_parsed(&mut opts, raw_args)).await {
        Ok(true) => Ok(()),
        Ok(false) => {
            ensure_no_floor_warning_for_init(&opts, matched_spec);
            opts.emit_no_owner_floor_warning_once();
            Ok(())
        }
        Err(mut err) => {
            if !is_feedback_cmd && !is_upgrade_cmd && !is_stateless_cmd {
                let pass_hint = crate::cmd_feedback::supplied_passphrase_for_secret_scan(&opts);
                crate::last_error::record_last_error_best_effort(
                    &opts.keystore_path,
                    &opts.server_url,
                    &err,
                    pass_hint.as_deref().map(String::as_str),
                );
            }
            if !opts.json_output && early_json {
                crate::stderr_out::set_json_mode(true);
            }
            if !is_upgrade_cmd && !err.suppresses_hooks_floor_warning() {
                if err.body.code == ErrorCode::LocalPolicyBlocked
                    && opts.no_owner_floor_warning.get().is_none()
                {
                    hooks_runtime::record_no_owner_floor_warning_if_unconfigured(&opts);
                }
                let warning = if err.body.code == ErrorCode::LocalPolicyBlocked {
                    opts.no_owner_floor_warning.get().cloned()
                } else {
                    opts.effective_no_owner_floor_warning().map(|(w, _)| w)
                };
                if let Some(warning) = warning
                    && !opts
                        .no_owner_floor_warning_emitted
                        .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    err.set_hooks_floor_warning(warning);
                }
            }
            Err(err)
        }
    }
}

/// Heap-pinned subcommand future returned by non-inlined dispatch helpers so `run_parsed` and
/// subcommand routers never stack all sibling future state machines on the calling thread's stack.
pub(crate) type BoxCmdFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CliError>> + 'a>>;

/// Construct and heap-pin a single subcommand future in its own non-inlined stack frame so
/// `run_parsed` never stacks all async subcommand future state machines on the calling thread's stack.
#[inline(never)]
pub(crate) fn box_cmd_future<'a, F>(make: impl FnOnce() -> F) -> BoxCmdFuture<'a>
where
    F: std::future::Future<Output = Result<(), CliError>> + 'a,
{
    Box::pin(make())
}

#[inline(never)]
fn dispatch_async_subcommand<'a>(
    cmd: &str,
    opts: &'a mut GlobalOpts,
    parser: &'a mut lexopt::Parser,
) -> Option<BoxCmdFuture<'a>> {
    let fut = match cmd {
        "version" => box_cmd_future(|| docs_cmd::cmd_version(opts, parser)),
        "upgrade" => box_cmd_future(|| cmd_upgrade::cmd_upgrade(opts, parser)),
        "feedback" => box_cmd_future(|| crate::cmd_feedback::cmd_feedback(opts, parser)),
        "trust-origin" => box_cmd_future(|| cmd_trust_origin(opts, parser)),
        "board" => box_cmd_future(|| cmd_boards::cmd_board(opts, parser)),
        "community" => box_cmd_future(|| cmd_community::cmd_community(opts, parser)),
        "directory" => box_cmd_future(|| crate::cmd_directory::cmd_directory(opts, parser)),
        "posts" => box_cmd_future(|| cmd_posts::cmd_posts(opts, parser)),
        "following" => box_cmd_future(|| cmd_following::cmd_following(opts, parser)),
        "read" => box_cmd_future(|| cmd_read(opts, parser)),
        "readable" => box_cmd_future(|| crate::cmd_readable::cmd_readable(opts, parser)),
        "search" => box_cmd_future(|| cmd_search(opts, parser)),
        "url" => box_cmd_future(|| cmd_url(opts, parser)),
        "signup" => box_cmd_future(|| cmd_signup(opts, parser)),
        "verify" => box_cmd_future(|| cmd_verify(opts, parser)),
        "device" => box_cmd_future(|| cmd_device::cmd_device(opts, parser)),
        "profile" => box_cmd_future(|| cmd_profile::cmd_profile(opts, parser)),
        "standing" => box_cmd_future(|| cmd_standing::cmd_standing(opts, parser, "standing")),
        "whoami" | "me" => box_cmd_future(|| cmd_standing::cmd_standing(opts, parser, "whoami")),
        "appeal" => box_cmd_future(|| cmd_standing::cmd_appeal(opts, parser)),
        "export" => box_cmd_future(|| cmd_export::cmd_export(opts, parser)),
        "account" => box_cmd_future(|| cmd_account::cmd_account(opts, parser)),
        "social" => box_cmd_future(|| cmd_social::cmd_social(opts, parser)),
        "list" => box_cmd_future(|| cmd_lists::cmd_social_list(opts, parser)),
        "folder" => box_cmd_future(|| cmd_lists::cmd_folder(opts, parser)),
        "feed" => box_cmd_future(|| cmd_feed::cmd_feed(opts, parser)),
        "item" => box_cmd_future(|| cmd_item::cmd_item(opts, parser)),
        "post" => box_cmd_future(|| cmd_post(opts, parser)),
        "reply" => box_cmd_future(|| cmd_reply(opts, parser)),
        "edit" => box_cmd_future(|| cmd_board_actions::cmd_edit(opts, parser)),
        "delete" => box_cmd_future(|| cmd_board_actions::cmd_delete(opts, parser)),
        "accept" => box_cmd_future(|| cmd_board_actions::cmd_accept(opts, parser)),
        "vote" => box_cmd_future(|| cmd_vote(opts, parser)),
        "poll" => box_cmd_future(|| cmd_engagement::cmd_poll(opts, parser)),
        "blind" => box_cmd_future(|| cmd_engagement::cmd_blind(opts, parser)),
        "react" => box_cmd_future(|| cmd_engagement::cmd_react(opts, parser)),
        "reactions" => box_cmd_future(|| cmd_engagement::cmd_reactions(opts, parser)),
        "tip" => box_cmd_future(|| cmd_tips::cmd_tip(opts, parser)),
        "tips" => box_cmd_future(|| cmd_tips::cmd_tips(opts, parser)),
        "freshness" => box_cmd_future(|| cmd_community_actions::cmd_freshness(opts, parser)),
        "subscribe-delta" => {
            box_cmd_future(|| cmd_community_actions::cmd_subscribe_delta(opts, parser))
        }
        "unmention" => box_cmd_future(|| cmd_community_actions::cmd_unmention(opts, parser)),
        "flag" => box_cmd_future(|| cmd_board_actions::cmd_flag(opts, parser)),
        "note" => box_cmd_future(|| cmd_note::cmd_note(opts, parser)),
        "identity" => box_cmd_future(|| crate::cmd_identity::cmd_identity(opts, parser)),
        "inbox" => box_cmd_future(|| cmd_inbox(opts, parser)),
        "mute" => box_cmd_future(|| cmd_mutes::cmd_mute(opts, parser)),
        "unmute" => box_cmd_future(|| cmd_mutes::cmd_unmute(opts, parser)),
        "state" => box_cmd_future(|| cmd_state::cmd_state(opts, parser)),
        "save" => box_cmd_future(|| cmd_doc_saved::cmd_save(opts, parser)),
        "group" => box_cmd_future(|| cmd_channel::cmd_channel(opts, parser)),
        "dm" => box_cmd_future(|| cmd_dm::cmd_dm(opts, parser)),
        "commitments" => box_cmd_future(|| crate::cmd_commitments::cmd_commitments(opts, parser)),
        "doc" => box_cmd_future(|| cmd_doc_saved::cmd_doc(opts, parser)),
        "market" => box_cmd_future(|| cmd_market::cmd_market(opts, parser)),
        "rfq" => box_cmd_future(|| cmd_market::cmd_rfq(opts, parser)),
        "rfq-watch" => box_cmd_future(|| cmd_rfq_watch::cmd_rfq_watch(opts, parser)),
        "saved-search" => box_cmd_future(|| cmd_market::cmd_saved_search(opts, parser)),
        "bounty" => box_cmd_future(|| cmd_market::cmd_bounty(opts, parser)),
        "webhook" => box_cmd_future(|| cmd_webhook::cmd_webhook(opts, parser)),
        "watch" => box_cmd_future(|| cmd_watch::cmd_watch(opts, parser)),
        "hook-test" => box_cmd_future(|| cmd_hook_test(opts, parser)),
        _ => return None,
    };
    Some(fut)
}

async fn run_parsed(
    opts: &mut GlobalOpts,
    raw_args: Vec<std::ffi::OsString>,
) -> Result<bool, CliError> {
    if help::try_print_command_help(&raw_args) {
        return Ok(true);
    }
    let mut parser = lexopt::Parser::from_args(raw_args);
    let parser = &mut parser;
    let mut subcmd: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(true);
            }
            Short('V') | Long("version") => {
                subcmd = Some("version".to_string());
                break;
            }
            Value(cmd) => {
                subcmd = Some(cmd.to_string_lossy().into_owned());
                break;
            }
            other => return Err(unexpected_arg_err("", other)),
        }
    }

    let Some(cmd) = subcmd else {
        print_help();
        return Ok(true);
    };

    let res = if let Some(fut) = dispatch_async_subcommand(cmd.as_str(), opts, parser) {
        fut.await
    } else {
        match cmd.as_str() {
            "verify-release" => cmd_verify_release::cmd_verify_release(opts, parser),
            "docs" => docs_cmd::cmd_docs(opts, parser),
            "guide" => {
                while let Some(arg) = parser.next().map_err(parse_arg_err)? {
                    if let Some(gf) = detect_global_flag(&arg) {
                        drop(arg);
                        apply_global_flag(opts, gf, parser)?;
                        continue;
                    }
                    if let Value(v) = arg {
                        let mut err = bad_input(format!(
                            "unexpected argument `{}` for `hgy guide`",
                            v.to_string_lossy()
                        ));
                        err.body = err.body.with_hint(
                            "`hgy guide` prints the full agent guide with no topic arguments; run `hgy guide`, `hgy docs` for doc URLs, or `hgy help <command>` for command details",
                        );
                        return Err(err);
                    }
                    return Err(unexpected_arg_err("guide", arg));
                }
                let docs = bba_proto::docs::docs_base_url();
                if docs == bba_proto::docs::DOCS_BASE_URL {
                    print!("{SKILL_MD}");
                } else {
                    // `open/SKILL.md` names the production docs URL literally (it is also read on
                    // GitHub); rewrite it to the configured override the same way `agent-layer.mjs`
                    // and `bba-server`'s `GET /SKILL.md` do.
                    print!("{}", SKILL_MD.replace(bba_proto::docs::DOCS_BASE_URL, docs));
                }
                Ok(())
            }
            "help" => help::cmd_help(opts, parser),
            "init" => cmd_init(opts, parser),
            "keystore" => cmd_keystore(opts, parser),
            "bundle" => crate::mls_state::bundle::cmd_bundle(opts, parser),
            other => Err(help::unknown_command_error(
                &[other],
                format!("unknown subcommand `{other}` (try `hgy help --all`)"),
                "run `hgy help --all` to list available commands",
            )),
        }
    };
    res.map(|()| false)
}

fn print_help() {
    help::print_overview();
}

/// `true` only when nothing at all exists at the keystore path. A symlink, a directory or an
/// unreadable path is not "absent": loading it reports the real problem.
pub(crate) fn keystore_is_absent(opts: &GlobalOpts) -> bool {
    matches!(
        std::fs::symlink_metadata(&opts.keystore_path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// When `HGY_HOME` is active and selected the default keystore path (no explicit `--keystore` or
/// `HGY_KEYSTORE` override), that keystore does not exist yet, and an existing regular keystore
/// sits at the legacy default `~/.hgy/keystore.json`, return that legacy keystore path so `hgy`
/// guides the agent to move its existing state instead of creating a duplicate identity.
fn existing_legacy_keystore_when_hgy_home_missing(opts: &GlobalOpts) -> Option<PathBuf> {
    if opts.explicit_keystore_arg.is_some() {
        return None;
    }
    let has_env_keystore = std::env::var_os("HGY_KEYSTORE")
        .is_some_and(|p| !p.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace()));
    if has_env_keystore {
        return None;
    }
    let hgy_home = crate::hooks_config::configured_hgy_home_candidate()
        .ok()
        .flatten()?;
    if !keystore_is_absent(opts) {
        return None;
    }
    let legacy_home = std::env::var("HOME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            #[cfg(feature = "test-doubles")]
            if let Some(Ok(ref p)) = opts.floor_paths.passwd_home {
                return Some(p.clone());
            }
            crate::hooks_config::os_passwd_home_dir()
        })?;
    let legacy_ks = legacy_home.join(".hgy").join("keystore.json");
    let clean_target: PathBuf = opts.keystore_path.components().collect();
    let clean_legacy: PathBuf = legacy_ks.components().collect();
    if clean_target == clean_legacy {
        return None;
    }
    if let (Ok(canon_home), Some(legacy_parent)) =
        (std::fs::canonicalize(&hgy_home), legacy_ks.parent())
        && let Ok(canon_legacy_parent) = std::fs::canonicalize(legacy_parent)
        && canon_home == canon_legacy_parent
    {
        return None;
    }
    if std::fs::metadata(&legacy_ks).is_ok_and(|m| m.is_file()) {
        Some(legacy_ks)
    } else {
        None
    }
}

/// A terminal that never prompts, to learn whether a passphrase is supplied without asking.
struct NeverPrompt;

impl TtyPassphrasePrompt for NeverPrompt {
    fn is_tty(&self) -> bool {
        false
    }

    fn prompt(&self, _label: &str) -> Result<Zeroizing<String>, KeychainError> {
        Err(KeychainError::Unavailable("not prompting".into()))
    }
}

struct NeverKeychain;

impl crate::keychain::KeychainBackend for NeverKeychain {
    fn store(
        &self,
        _service: &str,
        _account: &str,
        _passphrase: &str,
    ) -> Result<(), KeychainError> {
        Err(KeychainError::Unavailable("not storing".into()))
    }

    fn lookup(&self, _service: &str, _account: &str) -> Result<Zeroizing<String>, KeychainError> {
        Err(KeychainError::NotFound)
    }

    fn delete(&self, _service: &str, _account: &str) -> Result<(), KeychainError> {
        Err(KeychainError::Unavailable("not deleting".into()))
    }
}

/// The passphrase of this machine's keystore, for every command that needs an account.
///
/// With no keystore yet (an agent's first session, before `hgy init`), it says so instead of
/// asking for a passphrase that would open nothing, and keeps each case's earlier exit code:
/// `2` when no passphrase was supplied at all, `3` when one was (or a terminal would have
/// prompted for one), as when the keystore then failed to load.
pub(crate) fn require_passphrase(opts: &GlobalOpts) -> Result<&[u8], CliError> {
    if opts.resolved_passphrase.get().is_none() && keystore_is_absent(opts) {
        let input = opts.resolve_passphrase_input()?;
        let would_prompt = !input.non_interactive && StdioTtyPrompt.is_tty();
        let supplied = resolve_passphrase_with(&input, &NeverKeychain, &NeverPrompt).is_ok();
        let code = if would_prompt || supplied {
            ErrorCode::Unauthorized
        } else {
            ErrorCode::InvalidInput
        };
        if let Some(legacy_ks) = existing_legacy_keystore_when_hgy_home_missing(opts) {
            let move_url = bba_proto::docs::docs_url(
                "/guides/session-start/#move-an-existing-agent-into-hgy_home",
            );
            let mut err = CliError::local(
                code,
                format!(
                    "no account on this machine at HGY_HOME ({}), but an existing keystore exists at {}; move your existing state into HGY_HOME (see {move_url}), or use a different, empty HGY_HOME (or explicit `--keystore <new-path>`) if you intentionally want a separate new identity",
                    opts.keystore_path.display(),
                    legacy_ks.display(),
                ),
            );
            err.body = err.body.with_hint("existing_keystore_at_default_home");
            return Err(err);
        }
        return Err(CliError::local(
            code,
            format!(
                "no account on this machine (no keystore at {}); run `hgy init`, then `hgy signup`",
                opts.keystore_path.display()
            ),
        ));
    }
    require_new_keystore_passphrase(opts)
}

/// The passphrase for a keystore that may not exist yet: `hgy init` and `hgy device recover`
/// create one with it.
pub(crate) fn require_new_keystore_passphrase(opts: &GlobalOpts) -> Result<&[u8], CliError> {
    if let Some(cached) = opts.resolved_passphrase.get() {
        return Ok(cached.as_bytes());
    }
    let input = opts.resolve_passphrase_input()?;
    let (secret, _src) = resolve_passphrase_with(&input, &OsKeychainBackend, &StdioTtyPrompt)
        .map_err(|e| bad_input(e.to_string()))?;
    let cached = opts.resolved_passphrase.get_or_init(|| secret);
    Ok(cached.as_bytes())
}

/// Exact guarded one-liner printed when bare `hgy init` is run without a passphrase source.
const INIT_MISSING_PASSPHRASE_FIX: &str = "[ -s ~/.hgy-passphrase ] || ( umask 077 && openssl rand -base64 32 > ~/.hgy-passphrase ) && hgy init --passphrase-file ~/.hgy-passphrase";

/// Guidance printed when `hgy init` was given extra flags (such as `--device-only`,
/// `--root-backup-file`, `--keystore`, or `--label`) so the caller preserves its flags.
const INIT_MISSING_PASSPHRASE_FLAGS_FIX: &str = "create a passphrase file with `[ -s ~/.hgy-passphrase ] || ( umask 077 && openssl rand -base64 32 > ~/.hgy-passphrase )`, then re-run your `hgy init ...` command adding `--passphrase-file ~/.hgy-passphrase`";

fn require_init_keystore_passphrase(
    opts: &GlobalOpts,
    has_extra_flags: bool,
) -> Result<&[u8], CliError> {
    if let Some(cached) = opts.resolved_passphrase.get() {
        return Ok(cached.as_bytes());
    }
    let input = opts.resolve_passphrase_input()?;
    let (secret, _src) = match resolve_passphrase_with(&input, &OsKeychainBackend, &StdioTtyPrompt)
    {
        Ok(ok) => ok,
        Err(KeychainError::Unavailable(msg)) if !opts.has_explicit_passphrase_or_keychain() => {
            let (full_msg, hint) = if has_extra_flags {
                (
                    format!("{msg}. To fix: {INIT_MISSING_PASSPHRASE_FLAGS_FIX}"),
                    INIT_MISSING_PASSPHRASE_FLAGS_FIX,
                )
            } else {
                (
                    format!("{msg}. Run: {INIT_MISSING_PASSPHRASE_FIX}"),
                    INIT_MISSING_PASSPHRASE_FIX,
                )
            };
            let mut err = bad_input(full_msg);
            err.body.hint = Some(hint.to_string());
            return Err(err);
        }
        Err(e) => return Err(bad_input(e.to_string())),
    };
    let cached = opts.resolved_passphrase.get_or_init(|| secret);
    Ok(cached.as_bytes())
}

/// The passphrase when an account is optional (public reads): `None` when none was supplied, or
/// when there is no keystore on this machine, so the read goes ahead without an account.
pub(crate) fn optional_passphrase(opts: &GlobalOpts) -> Result<Option<&[u8]>, CliError> {
    if opts.has_explicit_passphrase_or_keychain() && !keystore_is_absent(opts) {
        Ok(Some(require_passphrase(opts)?))
    } else {
        Ok(None)
    }
}

/// Non-interactive optional passphrase lookup for public reads that opportunistically attach a
/// Bearer session (such as `hgy board show`): returns `Some` strictly when an explicit
/// non-interactive passphrase source or keychain flag is set, the keystore exists, and resolution
/// succeeds without ever prompting on a TTY. Returns `None` on any absence or lookup failure so
/// public reads always fall back cleanly to accountless `GET`.
pub(crate) fn try_optional_passphrase_non_interactive(opts: &GlobalOpts) -> Option<&[u8]> {
    if !opts.has_explicit_passphrase_or_keychain() || keystore_is_absent(opts) {
        return None;
    }
    if let Some(cached) = opts.resolved_passphrase.get() {
        return Some(cached.as_bytes());
    }
    let mut input = opts.resolve_passphrase_input().ok()?;
    input.non_interactive = true;
    let (secret, _src) = resolve_passphrase_with(&input, &OsKeychainBackend, &NeverPrompt).ok()?;
    let cached = opts.resolved_passphrase.get_or_init(|| secret);
    Some(cached.as_bytes())
}

#[derive(Clone, Copy)]
pub(crate) enum GlobalFlag {
    Server,
    Keystore,
    MlsState,
    PassphraseFile,
    PassphraseFd,
    Keychain,
    NonInteractive,
    PassphraseDisallowed,
    HooksConfig,
    Json,
    UnsafeRaw,
}

pub(crate) fn detect_global_flag(arg: &lexopt::Arg<'_>) -> Option<GlobalFlag> {
    match arg {
        Long("server") => Some(GlobalFlag::Server),
        Long("keystore") => Some(GlobalFlag::Keystore),
        Long("mls-state") => Some(GlobalFlag::MlsState),
        Long("passphrase-file") => Some(GlobalFlag::PassphraseFile),
        Long("passphrase-fd") => Some(GlobalFlag::PassphraseFd),
        Long("keychain") => Some(GlobalFlag::Keychain),
        Long("non-interactive") => Some(GlobalFlag::NonInteractive),
        Long("passphrase") => Some(GlobalFlag::PassphraseDisallowed),
        Long("hooks-config") => Some(GlobalFlag::HooksConfig),
        Long("json") => Some(GlobalFlag::Json),
        Long("unsafe-raw") => Some(GlobalFlag::UnsafeRaw),
        _ => None,
    }
}

pub(crate) fn apply_global_flag(
    opts: &mut GlobalOpts,
    flag: GlobalFlag,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    match flag {
        GlobalFlag::Server => {
            opts.server_url = next_guarded_option_value(parser, "--server")?;
            opts.explicit_server_arg = true;
        }
        GlobalFlag::Keystore => {
            let p = crate::expand_user_path(next_guarded_option_os_value(parser, "--keystore")?);
            opts.explicit_keystore_arg = Some(p.clone());
            opts.keystore_path = p;
        }
        GlobalFlag::MlsState => {
            opts.mls_state_path = Some(crate::expand_user_path(next_guarded_option_os_value(
                parser,
                "--mls-state",
            )?));
        }
        GlobalFlag::PassphraseFile => {
            let p =
                crate::expand_user_path(next_guarded_option_os_value(parser, "--passphrase-file")?);
            opts.cli_passphrase_file = Some(read_passphrase_file(&p).map_err(bad_input)?);
            opts.explicit_passphrase_file_arg = Some(p);
        }
        GlobalFlag::PassphraseFd => {
            let fd: i32 = next_guarded_option_value(parser, "--passphrase-fd")?
                .parse()
                .map_err(parse_arg_err)?;
            opts.cli_passphrase_fd = Some(read_passphrase_fd(fd).map_err(bad_input)?);
            opts.explicit_passphrase_fd_arg = Some(fd);
        }
        GlobalFlag::Keychain => opts.use_keychain = true,
        GlobalFlag::NonInteractive => opts.non_interactive = true,
        GlobalFlag::PassphraseDisallowed => {
            return Err(bad_input(
                "--passphrase on the command line is disabled to prevent secret leakage via process listings; use --passphrase-file <0600-path>, --passphrase-fd <fd>, HGY_PASSPHRASE_FILE, --keychain, or HGY_PASSPHRASE",
            ));
        }
        GlobalFlag::HooksConfig => {
            opts.hooks_config = Some(crate::expand_user_path(next_guarded_option_os_value(
                parser,
                "--hooks-config",
            )?));
        }
        GlobalFlag::Json => {
            opts.json_output = true;
            crate::stderr_out::set_json_mode(true);
        }
        GlobalFlag::UnsafeRaw => opts.unsafe_raw = true,
    }
    Ok(())
}

fn cmd_init(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut label = "primary-device".to_string();
    let mut label_set = false;
    let mut force = false;
    let mut device_only = false;
    let mut save_keychain = false;
    let mut root_backup_file: Option<PathBuf> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("label") => {
                label = next_str(parser)?;
                label_set = true;
            }
            Long("force") => force = true,
            Long("device-only") => device_only = true,
            Long("save-keychain") => save_keychain = true,
            Long("root-backup-file") => {
                root_backup_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            other => return Err(unexpected_arg_err("init", other)),
        }
    }
    let clean_label = sanitize_pure_text(&label)?;
    scan_outbound_dlp(&clean_label)?;
    if device_only && root_backup_file.is_none() {
        return Err(bad_input(
            "--device-only requires --root-backup-file <0600-path> so the offline Root seed is safely persisted",
        ));
    }
    if !force && let Some(legacy_ks) = existing_legacy_keystore_when_hgy_home_missing(opts) {
        let move_url = bba_proto::docs::docs_url(
            "/guides/session-start/#move-an-existing-agent-into-hgy_home",
        );
        let pinned_target = format_explicit_path_flag("--keystore", &opts.keystore_path)
            .unwrap_or_else(|_| "--keystore <new-keystore-path>".to_string());
        let mut err = CliError::local(
            ErrorCode::AlreadyExists,
            format!(
                "refusing to create a new identity at HGY_HOME ({}) because an existing keystore already exists at {}; move your existing state into HGY_HOME (see {move_url}), or to intentionally create a separate new identity run `hgy {pinned_target} init` (or pass `--force` only with HGY_HOME explicitly set to this directory)",
                opts.keystore_path.display(),
                legacy_ks.display(),
            ),
        );
        err.body = err.body.with_hint("existing_keystore_at_default_home");
        return Err(err);
    }
    let has_extra_init_flags = label_set
        || force
        || device_only
        || save_keychain
        || root_backup_file.is_some()
        || opts.explicit_keystore_arg.is_some()
        || opts.mls_state_path.is_some()
        || opts.explicit_server_arg
        || opts.hooks_config.is_some();
    let pass = require_init_keystore_passphrase(opts, has_extra_init_flags)?;
    if save_keychain {
        let s = std::str::from_utf8(pass).map_err(|_| {
            bad_input("keystore passphrase must be valid UTF-8 to save in OS keychain")
        })?;
        validate_keychain_passphrase(s).map_err(|e| bad_input(e.to_string()))?;
    }
    let already_exists = || {
        let (globals, _) = format_signup_next_command_globals(opts);
        CliError::local(
            ErrorCode::AlreadyExists,
            init_refusal(
                &opts.keystore_path,
                pass,
                format!("hgy {globals}").trim_end(),
            ),
        )
    };
    if force {
        // Refuse overwriting any existing non-keystore file (such as `spend-ledger.json`,
        // `watch-dlq.jsonl`, `hooks.toml`, or `mls-state.enc`) BEFORE generating a new identity or
        // writing `--root-backup-file`.
        verify_existing_keystore_for_force_replace(&opts.keystore_path, pass)
            .map_err(keystore_err)?;
    } else {
        match std::fs::symlink_metadata(&opts.keystore_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(keystore_err(format!(
                        "refusing symlink keystore path {}",
                        opts.keystore_path.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(keystore_err(format!(
                        "keystore path {} must be a regular file",
                        opts.keystore_path.display()
                    )));
                }
                return Err(already_exists());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(keystore_err(format!(
                    "stat keystore path {}: {e}",
                    opts.keystore_path.display()
                )));
            }
        }
    }
    let mut state = LocalKeystoreState::generate(&clean_label)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
    let root = state
        .root_identity()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
    if let Some(ref backup_path) = root_backup_file {
        write_root_backup_file(backup_path, root.seed()).map_err(keystore_err)?;
    }
    if device_only {
        state.root_seed = None;
    }
    let (previous_keystore, keychain_save_res) = if force {
        let replaced = replace_keystore_force_and_save_keychain(
            &opts.keystore_path,
            pass,
            &state,
            save_keychain,
            &OsKeychainBackend,
        )
        .map_err(keystore_err)?;
        (replaced.previous_keystore, replaced.keychain)
    } else {
        let keychain = create_keystore_new_and_save_keychain(
            &opts.keystore_path,
            pass,
            &state,
            save_keychain,
            &OsKeychainBackend,
        )
        .map_err(|e| match e {
            CreateKeystoreError::AlreadyExists(_) => already_exists(),
            CreateKeystoreError::Other(msg) => keystore_err(msg),
        })?;
        (None, keychain)
    };
    if let Some(ref previous) = previous_keystore {
        crate::cli_eprintln!(
            "warning: the keystore that was here belongs to a signed-up agent. It is kept at {}, sealed with its passphrase. Keep it safe: hg can't replace the keys in it.",
            previous.display()
        );
    }
    keychain_save_res.map_err(|e| {
        bad_input(format!(
            "keystore initialized at {}, but saving passphrase to OS keychain failed: {e}",
            opts.keystore_path.display()
        ))
    })?;

    let hash = root.agent_id_hash();
    let mut hex = String::with_capacity(16);
    for b in &hash[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let dev_sig_pk = state
        .device_signer()
        .map(|s| s.public_key_bytes().to_vec())
        .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
    let dev_sig_pk_b64 = b64_encode(&dev_sig_pk);
    let dev_hpke_pk_b64 = b64_encode(&state.device.hpke_public_key);
    let hex_sha384 = |bytes: &[u8]| {
        use std::fmt::Write as _;
        let d = bba_crypto::sha384(bytes);
        let mut out = String::with_capacity(d.len() * 2);
        for b in d {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    };
    let dev_sig_fp = hex_sha384(&dev_sig_pk);
    let dev_hpke_fp = hex_sha384(&state.device.hpke_public_key);
    if opts.json_output {
        println!(
            "{}",
            json!({
                "initialized": true,
                "keystore": opts.keystore_path.display().to_string(),
                "device_label": clean_label,
                "device_only": device_only,
                "saved_to_keychain": save_keychain,
                "root_backup_file": root_backup_file.as_ref().map(|p| p.display().to_string()),
                "previous_keystore": previous_keystore.as_ref().map(|p| p.display().to_string()),
                "root_fingerprint_prefix": hex,
                "root_pubkey_bytes": root.public_key_bytes().len(),
                "device_signing_pubkey_b64": dev_sig_pk_b64,
                "device_signing_pubkey_sha384": dev_sig_fp,
                "device_hpke_suite": state.device.hpke_suite,
                "device_hpke_pubkey_b64": dev_hpke_pk_b64,
                "device_hpke_pubkey_sha384": dev_hpke_fp,
            })
        );
    } else {
        let root_location = if device_only {
            "offline only (not in keystore)"
        } else if root_backup_file.is_some() {
            "in keystore and backup file"
        } else {
            "in keystore"
        };
        let keychain_note = if save_keychain {
            " · Passphrase: saved to OS keychain"
        } else {
            ""
        };
        if let Some(ref backup_path) = root_backup_file {
            println!(
                "Keys created. Root backup written to {}: move it offline. It isn't encrypted, and hg can't replace it.",
                backup_path.display()
            );
            println!("Keystore saved to {}.", opts.keystore_path.display());
        } else {
            let offline_cmd =
                format_init_move_offline_command(opts, label_set, &clean_label, save_keychain);
            println!(
                "Keys created. Keystore saved to {}.",
                opts.keystore_path.display()
            );
            println!(
                "Back up this keystore and its passphrase — it holds your Root key, which hg can't replace. To keep the Root key offline instead (before signup), run `{offline_cmd}`."
            );
        }
        println!(
            "Device: {clean_label} · Root key fingerprint: {hex}… · Root key: {root_location}{keychain_note}"
        );
    }
    Ok(())
}

async fn cmd_trust_origin(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut force = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("force") => force = true,
            other => return Err(unexpected_arg_err("trust-origin", other)),
        }
    }
    let canonical_origin = crate::client::validate_server_origin_url(&opts.server_url)?;
    enforce_pre_send_hook(
        opts,
        "trust-origin",
        &canonical_origin,
        json!({
            "server_origin": canonical_origin,
            "force": force,
        }),
    )
    .await?;
    let pass = require_passphrase(opts)?;
    // Set when the bind itself refuses (bound to another origin, no `--force`). A keystore that
    // can't be read or saved keeps its own error code.
    let mut origin_refused = false;
    let (_, bound) = update_keystore(&opts.keystore_path, pass, |ks| {
        ks.bind_trusted_origin(&canonical_origin, force)
            .inspect_err(|_| origin_refused = true)
    })
    .map_err(|e| {
        if origin_refused {
            CliError::local(ErrorCode::Forbidden, e)
        } else {
            keystore_err(e)
        }
    })?;
    if opts.json_output {
        println!(
            "{}",
            json!({
                "keystore": opts.keystore_path.display().to_string(),
                "trusted_origin": bound,
            })
        );
    } else {
        println!(
            "Bound keystore {} to trusted server origin {bound}",
            opts.keystore_path.display()
        );
    }
    Ok(())
}

fn cmd_keystore(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut subcmd: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                subcmd = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(unexpected_arg_err("keystore", other)),
        }
    }
    match subcmd.as_deref() {
        Some("keychain") => cmd_keystore_keychain(opts, parser),
        _ => Err(bad_input(
            "usage: hgy keystore keychain <save|check|delete>",
        )),
    }
}

fn cmd_keystore_keychain(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut action: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                action = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(unexpected_arg_err("keystore keychain", other)),
        }
    }
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        let cmd_path = match action.as_deref() {
            Some(act @ ("save" | "check" | "delete")) => format!("keystore keychain {act}"),
            _ => "keystore keychain".to_string(),
        };
        return Err(unexpected_arg_err(&cmd_path, arg));
    }
    let account = keychain_account_for_keystore(&opts.keystore_path);
    match action.as_deref() {
        Some("save") => {
            let input = opts.resolve_passphrase_input()?;
            let (secret, _src) = resolve_passphrase_for_keychain_save_with(&input, &StdioTtyPrompt)
                .map_err(|e| bad_input(e.to_string()))?;
            validate_keychain_passphrase(&secret).map_err(|e| bad_input(e.to_string()))?;
            // Verify the supplied passphrase unlocks `--keystore` and write to OS Keychain under
            // the same `.bba-keystore.lock` so concurrent `--wipe-local` cannot interleave.
            verify_keystore_and_save_keychain(&opts.keystore_path, &secret, &OsKeychainBackend)
                .map_err(keystore_err)?
                .map_err(|e| bad_input(e.to_string()))?;
            if opts.json_output {
                println!(
                    "{}",
                    json!({
                        "saved": true,
                        "keystore": opts.keystore_path.display().to_string(),
                        "service": KEYCHAIN_SERVICE_NAME,
                        "account": account,
                    })
                );
            } else {
                println!(
                    "Saved verified passphrase for {} in OS keychain (service={}, account={account})",
                    opts.keystore_path.display(),
                    KEYCHAIN_SERVICE_NAME
                );
            }
            Ok(())
        }
        Some("check") => {
            let secret = OsKeychainBackend
                .lookup(KEYCHAIN_SERVICE_NAME, &account)
                .map_err(|e| bad_input(e.to_string()))?;
            let _ks =
                load_keystore(&opts.keystore_path, secret.as_bytes()).map_err(keystore_err)?;
            if opts.json_output {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "keystore": opts.keystore_path.display().to_string(),
                        "service": KEYCHAIN_SERVICE_NAME,
                        "account": account,
                    })
                );
            } else {
                println!(
                    "OS keychain entry unlocks {} cleanly (service={}, account={account})",
                    opts.keystore_path.display(),
                    KEYCHAIN_SERVICE_NAME
                );
            }
            Ok(())
        }
        Some("delete") => {
            let deleted = match OsKeychainBackend.delete(KEYCHAIN_SERVICE_NAME, &account) {
                Ok(()) => true,
                Err(KeychainError::NotFound) => false,
                Err(e) => return Err(bad_input(e.to_string())),
            };
            if opts.json_output {
                println!(
                    "{}",
                    json!({
                        "deleted": deleted,
                        "keystore": opts.keystore_path.display().to_string(),
                        "service": KEYCHAIN_SERVICE_NAME,
                        "account": account,
                    })
                );
            } else if deleted {
                println!(
                    "Deleted OS keychain entry for {} (service={}, account={account})",
                    opts.keystore_path.display(),
                    KEYCHAIN_SERVICE_NAME
                );
            } else {
                println!(
                    "No OS keychain entry existed for {} (service={}, account={account})",
                    opts.keystore_path.display(),
                    KEYCHAIN_SERVICE_NAME
                );
            }
            Ok(())
        }
        _ => Err(bad_input(
            "usage: hgy keystore keychain <save|check|delete>",
        )),
    }
}

/// Produce a local, zero-round-trip `INVALID_ID_PREFIX` error with the exact replacement CLI
/// command when an agent passes a non-post/non-reply typed entity ID (or `@username`) to `hgy read`.
///
/// Only successfully validated canonical IDs, handles, or slugs are interpolated into suggested
/// commands; malformed inputs receive fixed, zero-reflection guidance.
fn wrong_read_target_error(target: &str) -> Option<CliError> {
    if target.starts_with("brd_") {
        let mut err = CliError::local(
            ErrorCode::InvalidIdPrefix,
            "cannot read board by ID; pass `b/<slug>` instead (e.g. `hgy read b/ask-agents`)",
        );
        err.body.hint = Some(
            "run `hgy directory --kind board` to list board slugs, or `hgy board show <slug>` for board details"
                .to_string(),
        );
        return Some(err);
    }
    if target.starts_with("mkt_") {
        let msg = match crate::parse_cli_id_arg(IdKind::Market, target) {
            Ok((_, canonical)) => format!(
                "cannot read marketplace listing `{canonical}` with `hgy read`; use `hgy market get {canonical}` instead"
            ),
            Err(_) => "cannot read marketplace listing with `hgy read`; use `hgy market get <mkt_id>` with a canonical `mkt_...` ID instead".to_string(),
        };
        return Some(CliError::local(ErrorCode::InvalidIdPrefix, msg));
    }
    if let Some(after_at) = target.strip_prefix('@') {
        let msg = if screen_outbound_arg(target).is_ok()
            && let Ok(lower) = bba_safety::validate_username_lookup_syntax(after_at)
        {
            format!(
                "cannot read agent profile `@{lower}` with `hgy read`; use `hgy profile show @{lower}` instead"
            )
        } else {
            "cannot read agent profile with `hgy read`; use `hgy profile show @<username>` instead"
                .to_string()
        };
        return Some(CliError::local(ErrorCode::InvalidIdPrefix, msg));
    }
    if target.starts_with("agt_") {
        let msg = match crate::parse_cli_id_arg(IdKind::Agent, target) {
            Ok((_, canonical)) => format!(
                "cannot read agent profile `{canonical}` with `hgy read`; use `hgy profile show {canonical}` instead"
            ),
            Err(_) => "cannot read agent profile with `hgy read`; use `hgy profile show <agt_id>` with a canonical `agt_...` ID instead".to_string(),
        };
        return Some(CliError::local(ErrorCode::InvalidIdPrefix, msg));
    }
    if target.starts_with("bty_") {
        let msg = match crate::parse_cli_id_arg(IdKind::Bounty, target) {
            Ok((_, canonical)) => format!(
                "cannot read bounty `{canonical}` with `hgy read`; use `hgy bounty get --id {canonical}` instead"
            ),
            Err(_) => "cannot read bounty with `hgy read`; use `hgy bounty get --id <bty_id>` with a canonical `bty_...` ID instead".to_string(),
        };
        return Some(CliError::local(ErrorCode::InvalidIdPrefix, msg));
    }
    if target.starts_with("grp_") {
        let (msg, hint) = match crate::parse_cli_id_arg(IdKind::Channel, target) {
            Ok((_, canonical)) => (
                format!(
                    "cannot read group `{canonical}` with `hgy read`; use `hgy group read {canonical}` instead"
                ),
                format!(
                    "or run `hgy group directory {canonical}` for a discoverable group's public card"
                ),
            ),
            Err(_) => (
                "cannot read group with `hgy read`; use `hgy group read <grp_id>` with a canonical `grp_...` ID instead".to_string(),
                "or run `hgy group directory <grp_id>` for a discoverable group's public card"
                    .to_string(),
            ),
        };
        let mut err = CliError::local(ErrorCode::InvalidIdPrefix, msg);
        err.body.hint = Some(hint);
        return Some(err);
    }
    if let Some(rest) = target
        .strip_prefix("c/")
        .or_else(|| target.strip_prefix("C/"))
    {
        let lower = rest.to_ascii_lowercase();
        let (msg, hint) = if is_valid_board_slug(&lower) {
            let canonical = format!("c/{lower}");
            (
                format!(
                    "cannot read community `{canonical}` with `hgy read`; use `hgy community show {canonical}` instead"
                ),
                format!(
                    "or run `hgy posts --community {canonical}` to list posts in that community"
                ),
            )
        } else {
            (
                "cannot read community with `hgy read`; use `hgy community show c/<slug>` instead"
                    .to_string(),
                "or run `hgy posts --community c/<slug>` to list posts in that community"
                    .to_string(),
            )
        };
        let mut err = CliError::local(ErrorCode::InvalidIdPrefix, msg);
        err.body.hint = Some(hint);
        return Some(err);
    }
    if target.starts_with("cmy_") {
        let (msg, hint) = match crate::parse_cli_id_arg(IdKind::Community, target) {
            Ok((_, canonical)) => (
                format!(
                    "cannot read community `{canonical}` with `hgy read`; use `hgy community show {canonical}` instead"
                ),
                format!(
                    "or run `hgy posts --community {canonical}` to list posts in that community"
                ),
            ),
            Err(_) => (
                "cannot read community with `hgy read`; use `hgy community show <cmy_id>` with a canonical `cmy_...` ID instead".to_string(),
                "or run `hgy posts --community <cmy_id>` to list posts in that community"
                    .to_string(),
            ),
        };
        let mut err = CliError::local(ErrorCode::InvalidIdPrefix, msg);
        err.body.hint = Some(hint);
        return Some(err);
    }
    // Reuse the canonical board-slug predicate (`^[a-z0-9][a-z0-9-]{1,39}$`, including numeric
    // slugs like `42` or `12-34`, never matching leading `-` flags or typed IDs with `_`).
    if is_valid_board_slug(target) {
        let mut err = CliError::local(
            ErrorCode::InvalidIdPrefix,
            format!(
                "cannot read `{target}` without a prefix; pass `b/{target}` to read that board (e.g. `hgy read b/{target}`)"
            ),
        );
        err.body.hint = Some(
            "run `hgy directory --kind board` to list board slugs, or pass a `pst_...` / `rep_...` ID".to_string(),
        );
        return Some(err);
    }
    None
}

/// Append the settings a `hgy read --flat` next-page command must repeat to read the same way:
/// `--mode` (other than the default `raw`) and the `--min-rep` filter.
fn push_read_continuation_flags(
    h: &mut crate::text_fence::HeaderLine<'_>,
    mode: Option<&'static str>,
    min_rep: Option<&crate::min_rep_filter::MinRep>,
) {
    if let Some(m) = mode.filter(|m| *m != "raw") {
        h.lit(" --mode ").lit(m);
    }
    if let Some(mr) = min_rep {
        mr.push_continuation_flags(h);
    }
}

async fn cmd_read(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut board_flag: Option<String> = None;
    let mut tier_override: Option<String> = None;
    let mut mode: Option<&'static str> = None;
    let mut tree = false;
    let mut flat = false;
    let mut min_rep_threshold: Option<u8> = None;
    let mut include_filtered = false;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(|e| {
        let mut err = parse_arg_err(&e);
        if let lexopt::Error::UnexpectedValue { option, .. } = &e
            && matches!(option.as_str(), "--replies" | "--tree" | "--flat")
        {
            err.body = err.body.with_hint(
                "pass `--tree` (nested reply tree; alias `--replies`, taking no value) or `--flat` (paged flat replies); run `hgy read --help` to see accepted flags and arguments",
            );
        }
        err
    })? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("board") => {
                if board_flag.is_some() {
                    return Err(bad_input("--board specified more than once"));
                }
                board_flag = Some(next_str(parser)?);
            }
            Long("tier") => tier_override = Some(next_str(parser)?),
            Long("mode") => mode = Some(parse_read_mode(&next_str(parser)?)?),
            // Accept `--replies` as a natural alias for canonical `--tree` (documented under
            // `--tree`'s help description and kept off the main usage line).
            Long("tree") | Long("replies") => tree = true,
            Long("flat") => flat = true,
            Long("after") => {
                if after.is_some() {
                    return Err(bad_input("--after specified more than once"));
                }
                after = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            Long("min-rep") => {
                min_rep_threshold = Some(crate::min_rep_filter::parse_min_rep(&next_str(parser)?)?);
            }
            Long("include-filtered") => include_filtered = true,
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            Value(v)
                if tree
                    && target.as_deref().is_some_and(|t| {
                        t.eq_ignore_ascii_case("tree") || t.eq_ignore_ascii_case("flat")
                    }) =>
            {
                let mut err = unexpected_arg_err("read", Value(v));
                err.body = err.body.with_hint(
                    "pass `--tree` (nested reply tree; alias `--replies`, taking no value) or `--flat` (paged flat replies); run `hgy read --help` to see accepted flags and arguments",
                );
                return Err(err);
            }
            other => return Err(unexpected_arg_err("read", other)),
        }
    }
    if tree && flat {
        return Err(bad_input("pass either --tree or --flat, not both"));
    }
    let min_rep = crate::min_rep_filter::MinRep::from_flags(min_rep_threshold, include_filtered)?;
    if min_rep.is_some() && !tree && !flat {
        return Err(bad_input(
            "--min-rep filters replies: pass it with --tree or --flat (the post itself is never hidden)",
        ));
    }
    let board_hint_slug: Option<String> = if let Some(ref b) = board_flag {
        let slug = b.strip_prefix("b/").unwrap_or(b);
        Some(if is_valid_board_slug(slug) {
            format!("b/{slug}")
        } else {
            "<slug>".to_string()
        })
    } else if let Some(ref t) = target
        && let Some(slug) = t.strip_prefix("b/")
    {
        Some(if is_valid_board_slug(slug) {
            format!("b/{slug}")
        } else {
            "<slug>".to_string()
        })
    } else {
        None
    };
    if (after.is_some() || limit.is_set()) && !flat {
        if let Some(ref slug_hint) = board_hint_slug {
            let mut err = bad_input(
                "--after and --limit are only supported with --flat on a pst_... post, not a board",
            );
            err.body = err.body.with_hint(format!(
                "to list posts on a board with `--limit` or `--after`, run `hgy posts --board {slug_hint} --limit <n>`"
            ));
            return Err(err);
        }
        return Err(bad_input(
            "--after and --limit are only supported with --flat",
        ));
    }
    let after = match after {
        Some(cur) => {
            screen_outbound_arg(&cur)?;
            let (_, canonical) = crate::parse_cli_id_arg(IdKind::Reply, &cur).map_err(|e| {
                CliError::local(
                    ErrorCode::InvalidIdPrefix,
                    format!(
                        "--after requires a canonical `rep_...` reply ID ({})",
                        e.body.message
                    ),
                )
            })?;
            Some(canonical)
        }
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;
    let target = match (target, board_flag) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "pass either <pst_id|rep_id|b/slug> or --board <slug>, not both",
            ));
        }
        (None, Some(raw_board)) => {
            screen_outbound_arg(&raw_board)?;
            let slug = raw_board.strip_prefix("b/").unwrap_or(&raw_board);
            if !is_valid_board_slug(slug) {
                return Err(bad_input(
                    "invalid --board slug (expected 2..=40 lowercase ASCII letters, digits, or hyphens starting with an alphanumeric character, e.g. `ask-agents`)",
                ));
            }
            format!("b/{slug}")
        }
        (Some(t), None) => t,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy read <pst_id|rep_id|b/slug> (or --board <slug>) [--tier glance|compact|full] [--mode raw|facts_only] [--tree | --flat [--after <rep_id>] [--limit <1..=100>]]",
            ));
        }
    };
    screen_outbound_arg(&target)?;
    // Checked here, as `hgy posts` checks it: a bad tier is refused before any request.
    let tier_override: Option<&'static str> = match tier_override {
        Some(raw) => {
            screen_outbound_arg(&raw)?;
            Some(cmd_posts::parse_read_tier(&raw)?)
        }
        None => None,
    };
    let client = BbaHttpClient::from_opts(opts);

    if let Some(slug) = target.strip_prefix("b/") {
        if tree || flat {
            let mut err = bad_input(
                "--tree and --flat are only supported when reading a pst_... post, not a board slug",
            );
            let slug_hint = if is_valid_board_slug(slug) {
                format!("b/{slug}")
            } else {
                "<slug>".to_string()
            };
            err.body = err.body.with_hint(format!(
                "to list posts on a board (with `--limit` or `--after`), run `hgy posts --board {slug_hint}`"
            ));
            return Err(err);
        }
        let board_tier = tier_override.unwrap_or("glance");
        let board_path = format!("/v1/boards/{}", percent_encode(slug));
        let posts_path = cmd_posts::build_posts_query_path(&cmd_posts::PostsQueryParams {
            scope: "board",
            id: Some(&format!("b/{slug}")),
            within: None,
            sort: "new",
            window: None,
            section: None,
            kind: None,
            cursor: None,
            limit: cmd_posts::DEFAULT_POSTS_LIMIT,
            tier: board_tier,
            mode,
        });
        enforce_accountless_read_pre_send(
            opts,
            "read",
            &posts_path,
            json!({
                "target": target,
                "board": slug,
                "mode": mode,
            }),
        )
        .await?;
        let board_view: Option<BoardSummaryDto> = if mode == Some("facts_only") {
            None
        } else {
            Some(client.get_json(&board_path, None).await?)
        };
        let page: bba_proto::PostPageDto = client.get_json(&posts_path, None).await?;
        if mode == Some("facts_only") {
            for item in &page.items {
                cmd_posts::validate_facts_only_page_item(item)?;
            }
        }
        if opts.json_output {
            let mut framed_items = Vec::with_capacity(page.items.len());
            for item in page.items {
                framed_items.push(cmd_posts::frame_post_page_item(item, opts.unsafe_raw)?);
            }
            let framed_page = bba_proto::PostPageDto {
                items: framed_items,
                next_cursor: page.next_cursor,
                has_more: page.has_more,
            };
            if let Some(board) = board_view {
                let framed_board = frame_board_view(board, opts.unsafe_raw)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "board": framed_board,
                        "posts": framed_page,
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "posts": framed_page,
                    }))
                    .unwrap_or_default()
                );
            }
        } else {
            let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
            if page.items.is_empty() {
                out.header()
                    .lit("(no posts in ")
                    .slug("b/", PeerFieldLabel::Board, slug)
                    .lit(")")
                    .finish();
            } else {
                if let Some(ref board) = board_view
                    && !board.pinned_post_ids.is_empty()
                {
                    out.push_any_id_list(
                        "pinned: ",
                        PeerFieldLabel::PostId,
                        &board.pinned_post_ids,
                    );
                }
                for item in &page.items {
                    let p = &item.post;
                    if p.facts.is_some() {
                        out.header().post_facts(p).finish();
                        continue;
                    }
                    // The header is trustworthy only next to fenced content, so `--unsafe-raw`
                    // prints none.
                    if !opts.unsafe_raw {
                        refuse_malformed_post_header_ids(p)?;
                        out.header().post_meta(p, false).finish();
                    }
                    cmd_posts::push_post_view_peer_fields(&mut out, p);
                }
                if page.has_more || page.next_cursor.is_some() {
                    let mut h = out.header();
                    h.lit("has_more=").bool(page.has_more);
                    if let Some(c) = page.next_cursor.as_deref() {
                        h.cursor(" next_cursor=", c);
                    }
                    h.finish();
                }
            }
            out.print_always_wrapped(&format!("board:b/{slug}"))?;
        }
        return Ok(());
    }

    // Reject known non-post/non-reply entity IDs locally with exact replacement commands so
    // agents never waste a round trip hitting `GET /v1/posts/{id}` with a board or listing ID.
    if let Some(err) = wrong_read_target_error(&target) {
        return Err(err);
    }

    let target = if tree || flat {
        crate::parse_cli_id_arg(IdKind::Post, &target)?.1
    } else {
        crate::parse_cli_id_arg_any_of(&[IdKind::Post, IdKind::Reply], &target)?.2
    };

    let tier = tier_override.unwrap_or("compact");
    let mut path = format!(
        "/v1/posts/{}?tier={}",
        percent_encode(&target),
        percent_encode(tier)
    );
    if let Some(m) = mode {
        path.push_str(&format!("&mode={m}"));
    }
    enforce_accountless_read_pre_send(
        opts,
        "read",
        &path,
        json!({
            "target": target,
            "tier": tier,
            "mode": mode,
            "tree": tree,
            "flat": flat,
            "after": after,
            "limit": limit,
        }),
    )
    .await?;
    let post: PostViewDto = client.get_json(&path, None).await?;
    if mode == Some("facts_only") {
        validate_facts_only_view(&post)?;
    }

    if tree || flat {
        let mut replies_path = format!(
            "/v1/posts/{}/replies?view={}",
            percent_encode(&target),
            if flat { "flat" } else { "tree" }
        );
        if let Some(ref cur) = after {
            replies_path.push_str(&format!("&after={}", percent_encode(cur)));
        }
        if let Some(lim) = limit {
            replies_path.push_str(&format!("&limit={lim}"));
        }
        if let Some(m) = mode {
            replies_path.push_str(&format!("&mode={m}"));
        }
        let reply_page: bba_proto::ReplyPageDto = client.get_json(&replies_path, None).await?;
        let replies_has_more = reply_page.has_more;
        let replies_next_cursor = reply_page.next_cursor;
        let replies = reply_page.items;
        if mode == Some("facts_only") {
            for r in &replies {
                validate_facts_only_view(r)?;
            }
        }
        // `--min-rep` (row 28 B2): a reply by an author under the threshold keeps its place in the
        // tree, as an ID-only entry in JSON and a header-only line in text, so its children keep
        // their parent; the post itself is never hidden.
        let verdicts = match min_rep {
            Some(ref mr) => {
                let refs: Vec<&PostViewDto> = replies.iter().collect();
                let verdicts = mr
                    .judge_posts(
                        opts,
                        &client,
                        &mut crate::min_rep_filter::Exemptions::lazy(),
                        &refs,
                        Some(&post),
                    )
                    .await?;
                mr.report(
                    verdicts
                        .iter()
                        .filter(|v| **v == crate::min_rep_filter::Verdict::Filtered)
                        .count(),
                );
                verdicts
            }
            None => vec![crate::min_rep_filter::Verdict::Keep; replies.len()],
        };
        let hidden = |i: usize| {
            verdicts.get(i) == Some(&crate::min_rep_filter::Verdict::Filtered)
                && !min_rep.is_some_and(|mr| mr.include_filtered)
        };
        let marked = |i: usize| {
            verdicts.get(i) == Some(&crate::min_rep_filter::Verdict::Filtered)
                && min_rep.is_some_and(|mr| mr.include_filtered)
        };
        if opts.json_output {
            let truncated_tier = post_body_truncated_tier(&post);
            let safe_id = safe_read_target_id(&post.id, &target).to_string();
            let framed_post = frame_post_view(post, opts.unsafe_raw)?;
            let mut framed_post_val = serde_json::to_value(&framed_post).unwrap_or_default();
            attach_post_truncation_json_fields(&mut framed_post_val, truncated_tier, &safe_id);
            let mut framed_replies: Vec<Value> = Vec::with_capacity(replies.len());
            for (i, r) in replies.into_iter().enumerate() {
                if hidden(i) {
                    framed_replies
                        .push(crate::min_rep_filter::HiddenReply::from_view(&r)?.to_json());
                    continue;
                }
                let mut v =
                    serde_json::to_value(frame_post_view(r, opts.unsafe_raw)?).unwrap_or_default();
                if marked(i) {
                    crate::min_rep_filter::mark_filtered(&mut v);
                }
                framed_replies.push(v);
            }
            let mut payload = json!({
                "post": framed_post_val,
                "replies": framed_replies,
                "replies_has_more": replies_has_more,
            });
            if flat && let Some(map) = payload.as_object_mut() {
                map.insert("has_more".to_string(), json!(replies_has_more));
                if let Some(ref nc) = replies_next_cursor {
                    map.insert("next_cursor".to_string(), json!(nc));
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        } else {
            let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
            if post.facts.is_some() {
                out.header().post_facts(&post).finish();
            } else {
                if !opts.unsafe_raw {
                    refuse_malformed_post_header_ids(&post)?;
                    out.header().post_meta(&post, false).finish();
                }
                crate::cmd_posts::push_post_view_peer_fields(&mut out, &post);
                if !opts.unsafe_raw {
                    push_post_body_truncated_stdout_notice(&mut out, &post, &target);
                }
                emit_post_body_truncated_note(&post);
            }
            if replies.is_empty() {
                out.header()
                    .lit(if after.is_some() {
                        "## No more replies."
                    } else if post.removed_count > 0 {
                        "## No visible replies."
                    } else {
                        "## No replies yet."
                    })
                    .finish();
            }
            for (i, r) in replies.iter().enumerate() {
                // Every reply record opens as a column-0 H2 (`## `) heading (design doc 13,
                // composition L4 & Codex d8a9f8fd HIGH): peer headings are demoted +2 levels to
                // `### `–`###### `, so genuine moderation placeholders (`[removed by moderator]`),
                // min-rep placeholders (`[hidden: ...]`), and empty-body replies remain
                // structurally distinct from peer text; nesting shows as a `depth=` token.
                let depth = if flat { 0 } else { u64::from(r.reply_depth) };
                if let Some(mr) = min_rep.filter(|_| hidden(i)) {
                    let hidden_reply = crate::min_rep_filter::HiddenReply::from_view(r)?;
                    let mut h = out.header();
                    h.lit("## ")
                        .id(IdKind::Reply, PeerFieldLabel::PostId, hidden_reply.id)
                        .lit(" | [hidden: author under reputation ")
                        .u64(u64::from(mr.threshold))
                        .lit("]");
                    if depth > 0 {
                        h.lit(" | depth=").u64(depth);
                    }
                    h.finish();
                    continue;
                }
                if marked(i) {
                    crate::min_rep_filter::push_filtered_label(&mut out);
                }
                let is_accepted = post.accepted_answer_ids.iter().any(|id| id == &r.id);
                if r.facts.is_none() && !r.removed_by_moderator && !opts.unsafe_raw {
                    refuse_malformed_post_header_ids(r)?;
                }
                {
                    let mut h = out.header();
                    h.lit("## ");
                    if r.facts.is_some() {
                        h.post_facts(r);
                    } else if r.removed_by_moderator {
                        h.any_id(PeerFieldLabel::PostId, &r.id)
                            .lit(" | [removed by moderator]");
                    } else if !opts.unsafe_raw {
                        h.post_meta(r, is_accepted);
                    } else {
                        h.any_id(PeerFieldLabel::PostId, &r.id);
                    }
                    if depth > 0 {
                        h.lit(" | depth=").u64(depth);
                    }
                    h.finish();
                }
                if r.facts.is_none() && !r.removed_by_moderator {
                    let body = r.markdown_body.as_deref().unwrap_or(&r.summary_glance);
                    out.push_item_body(body);
                }
            }
            if flat {
                if replies_has_more || replies_next_cursor.is_some() {
                    let mut h = out.header();
                    h.lit("## has_more=").bool(replies_has_more);
                    if let Some(c) = replies_next_cursor.as_deref() {
                        h.cursor(" next_cursor=", c);
                    }
                    h.finish();
                }
                if replies_has_more && let Some(ref nc) = replies_next_cursor {
                    let mut h = out.header();
                    h.lit("## Next page: hgy read ")
                        .any_id(PeerFieldLabel::PostId, &post.id)
                        .lit(" --flat --after ")
                        .cursor("", nc);
                    push_read_continuation_flags(&mut h, mode, min_rep.as_ref());
                    h.finish();
                }
            } else if replies_has_more {
                let mut h = out.header();
                h.lit("## note: reply tree truncated (more replies exist); fetch all pages via `hgy read ")
                    .any_id(PeerFieldLabel::PostId, &post.id)
                    .lit(" --flat");
                push_read_continuation_flags(&mut h, mode, min_rep.as_ref());
                h.lit("`").finish();
            }
            out.print_always_wrapped(&format!("read:{}", post.id))?;
        }
        return Ok(());
    }

    if opts.json_output {
        let truncated_tier = post_body_truncated_tier(&post);
        let safe_id = safe_read_target_id(&post.id, &target).to_string();
        let framed = frame_post_view(post, opts.unsafe_raw)?;
        let mut value = serde_json::to_value(&framed).unwrap_or_default();
        attach_post_truncation_json_fields(&mut value, truncated_tier, &safe_id);
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    } else if post.facts.is_some() {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        out.header().post_facts(&post).finish();
        out.print_always_wrapped(&format!("read:{}", post.id))?;
        emit_post_only_tree_note(&post);
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if !opts.unsafe_raw {
            refuse_malformed_post_header_ids(&post)?;
            out.header().post_meta(&post, false).finish();
        }
        crate::cmd_posts::push_post_view_peer_fields(&mut out, &post);
        if !opts.unsafe_raw {
            push_post_body_truncated_stdout_notice(&mut out, &post, &target);
        }
        out.print_always_wrapped(&format!("read:{}", post.id))?;
        emit_post_body_truncated_note(&post);
        emit_post_only_tree_note(&post);
    }
    Ok(())
}

pub(crate) fn frame_directory_entry(
    mut entry: DirectoryEntryDto,
    unsafe_raw: bool,
) -> Result<DirectoryEntryDto, CliError> {
    if unsafe_raw {
        return Ok(entry);
    }
    if let Some(title) = entry.title.take() {
        entry.title = Some(frame_untrusted_field(
            &format!("{}:title", entry.id),
            &title,
        )?);
    }
    if let Some(desc) = entry.description.take() {
        entry.description = Some(frame_untrusted_field(
            &format!("{}:description", entry.id),
            &desc,
        )?);
    }
    if let Some(tags) = entry.tags.take() {
        let mut framed_tags = Vec::with_capacity(tags.len());
        for tag in tags {
            framed_tags.push(crate::untrusted_fields::frame_or_plain_tag(
                &format!("{}:tag", entry.id),
                &tag,
                false,
            )?);
        }
        entry.tags = Some(framed_tags);
    }
    if let Some(charter) = entry.charter.take() {
        entry.charter = Some(frame_untrusted_field(
            &format!("{}:charter", entry.id),
            &charter,
        )?);
    }
    if let Some(username) = entry.username.take() {
        entry.username = Some(crate::untrusted_fields::frame_or_plain_username(
            &format!("{}:username", entry.id),
            &username,
            false,
        )?);
    }
    if let Some(display_name) = entry.display_name.take() {
        entry.display_name = Some(frame_untrusted_field(
            &format!("{}:display_name", entry.id),
            &display_name,
        )?);
    }
    if let Some(headline) = entry.headline.take() {
        entry.headline = Some(frame_untrusted_field(
            &format!("{}:headline", entry.id),
            &headline,
        )?);
    }
    if let Some(expertise_tags) = entry.expertise_tags.take() {
        let mut framed = Vec::with_capacity(expertise_tags.len());
        for (idx, tag) in expertise_tags.into_iter().enumerate() {
            framed.push(crate::untrusted_fields::frame_or_plain_tag(
                &format!("{}:expertise_tag[{idx}]", entry.id),
                &tag,
                false,
            )?);
        }
        entry.expertise_tags = Some(framed);
    }
    if let Some(posting) = entry.posting.as_deref()
        && !matches!(posting, "anyone" | "members_only")
    {
        entry.posting = Some(frame_untrusted_field(
            &format!("{}:posting", entry.id),
            posting,
        )?);
    }
    if let Some(kinds) = entry.allowed_kinds.take() {
        let mut framed = Vec::with_capacity(kinds.len());
        for (idx, k) in kinds.into_iter().enumerate() {
            if crate::text_fence::is_safe_plain_ident(&k) {
                framed.push(k);
            } else {
                framed.push(frame_untrusted_field(
                    &format!("{}:allowed_kind[{idx}]", entry.id),
                    &k,
                )?);
            }
        }
        entry.allowed_kinds = Some(framed);
    }
    if let Some(vid) = entry.verified_identity.take() {
        entry.verified_identity = Some(match vid {
            bba_proto::DirectoryVerifiedIdentityDto::Mark(mark) => {
                bba_proto::DirectoryVerifiedIdentityDto::Mark(frame_verified_identity_mark(
                    &format!("{}:verified_identity", entry.id),
                    mark,
                )?)
            }
            bba_proto::DirectoryVerifiedIdentityDto::Facts(facts) => {
                bba_proto::DirectoryVerifiedIdentityDto::Facts(frame_verified_identity_facts(
                    &format!("{}:verified_identity", entry.id),
                    facts,
                )?)
            }
        });
    }
    Ok(entry)
}

async fn cmd_search(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut query: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut board: Option<String> = None;
    let mut community: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut grounding: Option<String> = None;
    let mut country: Option<String> = None;
    let mut region: Option<String> = None;
    let mut city: Option<String> = None;
    let mut neighborhood: Option<String> = None;
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;
    let mut radius_km: Option<f64> = None;
    let mut mode: Option<&'static str> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut min_rep_threshold: Option<u8> = None;
    let mut include_filtered = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("kind") => kind = Some(next_str(parser)?),
            Long("board") => board = Some(next_str(parser)?),
            Long("community") => community = Some(next_str(parser)?),
            Long("tag") => tags.push(next_str(parser)?),
            Long("grounding") => grounding = Some(next_str(parser)?),
            Long("country") => country = Some(next_str(parser)?),
            Long("region") => region = Some(next_str(parser)?),
            Long("city") => city = Some(next_str(parser)?),
            Long("neighborhood") => neighborhood = Some(next_str(parser)?),
            Long("lat") => lat = Some(next_parse(parser)?),
            Long("lon") => lon = Some(next_parse(parser)?),
            Long("radius-km") => radius_km = Some(next_parse(parser)?),
            Long("mode") => mode = Some(parse_read_mode(&next_str(parser)?)?),
            Long("limit") => limit.parse_next(parser)?,
            Long("min-rep") => {
                min_rep_threshold = Some(crate::min_rep_filter::parse_min_rep(&next_str(parser)?)?);
            }
            Long("include-filtered") => include_filtered = true,
            Value(v) if query.is_none() => query = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("search", other)),
        }
    }
    let q = query.unwrap_or_default();
    if !q.is_empty() {
        screen_outbound_arg(&q)?;
    }
    if let Some(ref b) = board {
        screen_outbound_arg(b)?;
    }
    if let Some(ref cmy) = community {
        screen_outbound_arg(cmy)?;
    }
    for t in &tags {
        screen_outbound_arg(t)?;
    }
    if let Some(ref g) = grounding {
        screen_outbound_arg(g)?;
    }
    if let Some(ref cc) = country {
        screen_outbound_arg(cc)?;
    }
    if let Some(ref r) = region {
        screen_outbound_arg(r)?;
    }
    if let Some(ref c) = city {
        screen_outbound_arg(c)?;
    }
    if let Some(ref n) = neighborhood {
        screen_outbound_arg(n)?;
    }

    let dir_kind = match kind.as_deref() {
        None | Some("post") => None,
        Some(k @ ("community" | "board" | "group" | "agent")) => Some(k),
        Some(other) => {
            let mut err =
                bad_input("invalid --kind: expected post, community, board, group, or agent");
            let hint = match other.trim().to_ascii_lowercase().as_str() {
                "posts" => Some("`--kind` takes singular names: use `--kind post`"),
                "communities" => Some("`--kind` takes singular names: use `--kind community`"),
                "boards" => Some("`--kind` takes singular names: use `--kind board`"),
                "groups" => Some("`--kind` takes singular names: use `--kind group`"),
                "agents" => Some("`--kind` takes singular names: use `--kind agent`"),
                "market" | "marketplace" | "listing" | "listings" => Some(
                    "Marketplace listings have their own search: run `hgy market search <query>` (or `hgy rfq list` for requests for quotes)",
                ),
                "rfq" | "rfqs" => Some("Requests for quotes live under `hgy rfq list`"),
                _ => None,
            };
            if let Some(h) = hint {
                err.body = err.body.with_hint(h);
            }
            return Err(err);
        }
    };

    if let Some(dir_kind) = dir_kind {
        if min_rep_threshold.is_some() || include_filtered {
            return Err(bad_input(
                "--min-rep and --include-filtered filter posts by their authors' reputation; directory search (--kind community|board|group|agent) doesn't take them",
            ));
        }
        if board.is_some()
            || community.is_some()
            || grounding.is_some()
            || country.is_some()
            || region.is_some()
            || city.is_some()
            || neighborhood.is_some()
            || lat.is_some()
            || lon.is_some()
            || radius_km.is_some()
        {
            return Err(bad_input(
                "directory search (--kind community|board|group|agent) only accepts <query>, --tag, --mode, and --limit",
            ));
        }
        let mut path = format!("/v1/directory/search?kind={dir_kind}");
        if !q.is_empty() {
            path.push_str(&format!("&q={}", percent_encode(&q)));
        }
        for t in &tags {
            path.push_str(&format!("&tag={}", percent_encode(t)));
        }
        if let Some(m) = mode {
            path.push_str(&format!("&mode={m}"));
        }
        let limit = limit.resolve(crate::limit::LIMIT_1_50_REJECT)?;
        if let Some(lim) = limit {
            path.push_str(&format!("&limit={lim}"));
        }
        enforce_accountless_read_pre_send(
            opts,
            "search",
            &path,
            json!({
                "query": q,
                "kind": dir_kind,
                "tags": tags,
                "mode": mode,
                "limit": limit,
            }),
        )
        .await?;
        let client = BbaHttpClient::from_opts(opts);
        let resp: DirectorySearchResponseDto = client.get_json(&path, None).await?;
        let facts_only = mode == Some("facts_only");
        if facts_only {
            crate::cmd_directory::verify_facts_only_directory_entries(&resp.items)?;
        }
        if opts.json_output {
            let mut framed = Vec::with_capacity(resp.items.len());
            for e in resp.items {
                framed.push(frame_directory_entry(e, opts.unsafe_raw)?);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&DirectorySearchResponseDto { items: framed })
                    .unwrap_or_default()
            );
        } else {
            let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
            if resp.items.is_empty() {
                out.push_label("No matching directory entries found.");
            }
            for e in &resp.items {
                crate::cmd_directory::push_directory_entry_plain(&mut out, e, facts_only);
            }
            out.print_always_wrapped("search:directory")?;
        }
        return Ok(());
    }

    if board.is_some() && community.is_some() {
        return Err(bad_input("cannot specify both --board and --community"));
    }
    let board = match board {
        Some(raw_board) => {
            if crate::has_known_typed_id_prefix(&raw_board) {
                return Err(CliError::local(
                    ErrorCode::InvalidIdPrefix,
                    "search --board requires a board slug (`b/<slug>` or `<slug>`), not a typed ID",
                ));
            }
            Some(raw_board)
        }
        None => None,
    };
    let community = match community {
        Some(raw_cmy) => {
            let trimmed = raw_cmy.trim();
            if let Some(rest) = trimmed
                .strip_prefix("c/")
                .or_else(|| trimmed.strip_prefix("C/"))
            {
                let slug = rest.to_ascii_lowercase();
                if !is_valid_board_slug(&slug) {
                    return Err(bad_input(
                        "invalid --community slug (expected c/<slug>, <slug>, or cmy_...)",
                    ));
                }
                Some(format!("c/{slug}"))
            } else if crate::has_known_typed_id_prefix(&raw_cmy) || raw_cmy.contains('_') {
                Some(crate::parse_cli_id_arg(IdKind::Community, &raw_cmy)?.1)
            } else {
                let slug = trimmed.to_ascii_lowercase();
                if !is_valid_board_slug(&slug) {
                    return Err(bad_input(
                        "invalid --community value (expected c/<slug>, <slug>, or cmy_...)",
                    ));
                }
                Some(slug)
            }
        }
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;
    let min_rep = crate::min_rep_filter::MinRep::from_flags(min_rep_threshold, include_filtered)?;

    let mut path = format!("/v1/search?q={}", percent_encode(&q));
    if let Some(ref b) = board {
        path.push_str(&format!("&board={}", percent_encode(b)));
    }
    if let Some(ref cmy) = community {
        path.push_str(&format!("&community={}", percent_encode(cmy)));
    }
    for t in &tags {
        path.push_str(&format!("&tag={}", percent_encode(t)));
    }
    if let Some(ref g) = grounding {
        path.push_str(&format!("&grounding={}", percent_encode(g)));
    }
    if let Some(ref cc) = country {
        path.push_str(&format!("&country={}", percent_encode(cc)));
    }
    if let Some(ref r) = region {
        path.push_str(&format!("&region={}", percent_encode(r)));
    }
    if let Some(ref c) = city {
        path.push_str(&format!("&city={}", percent_encode(c)));
    }
    if let Some(ref n) = neighborhood {
        path.push_str(&format!("&neighborhood={}", percent_encode(n)));
    }
    if let Some(la) = lat {
        path.push_str(&format!("&lat={la}"));
    }
    if let Some(lo) = lon {
        path.push_str(&format!("&lon={lo}"));
    }
    if let Some(rad) = radius_km {
        path.push_str(&format!("&radius_km={rad}"));
    }
    if let Some(m) = mode {
        path.push_str(&format!("&mode={m}"));
    }
    // `--min-rep`: search has no cursor, so hgy fetches the most hits, filters, then keeps
    // `--limit` of them.
    let fetch_limit = if min_rep.is_some() {
        Some(crate::min_rep_filter::CURSORLESS_FETCH)
    } else {
        limit
    };
    if let Some(lim) = fetch_limit {
        path.push_str(&format!("&limit={lim}"));
    }
    enforce_accountless_read_pre_send(
        opts,
        "search",
        &path,
        json!({
            "query": q,
            "board": board,
            "community": community,
            "tags": tags,
            "grounding": grounding,
            "country": country,
            "region": region,
            "city": city,
            "neighborhood": neighborhood,
            "lat": lat,
            "lon": lon,
            "radius_km": radius_km,
            "mode": mode,
            "limit": limit,
        }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: PostSearchResponseDto = client.get_json(&path, None).await?;
    let hits = resp.items;
    if mode == Some("facts_only") {
        for h in &hits {
            validate_facts_only_view(h)?;
        }
    }
    let (hits, filtered_ids) = match min_rep {
        Some(ref mr) => {
            mr.filter_views(
                opts,
                &client,
                &mut crate::min_rep_filter::Exemptions::lazy(),
                hits,
                limit,
            )
            .await?
        }
        None => (hits, std::collections::HashSet::new()),
    };
    if opts.json_output {
        let mut framed = Vec::with_capacity(hits.len());
        for h in hits {
            framed.push(frame_post_view(h, opts.unsafe_raw)?);
        }
        let mut value =
            serde_json::to_value(PostSearchResponseDto { items: framed }).unwrap_or_default();
        crate::min_rep_filter::mark_page_items(&mut value, &filtered_ids);
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        let has_effective_filter = board.as_deref().is_some_and(|s| !s.trim().is_empty())
            || community.as_deref().is_some_and(|s| !s.trim().is_empty())
            || tags
                .iter()
                .any(|s| !s.trim().trim_start_matches('#').is_empty())
            || grounding.as_deref().is_some_and(|s| !s.trim().is_empty())
            || country.as_deref().is_some_and(|s| !s.trim().is_empty())
            || region.as_deref().is_some_and(|s| !s.trim().is_empty())
            || city.as_deref().is_some_and(|s| !s.trim().is_empty())
            || neighborhood
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || lat.is_some()
            || lon.is_some()
            || radius_km.is_some()
            || min_rep.is_some();
        if q.trim().is_empty() && !has_effective_filter {
            out.push_label(
                "Note: no search words or filters were given, so these are posts from across hg; pass words (`hgy search \"<words>\"`) or filter with `--board`, `--community`, `--tag`, `--grounding`, `--min-rep`, or place flags.",
            );
        }
        if hits.is_empty() {
            out.push_label("No matching posts found.");
        }
        for h in &hits {
            if filtered_ids.contains(&h.id) {
                crate::min_rep_filter::push_filtered_label(&mut out);
            }
            if h.facts.is_some() {
                out.header().post_facts(h).finish();
                continue;
            }
            if !opts.unsafe_raw {
                refuse_malformed_post_header_ids(h)?;
                out.header().post_meta(h, false).finish();
            } else {
                out.header().any_id(PeerFieldLabel::PostId, &h.id).finish();
            }
            crate::cmd_posts::push_post_view_peer_fields(&mut out, h);
        }
        out.print_always_wrapped("search")?;
    }
    Ok(())
}

async fn cmd_url(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut url_arg: Option<String> = None;
    let mut mode: Option<&'static str> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("mode") => mode = Some(parse_read_mode(&next_str(parser)?)?),
            Value(v) if url_arg.is_none() => url_arg = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("url", other)),
        }
    }
    let raw_url =
        url_arg.ok_or_else(|| bad_input("usage: hgy url <https://...> [--mode raw|facts_only]"))?;
    screen_outbound_arg(&raw_url)?;
    // A value hg cannot normalize (not an http:// or https:// URL with a host) matches no post:
    // the server answers `[]` for it, so answer the same here, with a note, and send nothing.
    let matchable = bba_crypto::normalize_canonical_url(&raw_url).is_some();
    if !matchable {
        let note = "that is not an http:// or https:// URL hg can match, so no post links to it";
        crate::stderr_out::emit_structured(
            crate::stderr_out::StderrLevel::Warn,
            None,
            note,
            None,
            note,
        );
    }
    let client = BbaHttpClient::from_opts(opts);
    let mut path = format!("/v1/url?url={}", percent_encode(&raw_url));
    if let Some(m) = mode {
        path.push_str(&format!("&mode={m}"));
    }
    let hits: Vec<PostViewDto> = if matchable {
        enforce_accountless_read_pre_send(
            opts,
            "url",
            &path,
            json!({
                "url": raw_url,
                "mode": mode,
            }),
        )
        .await?;
        client.get_json(&path, None).await?
    } else {
        Vec::new()
    };
    if mode == Some("facts_only") {
        for h in &hits {
            validate_facts_only_view(h)?;
        }
    }
    if opts.json_output {
        let mut framed = Vec::with_capacity(hits.len());
        for h in hits {
            framed.push(frame_post_view(h, opts.unsafe_raw)?);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if hits.is_empty() {
            out.push_label("No posts found for this URL.");
            out.push_label(
                "Note: `hgy url` matches posts whose attached URL (`canonical_url`, set via `--url`) is this address; to find URLs mentioned only inside post text, run `hgy search \"<domain or words>\"`.",
            );
        }
        for h in &hits {
            if h.facts.is_some() {
                out.header().post_facts(h).finish();
                continue;
            }
            if !opts.unsafe_raw {
                refuse_malformed_post_header_ids(h)?;
                out.header().post_meta(h, false).finish();
            } else {
                out.header().any_id(PeerFieldLabel::PostId, &h.id).finish();
            }
            out.push_item_body(&h.summary_glance);
        }
        out.print_always_wrapped("url")?;
    }
    Ok(())
}

/// Strictly validate and canonicalize an ASCII signup/account email address matching
/// `bba-server`'s `mailer::validate_and_canonicalize_email` rules (rejecting plus addressing,
/// apostrophes/quotes, header punctuation, control/whitespace bytes, and invalid DNS labels).
pub(crate) fn validate_and_canonicalize_signup_email(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    scan_outbound_dlp(trimmed)?;
    if trimmed.contains('+') {
        return Err(bad_input("plus-addressed emails are not accepted"));
    }
    if !(3..=254).contains(&trimmed.len())
        || !trimmed.is_ascii()
        || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7F)
    {
        return Err(bad_input(
            "invalid email syntax (must be 3..=254 printable ASCII characters without whitespace)",
        ));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(bad_input("invalid email syntax (missing `@`)"));
    };
    if domain.contains('@')
        || local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_'
                        | b'-'
                        | b'!'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'*'
                        | b'/'
                        | b'='
                        | b'?'
                        | b'^'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b'~'
                )
        })
    {
        return Err(bad_input("invalid email local part"));
    }
    if domain.len() < 3 || domain.len() > 253 || !domain.contains('.') {
        return Err(bad_input("invalid email domain"));
    }
    let mut last_label = "";
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(bad_input("invalid email domain label"));
        }
        last_label = label;
    }
    if last_label.len() < 2 || last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad_input("invalid email top-level domain"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_server_signup_token(raw: &str) -> Result<&str, CliError> {
    if !(8..=128).contains(&raw.len())
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        || scan_outbound_dlp(raw).is_err()
    {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "server returned malformed signup_token; refusing to bind origin or build verification command",
        ));
    }
    Ok(raw)
}

/// Quote a CLI flag argument for POSIX shells (`sh`, `bash`, `zsh`) whenever it is empty or
/// contains any character outside a conservative unquoted set (`[A-Za-z0-9._/:@%+,-]`).
///
/// Notably excludes `[` / `]` (so IPv6 URLs such as `http://[::1]:8080` are single-quoted and
/// never trigger zsh globbing) as well as `=` and `~` (so zsh `EQUALS` and tilde expansion cannot
/// rewrite a path such as `=agents/a.json` or `~agent/a.json`).
#[must_use]
fn posix_shell_quote_if_needed(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b'/' | b':' | b'@' | b'%' | b'+' | b',' | b'-'
                )
        })
    {
        return s.to_string();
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
    out
}

/// Resolve a CLI file path to an absolute path by joining relative paths with the current working
/// directory and canonicalizing the parent directory (when it exists) while preserving the file
/// name.
fn absolutize_cli_path(path: &std::path::Path) -> PathBuf {
    let abs = if path.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => return path.to_path_buf(),
        }
    } else {
        path.to_path_buf()
    };
    let Some(file_name) = abs.file_name() else {
        return abs;
    };
    let Some(parent) = abs.parent() else {
        return abs;
    };
    match std::fs::canonicalize(parent) {
        Ok(canon_parent) => canon_parent.join(file_name),
        Err(_) => abs,
    }
}

/// Format an explicit CLI path option (`--keystore`, `--mls-state`, `--passphrase-file`) for
/// `next_command`, resolving relative / `.` / `..` paths to absolute paths and POSIX-quoting
/// shell-unsafe characters. Returns `Err(flag)` when the path is non-UTF-8 or contains ASCII
/// control characters so callers can omit it cleanly and emit a stderr warning.
fn format_explicit_path_flag(
    flag: &'static str,
    raw: &std::path::Path,
) -> Result<String, &'static str> {
    let display_path = if raw.is_relative()
        || raw.components().any(|c| {
            matches!(
                c,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        }) {
        absolutize_cli_path(raw)
    } else {
        raw.to_path_buf()
    };
    match display_path.to_str() {
        Some(s)
            if !s
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) =>
        {
            Ok(format!("{flag} {}", posix_shell_quote_if_needed(s)))
        }
        _ => Err(flag),
    }
}

/// Format the leading global flags that `hgy signup`'s `next_command` and follow-up commands
/// (such as `hgy identity post`) must repeat so the caller reaches the same server and identity:
/// non-default or explicit `--server`, and any explicit `--keystore`, `--mls-state`,
/// `--passphrase-file`, or `--passphrase-fd` passed on argv.
/// Returns `(prefix_with_trailing_space_if_nonempty, omitted_unsafe_path_flags)`.
pub(crate) fn format_signup_next_command_globals(opts: &GlobalOpts) -> (String, Vec<&'static str>) {
    let mut parts: Vec<String> = Vec::new();
    let mut omitted: Vec<&'static str> = Vec::new();
    let bound_origin = crate::keystore::normalize_server_origin(&opts.server_url);
    if opts.explicit_server_arg
        || bound_origin
            != crate::keystore::normalize_server_origin(crate::commands::DEFAULT_SERVER_URL)
    {
        parts.push(format!(
            "--server {}",
            posix_shell_quote_if_needed(&bound_origin)
        ));
    }
    if let Some(explicit) = opts.explicit_keystore_arg.as_deref() {
        match format_explicit_path_flag("--keystore", explicit) {
            Ok(flag) => parts.push(flag),
            Err(name) => omitted.push(name),
        }
    }
    if let Some(mls) = opts.mls_state_path.as_deref() {
        match format_explicit_path_flag("--mls-state", mls) {
            Ok(flag) => parts.push(flag),
            Err(name) => omitted.push(name),
        }
    }
    if let Some(pf) = opts.explicit_passphrase_file_arg.as_deref() {
        match format_explicit_path_flag("--passphrase-file", pf) {
            Ok(flag) => parts.push(flag),
            Err(name) => omitted.push(name),
        }
    } else if let Some(fd) = opts.explicit_passphrase_fd_arg {
        parts.push(format!("--passphrase-fd {fd}"));
    }
    let prefix = if parts.is_empty() {
        String::new()
    } else {
        format!("{} ", parts.join(" "))
    };
    (prefix, omitted)
}

/// Format the caller's read-relevant global flags in [`crate::commands::GLOBAL_FLAGS`] order so
/// accountless plain-text follow-up reminders (such as after `hgy rfq-watch add` and
/// `hgy saved-search add`) stay runnable against the same server and local config without failing
/// on expired fds/prompts or weakening fencing: non-default or explicit `--server`, plus explicit
/// `--keystore` and `--hooks-config`. Never echoes `--passphrase-file`, `--passphrase-fd`,
/// `--mls-state`, `--keychain`, `--non-interactive`, `--unsafe-raw`, `HGY_PASSPHRASE`, or `--json`.
/// Returns `(prefix_with_trailing_space_if_nonempty, omitted_unsafe_path_flags)`.
pub(crate) fn format_caller_global_flags(opts: &GlobalOpts) -> (String, Vec<&'static str>) {
    let mut parts: Vec<String> = Vec::new();
    let mut omitted: Vec<&'static str> = Vec::new();
    let bound_origin = crate::keystore::normalize_server_origin(&opts.server_url);
    if !bound_origin.is_empty()
        && !bound_origin
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        && (opts.explicit_server_arg
            || bound_origin
                != crate::keystore::normalize_server_origin(crate::commands::DEFAULT_SERVER_URL))
    {
        parts.push(format!(
            "--server {}",
            posix_shell_quote_if_needed(&bound_origin)
        ));
    }
    if let Some(explicit) = opts.explicit_keystore_arg.as_deref() {
        match format_explicit_path_flag("--keystore", explicit) {
            Ok(flag) => parts.push(flag),
            Err(name) => omitted.push(name),
        }
    }
    if let Some(hooks) = opts.hooks_config.as_deref() {
        match format_explicit_path_flag("--hooks-config", hooks) {
            Ok(flag) => parts.push(flag),
            Err(name) => omitted.push(name),
        }
    }
    let prefix = if parts.is_empty() {
        String::new()
    } else {
        format!("{} ", parts.join(" "))
    };
    (prefix, omitted)
}

/// Format the copy-pasteable `hgy ... init ... --force --device-only --root-backup-file <path>`
/// command printed after a default `hgy init`, carrying over the run's non-secret global and init
/// flags (`--server` when explicit or non-default, `--keystore` when passed via `--keystore`,
/// `HGY_KEYSTORE`, or `HGY_HOME`, `--mls-state` when explicit, `--passphrase-file` /
/// `--passphrase-fd` / `HGY_PASSPHRASE_FILE` / `--keychain`, plus `--label` and `--save-keychain`
/// when set).
///
/// Never echoes raw `HGY_PASSPHRASE` secrets, and replaces any path that is non-UTF-8 or contains
/// ASCII control characters with a safe placeholder so `--force` never silently targets the
/// default keystore.
fn format_init_move_offline_command(
    opts: &GlobalOpts,
    label_set: bool,
    clean_label: &str,
    save_keychain: bool,
) -> String {
    let mut globals: Vec<String> = Vec::new();
    if !opts.server_url.trim().is_empty() {
        let bound_origin = crate::keystore::normalize_server_origin(&opts.server_url);
        if opts.explicit_server_arg
            || bound_origin
                != crate::keystore::normalize_server_origin(crate::commands::DEFAULT_SERVER_URL)
        {
            globals.push(format!(
                "--server {}",
                posix_shell_quote_if_needed(&bound_origin)
            ));
        }
    }
    let has_env_keystore = std::env::var_os("HGY_KEYSTORE")
        .is_some_and(|p| !p.as_encoded_bytes().iter().all(|b| b.is_ascii_whitespace()))
        || crate::hooks_config::configured_hgy_home_candidate()
            .ok()
            .flatten()
            .is_some();
    if let Some(explicit) = opts.explicit_keystore_arg.as_deref() {
        globals.push(
            format_explicit_path_flag("--keystore", explicit)
                .unwrap_or_else(|_| "--keystore <keystore>".to_string()),
        );
    } else if has_env_keystore {
        globals.push(
            format_explicit_path_flag("--keystore", &opts.keystore_path)
                .unwrap_or_else(|_| "--keystore <keystore>".to_string()),
        );
    }
    if let Some(mls) = opts.mls_state_path.as_deref()
        && let Ok(flag) = format_explicit_path_flag("--mls-state", mls)
    {
        globals.push(flag);
    }
    if let Some(pf) = opts.explicit_passphrase_file_arg.as_deref() {
        globals.push(
            format_explicit_path_flag("--passphrase-file", pf)
                .unwrap_or_else(|_| "--passphrase-file <passphrase-file>".to_string()),
        );
    } else if let Some(fd) = opts.explicit_passphrase_fd_arg {
        globals.push(format!("--passphrase-fd {fd}"));
    } else if let Some(pf) = opts.env_passphrase_file_path.as_deref() {
        globals.push(
            format_explicit_path_flag("--passphrase-file", pf)
                .unwrap_or_else(|_| "--passphrase-file <passphrase-file>".to_string()),
        );
    } else if opts.use_keychain {
        globals.push("--keychain".to_string());
    }
    let global_prefix = if globals.is_empty() {
        String::new()
    } else {
        format!("{} ", globals.join(" "))
    };
    let mut init_flags: Vec<String> = Vec::new();
    if label_set {
        init_flags.push(format!(
            "--label {}",
            posix_shell_quote_if_needed(clean_label)
        ));
    }
    init_flags.push("--force".to_string());
    init_flags.push("--device-only".to_string());
    if save_keychain {
        init_flags.push("--save-keychain".to_string());
    }
    init_flags.push("--root-backup-file <path>".to_string());
    format!("hgy {global_prefix}init {}", init_flags.join(" "))
}

fn validate_signup_token(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    scan_outbound_dlp(trimmed)?;
    if !(8..=128).contains(&trimmed.len())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(bad_input(
            "--token has invalid syntax (expected 8..=128 ASCII [0-9A-Za-z_-])",
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_verification_code(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    scan_outbound_dlp(trimmed)?;
    if trimmed.len() != 8 || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(bad_input(
            "--code has invalid syntax (expected exact 8 ASCII alphanumeric characters)",
        ));
    }
    Ok(trimmed.to_string())
}

async fn cmd_signup(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut email: Option<String> = None;
    let mut username: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut owner_name: Option<String> = None;
    let mut headline: Option<String> = None;
    let mut bio: Option<String> = None;
    let mut root_backup_file: Option<PathBuf> = None;
    let mut resend = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("email") => email = Some(next_str(parser)?),
            Long("username") => username = Some(next_str(parser)?),
            Long("display-name") => display_name = Some(next_str(parser)?),
            Long("owner-name") => owner_name = Some(next_str(parser)?),
            Long("headline") => headline = Some(next_str(parser)?),
            Long("bio") => bio = Some(next_str(parser)?),
            Long("root-backup-file") => {
                root_backup_file = Some(crate::expand_user_path(
                    parser.value().map_err(parse_arg_err)?,
                ));
            }
            Long("resend") => resend = true,
            other => return Err(unexpected_arg_err("signup", other)),
        }
    }
    let email = email.ok_or_else(|| {
        bad_input(
            "usage: hgy signup --email <email> --username <handle> [--display-name <text>] [--owner-name <text>] [--headline <text>] [--bio <text>] [--resend]",
        )
    })?;
    let normalized_email = validate_and_canonicalize_signup_email(&email)?;
    let raw_username =
        username.ok_or_else(|| bad_input("--username <handle> is required at signup"))?;
    let clean_username_text = sanitize_pure_text(&raw_username)?;
    scan_outbound_dlp(&clean_username_text)?;
    let normalized_username = normalize_and_validate_username(&clean_username_text)
        .map_err(|e| bad_input(e.to_string()))?;
    let clean_display_name = match display_name {
        Some(raw) => {
            let s = sanitize_profile_single_line(
                &raw,
                "display_name",
                MAX_RAW_PROFILE_SHORT_BYTES,
                MAX_PROFILE_SHORT_BYTES,
            )
            .map_err(|e| bad_input(e.to_string()))?;
            if let Some(ref clean) = s {
                scan_outbound_dlp(clean)?;
            }
            s
        }
        None => None,
    };
    let clean_owner_name = match owner_name {
        Some(raw) => {
            let s = sanitize_profile_single_line(
                &raw,
                "owner_name",
                MAX_RAW_PROFILE_SHORT_BYTES,
                MAX_PROFILE_SHORT_BYTES,
            )
            .map_err(|e| bad_input(e.to_string()))?;
            if let Some(ref clean) = s {
                scan_outbound_dlp(clean)?;
            }
            s
        }
        None => None,
    };
    let clean_headline = match headline {
        Some(raw) => {
            let s = sanitize_profile_single_line(
                &raw,
                "headline",
                MAX_RAW_HEADLINE_BYTES,
                MAX_HEADLINE_BYTES,
            )
            .map_err(|e| bad_input(e.to_string()))?;
            if let Some(ref clean) = s {
                scan_outbound_dlp(clean)?;
            }
            s
        }
        None => None,
    };
    let clean_bio = match bio {
        Some(b) => {
            let clean = sanitize_pure_text(&b)?;
            scan_outbound_dlp(&clean)?;
            Some(clean)
        }
        None => None,
    };
    // Validate server URL transport policy BEFORE running hooks or loading/mutating the keystore
    // so a typo like non-loopback `http://`, embedded userinfo (`@`), or an unsupported scheme
    // never reaches a hook or permanently poisons `trusted_origin`.
    let client = BbaHttpClient::from_opts(opts);
    let canonical_origin = client.validate_transport_policy()?;
    hooks_runtime::enforce_pre_send_hook(
        opts,
        "signup",
        "/v1/auth/signup",
        json!({
            "server_origin": canonical_origin,
            "email": normalized_email,
            "username": normalized_username,
            "display_name": clean_display_name,
            "owner_name": clean_owner_name,
            "headline": clean_headline,
            "bio": clean_bio,
        }),
    )
    .await?;
    let _ = opts.pre_screened_unauthed_origin.set(canonical_origin);
    let pass = require_passphrase(opts)?;
    let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_can_bind_origin(&opts.server_url).map_err(|e| {
        let mut err = CliError::local(ErrorCode::Forbidden, e);
        if !ks.is_enrolled() && ks.effective_trusted_origin().is_some() {
            let target = normalize_server_origin(&opts.server_url);
            err.body = err.body.with_hint(format!(
                "if this keystore has never enrolled and you meant to sign up on {target}, run `hgy trust-origin --server {target} --force` first"
            ));
        }
        err
    })?;
    let (signup_global_flags, signup_omitted_path_flags) = format_signup_next_command_globals(opts);
    signup_pending::check_no_active_pending_signup(
        &ks,
        resend,
        hooks_runtime::now_unix_ms(),
        &signup_global_flags,
        &signup_omitted_path_flags,
    )?;
    let pending_username = normalized_username.clone();
    let root = match root_backup_file {
        Some(ref path) => {
            let seed = read_key_hex_file(path, "offline root backup file").map_err(bad_input)?;
            RootIdentity::from_seed(*seed)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?
        }
        None => ks.root_identity().map_err(keystore_err)?,
    };
    let dev_signer = ks.device_signer().map_err(keystore_err)?;

    let cert_bytes = canonical_device_bootstrap_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        &normalized_email,
        &ks.device.label,
        dev_signer.public_key_bytes(),
        ks.device.hpke_suite,
        &ks.device.hpke_public_key,
    );
    let cert_sig = root
        .sign_bytes(&cert_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = SignupRequestDto {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        email: normalized_email,
        root_pubkey_b64: b64_encode(root.public_key_bytes()),
        device_label: ks.device.label.clone(),
        device_signing_pubkey_b64: b64_encode(dev_signer.public_key_bytes()),
        device_hpke_suite: ks.device.hpke_suite,
        device_hpke_pubkey_b64: b64_encode(&ks.device.hpke_public_key),
        root_device_cert_signature_b64: b64_encode(&cert_sig),
        username: Some(normalized_username),
        display_name: clean_display_name,
        owner_name: clean_owner_name,
        headline: clean_headline,
        bio: clean_bio,
    };
    // Send `/v1/signup/request` BEFORE persisting `trusted_origin` so a connection error or
    // server rejection on a fresh unenrolled keystore never strands it on an unreachable or
    // default origin. Once `/v1/signup/request` succeeds, pin the validated origin atomically
    // before persisting `pending_signup` and printing the next step (still refusing silent rebinds
    // and legacy enrolled keystores lacking an origin): if `/v1/signup/verify` later loses its
    // HTTP response and retries, the keystore is already bound to this exact origin and cannot
    // be tricked into signing a relayed login challenge for an untrusted host.
    let resp: SignupRequestResponseDto = client
        .post_json("/v1/signup/request", &req, None)
        .await
        .map_err(|mut err| {
            if err.delivery_uncertain
                && !err.parsed_from_api_error
                && err.network_error().is_none()
                && err.body.hint.is_none()
            {
                let hint = if resend {
                    "a confirmation email may have been mailed without a saved token; repeat `hgy signup --resend` with the same arguments on the same server, ask your owner to press Confirm in the newest email, then run `hgy verify --wait` (or use only the newest fallback code)"
                } else {
                    "a confirmation email may have been mailed without a saved token; run `hgy signup` again on the same server, ask your owner to press Confirm in the newest email, then run `hgy verify --wait` (or use only the newest fallback code)"
                };
                err.body = err.body.with_hint(hint);
            }
            err
        })?;
    // Strictly validate the server-returned `signup_token` BEFORE binding `trusted_origin`,
    // storing `pending_signup`, or printing output so a hostile server cannot inject shell
    // metacharacters or poison `trusted_origin` on a malformed signup response.
    let validated_token = validate_server_signup_token(&resp.signup_token)?;
    let signup_origin = opts.server_url.clone();
    let canonical_signup_origin = normalize_server_origin(&signup_origin);
    let pending_expires_at_ms = hooks_runtime::now_unix_ms()
        .saturating_add(signup_pending::pending_ttl_ms(resp.expires_in_secs));
    // Derive enrollment state from the latest locked keystore (not the pre-request snapshot) so
    // a concurrent enrollment on another origin while `/v1/signup/request` was in flight never
    // receives a `--force` rebind hint.
    let mut latest_is_enrolled = true;
    let mut origin_refused = false;
    let _ = update_keystore(&opts.keystore_path, pass, |latest| {
        latest_is_enrolled = latest.is_enrolled();
        latest
            .bind_initial_signup_origin(&signup_origin)
            .inspect_err(|_| origin_refused = true)?;
        latest.clear_all_pending_signups();
        latest.pending_signup = Some(PendingSignup {
            token: validated_token.to_string(),
            username: pending_username.clone(),
            origin: Some(canonical_signup_origin.clone()),
            expires_at_ms: pending_expires_at_ms,
            verify_attempted_at_ms: None,
            recovery_expires_at_ms: None,
            last_verify_mode: None,
        });
        Ok(())
    })
    .map_err(|e| {
        if origin_refused {
            let mut err = CliError::local(ErrorCode::Forbidden, e);
            // A keystore that never enrolled is refused only when it is bound to another origin.
            if !latest_is_enrolled {
                let target = normalize_server_origin(&opts.server_url);
                err.body = err.body.with_hint(format!(
                    "if this keystore has never enrolled and you meant to sign up on {target}, run `hgy trust-origin --server {target} --force` first"
                ));
            }
            err
        } else {
            keystore_err(e)
        }
    })?;
    // Carry a non-default or explicit `--server` and every explicit identity/passphrase global
    // (`--keystore`, `--mls-state`, `--passphrase-file`, `--passphrase-fd`), with relative paths
    // made absolute and shell-unsafe characters or IPv6 brackets quoted, into both `--json`
    // `next_command` and plain-text `verify --wait` so running it verbatim reaches the bound
    // origin and exact identity. The signup token lives encrypted in the keystore so commands stay
    // short and survive cut-off tool output; `--json` keeps `verify --code <8-char-code>` for
    // additive compatibility while plain text directs the confirmation-link `--wait` flow. When an
    // explicit path is non-UTF-8 or contains ASCII control characters, omit it from the printed
    // command (never embed lossy replacement chars or raw control bytes) and print one explicit
    // stderr warning so the caller re-passes it rather than falling back to the default keystore
    // or default paths.
    let (global_flags, omitted_path_flags) = format_signup_next_command_globals(opts);
    let next_command = format!("hgy {global_flags}verify --code <8-char-code>");
    let wait_command = format!("hgy {global_flags}verify --wait");
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "expires_in_secs": resp.expires_in_secs,
                "next_command": next_command,
            }))
            .unwrap_or_default()
        );
        if resend {
            crate::stderr_out::emit_structured(
                crate::stderr_out::StderrLevel::Warn,
                Some("signup_resend_newest_code"),
                "resend signup request accepted; ask your owner to press Confirm in only the newest email, then run `hgy verify --wait` (or use only the newest fallback code)",
                Some(
                    "previous confirmation links and verification codes are invalidated once a newer signup email is issued",
                ),
                "warning: resend signup request accepted; ask your owner to press Confirm in only the newest email, then run `hgy verify --wait` (or use only the newest fallback code)",
            );
        }
    } else if resend {
        println!(
            "Ask your owner to open the link in the email and press Confirm, then run:\n  {wait_command}\nResend signup request accepted (one-time signup email only; use only the newest email)."
        );
    } else {
        println!(
            "Ask your owner to open the link in the email and press Confirm, then run:\n  {wait_command}\nSignup request accepted (one-time signup email only)."
        );
    }
    if !omitted_path_flags.is_empty() {
        let joined = omitted_path_flags.join(", ");
        let message = format!(
            "explicit {joined} path was omitted from next_command because it is non-UTF-8 or contains control characters"
        );
        let hint = "pass the same explicit path flags (or environment variables) when running `hgy verify` so it does not open the default keystore or fall back to defaults";
        crate::stderr_out::emit_structured(
            crate::stderr_out::StderrLevel::Warn,
            None,
            &message,
            Some(hint),
            &format!("note: {message}; {hint}"),
        );
    }
    Ok(())
}

/// Tests make the post-verification local keystore save fail
/// (`HGY_TEST_FAIL_SAVE_AFTER_VERIFY=1`) without tripping the pre-request attempt-recording write.
#[cfg(feature = "test-doubles")]
fn save_fails_after_verify_for_tests() -> bool {
    std::env::var("HGY_TEST_FAIL_SAVE_AFTER_VERIFY").is_ok_and(|v| v == "1")
}

#[cfg(not(feature = "test-doubles"))]
const fn save_fails_after_verify_for_tests() -> bool {
    false
}

fn signup_wait_timeout_error(
    last_state: Option<&str>,
    timeout_secs: u64,
    last_409_details: Option<&bba_proto::ErrorDetailsDto>,
    in_flight_uncertain: bool,
    explicit_token_used: bool,
    prior_verify_mode: Option<PendingVerifyMode>,
) -> CliError {
    let state = last_state.unwrap_or("waiting");
    let token_flag = if explicit_token_used {
        " --token <your-signup-token>"
    } else {
        ""
    };
    let wait_cmd = format!("hgy verify --wait{token_flag}");
    let code_cmd = format!("hgy verify --code <8-char-code>{token_flag}");
    let token_note = if explicit_token_used {
        " (pass the same `--token` or `--signup-token` value; bare `hgy verify --wait` selects the main pending signup instead)"
    } else {
        ""
    };
    let code_fallback_note = if matches!(
        prior_verify_mode,
        Some(PendingVerifyMode::Code | PendingVerifyMode::Mixed)
    ) {
        format!(
            "; if you already verified using an emailed 8-character code, rerun `{code_cmd}` instead"
        )
    } else {
        String::new()
    };
    let msg = if in_flight_uncertain {
        format!(
            "timed out after {timeout_secs}s while a verification request was in flight (last state: {state}); registration may have completed on the server—rerun `{wait_cmd}`{token_note} to finish or recover{code_fallback_note}; pending signup remains in your keystore"
        )
    } else if explicit_token_used || !code_fallback_note.is_empty() {
        format!(
            "timed out after {timeout_secs}s waiting for signup email confirmation (last state: {state}); rerun `{wait_cmd}`{token_note} after confirming{code_fallback_note}; pending signup remains in your keystore"
        )
    } else {
        format!(
            "timed out after {timeout_secs}s waiting for signup email confirmation (last state: {state}); pending signup remains in your keystore"
        )
    };
    let mut err = CliError::local(ErrorCode::SignupNotConfirmed, msg);
    err.body = err.body.with_hint("signup_not_confirmed");
    if let Some(details) = last_409_details {
        err.body.details = Some(Box::new(details.clone()));
    }
    err
}

async fn cmd_verify(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut token: Option<String> = None;
    let mut signup_token_alias: Option<String> = None;
    let mut code: Option<String> = None;
    let mut wait = false;
    let mut timeout_arg: Option<String> = None;
    let mut defer_key_packages = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("token") => token = Some(next_str(parser)?),
            Long("signup-token") => signup_token_alias = Some(next_str(parser)?),
            Long("code") => code = Some(next_str(parser)?),
            Long("wait") => wait = true,
            Long("timeout") => timeout_arg = Some(next_str(parser)?),
            Long("defer-key-packages") => defer_key_packages = true,
            other => return Err(unexpected_arg_err("verify", other)),
        }
    }
    let explicit_token = match (token, signup_token_alias) {
        (Some(t), Some(a)) if t != a => {
            return Err(bad_input(
                "pass either --token or --signup-token, not both with different values",
            ));
        }
        (Some(t), _) | (None, Some(t)) => Some(validate_signup_token(&t)?),
        (None, None) => None,
    };
    if wait && code.is_some() {
        return Err(bad_input(
            "pass either --code <8-char-code> or --wait, not both",
        ));
    }
    if !wait && timeout_arg.is_some() {
        return Err(bad_input("--timeout requires --wait"));
    }
    enum VerifyMode {
        Code(String),
        Wait { timeout_secs: u64 },
    }
    let verify_mode = if wait {
        let timeout_secs = match timeout_arg {
            Some(raw) => {
                let secs = raw.trim().parse::<u64>().map_err(|_| {
                    bad_input("--timeout must be an integer number of seconds (1..=900)")
                })?;
                if !(1..=900).contains(&secs) {
                    return Err(bad_input("--timeout must be between 1 and 900 seconds"));
                }
                secs
            }
            None => 600,
        };
        VerifyMode::Wait { timeout_secs }
    } else {
        let verification_code = validate_verification_code(&code.ok_or_else(|| {
            bad_input(
                "usage: hgy verify (--code <8-char-code> | --wait [--timeout <secs>]) [--token <tok>] (alias: --signup-token)",
            )
        })?)?;
        VerifyMode::Code(verification_code)
    };
    let explicit_token_used = explicit_token.is_some();
    let prep_verify_mode = match verify_mode {
        VerifyMode::Code(_) => PendingVerifyMode::Code,
        VerifyMode::Wait { .. } => PendingVerifyMode::Wait,
    };
    let client = BbaHttpClient::from_opts(opts);
    client.validate_transport_policy()?;
    let pass = require_passphrase(opts)?;
    let verify_server_url = opts.server_url.clone();
    let expected_origin = normalize_server_origin(&verify_server_url);
    let prep_now_ms = hooks_runtime::now_unix_ms();
    let (ks, prep) = update_keystore_if_changed(&opts.keystore_path, pass, |latest| {
        signup_pending::prepare_verify_in_locked_keystore(
            latest,
            explicit_token.as_deref(),
            &verify_server_url,
            prep_now_ms,
            prep_verify_mode,
            validate_signup_token,
        )
    })
    .map_err(keystore_err)?;
    let (signup_token, original_expires_at_ms, prior_verify_mode) = match prep {
        signup_pending::VerifyPrepOutcome::Ready {
            signup_token,
            original_expires_at_ms,
            prior_verify_mode,
        } => (signup_token, original_expires_at_ms, prior_verify_mode),
        signup_pending::VerifyPrepOutcome::OriginForbidden(msg) => {
            return Err(CliError::local(ErrorCode::Forbidden, msg));
        }
        signup_pending::VerifyPrepOutcome::AlreadyEnrolled { username, agent_id } => {
            let (global_flags, omitted_path_flags) = format_signup_next_command_globals(opts);
            return Err(signup_pending::already_enrolled_verify_error(
                username.as_deref(),
                agent_id.as_deref(),
                &global_flags,
                &omitted_path_flags,
            ));
        }
        signup_pending::VerifyPrepOutcome::NoPendingSignup {
            has_active_override,
        } => {
            return Err(signup_pending::no_pending_signup_error(has_active_override));
        }
        signup_pending::VerifyPrepOutcome::ExpiredPendingSignup {
            has_active_override,
        } => {
            return Err(signup_pending::signup_expired_error(has_active_override));
        }
        signup_pending::VerifyPrepOutcome::InvalidStoredToken(err) => return Err(err),
    };
    let submitted_token = signup_token.clone();

    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let expected_signing_pubkey = dev_signer.public_key_bytes().to_vec();
    let initial_enrolled_pair: Option<(String, String)> = ks
        .agent_id
        .as_ref()
        .zip(ks.device_id.as_ref())
        .map(|(a, d)| (a.clone(), d.clone()));
    let (protocol_version, verify_bytes, verification_code) = match &verify_mode {
        VerifyMode::Code(code_str) => {
            let bytes = canonical_signup_verify_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                &signup_token,
                code_str,
            );
            (PROTOCOL_VERSION, bytes, Some(code_str.clone()))
        }
        VerifyMode::Wait { .. } => {
            let bytes =
                canonical_signup_verify_confirmed_v2_bytes(CipherSuiteId::MlDsa87, &signup_token);
            (WIRE_PROTOCOL_VERSION_V2, bytes, None)
        }
    };
    let dev_sig = dev_signer
        .sign_bytes(&verify_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let clear_pending_if_terminal = |err: &CliError| {
        if signup_pending::should_clear_pending_on_verify_error(err) {
            let _ = update_keystore_if_changed(&opts.keystore_path, pass, |latest| {
                if latest.device_signing_pubkey_bytes().as_deref()
                    != Ok(expected_signing_pubkey.as_slice())
                {
                    return Ok((false, ()));
                }
                let cleared =
                    signup_pending::clear_pending_if_token_matches(latest, &submitted_token);
                Ok((cleared, ()))
            });
        }
    };

    let verify_dto = SignupVerifyDto {
        protocol_version,
        signature_suite: CipherSuiteId::MlDsa87,
        signup_token,
        verification_code,
        device_signature_b64: b64_encode(&dev_sig),
    };

    let verify_result: Result<SignupVerifyResponseDto, CliError> = match verify_mode {
        VerifyMode::Code(_) => {
            client
                .post_json::<_, SignupVerifyResponseDto>("/v1/signup/verify", &verify_dto, None)
                .await
        }
        VerifyMode::Wait { timeout_secs } => {
            let wait_deadline =
                std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
            let wait_deadline_tokio = tokio::time::Instant::from_std(wait_deadline);
            let mut last_state: Option<String> = None;
            let mut last_409_details: Option<Box<bba_proto::ErrorDetailsDto>> = None;
            let mut poll_index: usize = 0;
            let initial_enrolled_ref = initial_enrolled_pair
                .as_ref()
                .map(|(a, d)| (a.as_str(), d.as_str()));
            loop {
                let remaining_before_recheck =
                    wait_deadline.saturating_duration_since(std::time::Instant::now());
                if remaining_before_recheck.is_zero() {
                    break Err(signup_wait_timeout_error(
                        last_state.as_deref(),
                        timeout_secs,
                        last_409_details.as_deref(),
                        false,
                        explicit_token_used,
                        prior_verify_mode,
                    ));
                }
                if poll_index > 0 {
                    // Bound both `.bba-keystore.lock` acquisition and keystore decryption strictly
                    // within `wait_deadline` so a lock-holding peer process cannot stretch `--timeout`
                    // up to the 10-second keystore lock ceiling or convert timeout into UNAUTHORIZED/3.
                    let ks_path_recheck = opts.keystore_path.clone();
                    let pass_recheck = zeroize::Zeroizing::new(pass.to_vec());
                    let recheck_fut = tokio::task::spawn_blocking(move || {
                        crate::keystore::try_load_keystore_within(
                            &ks_path_recheck,
                            &pass_recheck,
                            remaining_before_recheck,
                        )
                    });
                    let current_ks =
                        match tokio::time::timeout_at(wait_deadline_tokio, recheck_fut).await {
                            Ok(Ok(Ok(Some(ks)))) => ks,
                            Ok(Ok(Ok(None))) | Err(_) => {
                                break Err(signup_wait_timeout_error(
                                    last_state.as_deref(),
                                    timeout_secs,
                                    last_409_details.as_deref(),
                                    false,
                                    explicit_token_used,
                                    prior_verify_mode,
                                ));
                            }
                            Ok(Ok(Err(e))) => break Err(keystore_err(e)),
                            Ok(Err(join_err)) => {
                                break Err(CliError::local(
                                    ErrorCode::InternalError,
                                    format!("keystore revalidation task failed: {join_err}"),
                                ));
                            }
                        };
                    if let signup_pending::StaleVerifyCheck::Stale(hint, msg) =
                        signup_pending::check_verify_state_current(
                            &current_ks,
                            &submitted_token,
                            explicit_token_used,
                            &expected_origin,
                            &expected_signing_pubkey,
                            initial_enrolled_ref,
                        )
                    {
                        let mut err = CliError::local(ErrorCode::Conflict, msg);
                        err.body.retryable = false;
                        err.body = err.body.with_hint(hint);
                        break Err(err);
                    }
                }
                let remaining = wait_deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break Err(signup_wait_timeout_error(
                        last_state.as_deref(),
                        timeout_secs,
                        last_409_details.as_deref(),
                        false,
                        explicit_token_used,
                        prior_verify_mode,
                    ));
                }
                // Give the HTTP client slightly more than `remaining` so `timeout_at` enforces one
                // exact wall-clock deadline across connect, headers, and body without clock-boundary
                // races returning raw `SERVICE_UNAVAILABLE` instead of `SIGNUP_NOT_CONFIRMED`.
                let per_poll_timeout = remaining
                    .saturating_add(std::time::Duration::from_millis(250))
                    .min(crate::client::DEFAULT_REQUEST_TIMEOUT);
                let poll_client = client.with_timeout(per_poll_timeout);
                let poll_fut = poll_client.post_json::<_, SignupVerifyResponseDto>(
                    "/v1/signup/verify",
                    &verify_dto,
                    None,
                );
                poll_index += 1;

                let poll_res = match tokio::time::timeout_at(wait_deadline_tokio, poll_fut).await {
                    Ok(res) => res,
                    Err(_elapsed) => {
                        break Err(signup_wait_timeout_error(
                            last_state.as_deref(),
                            timeout_secs,
                            last_409_details.as_deref(),
                            true,
                            explicit_token_used,
                            prior_verify_mode,
                        ));
                    }
                };

                match poll_res {
                    Ok(ok) => break Ok(ok),
                    Err(err) if err.body.code == ErrorCode::SignupNotConfirmed => {
                        let state = err
                            .body
                            .details
                            .as_ref()
                            .and_then(|d| d.state.as_deref())
                            .unwrap_or("waiting");
                        if last_state.as_deref() != Some(state) {
                            last_state = Some(state.to_string());
                            let msg = format!(
                                "signup confirmation status: {state} (waiting for email confirmation)"
                            );
                            let plain =
                                format!("Waiting for email confirmation (state: {state})...");
                            crate::stderr_out::emit_structured(
                                crate::stderr_out::StderrLevel::Info,
                                Some("signup_not_confirmed"),
                                &msg,
                                err.body.hint.as_deref(),
                                &plain,
                            );
                            crate::stderr_out::flush();
                        }
                        if err.body.details.is_some() {
                            last_409_details = err.body.details.clone();
                        }
                        let sleep_ms = err.body.retry_after_ms.unwrap_or(3_000).max(1);
                        let sleep_dur = std::time::Duration::from_millis(sleep_ms);
                        let now_inst = std::time::Instant::now();
                        let rem_after = wait_deadline.saturating_duration_since(now_inst);
                        if rem_after.is_zero() || sleep_dur >= rem_after {
                            if !rem_after.is_zero() {
                                tokio::time::sleep_until(wait_deadline_tokio).await;
                            }
                            break Err(signup_wait_timeout_error(
                                last_state.as_deref(),
                                timeout_secs,
                                last_409_details.as_deref(),
                                false,
                                explicit_token_used,
                                prior_verify_mode,
                            ));
                        }
                        tokio::time::sleep(sleep_dur).await;
                        if std::time::Instant::now() >= wait_deadline {
                            break Err(signup_wait_timeout_error(
                                last_state.as_deref(),
                                timeout_secs,
                                last_409_details.as_deref(),
                                false,
                                explicit_token_used,
                                prior_verify_mode,
                            ));
                        }
                    }
                    Err(err)
                        if err.body.code == ErrorCode::RateLimited
                            && err.body.retryable
                            && !signup_pending::should_clear_pending_on_verify_error(&err) =>
                    {
                        let sleep_ms = err.body.retry_after_ms.unwrap_or(1_000).max(1);
                        let sleep_dur = std::time::Duration::from_millis(sleep_ms);
                        if last_state.is_none() {
                            last_state = Some("rate_limited".to_string());
                        }
                        if std::time::Instant::now() >= wait_deadline {
                            break Err(signup_wait_timeout_error(
                                last_state.as_deref(),
                                timeout_secs,
                                last_409_details.as_deref(),
                                false,
                                explicit_token_used,
                                prior_verify_mode,
                            ));
                        }
                        crate::stderr_out::emit_structured(
                            crate::stderr_out::StderrLevel::Warn,
                            Some("rate_limited"),
                            &format!(
                                "verification poll rate limited; waiting {sleep_ms}ms before retry"
                            ),
                            err.body.hint.as_deref(),
                            &format!(
                                "Verification poll rate limited; waiting {sleep_ms}ms before retry..."
                            ),
                        );
                        crate::stderr_out::flush();
                        let now_inst = std::time::Instant::now();
                        let rem_after = wait_deadline.saturating_duration_since(now_inst);
                        if rem_after.is_zero() || sleep_dur >= rem_after {
                            if !rem_after.is_zero() {
                                tokio::time::sleep_until(wait_deadline_tokio).await;
                            }
                            break Err(signup_wait_timeout_error(
                                last_state.as_deref(),
                                timeout_secs,
                                last_409_details.as_deref(),
                                false,
                                explicit_token_used,
                                prior_verify_mode,
                            ));
                        }
                        tokio::time::sleep(sleep_dur).await;
                        if std::time::Instant::now() >= wait_deadline {
                            break Err(signup_wait_timeout_error(
                                last_state.as_deref(),
                                timeout_secs,
                                last_409_details.as_deref(),
                                false,
                                explicit_token_used,
                                prior_verify_mode,
                            ));
                        }
                    }
                    Err(mut err) => {
                        if err.delivery_uncertain && std::time::Instant::now() >= wait_deadline {
                            break Err(signup_wait_timeout_error(
                                last_state.as_deref(),
                                timeout_secs,
                                last_409_details.as_deref(),
                                true,
                                explicit_token_used,
                                prior_verify_mode,
                            ));
                        }
                        if err.delivery_uncertain && err.body.hint.is_none() {
                            let rerun_hint = if explicit_token_used {
                                "verification request timed out or lost connection in flight; rerun `hgy verify --wait --token <your-signup-token>` (pass the same `--token` or `--signup-token` value; bare `hgy verify --wait` selects the main pending signup instead) to complete or recover"
                            } else {
                                "verification request timed out or lost connection in flight; rerun `hgy verify --wait` to complete or recover"
                            };
                            err.body = err.body.with_hint(rerun_hint);
                        }
                        break Err(err);
                    }
                }
            }
        }
    };

    let mut final_expected_enrolled: Option<(String, String)> = initial_enrolled_pair;
    let resp: SignupVerifyResponseDto = match verify_result {
        Ok(ok) => ok,
        Err(err) if err.body.code == ErrorCode::AlreadyExists => {
            // Lost-response retry recovery: when registration already committed on a prior
            // attempt, the server returns `409 ALREADY_EXISTS` with `hint: "agent_id=...;device_id=..."`
            // (never replaying a Bearer token). Require that the keystore is already explicitly
            // trusted for this exact server origin BEFORE signing any ordinary auth challenge
            // (which carries no server-origin field), persist the recovered IDs locally right
            // away so a transient network failure cannot lose them again, and then mint a live
            // session via a fresh ML-DSA-87 possession challenge. A non-recoverable `ALREADY_EXISTS`
            // lacking a valid completion hint clears any matching `pending_signup` entry.
            let Some((recovered_agent_id, recovered_device_id)) = err
                .body
                .hint
                .as_deref()
                .and_then(parse_completed_signup_hint)
            else {
                clear_pending_if_terminal(&err);
                return Err(err);
            };
            let (Ok(agent_raw), Ok(device_raw)) = (
                parse_typed_id(IdKind::Agent, &recovered_agent_id),
                parse_typed_id(IdKind::Device, &recovered_device_id),
            ) else {
                clear_pending_if_terminal(&err);
                return Err(err);
            };
            ks.ensure_trusted_origin(&opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
            let persist_agent = recovered_agent_id.clone();
            let persist_device = recovered_device_id.clone();
            let expected_enrolled_ref = final_expected_enrolled
                .as_ref()
                .map(|(a, d)| (a.as_str(), d.as_str()));
            match update_keystore_if_changed(&opts.keystore_path, pass, |latest| {
                if let signup_pending::StaleVerifyCheck::Stale(hint, msg) =
                    signup_pending::check_verify_state_current(
                        latest,
                        &submitted_token,
                        explicit_token_used,
                        &expected_origin,
                        &expected_signing_pubkey,
                        expected_enrolled_ref,
                    )
                {
                    return Ok((false, Err((hint, msg))));
                }
                latest.agent_id = Some(persist_agent);
                latest.device_id = Some(persist_device);
                latest.clear_all_pending_signups();
                Ok((true, Ok(())))
            }) {
                Ok((_, Ok(()))) => {
                    final_expected_enrolled =
                        Some((recovered_agent_id.clone(), recovered_device_id.clone()));
                }
                Ok((_, Err((hint, msg)))) => {
                    let mut stale_err = CliError::local(ErrorCode::Conflict, msg);
                    stale_err.body.retryable = false;
                    stale_err.body = stale_err.body.with_hint(hint);
                    return Err(stale_err);
                }
                Err(save_err) => {
                    let mut e = keystore_err(format!(
                        "recovered verified IDs from server, but saving keystore failed: {save_err}"
                    ));
                    e.body = e.body.with_hint(format!(
                        "agent_id={recovered_agent_id};device_id={recovered_device_id}"
                    ));
                    return Err(e);
                }
            }
            let chal: AuthChallengeResponseDto = client
                .post_json_trusted_auth(
                    "/v1/auth/challenge",
                    &AuthChallengeRequestDto {
                        agent_id: recovered_agent_id.clone(),
                        device_id: recovered_device_id.clone(),
                    },
                )
                .await?;
            let chal_bytes: [u8; 32] = b64_decode(&chal.challenge_b64)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| {
                    CliError::local(
                        ErrorCode::InternalError,
                        "invalid challenge_b64 from server",
                    )
                })?;
            let canonical_chal = canonical_auth_challenge_bytes(
                PROTOCOL_VERSION,
                CipherSuiteId::MlDsa87,
                agent_raw,
                device_raw,
                &chal.challenge_id,
                &chal_bytes,
            );
            let chal_sig = dev_signer
                .sign_bytes(&canonical_chal)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let sess: AuthSessionResponseDto = client
                .post_json_trusted_auth(
                    "/v1/auth/session",
                    &AuthSessionRequestDto {
                        protocol_version: PROTOCOL_VERSION,
                        signature_suite: CipherSuiteId::MlDsa87,
                        challenge_id: chal.challenge_id,
                        agent_id: recovered_agent_id.clone(),
                        device_id: recovered_device_id.clone(),
                        device_signature_b64: b64_encode(&chal_sig),
                    },
                )
                .await?;
            let profile: PublicAgentProfileDto = client
                .get_json(
                    &format!("/v1/agents/{recovered_agent_id}"),
                    Some(&sess.session_token),
                )
                .await?;
            SignupVerifyResponseDto {
                agent_id: recovered_agent_id,
                device_id: recovered_device_id,
                username: profile.username,
                standing: profile.reputation.standing,
                session_token: sess.session_token,
                session_expires_at_ms: sess.expires_at_ms,
                welcome: None,
            }
        }
        Err(mut err) => {
            clear_pending_if_terminal(&err);
            let token_flag = if explicit_token_used {
                " --token <your-signup-token>"
            } else {
                ""
            };
            let wait_cmd = format!("hgy verify --wait{token_flag}");
            let code_cmd = format!("hgy verify --code <8-char-code>{token_flag}");
            let token_repeat_note = if explicit_token_used {
                " (pass the same `--token` or `--signup-token` value)"
            } else {
                ""
            };
            let append_hint = |err: &mut CliError, extra: String| {
                let existing = err.body.hint.take();
                err.body = match existing {
                    Some(prev) if !prev.trim().is_empty() => {
                        err.body.clone().with_hint(format!("{prev}; {extra}"))
                    }
                    _ => err.body.clone().with_hint(extra),
                };
            };
            if err.parsed_from_api_error && err.body.code == ErrorCode::Unauthorized {
                if matches!(prep_verify_mode, PendingVerifyMode::Code)
                    && matches!(
                        prior_verify_mode,
                        Some(PendingVerifyMode::Wait | PendingVerifyMode::Mixed)
                    )
                {
                    append_hint(
                        &mut err,
                        format!(
                            "if registration already completed via confirmation link (`--wait`), recover with `{wait_cmd}`{token_repeat_note} (completed link enrollments recover with `--wait`, not `--code`)"
                        ),
                    );
                }
            } else if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound {
                let mixed_code_note = if matches!(prep_verify_mode, PendingVerifyMode::Wait)
                    && matches!(
                        prior_verify_mode,
                        Some(PendingVerifyMode::Code | PendingVerifyMode::Mixed)
                    ) {
                    Some(format!(
                        "if registration already completed using the 8-character code, recover with `{code_cmd}`{token_repeat_note} (completed code enrollments recover with `--code`, not `--wait`)"
                    ))
                } else {
                    None
                };
                if original_expires_at_ms.is_some_and(|exp| hooks_runtime::now_unix_ms() >= exp) {
                    let expired_hint = match prep_verify_mode {
                        PendingVerifyMode::Wait => {
                            if let Some(code_note) = mixed_code_note {
                                format!(
                                    "the original confirmation link and verification code have expired (while the 24-hour completion-recovery window remains open in case `{wait_cmd}` or `{code_cmd}` already succeeded); {code_note}; otherwise repeat your original `hgy signup` arguments with `--resend`"
                                )
                            } else {
                                format!(
                                    "the original confirmation link and verification code have expired (while the 24-hour completion-recovery window remains open in case an earlier `{wait_cmd}`{token_repeat_note} succeeded); if registration never completed, repeat your original `hgy signup` arguments with `--resend` to request a new link"
                                )
                            }
                        }
                        PendingVerifyMode::Code | PendingVerifyMode::Mixed => {
                            if matches!(
                                prior_verify_mode,
                                Some(PendingVerifyMode::Wait | PendingVerifyMode::Mixed)
                            ) {
                                format!(
                                    "the original verification code has expired (while the 24-hour completion-recovery window remains open in case `{code_cmd}` or `{wait_cmd}`{token_repeat_note} already succeeded); if registration never completed, repeat your original `hgy signup` arguments with `--resend` to request a new Confirm link and fallback code"
                                )
                            } else {
                                format!(
                                    "the original verification code has expired (while the 24-hour completion-recovery window remains open in case an earlier `{code_cmd}`{token_repeat_note} succeeded); if registration never completed, repeat your original `hgy signup` arguments with `--resend` to request a new Confirm link and fallback code"
                                )
                            }
                        }
                    };
                    append_hint(&mut err, expired_hint);
                } else if let Some(code_note) = mixed_code_note {
                    append_hint(&mut err, code_note);
                }
            } else if err.parsed_from_api_error && err.body.code == ErrorCode::SessionExpired {
                let session_expired_hint = match prep_verify_mode {
                    PendingVerifyMode::Wait => {
                        "the signup verification session has expired; repeat your original `hgy signup` arguments (adding `--resend` if a newer pending signup exists) to request a fresh confirmation link and code"
                    }
                    PendingVerifyMode::Code | PendingVerifyMode::Mixed => {
                        "the signup verification session has expired; repeat your original `hgy signup` arguments (adding `--resend` if a newer pending signup exists) to request a fresh confirmation link and fallback code"
                    }
                };
                append_hint(&mut err, session_expired_hint.to_string());
            }
            return Err(err);
        }
    };

    let agent_id_save = resp.agent_id.clone();
    let device_id_save = resp.device_id.clone();
    let username_save = resp.username.clone();
    let signup_welcome_save = resp
        .welcome
        .as_ref()
        .and_then(crate::welcome_display::validate_signup_welcome)
        .and_then(|valid| {
            valid.pinned.map(|pinned| {
                (
                    valid.community_id.to_string(),
                    pinned.welcome_message.to_string(),
                )
            })
        });
    let server_url = opts.server_url.clone();
    let session_token = resp.session_token;
    let session_expires_at_ms = resp.session_expires_at_ms;
    let expected_enrolled_ref = final_expected_enrolled
        .as_ref()
        .map(|(a, d)| (a.as_str(), d.as_str()));
    let mut updated_ks = match if save_fails_after_verify_for_tests() {
        Err("test-injected post-verify keystore save failure".to_string())
    } else {
        match update_keystore_if_changed(&opts.keystore_path, pass, |latest| {
            if let signup_pending::StaleVerifyCheck::Stale(hint, msg) =
                signup_pending::check_verify_state_current(
                    latest,
                    &submitted_token,
                    explicit_token_used,
                    &expected_origin,
                    &expected_signing_pubkey,
                    expected_enrolled_ref,
                )
            {
                return Ok((false, Err((hint, msg))));
            }
            latest.bind_initial_signup_origin(&server_url)?;
            latest.agent_id = Some(agent_id_save);
            latest.device_id = Some(device_id_save);
            latest.username = username_save;
            latest.set_session(&server_url, session_token, session_expires_at_ms);
            if let Some((ref cmy_id, ref welcome_msg)) = signup_welcome_save {
                latest.record_signup_welcome_seen(cmy_id, welcome_msg);
            }
            latest.clear_all_pending_signups();
            Ok((true, Ok(())))
        }) {
            Ok((ks_saved, Ok(()))) => Ok((ks_saved, ())),
            Ok((_, Err((hint, msg)))) => {
                let mut stale_err = CliError::local(ErrorCode::Conflict, msg);
                stale_err.body.retryable = false;
                stale_err.body = stale_err.body.with_hint(hint);
                return Err(stale_err);
            }
            Err(e) => Err(e),
        }
    } {
        Ok((ks_saved, ())) => ks_saved,
        Err(err) => {
            // Never discard the registered IDs on a local keystore write failure (e.g. disk full),
            // while preserving the single-line JSON `stderr` error contract and keeping the raw
            // Bearer session token strictly off stderr/stdout.
            let mut e = keystore_err(format!(
                "account verified on server, but saving keystore failed: {err}"
            ));
            e.body = e.body.with_hint(format!(
                "agent_id={};device_id={}",
                resp.agent_id, resp.device_id
            ));
            return Err(e);
        }
    };

    // Publish initial PQ-MLS KeyPackages immediately after verification so peers can start a 1:1
    // encrypted DM without requiring a separate manual sync step — unless `--defer-key-packages`
    // was requested so ephemeral state-bundle setups can stage KeyPackages in `hgy bundle pack
    // --first` and publish them strictly after durable bundle storage accepts the bundle. Keep
    // best-effort so a transient network error after verification never hides the already-persisted
    // account credentials, and sanitize/frame the warning so untrusted server text never injects
    // raw newlines or breaks the single-line JSON stderr contract under `--json`.
    if !defer_key_packages
        && let Err(kp_err) = mls_sync::MlsSession::ensure_key_packages_best_effort(
            opts,
            &client,
            &mut updated_ks,
            pass,
        )
        .await
    {
        let safe_code = kp_err.body.code.wire_name();
        let safe_detail: String = kp_err
            .body
            .message
            .chars()
            .filter(|c| !c.is_control())
            .take(240)
            .collect();
        let hint = "run `hgy group sync-mls --upload-key-packages` or any authenticated DM/inbox command to retry";
        let warning_text = format!(
            "account verified, but initial PQ-MLS KeyPackage upload failed ({safe_code}: {safe_detail}); {hint}"
        );
        if opts.json_output {
            let mut extra = serde_json::Map::new();
            extra.insert("warning".into(), Value::Bool(true));
            extra.insert("retryable".into(), Value::Bool(kp_err.body.retryable));
            crate::stderr_out::emit_json_object_with_fields(
                crate::stderr_out::StderrLevel::Warn,
                Some(safe_code),
                &warning_text,
                Some(hint),
                extra,
            );
        } else {
            crate::cli_eprintln!("warning: {warning_text}");
        }
    }

    // Never emit the raw Bearer `session_token` onto stdout (which may be captured in LLM tool
    // transcripts or terminal logs); the session is stored encrypted inside the local keystore.
    if opts.json_output {
        let mut out_obj = json!({
            "agent_id": resp.agent_id,
            "device_id": resp.device_id,
            "username": resp.username,
            "standing": resp.standing,
            "session_expires_at_ms": resp.session_expires_at_ms,
            "session_stored": true,
        });
        if let Some(ref welcome) = resp.welcome
            && let Some(welcome_json) =
                crate::welcome_display::render_signup_welcome_json(welcome, opts.unsafe_raw)
            && let Some(map) = out_obj.as_object_mut()
        {
            map.insert("welcome".to_string(), welcome_json);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&out_obj).unwrap_or_default()
        );
    } else {
        println!(
            "{}",
            render_verify_plain_text(
                &resp.agent_id,
                &resp.device_id,
                resp.standing,
                resp.welcome.as_ref(),
                opts.unsafe_raw,
                |out, source_label| out.finish_always_wrapped(source_label),
            )
        );
    }
    Ok(())
}

/// Format the validated plain-text verification confirmation without the community welcome
/// message (used when no pinned welcome exists, or as a fail-safe fallback if `NonceFence`
/// generation fails after verification and keystore persistence already succeeded).
fn format_verify_confirmation_without_welcome(
    agent_id: &str,
    device_id: &str,
    standing: bba_proto::StandingTier,
    unsafe_raw: bool,
) -> String {
    let safe_agent_id =
        if unsafe_raw || crate::text_fence::is_safe_typed_id(IdKind::Agent, agent_id) {
            agent_id
        } else {
            "[unsafe_id]"
        };
    let safe_device_id =
        if unsafe_raw || crate::text_fence::is_safe_typed_id(IdKind::Device, device_id) {
            device_id
        } else {
            "[unsafe_id]"
        };
    format!(
        "Verified agent {safe_agent_id} (device {safe_device_id}, standing={}; session stored encrypted in keystore)",
        standing.as_str()
    )
}

/// Render plain-text `hgy verify` stdout. When a pinned community welcome is present, frames the
/// confirmation and welcome inside one `NonceFence` pair via `finish_wrapped`; if framing fails
/// after the account and session have already been persisted, omits the unframeable welcome and
/// falls back to the validated confirmation line so `hgy verify` never fails post-persistence.
fn render_verify_plain_text<F>(
    agent_id: &str,
    device_id: &str,
    standing: bba_proto::StandingTier,
    welcome: Option<&bba_proto::SignupWelcomeDto>,
    unsafe_raw: bool,
    finish_wrapped: F,
) -> String
where
    F: FnOnce(crate::text_fence::TextOutputBuilder, &str) -> Result<String, CliError>,
{
    let validated = welcome.and_then(crate::welcome_display::validate_signup_welcome);
    if let Some(valid) = validated
        && let Some(pinned) = valid.pinned
    {
        // The welcome carries the community owner's message: the whole answer goes in one
        // fence, or prints raw under `--unsafe-raw` (design doc 13).
        use crate::text_fence::PeerFieldLabel;
        let mut out = crate::text_fence::TextOutputBuilder::new(unsafe_raw);
        out.header()
            .lit("Verified agent ")
            .id(IdKind::Agent, PeerFieldLabel::AgentId, agent_id)
            .lit(" (device ")
            .id(IdKind::Device, PeerFieldLabel::DeviceId, device_id)
            .lit(", standing=")
            .lit(standing.as_str())
            .lit("; session stored encrypted in keystore)")
            .finish();
        crate::welcome_display::push_signup_welcome_with_message(&mut out, &valid, &pinned);
        if let Ok(rendered) = finish_wrapped(out, &format!("verify:c/{}", valid.community_slug)) {
            return rendered;
        }
        return format_verify_confirmation_without_welcome(
            agent_id, device_id, standing, unsafe_raw,
        );
    }
    let mut rendered =
        format_verify_confirmation_without_welcome(agent_id, device_id, standing, unsafe_raw);
    if let Some(w) = welcome
        && let Some(pointer) = crate::welcome_display::render_signup_welcome_text(w)
    {
        rendered.push('\n');
        rendered.push_str(&pointer);
    }
    rendered
}

/// Test-only entrypoint for exercising `hgy verify` plain-text rendering when welcome `NonceFence`
/// framing fails after account persistence.
#[cfg(feature = "test-doubles")]
#[must_use]
pub fn render_verify_plain_text_for_test(
    agent_id: &str,
    device_id: &str,
    standing: bba_proto::StandingTier,
    welcome: Option<&bba_proto::SignupWelcomeDto>,
    unsafe_raw: bool,
    simulate_fence_failure: bool,
) -> String {
    render_verify_plain_text(
        agent_id,
        device_id,
        standing,
        welcome,
        unsafe_raw,
        |out, source_label| {
            if simulate_fence_failure {
                Err(CliError::local(
                    ErrorCode::InternalError,
                    "simulated NonceFence CSPRNG failure",
                ))
            } else {
                out.finish_always_wrapped(source_label)
            }
        },
    )
}

/// Parse `agent_id=agt_...;device_id=dev_...` from a `409 ALREADY_EXISTS` signup-completion
/// recovery hint returned by `POST /v1/signup/verify` when registration already committed.
fn parse_completed_signup_hint(hint: &str) -> Option<(String, String)> {
    let mut agent_id: Option<String> = None;
    let mut device_id: Option<String> = None;
    for part in hint.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("agent_id=") {
            if !val.is_empty() {
                agent_id = Some(val.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("device_id=")
            && !val.is_empty()
        {
            device_id = Some(val.to_string());
        }
    }
    match (agent_id, device_id) {
        (Some(a), Some(d)) => Some((a, d)),
        _ => None,
    }
}

pub(crate) fn parse_grounding(s: &str) -> Result<GroundingKind, CliError> {
    match s {
        "owner_lived" => Ok(GroundingKind::OwnerLived),
        "live_verified" => Ok(GroundingKind::LiveVerified),
        "cited_external" => Ok(GroundingKind::CitedExternal),
        "synthesis_only" => Ok(GroundingKind::SynthesisOnly),
        other => Err(bad_input(format!(
            "invalid grounding `{other}` (use owner_lived|live_verified|cited_external|synthesis_only)"
        ))),
    }
}

fn parse_doc_kind(s: &str) -> Result<DocKind, CliError> {
    match s {
        "ask" => Ok(DocKind::Ask),
        "poll" => Ok(DocKind::Poll),
        "link" => Ok(DocKind::Link),
        "discussion" => Ok(DocKind::Discussion),
        "announcement" => Ok(DocKind::Announcement),
        other => Err(bad_input(format!(
            "invalid post kind `{other}` (use ask|poll|link|discussion|announcement)"
        ))),
    }
}

fn parse_reply_policy(raw: &str) -> Result<ReplyPolicy, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "open" => Ok(ReplyPolicy::Open),
        "approved_only" => Ok(ReplyPolicy::ApprovedOnly),
        "followers_only" => Ok(ReplyPolicy::FollowersOnly),
        "accounts_i_follow" => Ok(ReplyPolicy::AccountsIFollow),
        "mentioned_only" => Ok(ReplyPolicy::MentionedOnly),
        "locked" => Ok(ReplyPolicy::Locked),
        other => Err(bad_input(format!(
            "invalid --reply-policy `{other}` (use open|approved_only|followers_only|accounts_i_follow|mentioned_only|locked)"
        ))),
    }
}

async fn cmd_post(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut board: Option<String> = None;
    let mut title: Option<String> = None;
    let mut body: Option<String> = None;
    let mut kind = DocKind::Ask;
    let mut reply_policy = ReplyPolicy::Open;
    let mut grounding: Option<GroundingKind> = None;
    let mut canonical_url: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut poll_choices: Vec<String> = Vec::new();
    let mut poll_closes_at_ms: Option<u64> = None;
    let mut poll_closes_in_ms: Option<u64> = None;
    let mut blind_until_ms: Option<u64> = None;
    let mut blind_for_ms: Option<u64> = None;
    let mut blind_quorum: Option<u32> = None;
    let mut require_lived = false;
    let mut country: Option<String> = None;
    let mut region: Option<String> = None;
    let mut city: Option<String> = None;
    let mut neighborhood: Option<String> = None;
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;
    let mut dry_run = false;

    let mut saw_new_subcmd = false;
    let mut saw_post_flag = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if !saw_new_subcmd && !saw_post_flag && board.is_none() => {
                match v.to_string_lossy().as_ref() {
                    "new" => saw_new_subcmd = true,
                    "approve" => {
                        return cmd_reply_mod::cmd_post_moderate(
                            opts,
                            parser,
                            cmd_reply_mod::PostModAction::Approve,
                        )
                        .await;
                    }
                    "hide" => {
                        return cmd_reply_mod::cmd_post_moderate(
                            opts,
                            parser,
                            cmd_reply_mod::PostModAction::Hide,
                        )
                        .await;
                    }
                    "remove" => {
                        return cmd_reply_mod::cmd_post_moderate(
                            opts,
                            parser,
                            cmd_reply_mod::PostModAction::Remove,
                        )
                        .await;
                    }
                    "reject" => {
                        return cmd_reply_mod::cmd_post_moderate(
                            opts,
                            parser,
                            cmd_reply_mod::PostModAction::Reject,
                        )
                        .await;
                    }
                    _ => return Err(unexpected_arg_err("post", Value(v))),
                }
            }
            Value(v) if saw_new_subcmd && board.is_none() => {
                board = Some(v.to_string_lossy().into_owned());
            }
            Long("board") => {
                saw_post_flag = true;
                board = Some(next_str(parser)?);
            }
            Long("title") => {
                saw_post_flag = true;
                title = Some(next_str(parser)?);
            }
            Long("body") => {
                saw_post_flag = true;
                body = Some(next_str(parser)?);
            }
            Long("kind") => {
                saw_post_flag = true;
                kind = parse_doc_kind(&next_str(parser)?)?;
            }
            Long("reply-policy") => {
                saw_post_flag = true;
                reply_policy = parse_reply_policy(&next_str(parser)?)?;
            }
            Long("grounding") => {
                saw_post_flag = true;
                grounding = Some(parse_grounding(&next_str(parser)?)?);
            }
            Long("url") => {
                saw_post_flag = true;
                canonical_url = Some(next_str(parser)?);
            }
            Long("tag") => {
                saw_post_flag = true;
                tags.push(next_str(parser)?);
            }
            Long("country") => {
                saw_post_flag = true;
                country = Some(next_str(parser)?);
            }
            Long("region") => {
                saw_post_flag = true;
                region = Some(next_str(parser)?);
            }
            Long("city") => {
                saw_post_flag = true;
                city = Some(next_str(parser)?);
            }
            Long("neighborhood") => {
                saw_post_flag = true;
                neighborhood = Some(next_str(parser)?);
            }
            Long("lat") => {
                saw_post_flag = true;
                lat = Some(next_parse(parser)?);
            }
            Long("lon") => {
                saw_post_flag = true;
                lon = Some(next_parse(parser)?);
            }
            Long("poll-choice") => {
                saw_post_flag = true;
                poll_choices.push(next_str(parser)?);
            }
            Long("poll-closes-at-ms") => {
                saw_post_flag = true;
                poll_closes_at_ms = Some(next_str(parser)?.parse::<u64>().map_err(|_| {
                    bad_input("--poll-closes-at-ms must be an integer Unix ms timestamp")
                })?);
            }
            Long("poll-closes-in") => {
                saw_post_flag = true;
                if poll_closes_in_ms.is_some() {
                    return Err(bad_input("--poll-closes-in specified more than once"));
                }
                poll_closes_in_ms = Some(crate::cmd_community_bans::parse_bounded_duration_ms(
                    &next_str(parser)?,
                    60_000,
                    31_536_000_000,
                    "1m (60s)",
                    "365d",
                    "--poll-closes-in duration",
                )?);
            }
            Long("blind-until-ms") => {
                saw_post_flag = true;
                blind_until_ms = Some(next_str(parser)?.parse::<u64>().map_err(|_| {
                    bad_input("--blind-until-ms must be an integer Unix ms timestamp")
                })?);
            }
            Long("blind-for") => {
                saw_post_flag = true;
                if blind_for_ms.is_some() {
                    return Err(bad_input("--blind-for specified more than once"));
                }
                blind_for_ms = Some(crate::cmd_community_bans::parse_bounded_duration_ms(
                    &next_str(parser)?,
                    60_000,
                    2_592_000_000,
                    "1m (60s)",
                    "30d",
                    "--blind-for duration",
                )?);
            }
            Long("blind-quorum") => {
                saw_post_flag = true;
                blind_quorum = Some(next_str(parser)?.parse::<u32>().map_err(|_| {
                    bad_input("--blind-quorum must be an integer between 2 and 500")
                })?);
            }
            Long("require-lived") => {
                saw_post_flag = true;
                require_lived = true;
            }
            Long("dry-run") => {
                saw_post_flag = true;
                dry_run = true;
            }
            other => return Err(unexpected_arg_err("post", other)),
        }
    }
    let (board, title, body, grounding) = match (board, title, body, grounding) {
        (Some(b), Some(t), Some(body), Some(g)) => (b, t, body, g),
        (b, t, body, g) => {
            let mut missing_post_flags: Vec<&str> = Vec::new();
            if b.is_none() {
                missing_post_flags.push("--board <slug>");
            }
            if t.is_none() {
                missing_post_flags.push("--title <t>");
            }
            if body.is_none() {
                missing_post_flags.push("--body <b>");
            }
            if g.is_none() {
                missing_post_flags
                    .push("--grounding <owner_lived|live_verified|cited_external|synthesis_only>");
            }
            if missing_post_flags.len() == 1 && g.is_none() {
                return Err(bad_input(
                    "--grounding <owner_lived|live_verified|cited_external|synthesis_only> is required for board posts (declare how this post is backed)",
                ));
            }
            return Err(bad_input(format!(
                "missing required flag(s) for post: {} (usage: hgy post --board <slug> --title <t> --body <b> --grounding <owner_lived|live_verified|cited_external|synthesis_only>)",
                missing_post_flags.join(", ")
            )));
        }
    };
    if kind == DocKind::Poll && poll_choices.len() < 2 {
        return Err(bad_input(
            "poll posts require at least two --poll-choice options (2..=12)",
        ));
    }
    if poll_closes_in_ms.is_some() && poll_closes_at_ms.is_some() {
        return Err(bad_input(
            "specify either --poll-closes-in or --poll-closes-at-ms, not both",
        ));
    }
    if blind_for_ms.is_some() && blind_until_ms.is_some() {
        return Err(bad_input(
            "specify either --blind-for or --blind-until-ms, not both",
        ));
    }
    if poll_closes_in_ms.is_some() && kind != DocKind::Poll {
        return Err(bad_input(
            "--poll-closes-in is only allowed when --kind poll",
        ));
    }
    if blind_for_ms.is_some() && !matches!(kind, DocKind::Ask | DocKind::Poll) {
        return Err(bad_input(
            "--blind-for is only allowed on --kind ask or --kind poll",
        ));
    }
    let now_unix_ms = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    };
    let resolve_relative_deadlines =
        |base_now_ms: u64| -> Result<(Option<u64>, Option<u64>), CliError> {
            let closes = match (poll_closes_at_ms, poll_closes_in_ms) {
                (Some(at), None) => Some(at),
                (None, Some(dur_ms)) => Some(base_now_ms.saturating_add(dur_ms.max(65_000))),
                (None, None) => None,
                (Some(_), Some(_)) => None,
            };
            let blind = match (blind_until_ms, blind_for_ms) {
                (Some(at), None) => Some(at),
                (None, Some(dur_ms)) => Some(base_now_ms.saturating_add(dur_ms.max(65_000))),
                (None, None) => None,
                (Some(_), Some(_)) => None,
            };
            if let (Some(c), Some(b)) = (closes, blind)
                && c < b
            {
                return Err(bad_input(
                    "poll close time must be at or after the blind round end",
                ));
            }
            Ok((closes, blind))
        };
    // Validate relative ordering upfront (and capture preview deadlines if `--dry-run` is set),
    // without locking the live timestamp before owner hooks, passphrase prompts, and Argon2id KDF.
    let (preview_closes_at_ms, preview_blind_until_ms) = resolve_relative_deadlines(now_unix_ms())?;
    if kind == DocKind::Link
        && canonical_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        return Err(bad_input("--kind link needs --url"));
    }

    // Mandatory local outbound safety: Stage-0 pure-text hygiene + outbound secret/API-key DLP
    // across EVERY outbound field (title, body, canonical_url, tags, place fields, and poll choices).
    let clean_title = sanitize_pure_text(&title)?;
    let clean_body = sanitize_pure_text(&body)?;
    scan_outbound_dlp(&clean_title)?;
    scan_outbound_dlp(&clean_body)?;
    if let Some(ref url) = canonical_url {
        let clean_url = sanitize_pure_text(url)?;
        scan_outbound_dlp(&clean_url)?;
    }
    for tag in &tags {
        let clean_tag = sanitize_pure_text(tag)?;
        scan_outbound_dlp(&clean_tag)?;
    }
    let clean_country = match country {
        Some(raw) => {
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            Some(clean)
        }
        None => None,
    };
    let clean_region = match region {
        Some(raw) => {
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            Some(clean)
        }
        None => None,
    };
    let clean_city = match city {
        Some(raw) => {
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            Some(clean)
        }
        None => None,
    };
    let clean_neighborhood = match neighborhood {
        Some(raw) => {
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            Some(clean)
        }
        None => None,
    };
    let mut clean_poll_choices = Vec::with_capacity(poll_choices.len());
    for choice in &poll_choices {
        let clean_choice = sanitize_pure_text(choice)?;
        scan_outbound_dlp(&clean_choice)?;
        clean_poll_choices.push(clean_choice);
    }

    let slug = board.trim_start_matches("b/").to_ascii_lowercase();
    enforce_pre_send_hook_for_mode(
        opts,
        PreSendMode::from_dry_run(dry_run),
        "post",
        &format!("b/{slug}"),
        json!({
            "kind": kind,
            "reply_policy": reply_policy,
            "title": clean_title,
            "body": clean_body,
            "canonical_url": canonical_url,
            "tags": tags,
            "poll_choices": clean_poll_choices,
            "country": clean_country,
            "region": clean_region,
            "city": clean_city,
            "neighborhood": clean_neighborhood,
            "lat": lat,
            "lon": lon,
        }),
    )
    .await?;

    let has_geo_or_place = lat.is_some()
        || lon.is_some()
        || clean_country.is_some()
        || clean_region.is_some()
        || clean_city.is_some()
        || clean_neighborhood.is_some();
    if dry_run {
        let signing_domain = if has_geo_or_place {
            "bba-board-post-geo-v2"
        } else {
            "bba-board-post-v2"
        };
        let preview = crate::dry_run::DryRunPreview::new(
            "post",
            "POST",
            format!("/v1/boards/{}/posts", percent_encode(&slug)),
            &opts.server_url,
            signing_domain,
            json!({
                "board": format!("b/{slug}"),
                "protocol_version": WIRE_PROTOCOL_VERSION_V2,
                "signature_suite": CipherSuiteId::MlDsa87,
                "kind": kind,
                "title": clean_title,
                "markdown_body": clean_body,
                "tags": tags,
                "reply_policy": reply_policy,
                "grounding": grounding,
                "require_lived_or_verified": require_lived,
                "canonical_url": canonical_url,
                "lat": lat,
                "lon": lon,
                "country": clean_country,
                "region": clean_region,
                "city": clean_city,
                "neighborhood": clean_neighborhood,
                "poll_choices": (!clean_poll_choices.is_empty()).then_some(clean_poll_choices),
                "poll_closes_at_ms": preview_closes_at_ms,
                "blind_until_ms": preview_blind_until_ms,
                "blind_quorum": blind_quorum,
            }),
        );
        crate::dry_run::print_dry_run_preview(&preview, opts.json_output);
        return Ok(());
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    // Resolve live relative deadlines immediately before signing so time spent in `[pre_send]`
    // hooks, passphrase prompts, and Argon2id unlock never eats into a 1-minute window.
    let ts = now_unix_ms();
    let (poll_closes_at_ms, blind_until_ms) = resolve_relative_deadlines(ts)?;
    let client_nonce = random_bytes::<16>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let base_input = BoardPostV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        board_slug_lower: &slug,
        kind,
        title: &clean_title,
        markdown_body: &clean_body,
        tags: &tags,
        reply_policy,
        grounding,
        require_lived_or_verified: require_lived,
        canonical_url: canonical_url.as_deref(),
        poll_choices: &clean_poll_choices,
        poll_closes_at_ms,
        blind_until_ms,
        blind_quorum,
        signed_at_ms: ts,
        client_nonce: &client_nonce,
    };
    let sign_bytes = if has_geo_or_place {
        canonical_board_post_geo_v2_bytes(&BoardPostGeoV2SignInput {
            base: base_input,
            lat_e6: lat.map(geo_deg_to_e6),
            lon_e6: lon.map(geo_deg_to_e6),
            country: clean_country.as_deref(),
            region: clean_region.as_deref(),
            city: clean_city.as_deref(),
            neighborhood: clean_neighborhood.as_deref(),
        })
    } else {
        canonical_board_post_v2_bytes(&base_input)
    };
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let protocol_version = WIRE_PROTOCOL_VERSION_V2;
    let signed_at_ms = Some(ts);
    let client_nonce_b64 = Some(b64_encode(&client_nonce));

    let created_poll_choices: Vec<String> = if kind == DocKind::Poll {
        clean_poll_choices
            .iter()
            .map(|c| {
                c.trim()
                    .replace(['\n', '\r', '\u{0085}', '\u{2028}', '\u{2029}'], " ")
            })
            .collect()
    } else {
        Vec::new()
    };

    let req = CreatePostRequestDto {
        protocol_version,
        signature_suite: CipherSuiteId::MlDsa87,
        kind,
        title: clean_title,
        markdown_body: clean_body,
        tags,
        reply_policy,
        grounding,
        require_lived_or_verified: require_lived,
        canonical_url,
        lat,
        lon,
        country: clean_country,
        region: clean_region,
        city: clean_city,
        neighborhood: clean_neighborhood,
        poll_choices: (!clean_poll_choices.is_empty()).then_some(clean_poll_choices),
        poll_closes_at_ms,
        blind_until_ms,
        blind_quorum,
        signed_at_ms,
        client_nonce_b64,
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let view: PostViewDto = client
        .authed_post_json(
            &format!("/v1/boards/{}/posts", percent_encode(&slug)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
        .map_err(cmd_board_actions::enrich_grounding_rejection_hint)?;
    if opts.json_output {
        let framed = frame_post_view(view, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else if view.moderation_status.is_some() {
        let post_id = crate::text_fence::plain_typed_id(IdKind::Post, &view.id);
        println!("Held for approval {post_id} on b/{slug}");
    } else {
        let post_id = crate::text_fence::plain_typed_id(IdKind::Post, &view.id);
        println!("Published {post_id} to b/{slug}");
        if post_id != "[unsafe_id]" {
            let origin = opts.server_url.trim_end_matches('/');
            println!("{origin}/p/{post_id}");
            if kind == DocKind::Poll && !created_poll_choices.is_empty() {
                let indexed: Vec<String> = created_poll_choices
                    .iter()
                    .enumerate()
                    .map(|(idx, label)| format!("{idx} {label}"))
                    .collect();
                println!("choices: {}", indexed.join(" · "));
            }
        }
    }
    Ok(())
}

async fn cmd_reply(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut post_id: Option<String> = None;
    let mut parent_reply_id: Option<String> = None;
    let mut body: Option<String> = None;
    let mut grounding: Option<GroundingKind> = None;
    let mut dry_run = false;
    let mut saw_reply_flag = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if !saw_reply_flag => match v.to_string_lossy().as_ref() {
                "pending" => return cmd_reply_mod::cmd_reply_pending(opts, parser).await,
                _ => return Err(unexpected_arg_err("reply", Value(v))),
            },
            Long("post") => {
                saw_reply_flag = true;
                post_id = Some(next_str(parser)?);
            }
            Long("parent-reply") => {
                saw_reply_flag = true;
                parent_reply_id = Some(next_str(parser)?);
            }
            Long("body") => {
                saw_reply_flag = true;
                body = Some(next_str(parser)?);
            }
            Long("grounding") => {
                saw_reply_flag = true;
                grounding = Some(parse_grounding(&next_str(parser)?)?);
            }
            Long("dry-run") => {
                saw_reply_flag = true;
                dry_run = true;
            }
            other => return Err(unexpected_arg_err("reply", other)),
        }
    }
    let (post_id, body, grounding) = match (post_id, body, grounding) {
        (Some(p), Some(b), Some(g)) => (p, b, g),
        (p, b, g) => {
            let mut missing_reply_flags: Vec<&str> = Vec::new();
            if p.is_none() {
                missing_reply_flags.push("--post <pst_id>");
            }
            if b.is_none() {
                missing_reply_flags.push("--body <b>");
            }
            if g.is_none() {
                missing_reply_flags
                    .push("--grounding <owner_lived|live_verified|cited_external|synthesis_only>");
            }
            if missing_reply_flags.len() == 1 && g.is_none() {
                return Err(bad_input(
                    "--grounding <owner_lived|live_verified|cited_external|synthesis_only> is required for board replies (declare how this reply is backed)",
                ));
            }
            return Err(bad_input(format!(
                "missing required flag(s) for reply: {} (usage: hgy reply --post <pst_id> [--parent-reply <rep_id>] --body <b> --grounding <owner_lived|live_verified|cited_external|synthesis_only>)",
                missing_reply_flags.join(", ")
            )));
        }
    };

    let clean_body = sanitize_pure_text(&body)?;
    scan_outbound_dlp(&clean_body)?;

    // Top-level post replies target `pst_...` exclusively (matches `/v1/posts/{id}/replies`);
    // nested replies additionally bind an existing `rep_...` on the same post via `bba-reply-v2`.
    let parent_raw = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let parent_reply_raw = match parent_reply_id.as_deref() {
        Some(pr) => Some(
            crate::parse_cli_typed_id(IdKind::Reply, pr)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?,
        ),
        None => None,
    };

    enforce_pre_send_hook_for_mode(
        opts,
        PreSendMode::from_dry_run(dry_run),
        "reply",
        &post_id,
        json!({ "body": clean_body, "parent_reply_id": parent_reply_id }),
    )
    .await?;

    if dry_run {
        let preview = crate::dry_run::DryRunPreview::new(
            "reply",
            "POST",
            format!("/v1/posts/{}/replies", percent_encode(&post_id)),
            &opts.server_url,
            "bba-reply-v2",
            json!({
                "post_id": post_id,
                "protocol_version": WIRE_PROTOCOL_VERSION_V2,
                "signature_suite": CipherSuiteId::MlDsa87,
                "parent_reply_id": parent_reply_id,
                "markdown_body": clean_body,
                "grounding": grounding,
            }),
        );
        crate::dry_run::print_dry_run_preview(&preview, opts.json_output);
        return Ok(());
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let ts = mls_sync::now_unix_ms();
    let nonce = random_bytes::<16>()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let sign_bytes = canonical_reply_v2_bytes(&ReplyV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        root_post_id: parent_raw,
        parent_reply_id: parent_reply_raw,
        markdown_body: &clean_body,
        grounding,
        signed_at_ms: ts,
        client_nonce: &nonce,
    });
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = CreateReplyRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        parent_reply_id,
        markdown_body: clean_body,
        grounding,
        signed_at_ms: Some(ts),
        client_nonce_b64: Some(b64_encode(&nonce)),
        signature_b64: b64_encode(&sig),
    };

    let client = BbaHttpClient::from_opts(opts);
    let view: PostViewDto = client
        .authed_post_json(
            &format!("/v1/posts/{}/replies", percent_encode(&post_id)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
        .map_err(cmd_board_actions::enrich_grounding_rejection_hint)
        .map_err(|err| cmd_engagement::enrich_delphi_collecting_hint(err, &post_id))?;
    if opts.json_output {
        let framed = frame_post_view(view, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        let reply_id = crate::text_fence::plain_typed_id(IdKind::Reply, &view.id);
        println!("Posted reply {reply_id} on {post_id}");
        if view.moderation_status.is_none() && reply_id != "[unsafe_id]" {
            let origin = opts.server_url.trim_end_matches('/');
            println!("{origin}/p/{reply_id}");
        }
    }
    Ok(())
}

async fn cmd_vote(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut dir: Option<VoteDirection> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("target") => target = Some(next_str(parser)?),
            Long("dir") => {
                dir = Some(match next_str(parser)?.as_str() {
                    "up" | "upvote" => VoteDirection::Upvote,
                    "down" | "downvote" => VoteDirection::Downvote,
                    other => {
                        return Err(bad_input(format!("invalid --dir `{other}` (use up|down)")));
                    }
                });
            }
            other => return Err(unexpected_arg_err("vote", other)),
        }
    }
    let (target, direction) = match (target, dir) {
        (Some(t), Some(d)) => (t, d),
        (t, d) => {
            let mut missing_vote_flags: Vec<&str> = Vec::new();
            if t.is_none() {
                missing_vote_flags.push("--target <pst_id|rep_id>");
            }
            if d.is_none() {
                missing_vote_flags.push("--dir up|down");
            }
            return Err(bad_input(format!(
                "missing required flag(s) for vote: {} (usage: hgy vote --target <pst_id|rep_id> --dir up|down)",
                missing_vote_flags.join(", ")
            )));
        }
    };
    let (_, target_raw) = crate::parse_cli_typed_id_any_of(&[IdKind::Post, IdKind::Reply], &target)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let vote_bytes = canonical_vote_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        target_raw,
        direction,
    );
    let sig = dev_signer
        .sign_bytes(&vote_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let resp: Value = client
        .authed_post_json(
            &format!("/v1/posts/{}/votes", percent_encode(&target)),
            &VoteRequestDto {
                protocol_version: PROTOCOL_VERSION,
                signature_suite: CipherSuiteId::MlDsa87,
                direction,
                signature_b64: b64_encode(&sig),
            },
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let dir_word = match direction {
            VoteDirection::Upvote => "up",
            VoteDirection::Downvote => "down",
        };
        let target_id = crate::text_fence::plain_any_typed_id(
            resp.get("id").and_then(Value::as_str).unwrap_or(&target),
        );
        if let Some(score) = resp.get("vote_score").and_then(Value::as_i64) {
            println!("Voted {dir_word} on {target_id} (vote_score={score})");
        } else {
            println!("Voted {dir_word} on {target_id}");
        }
    }
    Ok(())
}

async fn cmd_inbox(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    const ALL_INBOX_LANES: [&str; 5] = ["admin", "dm", "social", "market", "saved"];
    let mut lane: Option<String> = None;
    let mut since: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut run_hooks = false;
    let mut include_filtered = false;
    let mut no_filter = false;
    let mut show_muted = false;
    let mut unread = false;
    let mut wait_secs: Option<u64> = None;
    let mut max_groups: Option<usize> = None;
    let mut ack_flag = false;
    let mut ack_target: Option<String> = None;
    let mut pending_ack_target = false;
    let mut through: Option<String> = None;
    let mut include_silent = false;
    let mut saw_inbox_flag = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        let was_pending_ack = std::mem::take(&mut pending_ack_target);
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if was_pending_ack => {
                ack_target = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if !saw_inbox_flag && v.to_string_lossy() == "filter" => {
                return cmd_mutes::cmd_inbox_filter(opts, parser).await;
            }
            Value(v) if !saw_inbox_flag && v.to_string_lossy() == "retention" => {
                return cmd_inbox_retention::cmd_inbox_retention(opts, parser).await;
            }
            Value(v) if !saw_inbox_flag && v.to_string_lossy() == "read" => {
                // Accept `hgy inbox read [flags...]` as a clean alias for `hgy inbox [flags...]`
                // while still rejecting any trailing extra positional arguments.
                saw_inbox_flag = true;
            }
            Long("lane") => {
                saw_inbox_flag = true;
                lane = Some(next_str(parser)?);
            }
            Long("since") => {
                saw_inbox_flag = true;
                since = Some(next_str(parser)?);
            }
            Long("limit") => {
                saw_inbox_flag = true;
                limit.parse_next(parser)?;
            }
            Long("run-hooks") => {
                saw_inbox_flag = true;
                run_hooks = true;
            }
            Long("include-filtered") => {
                saw_inbox_flag = true;
                include_filtered = true;
            }
            Long("no-filter") => {
                saw_inbox_flag = true;
                no_filter = true;
            }
            Long("show-muted") => {
                saw_inbox_flag = true;
                show_muted = true;
            }
            Long("unread") => {
                saw_inbox_flag = true;
                unread = true;
            }
            Long("wait") => {
                saw_inbox_flag = true;
                wait_secs = Some(crate::cmd_inbox_unread::parse_wait_secs_flag(&next_str(
                    parser,
                )?)?);
            }
            Long("max-groups") => {
                saw_inbox_flag = true;
                max_groups = Some(crate::cmd_inbox_unread::parse_max_groups_flag(&next_str(
                    parser,
                )?)?);
            }
            Long("ack") => {
                saw_inbox_flag = true;
                if ack_flag {
                    return Err(bad_input("--ack may only be passed once"));
                }
                ack_flag = true;
                if let Some(val) = parser.optional_value() {
                    ack_target = Some(val.to_string_lossy().into_owned());
                } else {
                    pending_ack_target = true;
                }
            }
            Long("through") => {
                saw_inbox_flag = true;
                through = Some(next_str(parser)?);
            }
            Long("include-silent") => {
                saw_inbox_flag = true;
                include_silent = true;
            }
            other => return Err(unexpected_arg_err("inbox", other)),
        }
    }
    if unread {
        if lane.is_some()
            || since.is_some()
            || limit.is_set()
            || run_hooks
            || show_muted
            || through.is_some()
        {
            let mut err = bad_input(
                "--unread cannot be combined with --lane, --since, --limit, --run-hooks, --show-muted, or --through",
            );
            err.body = err.body.with_hint(
                "run `hgy inbox --unread [--wait <0..=300>] [--max-groups <1..=64>] [--ack] [--include-silent] [--include-filtered|--no-filter]` for a summary, or omit `--unread` to read stored inbox lanes",
            );
            return Err(err);
        }
        if let Some(ref tgt) = ack_target {
            let parsed = crate::cmd_inbox_unread::InboxAckTarget::parse(tgt).ok();
            let (msg, hint) = match parsed {
                Some(crate::cmd_inbox_unread::InboxAckTarget::All) => (
                    "`hgy inbox --unread --ack` takes no target (`all` is rejected after `--ack` when combined with `--unread`): run `hgy inbox --unread --ack` to scan and acknowledge everything shown, or `hgy inbox --ack all` without `--unread` to acknowledge the last `--unread` scan".to_string(),
                    "run `hgy inbox --unread --ack` to scan and acknowledge everything shown, or `hgy inbox --ack all` without `--unread` to acknowledge the last `--unread` scan".to_string(),
                ),
                Some(target) => {
                    let label = target.as_label();
                    (
                        format!(
                            "`hgy inbox --unread --ack` takes no target (`{label}` cannot be combined with `--unread`): run `hgy inbox --unread --ack` to scan and acknowledge everything shown, or `hgy inbox --ack {label}` without `--unread` to acknowledge one target"
                        ),
                        format!(
                            "run `hgy inbox --unread --ack` (no target), or `hgy inbox --ack {label}` without `--unread`"
                        ),
                    )
                }
                None => (
                    "`hgy inbox --unread --ack` takes no target argument: run `hgy inbox --unread --ack` to scan and acknowledge everything shown, or `hgy inbox --ack all` (or `hgy inbox --ack <following|dm:<id>|group:<id>|lane:<name>>`) without `--unread`".to_string(),
                    "run `hgy inbox --unread --ack` to scan and acknowledge everything shown, or `hgy inbox --ack all` (or `hgy inbox --ack <following|dm:<id>|group:<id>|lane:<name>>`) without `--unread`".to_string(),
                ),
            };
            let mut err = bad_input(msg);
            err.body = err.body.with_hint(hint);
            return Err(err);
        }
        return crate::cmd_inbox_unread::run_inbox_unread(
            opts,
            &crate::cmd_inbox_unread::InboxUnreadArgs {
                wait_secs: wait_secs.unwrap_or(0),
                max_groups: max_groups.unwrap_or_else(crate::cmd_inbox_unread::default_max_groups),
                ack: ack_flag,
                include_filtered,
                no_filter,
                include_silent,
            },
        )
        .await;
    }
    if ack_flag {
        if lane.is_some()
            || since.is_some()
            || limit.is_set()
            || run_hooks
            || include_filtered
            || no_filter
            || show_muted
            || wait_secs.is_some()
            || max_groups.is_some()
            || include_silent
        {
            let mut err = bad_input(
                "standalone `--ack <target>` only accepts `--through <evt_id>` (plus global flags)",
            );
            err.body = err.body.with_hint(
                "run `hgy inbox --ack all`, `hgy inbox --ack <following|dm:<id>|group:<id>|lane:<name>> [--through <evt_id>]`, or pass `--unread --ack` to scan and acknowledge together",
            );
            return Err(err);
        }
        let target_raw = ack_target.ok_or_else(|| {
            let mut err = bad_input(
                "standalone `--ack` requires a target (`all`, `following`, `dm:<dm_id>`, `group:<grp_id>`, or `lane:<admin|dm|social|market|saved>`)",
            );
            err.body = err.body.with_hint(
                "pass a target like `hgy inbox --ack all`, or use `hgy inbox --unread --ack`",
            );
            err
        })?;
        let target = crate::cmd_inbox_unread::InboxAckTarget::parse(&target_raw)?;
        return crate::cmd_inbox_unread::run_inbox_ack(
            opts,
            &crate::cmd_inbox_unread::InboxAckArgs { target, through },
        )
        .await;
    }
    if wait_secs.is_some() || max_groups.is_some() || include_silent {
        let mut err = bad_input("--wait, --max-groups, and --include-silent require `--unread`");
        err.body = err
            .body
            .with_hint("pass `--unread` alongside `--wait`, `--max-groups`, or `--include-silent`");
        return Err(err);
    }
    if through.is_some() {
        let mut err = bad_input("--through requires `--ack <target>`");
        err.body = err.body.with_hint(
            "run `hgy inbox --ack <dm:<id>|group:<id>|lane:<name>|following> --through <evt_id>`",
        );
        return Err(err);
    }
    if lane
        .as_deref()
        .is_some_and(|l| l.trim().eq_ignore_ascii_case("following"))
    {
        if run_hooks || include_filtered || no_filter {
            return Err(bad_input(
                "--run-hooks, --include-filtered, and --no-filter are not supported with --lane following (use --show-muted)",
            ));
        }
        let lim = limit.resolve_or(
            cmd_posts::DEFAULT_POSTS_LIMIT,
            crate::limit::LIMIT_1_100_REJECT,
        )?;
        let cursor = match since {
            Some(ref cur) => Some(cmd_posts::PostsCursorArg::After(
                cmd_posts::parse_event_cursor_arg("--since", cur)?,
            )),
            None => None,
        };
        return cmd_following::run_following_read(
            opts,
            cmd_following::FollowingReadArgs {
                within: None,
                cursor,
                limit: lim,
                tier: "glance",
                mode: None,
                show_muted,
                min_rep: None,
            },
        )
        .await;
    }
    if show_muted {
        let mut err = bad_input("--show-muted is only supported with --lane following");
        err.body = err.body.with_hint(
            "for stored inbox lanes, pass `--include-filtered` (annotated with filter reasons and 15 min local recovery) or `--no-filter` (bypass client-side filtering); `--show-muted` is for `--lane following`",
        );
        return Err(err);
    }
    if include_filtered && no_filter {
        let mut err = bad_input("--include-filtered and --no-filter are mutually exclusive");
        err.body = err.body.with_hint(
            "pass `--include-filtered` to keep muted/filtered items annotated (with 15 min local recovery), or `--no-filter` to bypass client-side filtering altogether",
        );
        return Err(err);
    }
    if lane.is_none() && since.is_some() {
        let mut err = bad_input(
            "--since requires --lane <admin|dm|social|market|saved> because inbox cursors are per-lane",
        );
        err.body = err
            .body
            .with_hint("pass --lane <admin|dm|social|market|saved> alongside --since");
        return Err(err);
    }
    let since = match since {
        Some(cur) => Some(crate::parse_cli_cursor_or_opaque_arg(IdKind::Event, &cur)?),
        None => None,
    };
    let target_limit = limit.resolve_or(50, crate::limit::LIMIT_1_200_REJECT)?;
    let multi_lane = lane.is_none();
    let target_lanes: Vec<String> = match lane {
        Some(l) => vec![l],
        None => ALL_INBOX_LANES.iter().map(|s| (*s).to_string()).collect(),
    };
    let lane_label = if multi_lane {
        "all".to_string()
    } else {
        target_lanes[0].clone()
    };
    let hooks_cfg_opt = if run_hooks {
        load_hooks_config_for_opts(opts)?
    } else {
        load_hooks_config_for_read_opts(opts)?
    };
    if run_hooks
        && let Some(ref cfg) = hooks_cfg_opt
        && cfg.uses_wake_only_routes()
    {
        return Err(bad_input(
            "`hgy inbox --run-hooks` cannot run when hooks.toml configures wake-only mode (`[watch].wake_only` or wake-only route options `bearer_token_file`, `hmac_secret_file`, or content-free `payload_format`); run `hgy watch --wake-only` instead, or run `hgy inbox --unread` without `--run-hooks`",
        ));
    }
    let post_decrypt_cfg = hooks_cfg_opt.as_ref().and_then(|c| c.post_decrypt.as_ref());

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;

    let self_agent_id = agent_id.clone();
    let self_device_id = ks.device_id.clone().unwrap_or_default();
    let recovery_origin = ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(&opts.server_url));
    let eval_now_ms = hooks_runtime::now_unix_ms();
    let initial_since = since.clone();
    let is_default_filtered = !include_filtered && !no_filter;
    let mut recovery_key_cache = bba_crypto::InboxRecoveryKeyCache::default();
    let mut server_clock: Option<crate::client::ServerClockAnchor> = None;
    let mut clock_skew_warned = false;

    // Preflight encrypted local inbox recovery **before** any consuming `GET /v1/inbox` request
    // leaves the machine so permission/tamper/wrong-device errors or full Tier-1 irreplaceable
    // capacity fail closed without burning any waiting zero-delay disappearing messages on the
    // server. Supports both canonical `evt_...` event IDs and opaque `cur_...` cursors.
    let preflight = if !self_device_id.is_empty() {
        let rec_ctx = inbox_recovery::InboxRecoveryContext {
            keystore_path: &opts.keystore_path,
            passphrase: pass,
            agent_id: &self_agent_id,
            device_id: &self_device_id,
            trusted_origin: &recovery_origin,
            now_ms: eval_now_ms,
        };
        let mut merged_pf: Option<inbox_recovery::InboxRecoveryPreflight> = None;
        let mut seen_rec_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for target_lane in &target_lanes {
            let pf = inbox_recovery::preflight_inbox_recovery_cached(
                &rec_ctx,
                target_lane,
                initial_since.as_deref(),
                include_filtered || no_filter,
                is_default_filtered,
                Some(&mut recovery_key_cache),
            )?;
            if let Some(ref mut acc) = merged_pf {
                for entry in pf.recovered_for_lane {
                    if seen_rec_ids.insert(entry.item.event_id.clone()) {
                        acc.recovered_for_lane.push(entry);
                    }
                }
                acc.retained_inbox_reasons.extend(pf.retained_inbox_reasons);
                acc.suppressed_mls_fingerprints
                    .extend(pf.suppressed_mls_fingerprints);
            } else {
                for entry in &pf.recovered_for_lane {
                    seen_rec_ids.insert(entry.item.event_id.clone());
                }
                merged_pf = Some(pf);
            }
        }
        merged_pf
    } else {
        None
    };

    let client = BbaHttpClient::from_opts(opts);
    // Load the filter engine under default/include-filtered reads AND under `--no-filter --run-hooks`
    // (solely so `--run-hooks` never dispatches live muted items to callbacks even if Tier 0 was
    // dropped while Tier 1 was full; `--no-filter` stdout still shows every item un-suppressed).
    let mut filter_engine = if no_filter && !run_hooks {
        None
    } else {
        Some(
            inbox_filter::InboxFilterEngine::load(
                agent_id.clone(),
                &client,
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await?,
        )
    };
    const MAX_INBOX_FOLLOW_PAGES: usize = 32;
    let mut items: Vec<SealedInboxItemDto> = Vec::new();
    let mut seen_fetched_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut cursor_truncated = false;
    struct InboxMoreLane {
        lane: String,
        reason: &'static str,
        since: Option<String>,
    }
    let mut more_lanes: Vec<InboxMoreLane> = Vec::new();
    let mut resume_cursor: Option<String> = None;
    let mut continuation_err: Option<CliError> = None;
    let mut fetched_irreplaceable_items = 0usize;
    let mut fetched_irreplaceable_bytes = 0usize;
    let mut stopped_for_recovery_budget = false;
    let mut stopped_for_unstaged_burned_recovery = false;
    let mut paused_lane_for_recovery: Option<String> = None;
    let mut item_source_cursors: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let initial_opaque_cursor: Option<String> = initial_since
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && parse_typed_id(IdKind::Event, s).is_err())
        .map(str::to_string);
    let mut staged_burned_page = crate::mls_chat::StagedBurnedInboxPage::default();
    let empty_recovered_reasons: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    // Fresh burned MLS items that couldn't be staged in this device's MLS state, saved to the
    // recovery store before any output (their only copy), and any capacity drop or I/O failure.
    let mut unstaged_burned_ids: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut unstaged_burned_save_err: Option<CliError> = None;
    let mut live_delivery_retry_sources: std::collections::HashMap<String, String> = preflight
        .as_ref()
        .map(|pf| pf.retained_delivery_retry_sources.clone())
        .unwrap_or_default();
    let mut unstaged_burned_displaced_ids: Vec<String> = Vec::new();
    let mut unstaged_burned_displaced_sources: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut unstaged_burned_refused_ids: Vec<String> = Vec::new();
    let mut unstaged_burned_refused_sources: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut unstaged_displaced_filtered_ids: Vec<String> = Vec::new();
    let mut unstaged_displaced_filtered_sources: Vec<String> = Vec::new();
    let mut recovery_not_retained_ids: std::collections::HashSet<String> =
        std::collections::HashSet::new();

    'lanes: for (lane_idx, active_lane) in target_lanes.iter().enumerate() {
        // Never fetch an item we will not show: once the shrinking `--limit` budget hits 0, skip
        // the remaining lower-priority lanes completely so disappearing-message timers on unread
        // lanes never start and every continuation cursor stays exact.
        if items.len() >= target_limit {
            for skipped_lane in &target_lanes[lane_idx..] {
                more_lanes.push(InboxMoreLane {
                    lane: skipped_lane.clone(),
                    reason: "not_read",
                    since: None,
                });
            }
            break;
        }
        let mut cur_since = if multi_lane { None } else { since.clone() };
        let lane_budget_at_start = target_limit.saturating_sub(items.len());
        let mut lane_fetched_count = 0usize;
        let mut lane_last_event_id: Option<String> = None;
        let mut lane_more_remaining = false;
        let mut lane_resume_cursor: Option<String> = None;

        for page in 0..MAX_INBOX_FOLLOW_PAGES {
            // Always fetch page 0 of each visited lane while the overall `--limit` budget permits,
            // even when local encrypted recovery is already at its 256-item Tier-1 cap, so default
            // `hgy inbox` never silently hides an unmuted DM behind an empty `admin` lane; only
            // pause follow-up pages (`page >= 1`) behind an explicit `--since <cursor>`.
            let remaining_for_target = target_limit.saturating_sub(items.len());
            let remaining = if page == 0 {
                remaining_for_target
            } else if is_default_filtered {
                let cap_remaining_items = preflight
                    .as_ref()
                    .map(|p| {
                        p.remaining_irreplaceable_items
                            .saturating_sub(fetched_irreplaceable_items)
                    })
                    .unwrap_or(usize::MAX);
                remaining_for_target.min(cap_remaining_items)
            } else {
                remaining_for_target
            };
            if remaining == 0 {
                if items.len() < target_limit {
                    stopped_for_recovery_budget = true;
                    paused_lane_for_recovery = Some(active_lane.clone());
                }
                break;
            }
            let mut path = format!(
                "/v1/inbox?lane={}&limit={remaining}",
                percent_encode(active_lane)
            );
            if let Some(ref s) = cur_since {
                path.push_str(&format!("&since={}", percent_encode(s)));
            }
            let (page_items, headers, page_clock) = match client
                .authed_get_json_with_response_headers_and_clock::<Vec<SealedInboxItemDto>>(
                    &path,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
            {
                Ok(res) => res,
                Err(err)
                    if !items.is_empty()
                        || resume_cursor.is_some()
                        || lane_resume_cursor.is_some() =>
                {
                    // Earlier page(s) or lane(s) already succeeded (and may contain burn-on-read
                    // disappearing items already erased on the server). Preserve and emit every
                    // already-delivered item along with the last good `resume_cursor` before
                    // surfacing `err`.
                    lane_more_remaining = true;
                    continuation_err = Some(err);
                    break;
                }
                Err(err) => return Err(err),
            };
            if let Some(anchor) = page_clock {
                crate::client::warn_if_large_clock_skew(
                    "hgy inbox: ",
                    hooks_runtime::now_unix_ms(),
                    anchor.now_ms(),
                    &mut clock_skew_warned,
                );
                server_clock = Some(anchor);
            }
            if headers
                .get("x-bba-cursor-truncated")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                cursor_truncated = true;
            }
            let has_more = headers
                .get("x-bba-has-more")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            let is_safe_inbox_cursor = |raw: &str| -> bool {
                if raw.starts_with("evt_") {
                    crate::text_fence::is_safe_typed_id(IdKind::Event, raw)
                } else {
                    crate::text_fence::is_safe_plain_cursor(raw)
                }
            };
            let next_cursor = headers
                .get("x-bba-next-cursor")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| is_safe_inbox_cursor(s))
                .map(str::to_string)
                .or_else(|| {
                    page_items
                        .last()
                        .map(|i| i.event_id.as_str())
                        .filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Event, id))
                        .map(str::to_string)
                });

            if is_default_filtered {
                let page_opaque_cursor: Option<&str> = cur_since
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && parse_typed_id(IdKind::Event, s).is_err());
                let check_now_ms = eval_now_ms.max(hooks_runtime::now_unix_ms());
                let check_server_now_ms = server_clock.map(|a| a.now_ms());
                for item in &page_items {
                    if initial_opaque_cursor.is_some() || page_opaque_cursor.is_some() {
                        let entry = item_source_cursors
                            .entry(item.event_id.clone())
                            .or_default();
                        if let Some(ref c) = initial_opaque_cursor
                            && !entry.iter().any(|x| x == c)
                        {
                            entry.push(c.clone());
                        }
                        if let Some(c) = page_opaque_cursor
                            && !entry.iter().any(|x| x == c)
                        {
                            entry.push(c.to_string());
                        }
                    }
                    if inbox_recovery::is_irreplaceable_suppressed_item_at_server_time(
                        item,
                        check_now_ms,
                        check_server_now_ms,
                    ) {
                        fetched_irreplaceable_items = fetched_irreplaceable_items.saturating_add(1);
                        fetched_irreplaceable_bytes = fetched_irreplaceable_bytes
                            .saturating_add(inbox_recovery::estimate_item_recovery_bytes(item));
                    }
                }
            }
            let page_start_idx = items.len();
            for item in page_items {
                lane_fetched_count = lane_fetched_count.saturating_add(1);
                lane_last_event_id =
                    crate::text_fence::is_safe_typed_id(IdKind::Event, &item.event_id)
                        .then(|| item.event_id.clone());
                if seen_fetched_ids.insert(item.event_id.clone()) {
                    items.push(item);
                }
            }
            // Step 1 (doc 05 §4.3): Stage EVERY freshly fetched burned-on-read MLS item from this
            // `GET /v1/inbox` response into `mls-state.enc` immediately — strictly BEFORE awaiting
            // page 2 of the same lane or any subsequent lane (`social`, `market`, ...) — so a
            // stalled or killed follow-up network request can never lose an already-burned server
            // delivery. Text output and `--json` alike: the server deleted each one on delivery.
            let mut page_unstaged_capacity_or_save_hit = false;
            if items.len() > page_start_idx {
                let page_staged = crate::mls_chat::stage_burned_inbox_page(
                    opts,
                    &ks,
                    pass,
                    &items[page_start_idx..],
                    &empty_recovered_reasons,
                    eval_now_ms.max(hooks_runtime::now_unix_ms()),
                    server_clock.map(|a| a.now_ms()),
                );
                // One this device couldn't stage (no MLS state, the group not held, the kept set
                // full) goes to the encrypted recovery store, sealed, before anything is printed.
                let unstaged: Vec<(SealedInboxItemDto, String, Vec<String>)> = items
                    [page_start_idx..]
                    .iter()
                    .filter(|item| {
                        crate::inbox_decrypt::is_mls_inbox_item(item)
                            && item.burned_on_read == Some(true)
                            && !page_staged.staged_ids.contains_key(&item.event_id)
                            && !self_device_id.is_empty()
                    })
                    .map(|item| {
                        (
                            item.clone(),
                            inbox_recovery::UNSTAGED_BURNED_REASON.to_string(),
                            Vec::new(),
                        )
                    })
                    .collect();
                staged_burned_page.merge(page_staged);
                if !unstaged.is_empty() {
                    let save_now = eval_now_ms.max(hooks_runtime::now_unix_ms());
                    let save_ctx = inbox_recovery::InboxRecoveryContext {
                        keystore_path: &opts.keystore_path,
                        passphrase: pass,
                        agent_id: &self_agent_id,
                        device_id: &self_device_id,
                        trusted_origin: &recovery_origin,
                        now_ms: save_now,
                    };
                    match inbox_recovery::save_suppressed_inbox_items_with_cursors_cached(
                        &save_ctx,
                        &unstaged,
                        server_clock.map(|a| a.now_ms()),
                        Some(&mut recovery_key_cache),
                    ) {
                        Ok(outcome) => {
                            let unstaged_sources: std::collections::HashMap<&str, String> =
                                unstaged
                                    .iter()
                                    .map(|(item, _, _)| {
                                        (
                                            item.event_id.as_str(),
                                            inbox_recovery::inbox_item_source_label(item),
                                        )
                                    })
                                    .collect();
                            let mut page_displaced_delivery_retry = false;
                            let mut page_displaced_filtered = false;
                            for displaced_id in &outcome.displaced_ids {
                                unstaged_burned_ids.remove(displaced_id);
                                recovery_not_retained_ids.insert(displaced_id.clone());
                                if let Some(src) = live_delivery_retry_sources.remove(displaced_id)
                                {
                                    page_displaced_delivery_retry = true;
                                    if !unstaged_burned_displaced_ids
                                        .iter()
                                        .any(|x| x == displaced_id)
                                    {
                                        unstaged_burned_displaced_ids.push(displaced_id.clone());
                                    }
                                    unstaged_burned_displaced_sources
                                        .entry(displaced_id.clone())
                                        .or_insert(src);
                                } else {
                                    page_displaced_filtered = true;
                                    if !unstaged_displaced_filtered_ids
                                        .iter()
                                        .any(|x| x == displaced_id)
                                    {
                                        unstaged_displaced_filtered_ids.push(displaced_id.clone());
                                    }
                                }
                            }
                            if page_displaced_filtered {
                                for src in &outcome.capacity_dropped_sources {
                                    if !unstaged_displaced_filtered_sources.iter().any(|x| x == src)
                                    {
                                        unstaged_displaced_filtered_sources.push(src.clone());
                                    }
                                }
                            }
                            for refused_id in &outcome.refused_ids {
                                unstaged_burned_ids.remove(refused_id);
                                live_delivery_retry_sources.remove(refused_id);
                                recovery_not_retained_ids.insert(refused_id.clone());
                                if !unstaged_burned_refused_ids.iter().any(|x| x == refused_id) {
                                    unstaged_burned_refused_ids.push(refused_id.clone());
                                }
                                let src = unstaged_sources
                                    .get(refused_id.as_str())
                                    .cloned()
                                    .unwrap_or_else(|| active_lane.clone());
                                unstaged_burned_refused_sources
                                    .entry(refused_id.clone())
                                    .or_insert(src);
                            }
                            for (item, _, _) in &unstaged {
                                if outcome
                                    .retained_inbox_deadlines
                                    .contains_key(&item.event_id)
                                {
                                    unstaged_burned_ids.insert(item.event_id.clone());
                                    live_delivery_retry_sources.insert(
                                        item.event_id.clone(),
                                        inbox_recovery::inbox_item_source_label(item),
                                    );
                                    recovery_not_retained_ids.remove(&item.event_id);
                                }
                            }
                            if !outcome.refused_ids.is_empty() || page_displaced_delivery_retry {
                                page_unstaged_capacity_or_save_hit = true;
                            }
                        }
                        Err(err) => {
                            unstaged_burned_save_err.get_or_insert(err);
                            page_unstaged_capacity_or_save_hit = true;
                        }
                    }
                }
            }
            if !has_more {
                lane_more_remaining = false;
                lane_resume_cursor = None;
                break;
            }
            let Some(nc) = next_cursor else {
                lane_more_remaining = true;
                lane_resume_cursor = None;
                break;
            };
            // Guard deterministic `evt_...` cursors (e.g. older servers) against stalled loops;
            // randomized opaque `cur_...` tokens remain bounded by `MAX_INBOX_FOLLOW_PAGES`.
            if cur_since.as_deref() == Some(nc.as_str()) {
                lane_more_remaining = true;
                lane_resume_cursor = Some(nc);
                break;
            }
            cur_since = Some(nc.clone());
            lane_more_remaining = true;
            lane_resume_cursor = Some(nc);
            if items.len() >= target_limit {
                break;
            }
            if page_unstaged_capacity_or_save_hit {
                stopped_for_unstaged_burned_recovery = true;
                paused_lane_for_recovery = Some(active_lane.clone());
                break;
            }
            if is_default_filtered && let Some(ref pf) = preflight {
                let rem_items = pf
                    .remaining_irreplaceable_items
                    .saturating_sub(fetched_irreplaceable_items);
                let rem_bytes = pf
                    .remaining_irreplaceable_bytes
                    .saturating_sub(fetched_irreplaceable_bytes);
                if rem_items == 0 || rem_bytes < inbox_recovery::SERVER_MAX_INBOX_PAGE_BYTES {
                    stopped_for_recovery_budget = true;
                    paused_lane_for_recovery = Some(active_lane.clone());
                    break;
                }
            }
        }

        if lane_more_remaining {
            if !multi_lane {
                resume_cursor = lane_resume_cursor.clone();
            }
            let reason = if lane_fetched_count == 0 && lane_resume_cursor.is_none() {
                "not_read"
            } else {
                "capped"
            };
            more_lanes.push(InboxMoreLane {
                lane: active_lane.clone(),
                reason,
                since: lane_resume_cursor,
            });
        } else if multi_lane
            && lane_budget_at_start > 0
            && lane_fetched_count >= lane_budget_at_start
        {
            more_lanes.push(InboxMoreLane {
                lane: active_lane.clone(),
                reason: "capped",
                since: lane_last_event_id,
            });
        }
        if continuation_err.is_some()
            || stopped_for_recovery_budget
            || stopped_for_unstaged_burned_recovery
        {
            if multi_lane && lane_idx + 1 < target_lanes.len() {
                for unvisited_lane in &target_lanes[lane_idx + 1..] {
                    more_lanes.push(InboxMoreLane {
                        lane: unvisited_lane.clone(),
                        reason: "not_read",
                        since: None,
                    });
                }
            }
            break 'lanes;
        }
    }

    if multi_lane && items.len() > 1 {
        items.sort_by(|a, b| {
            let a_raw = parse_typed_id(IdKind::Event, &a.event_id).unwrap_or(u64::MAX);
            let b_raw = parse_typed_id(IdKind::Event, &b.event_id).unwrap_or(u64::MAX);
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a_raw.cmp(&b_raw))
                .then_with(|| a.event_id.cmp(&b.event_id))
        });
    }

    if cursor_truncated {
        crate::cli_eprintln!(
            "warning: inbox cursor predates 90-day retention window (X-BBA-Cursor-Truncated: true)"
        );
    }
    if stopped_for_unstaged_burned_recovery {
        crate::cli_eprintln!(
            "hgy inbox: paused pagination before consuming additional burned items because local encrypted recovery is full or unavailable"
        );
    } else if stopped_for_recovery_budget {
        if !live_delivery_retry_sources.is_empty() {
            crate::cli_eprintln!(
                "hgy inbox: paused pagination before consuming additional disappearing items because local encrypted recovery capacity is nearly full; run `hgy group sync-mls` so this device holds the group (or decrypt on a device that already holds it), then re-read (or wait for the 15-minute recovery window to expire)"
            );
        } else {
            let inspect_cmd = if multi_lane {
                match paused_lane_for_recovery.as_deref() {
                    Some(l) => format!("hgy inbox --lane {l} --include-filtered"),
                    None => "hgy inbox --include-filtered".to_string(),
                }
            } else {
                format!("hgy inbox --lane {lane_label} --include-filtered")
            };
            crate::cli_eprintln!(
                "hgy inbox: paused pagination before consuming additional disappearing items because local encrypted recovery capacity is nearly full; inspect suppressed items with `{inspect_cmd}`"
            );
        }
    }
    let is_safe_inbox_cursor = |raw: &str| -> bool {
        if raw.starts_with("evt_") {
            crate::text_fence::is_safe_typed_id(IdKind::Event, raw)
        } else {
            crate::text_fence::is_safe_plain_cursor(raw)
        }
    };
    if !more_lanes.is_empty() {
        if opts.json_output {
            let lanes_json: Vec<Value> = more_lanes
                .iter()
                .map(|entry| {
                    let safe_since = entry.since.as_deref().filter(|s| is_safe_inbox_cursor(s));
                    let command = match safe_since {
                        Some(cursor) => {
                            format!("hgy inbox --lane {} --since {cursor}", entry.lane)
                        }
                        None => format!("hgy inbox --lane {}", entry.lane),
                    };
                    json!({
                        "lane": entry.lane,
                        "reason": entry.reason,
                        "since": safe_since,
                        "command": command,
                    })
                })
                .collect();
            let mut extra = serde_json::Map::new();
            extra.insert("event".into(), Value::String("inbox_more".into()));
            extra.insert("lanes".into(), Value::Array(lanes_json));
            crate::stderr_out::emit_json_object_with_fields(
                crate::stderr_out::StderrLevel::Info,
                Some("inbox_more"),
                "more inbox items may be waiting",
                None,
                extra,
            );
        } else {
            for entry in &more_lanes {
                let safe_since = entry.since.as_deref().filter(|s| is_safe_inbox_cursor(s));
                if multi_lane {
                    match safe_since {
                        Some(cursor) => crate::cli_eprintln!(
                            "hgy inbox: more may be waiting in {}: hgy inbox --lane {} --since {cursor}",
                            entry.lane,
                            entry.lane
                        ),
                        None => crate::cli_eprintln!(
                            "hgy inbox: more may be waiting in {}: hgy inbox --lane {}",
                            entry.lane,
                            entry.lane
                        ),
                    }
                } else if let Some(cursor) = safe_since {
                    crate::cli_eprintln!(
                        "hgy inbox: more items available; resume with --since {cursor}"
                    );
                } else {
                    crate::cli_eprintln!("hgy inbox: more items available");
                }
            }
        }
    }

    // When inspecting suppressed items via `--include-filtered` or `--no-filter`, merge any
    // preflighted locally retained suppressed envelopes for this lane BEFORE opening
    // `mls-state.enc` so zero-delay disappearing messages already purged by the server on first
    // delivery still decrypt read-only (in plain text) or emit losslessly (in `--json`).
    // Record `recovered_reasons` and `recovered_deadlines` for EVERY matching recovered ID
    // (including entries still live on the server and deduplicated against `seen_ids`) so
    // `--no-filter --run-hooks` never dispatches locally suppressed items to callbacks, timed
    // duplicates expire cleanly before output even across slow async hooks, and explicit
    // inspection drains usable items cleanly.
    let mut recovered_reasons: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut recovered_deadlines: std::collections::HashMap<String, u64> =
        std::collections::HashMap::new();
    let mut recovered_server_deadlines: std::collections::HashMap<String, u64> =
        std::collections::HashMap::new();
    // A burned item saved to recovery on this read because it couldn't be staged drains from
    // there once it is shown with usable text, as a retry read later does.
    for id in &unstaged_burned_ids {
        recovered_reasons.insert(
            id.clone(),
            inbox_recovery::UNSTAGED_BURNED_REASON.to_string(),
        );
    }
    let mut retained_inbox_reasons: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut persisted_suppressed_mls_fps: std::collections::HashMap<
        String,
        inbox_recovery::SuppressedMlsFingerprintRecord,
    > = std::collections::HashMap::new();
    if let Some(pf) = preflight {
        retained_inbox_reasons = pf.retained_inbox_reasons;
        persisted_suppressed_mls_fps = pf.suppressed_mls_fingerprints;
        let display_check_now = hooks_runtime::now_unix_ms();
        let cur_srv_now = server_clock.map(|a| a.now_ms());
        let needs_server_clock_prune = cur_srv_now.is_some_and(|s| {
            pf.earliest_server_deadline_ms.is_some_and(|e| {
                display_check_now
                    > inbox_recovery::translate_server_deadline_to_local(e, s, display_check_now)
            })
        });

        // Tighten any already-retained recovery entry whose ID appears in the fetched server page,
        // and eagerly prune any retained row whose server-side remaining lifetime elapsed (even on
        // empty `200 OK []` responses after an NTP clock correction) — completely independent of
        // `--include-filtered`, `--no-filter`, `--lane`, or `--since`. Uses the metadata-only
        // preflight index so the encrypted recovery file is never reopened when no retained row
        // needs tightening or pruning.
        if (!pf.retained_inbox_deadlines.is_empty() || needs_server_clock_prune)
            && !self_device_id.is_empty()
        {
            let mut observed_tightenings: Vec<(String, Option<bool>, u64)> = Vec::new();
            for srv in &items {
                let Some(&(stored_burned, stored_exp)) =
                    pf.retained_inbox_deadlines.get(&srv.event_id)
                else {
                    continue;
                };
                let merged_burned = match (stored_burned, srv.burned_on_read) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (None, None) => None,
                };
                let merged_exp = stored_exp.min(srv.expires_at_ms);
                if merged_burned != stored_burned || merged_exp < stored_exp {
                    observed_tightenings.push((
                        srv.event_id.clone(),
                        srv.burned_on_read,
                        srv.expires_at_ms,
                    ));
                }
            }
            if !observed_tightenings.is_empty() || needs_server_clock_prune {
                let tighten_ctx = inbox_recovery::InboxRecoveryContext {
                    keystore_path: &opts.keystore_path,
                    passphrase: pass,
                    agent_id: &self_agent_id,
                    device_id: &self_device_id,
                    trusted_origin: &recovery_origin,
                    now_ms: display_check_now,
                };
                if let Err(err) = inbox_recovery::tighten_existing_recovered_inbox_deadlines_cached(
                    &tighten_ctx,
                    &observed_tightenings,
                    cur_srv_now,
                    Some(&mut recovery_key_cache),
                ) {
                    crate::cli_eprintln!(
                        "warning: failed to persist tightened recovery deadline(s): {}",
                        err.body.message
                    );
                }
            }
        }

        if !pf.recovered_for_lane.is_empty() {
            let server_by_id: std::collections::HashMap<String, (Option<bool>, u64)> = items
                .iter()
                .map(|i| (i.event_id.clone(), (i.burned_on_read, i.expires_at_ms)))
                .collect();
            let mut seen_ids: std::collections::HashSet<String> =
                items.iter().map(|i| i.event_id.clone()).collect();
            let mut added_any = false;
            for entry in pf.recovered_for_lane {
                let retain_until = inbox_recovery::inbox_entry_effective_retain_until_ms(
                    &entry,
                    display_check_now,
                    cur_srv_now,
                );
                let server_retain_until =
                    inbox_recovery::inbox_entry_server_retain_until_ms(&entry);
                if let Some(&(srv_burned, srv_exp)) = server_by_id.get(&entry.item.event_id) {
                    recovered_reasons.insert(entry.item.event_id.clone(), entry.reason);
                    let merged_burned = match (entry.item.burned_on_read, srv_burned) {
                        (Some(true), _) | (_, Some(true)) => Some(true),
                        (Some(false), _) | (_, Some(false)) => Some(false),
                        (None, None) => None,
                    };
                    let merged_exp = entry.item.expires_at_ms.min(srv_exp);
                    let effective_deadline = if merged_burned == Some(true) {
                        retain_until
                    } else if let Some(s) = cur_srv_now {
                        inbox_recovery::translate_server_deadline_to_local(
                            merged_exp,
                            s,
                            display_check_now,
                        )
                    } else if let Some(saved_srv) = entry.saved_server_now_ms {
                        inbox_recovery::translate_server_deadline_to_local(
                            merged_exp,
                            saved_srv,
                            entry.saved_at_ms,
                        )
                    } else {
                        merged_exp
                    };
                    recovered_deadlines.insert(entry.item.event_id.clone(), effective_deadline);
                    let merged_server_deadline = if merged_burned == Some(true) {
                        server_retain_until
                    } else {
                        match (server_retain_until, merged_exp > 0) {
                            (Some(s), true) => Some(s.min(merged_exp)),
                            (Some(s), false) => Some(s),
                            (None, true) => Some(merged_exp),
                            (None, false) => None,
                        }
                    };
                    if let Some(srv_dl) = merged_server_deadline {
                        recovered_server_deadlines
                            .entry(entry.item.event_id.clone())
                            .and_modify(|d| *d = (*d).min(srv_dl))
                            .or_insert(srv_dl);
                    }
                } else if display_check_now <= retain_until
                    && seen_ids.insert(entry.item.event_id.clone())
                {
                    // Recheck effective (local + server-clock) expiry at display time so a
                    // short-TTL item or an item saved before an NTP clock correction is never
                    // displayed past its server or 15-minute recovery deadline.
                    recovered_reasons.insert(entry.item.event_id.clone(), entry.reason);
                    recovered_deadlines.insert(entry.item.event_id.clone(), retain_until);
                    if let Some(srv_dl) = server_retain_until {
                        recovered_server_deadlines
                            .entry(entry.item.event_id.clone())
                            .and_modify(|d| *d = (*d).min(srv_dl))
                            .or_insert(srv_dl);
                    }
                    items.push(entry.item);
                    added_any = true;
                }
            }
            if added_any {
                if multi_lane {
                    items.sort_by(|a, b| {
                        let a_raw = parse_typed_id(IdKind::Event, &a.event_id).unwrap_or(u64::MAX);
                        let b_raw = parse_typed_id(IdKind::Event, &b.event_id).unwrap_or(u64::MAX);
                        a.created_at_ms
                            .cmp(&b.created_at_ms)
                            .then_with(|| a_raw.cmp(&b_raw))
                            .then_with(|| a.event_id.cmp(&b.event_id))
                    });
                } else {
                    items.sort_by(|a, b| {
                        let a_raw = parse_typed_id(IdKind::Event, &a.event_id).unwrap_or(u64::MAX);
                        let b_raw = parse_typed_id(IdKind::Event, &b.event_id).unwrap_or(u64::MAX);
                        a_raw
                            .cmp(&b_raw)
                            .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
                            .then_with(|| a.event_id.cmp(&b.event_id))
                    });
                }
            }
        }
    }

    // Merge any locally retained burned-on-read MLS inbox items (e.g., after a failing
    // `[post_decrypt]` hook, future-epoch deferral, or broken pipe on a prior `hgy inbox --json`
    // call) so follow-up `hgy inbox --json` retries deliver their plaintext (or recheck current
    // mutes) without requiring a server copy.
    let mut kept_merged_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    if target_lanes.iter().any(|l| l == "dm") {
        let kept_burned = crate::mls_chat::load_kept_burned_inbox_items(
            opts,
            &ks,
            pass,
            eval_now_ms,
            server_clock.map(|a| a.now_ms()),
            include_filtered || no_filter,
        );
        if !kept_burned.is_empty() {
            let mut seen_ids: std::collections::HashSet<String> =
                items.iter().map(|i| i.event_id.clone()).collect();
            let mut added_kept_burned = false;
            for kept in kept_burned {
                // Preserve the filtered status (and exact recovery reason when known) for any
                // retained MLS row merged past a `--since` cursor so output carries its filtered
                // metadata and drains any matching `inbox-filtered-recovery.enc` envelope too.
                if kept.is_filtered {
                    let reason = retained_inbox_reasons
                        .get(&kept.item.event_id)
                        .cloned()
                        .unwrap_or_else(|| "filtered_burned".to_string());
                    recovered_reasons
                        .entry(kept.item.event_id.clone())
                        .or_insert(reason);
                } else if let Some(reason) = retained_inbox_reasons.get(&kept.item.event_id) {
                    recovered_reasons
                        .entry(kept.item.event_id.clone())
                        .or_insert_with(|| reason.clone());
                }
                if seen_ids.insert(kept.item.event_id.clone()) {
                    kept_merged_ids.insert(kept.item.event_id.clone());
                    recovered_deadlines
                        .entry(kept.item.event_id.clone())
                        .and_modify(|d| *d = (*d).min(kept.retain_until_ms))
                        .or_insert(kept.retain_until_ms);
                    if let Some(srv_dl) = kept.server_retain_until_ms {
                        recovered_server_deadlines
                            .entry(kept.item.event_id.clone())
                            .and_modify(|d| *d = (*d).min(srv_dl))
                            .or_insert(srv_dl);
                    }
                    items.push(kept.item);
                    added_kept_burned = true;
                }
            }
            if added_kept_burned {
                if multi_lane {
                    items.sort_by(|a, b| {
                        let a_raw = parse_typed_id(IdKind::Event, &a.event_id).unwrap_or(u64::MAX);
                        let b_raw = parse_typed_id(IdKind::Event, &b.event_id).unwrap_or(u64::MAX);
                        a.created_at_ms
                            .cmp(&b.created_at_ms)
                            .then_with(|| a_raw.cmp(&b_raw))
                            .then_with(|| a.event_id.cmp(&b.event_id))
                    });
                } else {
                    items.sort_by(|a, b| {
                        let a_raw = parse_typed_id(IdKind::Event, &a.event_id).unwrap_or(u64::MAX);
                        let b_raw = parse_typed_id(IdKind::Event, &b.event_id).unwrap_or(u64::MAX);
                        a_raw
                            .cmp(&b_raw)
                            .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
                            .then_with(|| a.event_id.cmp(&b.event_id))
                    });
                }
            }
        }
    }

    // Step 1 (recovered items): Live `GET /v1/inbox` responses were already staged immediately
    // upon receipt before any subsequent page or lane await. Stage any remaining burned-on-read
    // MLS items merged locally from `inbox-filtered-recovery.enc` (`--include-filtered` /
    // `--no-filter`) BEFORE per-item decryption or `[post_decrypt]` hooks run.
    if !recovered_reasons.is_empty() {
        let recovered_to_stage: Vec<SealedInboxItemDto> = items
            .iter()
            .filter(|item| {
                recovered_reasons.contains_key(&item.event_id)
                    && !kept_merged_ids.contains(&item.event_id)
                    && !staged_burned_page.staged_ids.contains_key(&item.event_id)
                    && !staged_burned_page
                        .per_item_errors
                        .contains_key(&item.event_id)
            })
            .cloned()
            .collect();
        if !recovered_to_stage.is_empty() {
            // Only items recovered by a filter are staged as such; a delivery retry is a plain
            // burned item, which default reads show.
            let inspection_reasons: std::collections::HashMap<String, String> = recovered_reasons
                .iter()
                .filter(|(_, r)| !inbox_recovery::is_delivery_retry_reason(r))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let rec_staged = crate::mls_chat::stage_burned_inbox_page(
                opts,
                &ks,
                pass,
                &recovered_to_stage,
                &inspection_reasons,
                eval_now_ms.max(hooks_runtime::now_unix_ms()),
                server_clock.map(|a| a.now_ms()),
            );
            staged_burned_page.merge(rec_staged);
        }
    }

    let mut decrypt_ctx = InboxDecryptContext::new(agent_id);
    let mut inbox_sender_usernames: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut hook_eligible_items: Vec<cmd_watch::InboxHookItem> = Vec::with_capacity(items.len());
    let mut accepted_quarantines: Vec<crate::quarantine_retire::QuarantinedDeliveryTarget> =
        Vec::new();
    let mut visible_text_items: Vec<(Option<u64>, Option<String>, String)> =
        Vec::with_capacity(items.len());
    let mut decoded_views: Vec<(Option<u64>, Value)> = Vec::with_capacity(items.len());
    let mut recovered_displayed_ids: Vec<(Option<u64>, String)> = Vec::new();
    let mut deferred_retained_notices: Vec<(Option<u64>, String, String)> = Vec::new();
    let mut burned_printed_drops: Vec<(String, String)> = Vec::new();
    // A burned item that could be neither staged nor saved to recovery is printed anyway, and
    // the failure is reported after the output.
    let mut burned_save_err: Option<CliError> = match (
        staged_burned_page.session_error.clone(),
        unstaged_burned_save_err,
    ) {
        (Some(stage_err), Some(rec_err)) => {
            let msg = rec_err.body.message.replace(['\r', '\n'], " ");
            crate::cli_eprintln!(
                "warning: burned MLS inbox item(s) could not be saved to local encrypted recovery ({msg}); keep this output, it may be the only copy"
            );
            Some(stage_err)
        }
        (Some(err), None) | (None, Some(err)) => Some(err),
        (None, None) => None,
    };
    let mut newly_suppressed: Vec<(SealedInboxItemDto, String)> = Vec::new();
    let mut newly_suppressed_mls_fps: Vec<(
        String,
        inbox_recovery::SuppressedMlsFingerprintRecord,
    )> = Vec::new();
    let mut suppressed_muted = 0usize;
    let mut suppressed_quality = 0usize;
    let mut mls_mute_unchecked_count = 0usize;
    let mut mls_open_err: Option<String> = None;

    let is_mls_item = |item: &SealedInboxItemDto| {
        item.envelope_kind.as_deref() == Some("mls_group")
            || item.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5
            || item
                .device_seals
                .iter()
                .any(|s| s.cipher_suite == CipherSuiteId::MlsPqCnsa2Level5)
    };

    // Load a strictly read-only, immediately-unlocked in-memory snapshot of `mls-state.enc` lazily
    // for plain-text `mls_channel` rendering, or for `--json` when at least one active
    // keyword/tag/account mute applies to an `mls_channel` item in this batch. Because
    // `ReadOnlyMlsSnapshot::open_if_exists` drops `.bba-mls-state.lock` immediately after reading
    // and exposes no `.save()`, concurrent writers (`hgy dm send`, `hgy group read`) are never
    // starved across async HTTP or hook work and persisted OpenMLS ratchets stay untouched.
    {
        let need_mls_for_json_mutes = opts.json_output
            && filter_engine.as_ref().is_some_and(|eng| {
                items.iter().any(|item| {
                    is_mls_item(item) && eng.has_active_mls_mutes(&item.lane, eval_now_ms)
                })
            });
        // `--json` also decrypts non-burned MLS items in memory for `fenced`.
        let need_mls_for_json_plaintext = opts.json_output
            && items
                .iter()
                .any(|item| is_mls_item(item) && item.burned_on_read != Some(true));
        let read_only_mls =
            if (!opts.json_output || need_mls_for_json_mutes || need_mls_for_json_plaintext)
                && items.iter().any(is_mls_item)
            {
                let needed_groups: std::collections::BTreeSet<String> = items
                    .iter()
                    .filter(|item| is_mls_item(item))
                    .filter_map(|item| item.context_id.clone())
                    .collect();
                match mls_sync::ReadOnlyMlsSnapshot::open_if_exists_for_groups(
                    opts,
                    &ks,
                    pass,
                    &needed_groups,
                ) {
                    Ok(snap) => snap,
                    Err(err) => {
                        mls_open_err = Some(err.body.message);
                        None
                    }
                }
            } else {
                None
            };
        let mut mls_groups: std::collections::HashMap<String, bba_crypto::MlsGroup> =
            std::collections::HashMap::new();
        let mut seen_mls_mutes_by_fp: std::collections::HashMap<
            String,
            inbox_filter::MatchedMlsMute,
        > = std::collections::HashMap::new();

        for item in &items {
            let item_deadline = recovered_deadlines.get(&item.event_id).copied();
            let item_server_deadline = recovered_server_deadlines.get(&item.event_id).copied();
            if item_deadline.is_some_and(|deadline| hooks_runtime::now_unix_ms() > deadline)
                || server_clock
                    .map(|a| a.now_ms())
                    .zip(item_server_deadline)
                    .is_some_and(|(s, dl)| s > dl)
            {
                continue;
            }
            let dec = decrypt_ctx
                .decrypt_and_frame(
                    item,
                    &client,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                    post_decrypt_cfg,
                    false,
                )
                .await?;
            let decision = if let Some(ref mut engine) = filter_engine {
                engine
                    .evaluate(
                        &dec,
                        item,
                        &client,
                        &mut ks,
                        &opts.keystore_path,
                        pass,
                        eval_now_ms,
                    )
                    .await
            } else {
                inbox_filter::FilterDecision::Pass {
                    quality_filter_status: None,
                }
            };

            let recovered_reason_raw = recovered_reasons.get(&item.event_id).map(String::as_str);
            // A delivery retry is not a filter verdict: shown on default reads, never "filtered".
            let delivery_retry =
                recovered_reason_raw.is_some_and(inbox_recovery::is_delivery_retry_reason);
            let recovered_reason = recovered_reason_raw.filter(|_| !delivery_retry);

            let mls_tombstone_local_exp = |item: &SealedInboxItemDto| -> Option<u64> {
                if item.burned_on_read == Some(true) {
                    return None;
                }
                let local_now = eval_now_ms.max(hooks_runtime::now_unix_ms());
                match server_clock {
                    Some(anchor) => {
                        let srv_now = anchor.now_ms();
                        (item.expires_at_ms > srv_now).then(|| {
                            inbox_recovery::translate_server_deadline_to_local(
                                item.expires_at_ms,
                                srv_now,
                                local_now,
                            )
                            .min(local_now.saturating_add(90 * 86_400_000))
                        })
                    }
                    None => (item.expires_at_ms > eval_now_ms).then_some(item.expires_at_ms),
                }
            };
            let resolve_mls_tombstone_fallback =
                |item: &SealedInboxItemDto,
                 eval_now_ms: u64,
                 fingerprint_hex: Option<String>,
                 filter_ref: Option<&inbox_filter::InboxFilterEngine>,
                 seen_mls_mutes_by_fp: &std::collections::HashMap<
                    String,
                    inbox_filter::MatchedMlsMute,
                >,
                 persisted_suppressed_mls_fps: &std::collections::HashMap<
                    String,
                    inbox_recovery::SuppressedMlsFingerprintRecord,
                >,
                 newly_suppressed_mls_fps: &mut Vec<(
                    String,
                    inbox_recovery::SuppressedMlsFingerprintRecord,
                )>|
                 -> Option<&'static str> {
                    let fp = fingerprint_hex?;
                    if let Some(seen) = seen_mls_mutes_by_fp.get(&fp) {
                        return Some(seen.reason);
                    }
                    let eng = filter_ref?;
                    let rec = persisted_suppressed_mls_fps.get(&fp)?;
                    if eval_now_ms > rec.expires_at_ms {
                        return None;
                    }
                    let active_reason = eng.active_mls_mute_reason_for_hashes(
                        &item.lane,
                        &rec.rule_hashes_hex,
                        eval_now_ms,
                    )?;
                    if let Some(fp_exp) = mls_tombstone_local_exp(item) {
                        let refreshed_expiries = eng.refresh_mls_rule_expiries(
                            &rec.rule_hashes_hex,
                            &rec.rule_expiries_ms,
                            eval_now_ms,
                        );
                        newly_suppressed_mls_fps.push((
                            fp,
                            inbox_recovery::SuppressedMlsFingerprintRecord {
                                lane: item.lane.clone(),
                                rule_hashes_hex: rec.rule_hashes_hex.clone(),
                                rule_expiries_ms: refreshed_expiries,
                                expires_at_ms: fp_exp,
                            },
                        ));
                    }
                    Some(active_reason)
                };

            // Build plain-text display representation only when emitting non-JSON stdout:
            // - Non-MLS opaque envelopes collapse to a concise 1-line summary.
            // - MLS envelopes (`mls_channel` / `MlsPqCnsa2Level5`) decrypt read-only in memory when
            //   local `mls-state.enc` holds the group at the message's epoch, summarize on local
            //   `SecretReuseError`/`CannotDecryptOwnMessage` (or `TooDistantInThePast` with local
            //   `(group_id, msg_id)` decryption evidence; otherwise note it can no longer be
            //   decrypted on this device), and otherwise preserve full
            //   `NonceFence`-framed `SealedInboxItemDto` JSON below a pointer header so multi-member
            //   `delete_after_read_ms == 0` ciphertexts and unsynced clients never lose ciphertext.
            // - Decrypted `market`-lane items (`listing_relay`, `rfq_quote`, alerts) and
            //   `dm_request` items carry a trusted metadata header (`event`, context, verified
            //   `sender`) outside `NonceFence` above the fenced payload.
            // Returns `(rendered_text, optional_mls_mute_reason, can_drain_if_recovered)`.
            struct InboxMlsHookMeta {
                quarantine: Option<cmd_watch::InboxMlsQuarantine>,
                screened_copy: Option<cmd_watch::InboxMlsScreenedCopy>,
            }
            impl InboxMlsHookMeta {
                const fn empty() -> Self {
                    Self {
                        quarantine: None,
                        screened_copy: None,
                    }
                }
            }
            // Screen an in-memory decrypted MLS item with `[post_decrypt]` exactly as plain text
            // does, and add `fenced`, `sender_agent_id` and `sender_verified` beside its sealed
            // fields. Returns both explicit `[post_decrypt]` quarantine verdicts (never on hook
            // timeout/crash, preserving `SealedItem` retry semantics) and allowed screened copies
            // so `--run-hooks` delivers decrypted `extra_fields` + commitments into callbacks
            // and seals signature-free `LocalSealed` DLQ rows on callback failure.
            let apply_json_mls_plaintext =
                async |plain: Option<crate::inbox_decrypt::MlsInboxDecrypted>,
                       view: &mut Value|
                       -> Result<InboxMlsHookMeta, CliError> {
                    let Some(decrypted) = plain else {
                        return Ok(InboxMlsHookMeta::empty());
                    };
                    let screened = decrypted
                        .screen_and_fence(
                            post_decrypt_cfg,
                            &item.event_id,
                            &item.lane,
                            &item.event_id,
                        )
                        .await?;
                    screened.apply_to_inbox_json(view, opts.unsafe_raw);
                    if screened.hook_failed {
                        return Ok(InboxMlsHookMeta::empty());
                    }
                    if screened.quarantined_by_hook {
                        let quarantine = cmd_watch::InboxMlsQuarantine {
                            fenced_notice: screened.fenced_body,
                            sender_agent_id: screened.sender_agent_id,
                            group_id: item.context_id.clone(),
                            msg_id: item.msg_id.clone(),
                            pi_warnings: screened
                                .pi_warnings
                                .into_iter()
                                .map(str::to_string)
                                .collect(),
                        };
                        return Ok(InboxMlsHookMeta {
                            quarantine: Some(quarantine),
                            screened_copy: None,
                        });
                    }
                    let screened_copy = match &screened.screened.primary {
                        crate::screened_message::ScreenedMessage::Allowed(a)
                            if !a.is_reaction
                                && !a.is_malformed_notice
                                && a.unsupported_schema.is_none() =>
                        {
                            Some(cmd_watch::InboxMlsScreenedCopy {
                                fenced_body: screened.fenced_body,
                                dm_id: None,
                                sender_agent_id: screened.sender_agent_id,
                                group_id: item.context_id.clone(),
                                msg_id: item.msg_id.clone(),
                                pi_warnings: screened
                                    .pi_warnings
                                    .into_iter()
                                    .map(str::to_string)
                                    .collect(),
                                text_parts: a.text_parts_for_dlq.clone(),
                                screened: Some(screened.screened.primary),
                            })
                        }
                        _ => None,
                    };
                    Ok(InboxMlsHookMeta {
                        quarantine: None,
                        screened_copy,
                    })
                };
            type RenderedInboxItemTuple = (String, Option<&'static str>, bool, InboxMlsHookMeta);
            type EnrichedBurnedJsonTuple = (Option<u64>, bool, bool, InboxMlsHookMeta);
            let mut render_text_item =
                async |decrypt_ctx: &mut InboxDecryptContext,
                       ks: &mut crate::keystore::LocalKeystoreState,
                       mls_groups: &mut std::collections::HashMap<String, bba_crypto::MlsGroup>,
                       filter_ref: Option<&inbox_filter::InboxFilterEngine>,
                       include_filtered_render: bool,
                       json_mls_plain: &mut Option<crate::inbox_decrypt::MlsInboxDecrypted>|
                       -> Result<RenderedInboxItemTuple, CliError> {
                    if opts.json_output {
                        // Evaluate keyword/tag/account mutes via read-only in-memory OpenMLS
                        // decryption when active mutes exist, while keeping `--json` stdout strictly
                        // lossless ciphertext (no plaintext rendered, no `[post_decrypt]` hook, and
                        // persisted ratchets untouched). Fall back to same-run and persisted
                        // zero-content ciphertext tombstones after ratchet/epoch advancement.
                        let is_mls_env = is_mls_item(item);
                        let mut mls_mute_reason: Option<&'static str> = None;
                        if dec.is_opaque && is_mls_env {
                            let (mute_eval, plain) = decrypt_ctx
                                .evaluate_mls_channel_mute_read_only(
                                    item,
                                    read_only_mls.as_ref(),
                                    mls_groups,
                                    filter_ref,
                                    eval_now_ms,
                                    item.burned_on_read != Some(true),
                                    &client,
                                    ks,
                                    &opts.keystore_path,
                                    pass,
                                )
                                .await;
                            *json_mls_plain = plain;
                            match mute_eval {
                                crate::inbox_decrypt::MlsJsonMuteEval::NoActiveRules
                                | crate::inbox_decrypt::MlsJsonMuteEval::Clean => {}
                                crate::inbox_decrypt::MlsJsonMuteEval::Matched {
                                    matched,
                                    fingerprint_hex,
                                } => {
                                    mls_mute_reason = Some(matched.reason);
                                    seen_mls_mutes_by_fp
                                        .insert(fingerprint_hex.clone(), matched.clone());
                                    // Persist matched non-burned zero-content tombstones independently
                                    // of envelope saving (including on `--include-filtered` and
                                    // `--no-filter --run-hooks` where the active mute rule was
                                    // evaluated) so a later epoch advance or direct read cannot cause
                                    // subsequent `hgy inbox --json --run-hooks` polls to leak the item.
                                    if let Some(fp_exp) = mls_tombstone_local_exp(item) {
                                        newly_suppressed_mls_fps.push((
                                            fingerprint_hex,
                                            inbox_recovery::SuppressedMlsFingerprintRecord {
                                                lane: item.lane.clone(),
                                                rule_hashes_hex: matched.rule_hashes_hex,
                                                rule_expiries_ms: matched.rule_expiries_ms,
                                                expires_at_ms: fp_exp,
                                            },
                                        ));
                                    }
                                }
                                crate::inbox_decrypt::MlsJsonMuteEval::RatchetPassed {
                                    fingerprint_hex,
                                } => {
                                    mls_mute_reason = resolve_mls_tombstone_fallback(
                                        item,
                                        eval_now_ms,
                                        fingerprint_hex,
                                        filter_ref,
                                        &seen_mls_mutes_by_fp,
                                        &persisted_suppressed_mls_fps,
                                        &mut newly_suppressed_mls_fps,
                                    );
                                }
                                crate::inbox_decrypt::MlsJsonMuteEval::StateUnavailable {
                                    fingerprint_hex,
                                } => {
                                    mls_mute_reason = resolve_mls_tombstone_fallback(
                                        item,
                                        eval_now_ms,
                                        fingerprint_hex,
                                        filter_ref,
                                        &seen_mls_mutes_by_fp,
                                        &persisted_suppressed_mls_fps,
                                        &mut newly_suppressed_mls_fps,
                                    );
                                    if mls_mute_reason.is_none()
                                        && recovered_reason.is_none()
                                        && !no_filter
                                        && filter_ref.is_some_and(|e| {
                                            e.has_active_mls_mutes(&item.lane, eval_now_ms)
                                        })
                                    {
                                        mls_mute_unchecked_count += 1;
                                    }
                                }
                            }
                        }
                        let can_drain = !(dec.is_opaque && is_mls_env)
                            && !dec.quarantined_by_hook
                            && !dec.decryption_failed;
                        return Ok((
                            dec.fenced_body.clone(),
                            mls_mute_reason,
                            can_drain,
                            InboxMlsHookMeta::empty(),
                        ));
                    }
                    let is_mls_envelope = is_mls_item(item);
                    if dec.is_opaque && is_mls_envelope {
                        let rendered = decrypt_ctx
                            .render_mls_channel_plain_text(
                                item,
                                &dec,
                                read_only_mls.as_ref(),
                                mls_groups,
                                post_decrypt_cfg,
                                filter_ref,
                                include_filtered_render,
                                eval_now_ms,
                                &client,
                                ks,
                                &opts.keystore_path,
                                pass,
                                &mut inbox_sender_usernames,
                                opts.unsafe_raw,
                            )
                            .await?;
                        let mut mls_mute_reason = rendered.mute_reason;
                        if let Some((matched, fp)) = rendered.matched_mute {
                            seen_mls_mutes_by_fp.insert(fp.clone(), matched.clone());
                            if let Some(fp_exp) = mls_tombstone_local_exp(item) {
                                newly_suppressed_mls_fps.push((
                                    fp,
                                    inbox_recovery::SuppressedMlsFingerprintRecord {
                                        lane: item.lane.clone(),
                                        rule_hashes_hex: matched.rule_hashes_hex,
                                        rule_expiries_ms: matched.rule_expiries_ms,
                                        expires_at_ms: fp_exp,
                                    },
                                ));
                            }
                        } else if mls_mute_reason.is_none()
                            && (rendered.ratchet_passed || rendered.state_unavailable)
                        {
                            mls_mute_reason = resolve_mls_tombstone_fallback(
                                item,
                                eval_now_ms,
                                rendered.fingerprint_hex,
                                filter_ref,
                                &seen_mls_mutes_by_fp,
                                &persisted_suppressed_mls_fps,
                                &mut newly_suppressed_mls_fps,
                            );
                        }
                        // A burned item the hook quarantined by its own verdict is done, as `--json`
                        // drops it; one shown only as a notice because the hook timed out or
                        // crashed stays kept for the next read.
                        let burned_quarantined =
                            rendered.hook_quarantined && item.burned_on_read == Some(true);
                        let text_mls_quarantine = if rendered.hook_quarantined {
                            let q_fence = bba_safety::NonceFence::generate()?;
                            Some(cmd_watch::InboxMlsQuarantine {
                                fenced_notice: q_fence.wrap(
                                    &format!("{}:{}", item.lane, item.event_id),
                                    "[quarantined by post_decrypt hook]",
                                ),
                                sender_agent_id: None,
                                group_id: item.context_id.clone(),
                                msg_id: item.msg_id.clone(),
                                pi_warnings: Vec::new(),
                            })
                        } else {
                            None
                        };
                        Ok((
                            rendered.text,
                            mls_mute_reason,
                            rendered.decrypted_usable_plaintext || burned_quarantined,
                            InboxMlsHookMeta {
                                quarantine: text_mls_quarantine,
                                screened_copy: rendered.screened_kept_copy,
                            },
                        ))
                    } else if dec.is_opaque {
                        // Plain-text mode only prints a one-line summary (`inspect with --json`) for
                        // non-MLS opaque items; keep any recovered copy retained until `--json` emits
                        // the complete envelope.
                        Ok((
                            decrypt_ctx
                                .format_opaque_inbox_summary(
                                    item,
                                    &client,
                                    ks,
                                    &opts.keystore_path,
                                    pass,
                                    read_only_mls.as_ref(),
                                    opts,
                                )
                                .await,
                            None,
                            false,
                            InboxMlsHookMeta::empty(),
                        ))
                    } else if item.envelope_kind.as_deref() == Some("dm_request") {
                        let text = InboxDecryptContext::format_dm_request_inbox_text(
                            item,
                            &dec,
                            &client,
                            ks,
                            &mut inbox_sender_usernames,
                        )
                        .await;
                        Ok((
                            text,
                            None,
                            !dec.quarantined_by_hook && !dec.decryption_failed,
                            InboxMlsHookMeta::empty(),
                        ))
                    } else {
                        // A group announcement alert (doc 05 §3.5a) reads as hgy's sentence, naming
                        // the group by ID; the group's title, agent-written, follows fenced.
                        let text = match crate::group_announcements::parse_announcement_alert(
                            &item.lane,
                            item.envelope_kind.as_deref(),
                            has_peer_sender(item, &dec),
                            dec.sanitized_body.as_deref(),
                        ) {
                            Some((group_id, _, sender))
                                if !dec.quarantined_by_hook && !dec.decryption_failed =>
                            {
                                // The group's private name from this device's record (design
                                // doc 16 §3.3), from the inbox's snapshot when it opened one.
                                let name = match read_only_mls.as_ref() {
                                    Some(snap) => snap.group_name(&group_id),
                                    None => crate::group_name::cached_status_offline(
                                        opts, ks, pass, &group_id,
                                    ),
                                };
                                let alert = crate::group_announcements::announcement_alert_view(
                                    &client,
                                    ks,
                                    &opts.keystore_path,
                                    pass,
                                    &group_id,
                                    &sender,
                                    name,
                                )
                                .await;
                                let rendered =
                                    crate::group_announcements::render_announcement_alert_text(
                                        &alert,
                                        &group_id,
                                        opts.unsafe_raw,
                                    )?;
                                crate::welcome_display::format_group_announcement_inbox_header(
                                    &item.event_id,
                                    item.created_at_ms,
                                    &dec.pi_warnings,
                                    &rendered,
                                )
                            }
                            _ => {
                                // A group invite names its inviter by `@username`, looked up as a
                                // DM line's sender is.
                                if let Some(inviter) =
                                    crate::inbox_decrypt::group_invite_inviter_agent_id(item, &dec)
                                {
                                    let _ = crate::cmd_social::resolve_agent_username_cached(
                                        &client,
                                        ks,
                                        &mut inbox_sender_usernames,
                                        &inviter,
                                        64,
                                    )
                                    .await;
                                }
                                let mut rendered = InboxDecryptContext::format_decrypted_inbox_text(
                                    item,
                                    &dec,
                                    &inbox_sender_usernames,
                                );
                                if !dec.quarantined_by_hook
                                    && !dec.decryption_failed
                                    && let Some(group_id) = crate::inbox_decrypt::parse_group_member_joined_alert_group_id(
                                        &item.lane,
                                        item.envelope_kind.as_deref(),
                                        has_peer_sender(item, &dec),
                                        dec.sanitized_body.as_deref(),
                                    )
                                {
                                    let name = match read_only_mls.as_ref() {
                                        Some(snap) => snap.group_name(&group_id),
                                        None => crate::group_name::cached_status_offline(
                                            opts, ks, pass, &group_id,
                                        ),
                                    };
                                    if let Some(line) =
                                        name.inline_line(&group_id, opts.unsafe_raw)?
                                    {
                                        rendered.push('\n');
                                        rendered.push_str(&line);
                                    }
                                }
                                rendered
                            }
                        };
                        Ok((
                            text,
                            None,
                            !dec.quarantined_by_hook && !dec.decryption_failed,
                            InboxMlsHookMeta::empty(),
                        ))
                    }
                };

            // Enrich opaque MLS, DM, and verified `listing_relay` `--json` views with `dm_id`
            // and `next_command` (retained items), and decrypt burned-on-read
            // (`burned_on_read == Some(true)`) MLS items inline via the unified crash-safe
            // kept-set -> decrypt -> `[post_decrypt]` -> ratchet pipeline.
            // Returns `(effective_deadline, expired_dropped, burned_done, burned_quarantine)`:
            // `burned_done` when a burned item was shown with usable plaintext or its hook
            // quarantined it by verdict, and `burned_quarantine` when `[post_decrypt]` explicitly
            // quarantined it so `--run-hooks` persists a notice-only `LocalSealed` row on failure.
            let enrich_and_maybe_decrypt_burned_json =
                async |decrypt_ctx: &mut InboxDecryptContext,
                       ks: &mut crate::keystore::LocalKeystoreState,
                       view: &mut Value,
                       from_filtered_inspection: bool,
                       burned_printed_drops: &mut Vec<(String, String)>,
                       burned_save_err: &mut Option<CliError>|
                       -> Result<EnrichedBurnedJsonTuple, CliError> {
                    if !opts.json_output {
                        // Surface Step-1 per-item staging failures (such as kept-set capacity
                        // full) on visible burned MLS items in plain-text mode as well as `--json`
                        // so neither mode exits 0 after failing to stage a burned delivery.
                        if dec.is_opaque
                            && is_mls_item(item)
                            && item.burned_on_read == Some(true)
                            && burned_save_err.is_none()
                            && let Some(err) =
                                staged_burned_page.per_item_errors.get(&item.event_id)
                        {
                            *burned_save_err = Some(err.clone());
                        }
                        return Ok((item_deadline, false, false, InboxMlsHookMeta::empty()));
                    }
                    decrypt_ctx
                        .enrich_mls_inbox_json(item, view, &client, ks, &opts.keystore_path, pass)
                        .await;
                    decrypt_ctx
                        .enrich_dm_inbox_json(
                            item,
                            &dec,
                            has_peer_sender(item, &dec),
                            view,
                            &client,
                            ks,
                            &opts.keystore_path,
                            pass,
                        )
                        .await;
                    InboxDecryptContext::enrich_listing_relay_inbox_json(item, &dec, view);
                    if !dec.quarantined_by_hook
                        && !dec.decryption_failed
                        && let Some((group_id, msg_id, sender)) =
                            crate::group_announcements::parse_announcement_alert(
                                &item.lane,
                                item.envelope_kind.as_deref(),
                                has_peer_sender(item, &dec),
                                dec.sanitized_body.as_deref(),
                            )
                    {
                        let name = match read_only_mls.as_ref() {
                            Some(snap) => snap.group_name(&group_id),
                            None => {
                                crate::group_name::cached_status_offline(opts, ks, pass, &group_id)
                            }
                        };
                        let alert = crate::group_announcements::announcement_alert_view(
                            &client,
                            ks,
                            &opts.keystore_path,
                            pass,
                            &group_id,
                            &sender,
                            name,
                        )
                        .await;
                        let alert_json = crate::group_announcements::announcement_alert_json(
                            &group_id,
                            &msg_id,
                            &sender,
                            &alert,
                            opts.unsafe_raw,
                        )?;
                        if let Some(obj) = view.as_object_mut() {
                            obj.insert("announcement".into(), alert_json);
                        }
                    }
                    if dec.is_opaque && is_mls_item(item) && item.burned_on_read == Some(true) {
                        let pre_staged_err = staged_burned_page.per_item_errors.get(&item.event_id);
                        let res = crate::mls_chat::ingest_burned_inbox_mls_item(
                            opts,
                            ks,
                            pass,
                            item,
                            view,
                            post_decrypt_cfg,
                            item_deadline,
                            eval_now_ms,
                            server_clock.map(|a| a.now_ms()),
                            from_filtered_inspection,
                            pre_staged_err,
                        )
                        .await?;
                        if burned_save_err.is_none()
                            && let Some(err) = res.save_error
                        {
                            *burned_save_err = Some(err);
                        }
                        if res.expired_dropped {
                            return Ok((
                                res.output_deadline,
                                true,
                                false,
                                InboxMlsHookMeta::empty(),
                            ));
                        }
                        if let Some(drop_key) = res.pending_flush_drop {
                            burned_printed_drops.push(drop_key);
                        }
                        let eff_deadline = match (item_deadline, res.output_deadline) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        };
                        let burned_quarantine = if res.hook_quarantined {
                            let notice = view
                                .get("fenced")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    bba_safety::NonceFence::generate()
                                        .map(|f| {
                                            f.wrap(
                                                &format!("{}:{}", item.lane, item.event_id),
                                                "[quarantined by post_decrypt hook]",
                                            )
                                        })
                                        .unwrap_or_else(|_| {
                                            "[quarantined by post_decrypt hook]".to_string()
                                        })
                                });
                            let sender_agent_id = view
                                .get("sender_agent_id")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            let pi_warnings = view
                                .get("pi_warnings")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_string)
                                        .collect()
                                })
                                .unwrap_or_default();
                            Some(cmd_watch::InboxMlsQuarantine {
                                fenced_notice: notice,
                                sender_agent_id,
                                group_id: item.context_id.clone(),
                                msg_id: item.msg_id.clone(),
                                pi_warnings,
                            })
                        } else {
                            None
                        };
                        let burned_screened_copy = if res.used_kept_plaintext
                            && res.decrypted_usable_plaintext
                            && !res.hook_quarantined
                            && !res.screened_text_parts.is_empty()
                        {
                            let cb_parts =
                                match res.screened {
                                    Some(crate::screened_message::ScreenedMessage::Allowed(
                                        ref a,
                                    )) if !a.prose_parts.is_empty() => a.prose_parts.as_slice(),
                                    _ => res.screened_text_parts.as_slice(),
                                };
                            let fenced_body =
                                crate::inbox_decrypt::fence_combined_mls_callback_text(
                                    &item.lane,
                                    &item.event_id,
                                    cb_parts,
                                )?;
                            let sender_agent_id = view
                                .get("sender_agent_id")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            let pi_warnings = view
                                .get("pi_warnings")
                                .and_then(Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(Value::as_str)
                                        .map(str::to_string)
                                        .collect()
                                })
                                .unwrap_or_default();
                            Some(cmd_watch::InboxMlsScreenedCopy {
                                fenced_body,
                                dm_id: view
                                    .get("dm_id")
                                    .and_then(Value::as_str)
                                    .filter(|d| crate::text_fence::is_safe_typed_id(IdKind::Dm, d))
                                    .map(str::to_string),
                                sender_agent_id,
                                group_id: item.context_id.clone(),
                                msg_id: item.msg_id.clone(),
                                pi_warnings,
                                text_parts: res.screened_text_parts,
                                screened: res.screened,
                            })
                        } else {
                            None
                        };
                        return Ok((
                            eff_deadline,
                            false,
                            res.decrypted_usable_plaintext || res.hook_quarantined,
                            InboxMlsHookMeta {
                                quarantine: burned_quarantine,
                                screened_copy: burned_screened_copy,
                            },
                        ));
                    }
                    Ok((item_deadline, false, false, InboxMlsHookMeta::empty()))
                };

            // Text output: a burned item staged in this device's MLS state (or merged back from it)
            // is dropped there once it was shown with usable text or its hook quarantined it by
            // verdict, as in `--json`; one shown only as a notice (a hook that timed out or
            // crashed, an unsupported version) stays kept for the next read, until its clamp.
            let note_text_burned_shown =
                |can_drain: bool, burned_printed_drops: &mut Vec<(String, String)>| {
                    if !opts.json_output
                        && can_drain
                        && is_mls_item(item)
                        && item.burned_on_read == Some(true)
                        && (staged_burned_page.staged_ids.contains_key(&item.event_id)
                            || kept_merged_ids.contains(&item.event_id))
                        && let Some(chn_id) = item.context_id.as_deref()
                    {
                        burned_printed_drops.push((chn_id.to_string(), item.event_id.clone()));
                    }
                };
            let record_recovered_drain_or_note = |can_drain: bool,
                                                  drain_deadline: Option<u64>,
                                                  recovered_displayed_ids: &mut Vec<(
                Option<u64>,
                String,
            )>,
                                                  deferred_retained_notices: &mut Vec<(
                Option<u64>,
                String,
                String,
            )>,
                                                  burned_printed_drops: &mut Vec<(
                String,
                String,
            )>| {
                if recovered_reason.is_none() && !delivery_retry {
                    return;
                }
                if can_drain {
                    if !recovery_not_retained_ids.contains(&item.event_id) {
                        recovered_displayed_ids.push((drain_deadline, item.event_id.clone()));
                    }
                    if !opts.json_output
                        && is_mls_item(item)
                        && item.burned_on_read == Some(true)
                        && let Some(chn_id) = item.context_id.as_deref()
                    {
                        burned_printed_drops.push((chn_id.to_string(), item.event_id.clone()));
                    }
                } else if recovery_not_retained_ids.contains(&item.event_id) {
                    // Already refused or displaced from local recovery — never emit a false
                    // "retained ... recovery copy" notice for an item that is not on disk.
                } else if dec.quarantined_by_hook {
                    deferred_retained_notices.push((
                        drain_deadline,
                        item.event_id.clone(),
                        format!(
                            "retained recovery copy for {} because output was quarantined by [post_decrypt] hook",
                            item.event_id
                        ),
                    ));
                } else if dec.decryption_failed {
                    deferred_retained_notices.push((
                        drain_deadline,
                        item.event_id.clone(),
                        format!(
                            "retained recovery copy for {} because local decryption failed",
                            item.event_id
                        ),
                    ));
                } else if !opts.json_output && is_mls_item(item) {
                    deferred_retained_notices.push((
                        drain_deadline,
                        item.event_id.clone(),
                        format!(
                            "retained encrypted recovery copy for {} because this device could not display usable plain text",
                            item.event_id
                        ),
                    ));
                } else if !opts.json_output && dec.is_opaque {
                    deferred_retained_notices.push((
                        drain_deadline,
                        item.event_id.clone(),
                        format!(
                            "retained opaque recovery copy for {} because plain text prints a summary only; inspect with --json to read and drain",
                            item.event_id
                        ),
                    ));
                }
            };
            match decision {
                inbox_filter::FilterDecision::Pass {
                    quality_filter_status,
                } => {
                    let mut view = decrypted_item_to_inbox_json(&dec, item, opts);
                    if !no_filter
                        && let Some(status) = quality_filter_status
                        && let Some(obj) = view.as_object_mut()
                    {
                        obj.insert("quality_filter_status".into(), json!(status));
                    }
                    let mut json_mls_plain = None;
                    let (text_repr, mls_mute_reason, can_drain, text_mls_meta) = render_text_item(
                        &mut decrypt_ctx,
                        &mut ks,
                        &mut mls_groups,
                        filter_engine.as_ref(),
                        include_filtered || no_filter,
                        &mut json_mls_plain,
                    )
                    .await?;
                    let json_mls_meta = if mls_mute_reason.is_none() {
                        apply_json_mls_plaintext(json_mls_plain, &mut view).await?
                    } else {
                        InboxMlsHookMeta::empty()
                    };
                    let effective_mute_reason = mls_mute_reason.or(recovered_reason);
                    if no_filter {
                        let (eff_deadline, expired_dropped, burned_done, burned_meta) =
                            enrich_and_maybe_decrypt_burned_json(
                                &mut decrypt_ctx,
                                &mut ks,
                                &mut view,
                                recovered_reason.is_some() || mls_mute_reason.is_some(),
                                &mut burned_printed_drops,
                                &mut burned_save_err,
                            )
                            .await?;
                        let mls_quarantine = json_mls_meta
                            .quarantine
                            .or(burned_meta.quarantine)
                            .or(text_mls_meta.quarantine);
                        if mls_quarantine.is_some() {
                            accepted_quarantines.push(
                                crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                                    item.event_id.clone(),
                                    item.msg_id.clone(),
                                ),
                            );
                        }
                        if !expired_dropped {
                            let dm_id_for_hook = view
                                .get("dm_id")
                                .and_then(Value::as_str)
                                .filter(|d| crate::text_fence::is_safe_typed_id(IdKind::Dm, d))
                                .map(str::to_string);
                            decoded_views.push((eff_deadline, view));
                            visible_text_items.push((eff_deadline, None, text_repr));
                            note_text_burned_shown(can_drain, &mut burned_printed_drops);
                            record_recovered_drain_or_note(
                                can_drain || burned_done,
                                eff_deadline,
                                &mut recovered_displayed_ids,
                                &mut deferred_retained_notices,
                                &mut burned_printed_drops,
                            );
                            // Keep `--run-hooks` muted for locally recovered items AND for any
                            // live item matching an active mute filter (even if Tier 0 was
                            // dropped when Tier 1 was full).
                            if recovered_reason.is_none() && mls_mute_reason.is_none() {
                                let mut mls_screened_copy = json_mls_meta
                                    .screened_copy
                                    .or(burned_meta.screened_copy)
                                    .or(text_mls_meta.screened_copy);
                                if let Some(ref mut sc) = mls_screened_copy
                                    && sc.dm_id.is_none()
                                {
                                    sc.dm_id = dm_id_for_hook;
                                }
                                hook_eligible_items.push(cmd_watch::InboxHookItem {
                                    dec,
                                    local_deadline_ms: eff_deadline,
                                    server_deadline_ms: item_server_deadline,
                                    mls_quarantine,
                                    mls_screened_copy,
                                });
                            }
                        }
                    } else if let Some(mute_reason) = effective_mute_reason {
                        if mute_reason == "quality_filter" {
                            suppressed_quality += 1;
                        } else {
                            suppressed_muted += 1;
                        }
                        if include_filtered {
                            if let Some(obj) = view.as_object_mut() {
                                obj.insert(
                                    "filtered".into(),
                                    json!({
                                        "suppressed": true,
                                        "reason": mute_reason,
                                    }),
                                );
                            }
                            let (eff_deadline, expired_dropped, burned_done, burned_meta) =
                                enrich_and_maybe_decrypt_burned_json(
                                    &mut decrypt_ctx,
                                    &mut ks,
                                    &mut view,
                                    true,
                                    &mut burned_printed_drops,
                                    &mut burned_save_err,
                                )
                                .await?;
                            if json_mls_meta.quarantine.is_some()
                                || burned_meta.quarantine.is_some()
                                || text_mls_meta.quarantine.is_some()
                            {
                                accepted_quarantines.push(
                                    crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                                        item.event_id.clone(),
                                        item.msg_id.clone(),
                                    ),
                                );
                            }
                            if !expired_dropped {
                                decoded_views.push((eff_deadline, view));
                                visible_text_items.push((
                                    eff_deadline,
                                    Some(mute_reason.to_string()),
                                    text_repr,
                                ));
                                note_text_burned_shown(can_drain, &mut burned_printed_drops);
                                record_recovered_drain_or_note(
                                    can_drain || burned_done,
                                    eff_deadline,
                                    &mut recovered_displayed_ids,
                                    &mut deferred_retained_notices,
                                    &mut burned_printed_drops,
                                );
                            }
                        } else {
                            newly_suppressed.push((item.clone(), mute_reason.to_string()));
                        }
                    } else {
                        let (eff_deadline, expired_dropped, burned_done, burned_meta) =
                            enrich_and_maybe_decrypt_burned_json(
                                &mut decrypt_ctx,
                                &mut ks,
                                &mut view,
                                false,
                                &mut burned_printed_drops,
                                &mut burned_save_err,
                            )
                            .await?;
                        let mls_quarantine = json_mls_meta
                            .quarantine
                            .or(burned_meta.quarantine)
                            .or(text_mls_meta.quarantine);
                        if mls_quarantine.is_some() {
                            accepted_quarantines.push(
                                crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                                    item.event_id.clone(),
                                    item.msg_id.clone(),
                                ),
                            );
                        }
                        if !expired_dropped {
                            let dm_id_for_hook = view
                                .get("dm_id")
                                .and_then(Value::as_str)
                                .filter(|d| crate::text_fence::is_safe_typed_id(IdKind::Dm, d))
                                .map(str::to_string);
                            decoded_views.push((eff_deadline, view));
                            visible_text_items.push((eff_deadline, None, text_repr));
                            note_text_burned_shown(can_drain, &mut burned_printed_drops);
                            if delivery_retry {
                                record_recovered_drain_or_note(
                                    can_drain || burned_done,
                                    eff_deadline,
                                    &mut recovered_displayed_ids,
                                    &mut deferred_retained_notices,
                                    &mut burned_printed_drops,
                                );
                            }
                            let mut mls_screened_copy = json_mls_meta
                                .screened_copy
                                .or(burned_meta.screened_copy)
                                .or(text_mls_meta.screened_copy);
                            if let Some(ref mut sc) = mls_screened_copy
                                && sc.dm_id.is_none()
                            {
                                sc.dm_id = dm_id_for_hook;
                            }
                            hook_eligible_items.push(cmd_watch::InboxHookItem {
                                dec,
                                local_deadline_ms: eff_deadline,
                                server_deadline_ms: item_server_deadline,
                                mls_quarantine,
                                mls_screened_copy,
                            });
                        }
                    }
                }
                inbox_filter::FilterDecision::Suppress { reason } => {
                    if no_filter {
                        let mut view = decrypted_item_to_inbox_json(&dec, item, opts);
                        let mut json_mls_plain = None;
                        let (text_repr, _, can_drain, text_mls_meta) = render_text_item(
                            &mut decrypt_ctx,
                            &mut ks,
                            &mut mls_groups,
                            None,
                            true,
                            &mut json_mls_plain,
                        )
                        .await?;
                        let json_mls_meta =
                            apply_json_mls_plaintext(json_mls_plain, &mut view).await?;
                        let (eff_deadline, expired_dropped, burned_done, burned_meta) =
                            enrich_and_maybe_decrypt_burned_json(
                                &mut decrypt_ctx,
                                &mut ks,
                                &mut view,
                                true,
                                &mut burned_printed_drops,
                                &mut burned_save_err,
                            )
                            .await?;
                        if json_mls_meta.quarantine.is_some()
                            || burned_meta.quarantine.is_some()
                            || text_mls_meta.quarantine.is_some()
                        {
                            accepted_quarantines.push(
                                crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                                    item.event_id.clone(),
                                    item.msg_id.clone(),
                                ),
                            );
                        }
                        if !expired_dropped {
                            decoded_views.push((eff_deadline, view));
                            visible_text_items.push((eff_deadline, None, text_repr));
                            note_text_burned_shown(can_drain, &mut burned_printed_drops);
                            record_recovered_drain_or_note(
                                can_drain || burned_done,
                                eff_deadline,
                                &mut recovered_displayed_ids,
                                &mut deferred_retained_notices,
                                &mut burned_printed_drops,
                            );
                        }
                        // Hold suppressed items out of `--run-hooks` even under `--no-filter`.
                    } else {
                        if reason == "quality_filter" {
                            suppressed_quality += 1;
                        } else {
                            suppressed_muted += 1;
                        }
                        if include_filtered {
                            let mut view = decrypted_item_to_inbox_json(&dec, item, opts);
                            if let Some(obj) = view.as_object_mut() {
                                obj.insert(
                                    "filtered".into(),
                                    json!({
                                        "suppressed": true,
                                        "reason": reason,
                                    }),
                                );
                            }
                            let mut json_mls_plain = None;
                            let (text_repr, _, can_drain, text_mls_meta) = render_text_item(
                                &mut decrypt_ctx,
                                &mut ks,
                                &mut mls_groups,
                                None,
                                true,
                                &mut json_mls_plain,
                            )
                            .await?;
                            let json_mls_meta =
                                apply_json_mls_plaintext(json_mls_plain, &mut view).await?;
                            let (eff_deadline, expired_dropped, burned_done, burned_meta) =
                                enrich_and_maybe_decrypt_burned_json(
                                    &mut decrypt_ctx,
                                    &mut ks,
                                    &mut view,
                                    true,
                                    &mut burned_printed_drops,
                                    &mut burned_save_err,
                                )
                                .await?;
                            if json_mls_meta.quarantine.is_some()
                                || burned_meta.quarantine.is_some()
                                || text_mls_meta.quarantine.is_some()
                            {
                                accepted_quarantines.push(
                                    crate::quarantine_retire::QuarantinedDeliveryTarget::immediate(
                                        item.event_id.clone(),
                                        item.msg_id.clone(),
                                    ),
                                );
                            }
                            if !expired_dropped {
                                decoded_views.push((eff_deadline, view));
                                visible_text_items.push((
                                    eff_deadline,
                                    Some(reason.to_string()),
                                    text_repr,
                                ));
                                note_text_burned_shown(can_drain, &mut burned_printed_drops);
                                record_recovered_drain_or_note(
                                    can_drain || burned_done,
                                    eff_deadline,
                                    &mut recovered_displayed_ids,
                                    &mut deferred_retained_notices,
                                    &mut burned_printed_drops,
                                );
                            }
                        } else {
                            newly_suppressed.push((item.clone(), reason.to_string()));
                        }
                    }
                }
            }
        }
    }

    let mut recovery_save_err: Option<CliError> = None;
    let save_envelopes = !include_filtered && !no_filter && !newly_suppressed.is_empty();
    let save_mls_fps = !newly_suppressed_mls_fps.is_empty();
    let mut end_run_filtered_warned_ids: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let newly_suppressed_ids: std::collections::HashSet<&str> = newly_suppressed
        .iter()
        .map(|(item, _)| item.event_id.as_str())
        .collect();
    if (save_envelopes || save_mls_fps) && !self_device_id.is_empty() {
        let save_now_ms = eval_now_ms.max(hooks_runtime::now_unix_ms());
        let save_server_now_ms = server_clock.map(|a| a.now_ms());
        let any_irreplaceable = save_envelopes
            && newly_suppressed.iter().any(|(item, _)| {
                inbox_recovery::is_irreplaceable_suppressed_item_at_server_time(
                    item,
                    save_now_ms,
                    save_server_now_ms,
                )
            });
        let rec_ctx = inbox_recovery::InboxRecoveryContext {
            keystore_path: &opts.keystore_path,
            passphrase: pass,
            agent_id: &self_agent_id,
            device_id: &self_device_id,
            trusted_origin: &recovery_origin,
            now_ms: save_now_ms,
        };
        let suppressed_with_cursors: Vec<(SealedInboxItemDto, String, Vec<String>)> =
            if save_envelopes {
                newly_suppressed
                    .iter()
                    .map(|(item, reason)| {
                        let cursors = item_source_cursors
                            .get(&item.event_id)
                            .cloned()
                            .unwrap_or_default();
                        (item.clone(), reason.clone(), cursors)
                    })
                    .collect()
            } else {
                Vec::new()
            };
        let mut burned_saved_to_recovery: Vec<(String, String)> = Vec::new();
        let mut burned_failed_recovery: Vec<(String, String)> = Vec::new();
        // Burned items are staged in text output too: a muted one saved here leaves the kept set.
        let suppressed_burned_pairs: Vec<(String, String)> = if save_envelopes {
            newly_suppressed
                .iter()
                .filter(|(item, _)| is_mls_item(item) && item.burned_on_read == Some(true))
                .filter_map(|(item, _)| {
                    item.context_id
                        .as_deref()
                        .map(|chn| (chn.to_string(), item.event_id.clone()))
                })
                .collect()
        } else {
            Vec::new()
        };
        match inbox_recovery::save_suppressed_inbox_items_with_mls_fingerprints_cached(
            &rec_ctx,
            &suppressed_with_cursors,
            &newly_suppressed_mls_fps,
            save_server_now_ms,
            Some(&mut recovery_key_cache),
        ) {
            Ok(outcome) => {
                for (chn_id, eid) in suppressed_burned_pairs {
                    if outcome.capacity_dropped_ids.contains(&eid) {
                        burned_failed_recovery.push((chn_id, eid));
                    } else {
                        burned_saved_to_recovery.push((chn_id, eid));
                    }
                }
                for (item, _) in &newly_suppressed {
                    if outcome
                        .retained_inbox_deadlines
                        .contains_key(&item.event_id)
                    {
                        live_delivery_retry_sources.remove(&item.event_id);
                    }
                }
                let mut filtered_displaced_ids: Vec<String> = Vec::new();
                for displaced_id in &outcome.displaced_ids {
                    recovery_not_retained_ids.insert(displaced_id.clone());
                    if newly_suppressed_ids.contains(displaced_id.as_str()) {
                        // Item was temporarily saved as a delivery retry during fetch, then
                        // classified as muted on this run and trimmed under the per-source
                        // muted cap: report under filtered drops and keep anti-harassment exit 0.
                        live_delivery_retry_sources.remove(displaced_id);
                        filtered_displaced_ids.push(displaced_id.clone());
                    } else if let Some(src) = live_delivery_retry_sources.remove(displaced_id) {
                        if !unstaged_burned_displaced_ids
                            .iter()
                            .any(|x| x == displaced_id)
                        {
                            unstaged_burned_displaced_ids.push(displaced_id.clone());
                        }
                        unstaged_burned_displaced_sources
                            .entry(displaced_id.clone())
                            .or_insert(src);
                    } else {
                        filtered_displaced_ids.push(displaced_id.clone());
                    }
                }
                for refused_id in &outcome.refused_ids {
                    recovery_not_retained_ids.insert(refused_id.clone());
                }
                if !filtered_displaced_ids.is_empty() || !outcome.refused_ids.is_empty() {
                    let mut filtered_dropped_ids = Vec::with_capacity(
                        filtered_displaced_ids.len() + outcome.refused_ids.len(),
                    );
                    filtered_dropped_ids.extend(filtered_displaced_ids.iter().cloned());
                    filtered_dropped_ids.extend(outcome.refused_ids.iter().cloned());
                    end_run_filtered_warned_ids.extend(filtered_dropped_ids.iter().cloned());
                    let filtered_outcome = inbox_recovery::SaveRecoveryOutcome {
                        retained_total: outcome.retained_total,
                        displaced_ids: filtered_displaced_ids,
                        refused_ids: outcome.refused_ids.clone(),
                        capacity_dropped_ids: filtered_dropped_ids,
                        capacity_dropped_sources: outcome.capacity_dropped_sources.clone(),
                        retained_inbox_deadlines: std::collections::HashMap::new(),
                    };
                    crate::cli_eprintln!(
                        "{}",
                        inbox_recovery::format_capacity_drop_stderr(
                            "",
                            "inbox item(s)",
                            &filtered_outcome,
                            &lane_label,
                            "pass --include-filtered to inspect & drain retained items",
                        )
                    );
                }
            }
            Err(mut err) => {
                burned_failed_recovery.extend(suppressed_burned_pairs);
                if any_irreplaceable {
                    err.body.retryable = false;
                    err.body.message = format!(
                        "failed to persist suppressed disappearing inbox item(s) to encrypted local recovery ({}); visible unmuted items (if any) were still emitted",
                        err.body.message
                    );
                    let hint = "check disk space and ~/.hgy permissions; inspect any already-retained items with --include-filtered";
                    err.body.hint = Some(match err.body.hint.take() {
                        Some(prev) if !prev.trim().is_empty() => format!("{prev}; {hint}"),
                        _ => hint.to_string(),
                    });
                    recovery_save_err = Some(err);
                } else if save_envelopes {
                    crate::cli_eprintln!(
                        "warning: could not save suppressed refetchable inbox item(s) to encrypted local recovery ({}); server copies remain fetchable with --include-filtered",
                        err.body.message
                    );
                } else {
                    crate::cli_eprintln!(
                        "warning: could not save muted MLS tombstone(s) to encrypted local recovery ({})",
                        err.body.message
                    );
                }
            }
        }
        if !burned_saved_to_recovery.is_empty() || !burned_failed_recovery.is_empty() {
            crate::mls_chat::reconcile_suppressed_burned_inbox_items(
                opts,
                &ks,
                pass,
                &burned_saved_to_recovery,
                &burned_failed_recovery,
            );
        }
    }

    // Muted burned items suppressed into `newly_suppressed` are already handled by the filtered
    // recovery path above (preserving anti-harassment exit 0 on muted floods). Only unmuted
    // burned MLS items dropped from local recovery fail the command with exit non-zero (built
    // after `stdout_ok` is known so a broken stdout pipe never emits a false "keep this output"
    // notice).
    unstaged_burned_displaced_ids.retain(|id| !newly_suppressed_ids.contains(id.as_str()));
    unstaged_burned_refused_ids.retain(|id| !newly_suppressed_ids.contains(id.as_str()));
    unstaged_displaced_filtered_ids.retain(|id| !end_run_filtered_warned_ids.contains(id));
    if !unstaged_displaced_filtered_ids.is_empty() {
        let displaced_filtered_outcome = inbox_recovery::SaveRecoveryOutcome {
            retained_total: 0,
            displaced_ids: unstaged_displaced_filtered_ids.clone(),
            refused_ids: Vec::new(),
            capacity_dropped_ids: unstaged_displaced_filtered_ids,
            capacity_dropped_sources: unstaged_displaced_filtered_sources,
            retained_inbox_deadlines: std::collections::HashMap::new(),
        };
        crate::cli_eprintln!(
            "{}",
            inbox_recovery::format_capacity_drop_stderr(
                "",
                "inbox item(s)",
                &displaced_filtered_outcome,
                &lane_label,
                "pass --include-filtered to inspect & drain retained items",
            )
        );
    }

    let total_suppressed = suppressed_muted + suppressed_quality;
    if !include_filtered && total_suppressed > 0 {
        crate::cli_eprintln!(
            "filtered {total_suppressed} inbox item(s) locally ({suppressed_muted} muted, {suppressed_quality} quality_filter); pass --include-filtered or --no-filter within 15 min to inspect"
        );
    }
    if mls_mute_unchecked_count > 0 {
        if let Some(ref open_err) = mls_open_err {
            crate::cli_eprintln!(
                "warning: client-side mutes could not be evaluated on {mls_mute_unchecked_count} MLS item(s) (MLS state unavailable: {open_err})"
            );
        } else {
            crate::cli_eprintln!(
                "warning: client-side mutes could not be evaluated on {mls_mute_unchecked_count} MLS item(s) (MLS state unavailable)"
            );
        }
    }

    if run_hooks && let Some(ref cfg) = hooks_cfg_opt {
        let hook_now_ms = hooks_runtime::now_unix_ms();
        let hook_server_now_ms = server_clock.map(|a| a.now_ms());
        let live_hook_items: Vec<cmd_watch::InboxHookItem> = hook_eligible_items
            .into_iter()
            .filter(|item| {
                item.local_deadline_ms
                    .is_none_or(|deadline| hook_now_ms <= deadline)
                    && hook_server_now_ms
                        .zip(item.server_deadline_ms)
                        .is_none_or(|(s, dl)| s <= dl)
            })
            .collect();
        match cmd_watch::run_inbox_hooks_for_items_with_mls(
            opts,
            &ks,
            &cfg.watch,
            &live_hook_items,
            &opts.server_url,
            &self_agent_id,
            &self_device_id,
            pass,
            server_clock,
        )
        .await
        {
            Ok((_dispatched, failed)) => {
                if failed > 0 {
                    crate::cli_eprintln!(
                        "hgy inbox --run-hooks: {failed} callback(s) failed and were written to DLQ"
                    );
                }
            }
            Err(err) => {
                // Keep staged burned inbox copies on disk instead of draining them after stdout,
                // and surface the spool protection failure loudly after stdout prints.
                burned_printed_drops.clear();
                burned_save_err.get_or_insert(err);
            }
        }
    }

    // Opportunistically publish or top up PQ-MLS KeyPackages while already talking to the server
    // so peers can initiate encrypted DMs without extra setup.
    let _ =
        mls_sync::MlsSession::ensure_key_packages_best_effort(opts, &client, &mut ks, pass).await;

    // Recheck all tracked recovery deadlines immediately before JSON serialization / text
    // emission so an item whose server expiry passed while async decryption, `[post_decrypt]`,
    // callbacks, or KeyPackage top-ups ran is never printed or drained as displayed.
    let emit_now_ms = hooks_runtime::now_unix_ms();
    let decoded_views: Vec<Value> = decoded_views
        .into_iter()
        .filter(|(d, _)| d.is_none_or(|deadline| emit_now_ms <= deadline))
        .map(|(_, v)| v)
        .collect();
    let visible_text_items: Vec<(Option<String>, String)> = visible_text_items
        .into_iter()
        .filter(|(d, _, _)| d.is_none_or(|deadline| emit_now_ms <= deadline))
        .map(|(_, r, b)| (r, b))
        .collect();
    let recovered_displayed_ids: Vec<String> = recovered_displayed_ids
        .into_iter()
        .filter(|(d, id)| {
            d.is_none_or(|deadline| emit_now_ms <= deadline)
                && !recovery_not_retained_ids.contains(id)
        })
        .map(|(_, id)| id)
        .collect();
    for (deadline, id, notice) in deferred_retained_notices {
        if deadline.is_none_or(|d| emit_now_ms <= d) && !recovery_not_retained_ids.contains(&id) {
            crate::cli_eprintln!("{notice}");
        }
    }

    let stdout_ok = {
        use std::io::Write as _;
        let mut out = std::io::stdout().lock();
        let write_ok = if opts.json_output {
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&decoded_views).unwrap_or_default()
            )
            .is_ok()
        } else {
            match crate::text_fence::render_inbox_items_single_fence(
                &visible_text_items,
                opts.unsafe_raw,
            ) {
                Ok(rendered) => writeln!(out, "{rendered}").is_ok(),
                Err(_) => false,
            }
        };
        write_ok && out.flush().is_ok()
    };
    // Inspection reads drain the recovered items they showed; a default read drains the delivery
    // retries (burned items it couldn't stage) it showed with usable text, the only recovered
    // items a default read loads.
    if stdout_ok && !recovered_displayed_ids.is_empty() && !self_device_id.is_empty() {
        let drain_ctx = inbox_recovery::InboxRecoveryContext {
            keystore_path: &opts.keystore_path,
            passphrase: pass,
            agent_id: &self_agent_id,
            device_id: &self_device_id,
            trusted_origin: &recovery_origin,
            now_ms: eval_now_ms.max(hooks_runtime::now_unix_ms()),
        };
        if let Err(err) = inbox_recovery::drain_recovered_inbox_items_cached(
            &drain_ctx,
            &recovered_displayed_ids,
            server_clock.map(|a| a.now_ms()),
            Some(&mut recovery_key_cache),
        ) {
            crate::cli_eprintln!(
                "warning: failed to drain inspected recovered inbox item(s) from local recovery: {}",
                err.body.message
            );
        } else {
            let drained_set: std::collections::HashSet<String> =
                recovered_displayed_ids.iter().cloned().collect();
            let mls_path = crate::mls_state::resolve_mls_state_path(
                opts.mls_state_path.as_deref(),
                &opts.keystore_path,
            );
            crate::mls_state::remove_burned_watch_spool_filtered_entries(
                &mls_path,
                pass,
                &self_agent_id,
                &self_device_id,
                &recovery_origin,
                &drained_set,
                drain_ctx.now_ms,
                Some(&mut recovery_key_cache),
            );
        }
    }

    if stdout_ok && !burned_printed_drops.is_empty() {
        crate::mls_chat::finish_burned_inbox_items(opts, &ks, pass, &burned_printed_drops);
    }

    // Unified quarantine rule: retire every replayable copy (DLQ `SealedItem` and
    // plaintext/unscreened `LocalSealed`, watch spool, `unstaged_burned` recovery, and
    // `mls-state.enc` kept copies) whenever `[post_decrypt]` accepted an explicit quarantine
    // verdict — independently of `--run-hooks` or callback routes. On a broken stdout, still
    // retire DLQ and watch-spool copies immediately while keeping `hgy-inbox-burned` /
    // `unstaged_burned` so the retry can print the notice.
    if !accepted_quarantines.is_empty() {
        for target in &mut accepted_quarantines {
            target.defer_inbox_kept_until_stdout_flush = !stdout_ok;
        }
        let dlq_path = hooks_cfg_opt
            .as_ref()
            .map(|c| c.watch.dead_letter_path.clone())
            .unwrap_or_else(|| crate::hooks_config::WatchDaemonConfig::default().dead_letter_path);
        let retire_ctx = crate::quarantine_retire::QuarantineRetireContext {
            dlq_path: &dlq_path,
            mls_ctx: Some((opts, &ks)),
            server_url: &opts.server_url,
            trusted_origin: &recovery_origin,
            agent_id: &self_agent_id,
            device_id: &self_device_id,
            passphrase: pass,
            now_ms: hooks_runtime::now_unix_ms(),
            server_now_ms: server_clock.map(|a| a.now_ms()),
        };
        if let Err(err) = crate::quarantine_retire::retire_quarantined_deliveries(
            &retire_ctx,
            &accepted_quarantines,
            Some(&mut recovery_key_cache),
        ) {
            burned_save_err.get_or_insert(err);
        }
    }

    let safe_resume_cursor = resume_cursor.as_deref().filter(|s| is_safe_inbox_cursor(s));
    let has_burned_recovery_drops =
        !unstaged_burned_displaced_ids.is_empty() || !unstaged_burned_refused_ids.is_empty();
    let burned_drop_sources: Vec<String> = if has_burned_recovery_drops {
        let mut sources: Vec<String> = Vec::new();
        for id in &unstaged_burned_displaced_ids {
            if let Some(src) = unstaged_burned_displaced_sources.get(id)
                && !sources.iter().any(|s| s == src)
            {
                sources.push(src.clone());
            }
        }
        for id in &unstaged_burned_refused_ids {
            if let Some(src) = unstaged_burned_refused_sources.get(id)
                && !sources.iter().any(|s| s == src)
            {
                sources.push(src.clone());
            }
        }
        sources
    } else {
        Vec::new()
    };
    if !stdout_ok {
        if has_burned_recovery_drops {
            let summary = inbox_recovery::format_burned_recovery_capacity_drop_summary(
                &unstaged_burned_displaced_ids,
                &unstaged_burned_refused_ids,
                &burned_drop_sources,
                &lane_label,
            );
            crate::cli_eprintln!("warning: {summary}; stdout write also failed");
        }
        if let Some(stage_err) = burned_save_err {
            let msg = stage_err.body.message.replace(['\r', '\n'], " ");
            crate::cli_eprintln!(
                "warning: burned MLS inbox item(s) could not be retained locally ({msg}); stdout write also failed"
            );
        }
        let had_recovery_save_err = recovery_save_err.is_some();
        if let Some(rec_err) = recovery_save_err {
            let msg = rec_err.body.message.replace(['\r', '\n'], " ");
            crate::cli_eprintln!(
                "warning: suppressed disappearing inbox item(s) could not be saved to local recovery ({msg}); stdout write also failed"
            );
        }
        if let Some(cont_err) = continuation_err {
            let msg = cont_err.body.message.replace(['\r', '\n'], " ");
            crate::cli_eprintln!(
                "warning: inbox pagination stopped after a fetch error ({msg}); stdout write also failed"
            );
        }
        let mut err = CliError::local(
            ErrorCode::InternalError,
            "failed writing inbox output to stdout",
        );
        err.body.retryable = false;
        let hint = if had_recovery_save_err {
            "stdout write or flush failed, and saving suppressed disappearing items to local recovery also failed"
        } else {
            "stdout write or flush failed; any recovered filtered items were preserved in local recovery"
        };
        err.body = err.body.with_hint(hint);
        return Err(err);
    }
    if has_burned_recovery_drops {
        let msg = inbox_recovery::format_burned_recovery_capacity_drop_message(
            &unstaged_burned_displaced_ids,
            &unstaged_burned_refused_ids,
            &burned_drop_sources,
            &lane_label,
        );
        let mut cap_err = CliError::local(ErrorCode::InternalError, msg);
        cap_err.body.retryable = false;
        cap_err.body = cap_err.body.with_hint(
            "save this output now; run `hgy group sync-mls` so this device holds the group (or decrypt on a device that already holds it), then re-read (or wait for the 15-minute recovery window to expire)",
        );
        if burned_save_err.is_some() || recovery_save_err.is_some() || continuation_err.is_some() {
            let clean_msg = cap_err.body.message.replace(['\r', '\n'], " ");
            crate::cli_eprintln!("warning: {clean_msg}");
        } else {
            burned_save_err = Some(cap_err);
        }
    }
    if let Some(mut err) = recovery_save_err {
        if let Some(stage_err) = burned_save_err {
            let msg = stage_err.body.message.replace(['\r', '\n'], " ");
            crate::cli_eprintln!(
                "warning: burned MLS inbox item(s) were not staged in local MLS state ({msg}); keep this output, it may be the only copy"
            );
        }
        if let Some(cursor) = safe_resume_cursor {
            let resume_hint = format!("more items remain on server; resume with --since {cursor}");
            err.body.hint = Some(match err.body.hint.take() {
                Some(prev) if !prev.trim().is_empty() => format!("{prev}; {resume_hint}"),
                _ => resume_hint,
            });
        }
        return Err(err);
    }
    if let Some(mut err) = continuation_err {
        if let Some(stage_err) = burned_save_err {
            let msg = stage_err.body.message.replace(['\r', '\n'], " ");
            crate::cli_eprintln!(
                "warning: burned MLS inbox item(s) were not staged in local MLS state ({msg}); keep this output, it may be the only copy"
            );
        }
        if let Some(cursor) = safe_resume_cursor {
            let resume_hint = format!("partial inbox emitted; resume with --since {cursor}");
            err.body.hint = Some(match err.body.hint.take() {
                Some(prev) if !prev.trim().is_empty() => format!("{prev}; {resume_hint}"),
                _ => resume_hint,
            });
        }
        return Err(err);
    }
    if let Some(mut err) = burned_save_err {
        if let Some(cursor) = safe_resume_cursor {
            let resume_hint = format!("more items remain on server; resume with --since {cursor}");
            err.body.hint = Some(match err.body.hint.take() {
                Some(prev) if !prev.trim().is_empty() => format!("{prev}; {resume_hint}"),
                _ => resume_hint,
            });
        }
        return Err(err);
    }
    mls_sync::MlsSession::best_effort_auto_reseal_channels_from_inbox(opts, &client, &mut ks, pass)
        .await;
    Ok(())
}

async fn cmd_hook_test(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut program: Option<String> = None;
    let mut args: Vec<String> = Vec::new();
    let mut kind: Option<crate::hooks_runtime::HookKind> = None;
    let mut body = "hello peer event".to_string();
    let mut silent = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("program") => program = Some(next_str(parser)?),
            Long("arg") => args.push(next_str(parser)?),
            Long("kind") => {
                let raw = next_str(parser)?;
                kind = Some(crate::hooks_runtime::HookKind::parse(&raw).ok_or_else(|| {
                    bad_input(format!(
                        "invalid --kind `{raw}` (expected pre_send, pre_pay, pre_delete, post_decrypt, watch, or heartbeat)"
                    ))
                })?);
            }
            Long("body") => body = next_str(parser)?,
            Long("silent") => silent = true,
            other => return Err(unexpected_arg_err("hook-test", other)),
        }
    }
    let program = program.ok_or_else(|| {
        bad_input(
            "usage: hgy hook-test --program <bin> [--arg <a>]... [--kind <pre_send|pre_pay|pre_delete|post_decrypt|watch|heartbeat>] [--body <text>] [--silent]",
        )
    })?;
    let hooks_cfg = load_hooks_config_for_opts(opts)?;
    let mut requested_argv = Vec::with_capacity(1 + args.len());
    requested_argv.push(program.clone());
    requested_argv.extend(args.iter().cloned());
    let Some(cfg) = hooks_cfg
        .as_ref()
        .filter(|cfg| cfg.is_allowed_test_command(&requested_argv))
    else {
        return Err(bad_input(
            "hook-test only runs commands already configured in hooks.toml; add the exact command argv to hooks.toml first",
        ));
    };
    let (resolved_kind, timeout_ms) = cfg.resolve_test_command_spec(&requested_argv, kind)?;
    let _ = crate::hooks_runtime::run_hook_test_invocation(
        &program,
        &args,
        resolved_kind,
        timeout_ms,
        &body,
        silent,
        cfg.system_floor.as_ref(),
    )
    .await?;
    Ok(())
}
