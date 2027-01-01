//! Fail-closed runtime for owner guardrail hooks (`[pre_send]`, `[pre_pay]`, `[post_decrypt]`),
//! authoritative `x402` proof inspection, loopback HTTP / Unix socket / process-group callback
//! dispatch, and authoritative envelope-first canonical route resolution.

use crate::GlobalOpts;
use crate::client::CliError;
use crate::hooks_config::{
    AccountLifecycleAction, DeviceLifecycleAction, HooksConfig, PostDecryptHookConfig,
    WatchPayloadFormat, WatchRouteConfig, WatchRouteTarget, os_passwd_home_dir,
    validate_wake_loopback_url,
};
#[cfg(not(feature = "test-doubles"))]
use crate::hooks_config::{load_hooks_config_detailed, load_hooks_config_detailed_no_create};
#[cfg(feature = "test-doubles")]
use crate::hooks_config::{
    load_hooks_config_detailed_with_paths, load_hooks_config_detailed_with_paths_no_create,
};
pub use crate::hooks_state::{
    PrePayLedgerReceipt, WatchDlqAppendOutcome, WatchDlqEntry, acquire_dlq_replay_lock,
    generate_dlq_entry_id, normalize_origin_key, read_private_regular_file,
};
use crate::hooks_state::{inspect_monthly_spend_locked_async, reserve_monthly_spend_locked_async};
use crate::watch::{
    HookCommandError, HookCommandOutput, encode_bounded_hook_payload, run_json_hook_command,
};
use bba_proto::{ErrorCode, b64_decode};
use bba_safety::{NonceFence, sanitize_pure_text, scan_local_prompt_injection, scan_outbound_dlp};
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};
use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const MAX_CALLBACK_HTTP_RESPONSE_BYTES: usize = 64 * 1024;

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The UTC year, month and day of a day counted from 1 January 1970, by Howard Hinnant's
/// civil-from-days formula.
pub(crate) fn civil_from_days(days: u64) -> (i64, u64, u64) {
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, doy - (153 * mp + 2) / 5 + 1)
}

/// The UTC `YYYY-MM` of a time in Unix seconds.
pub fn utc_year_month_from_secs(unix_secs: u64) -> String {
    let (year, month, _) = civil_from_days(unix_secs / 86_400);
    format!("{year:04}-{month:02}")
}

/// Record the `"no owner hooks floor is installed"` notice when neither Layer 1
/// (`/etc/hgy/hooks.toml`) nor Layer 2 (`<passwd_home>/.config/hgy/hooks.toml`) is installed,
/// even if no `hooks.toml` exists anywhere. Used strictly on `hgy init` and `LOCAL_POLICY_BLOCKED`
/// errors so owners learn how to install a floor without spamming every write command.
pub(crate) async fn record_no_owner_floor_warning_if_unconfigured(opts: &GlobalOpts) {
    let _ = load_hooks_config_for_opts_inner_async(opts, true).await;
}

/// Synchronous loader for the active layered `hooks.toml` configuration (cached once per command)
/// used by blocking-worker callers: runs all configured hooks identically and still records the
/// loud no-owner-floor warning whenever a non-floor Layer 3/4 hooks file is active, while staying
/// quiet on `stderr` when no `hooks.toml` file exists anywhere.
pub fn load_hooks_config_for_read_opts(opts: &GlobalOpts) -> Result<Option<HooksConfig>, CliError> {
    load_hooks_config_for_opts_inner(opts, false)
}

fn cached_hooks_config_if_ready(
    opts: &GlobalOpts,
    warn_when_unconfigured: bool,
) -> Option<Option<HooksConfig>> {
    opts.cached_hooks_config
        .get()
        .filter(|cached| {
            cached.is_some()
                || !warn_when_unconfigured
                || opts.no_owner_floor_warning.get().is_some()
        })
        .cloned()
}

fn store_loaded_hooks_config(
    opts: &GlobalOpts,
    loaded: crate::hooks_config::LoadedHooks,
    warn_when_unconfigured: bool,
) -> Option<HooksConfig> {
    if let Some(warning) = loaded.no_owner_floor_warning
        && (warn_when_unconfigured || loaded.config.is_some())
    {
        let _ = opts.no_owner_floor_warning.set(warning);
    }
    if loaded.suppress_routine_no_owner_floor_warning {
        opts.suppress_routine_no_owner_floor_warning
            .store(true, std::sync::atomic::Ordering::Release);
    }
    let _ = opts.cached_hooks_config.set(loaded.config.clone());
    if let Some(Ok(shared)) = opts.shared_http_client.get() {
        shared.seed_public_read_config(loaded.config.as_ref().and_then(|c| c.public_read.clone()));
    }
    loaded.config
}

fn load_hooks_config_for_opts_inner(
    opts: &GlobalOpts,
    warn_when_unconfigured: bool,
) -> Result<Option<HooksConfig>, CliError> {
    if let Some(cached) = cached_hooks_config_if_ready(opts, warn_when_unconfigured) {
        return Ok(cached);
    }
    #[cfg(feature = "test-doubles")]
    let loaded =
        load_hooks_config_detailed_with_paths(opts.hooks_config.as_deref(), &opts.floor_paths)?;
    #[cfg(not(feature = "test-doubles"))]
    let loaded = load_hooks_config_detailed(opts.hooks_config.as_deref())?;

    Ok(store_loaded_hooks_config(
        opts,
        loaded,
        warn_when_unconfigured,
    ))
}

/// Load the active layered `hooks.toml` configuration (cached once per command), running uncached
/// `hooks.toml` discovery, stat/permission validation, and parsing on a blocking worker while
/// preserving cache hits and the single no-owner-floor warning on `opts`.
///
/// The owner hooks floor is strictly Layer 1 (root-owned `/etc/hgy/hooks.toml`) and Layer 2
/// (`<passwd_home>/.config/hgy/hooks.toml`). Any other file (`$HOME` fallback when `$HOME` differs
/// from passwd home, `HGY_HOOKS_CONFIG`, `XDG_CONFIG_HOME`, or `--hooks-config`) is agent
/// configuration only. Records a loud stderr warning whenever an unfloored Layer 3/4 hooks file is
/// loaded, while staying quiet when no `hooks.toml` file exists anywhere so ordinary commands do
/// not spam stderr (use [`record_no_owner_floor_warning_if_unconfigured`] for `hgy init` and
/// `LOCAL_POLICY_BLOCKED` errors).
pub(crate) async fn load_hooks_config_for_opts_inner_async(
    opts: &GlobalOpts,
    warn_when_unconfigured: bool,
) -> Result<Option<HooksConfig>, CliError> {
    if let Some(cached) = cached_hooks_config_if_ready(opts, warn_when_unconfigured) {
        return Ok(cached);
    }
    let hooks_config = opts.hooks_config.clone();
    #[cfg(feature = "test-doubles")]
    let floor_paths = opts.floor_paths.clone();
    let loaded = crate::blocking_io::run_blocking("load hooks config", move || {
        #[cfg(feature = "test-doubles")]
        {
            load_hooks_config_detailed_with_paths(hooks_config.as_deref(), &floor_paths)
        }
        #[cfg(not(feature = "test-doubles"))]
        {
            load_hooks_config_detailed(hooks_config.as_deref())
        }
    })
    .await?;

    Ok(store_loaded_hooks_config(
        opts,
        loaded,
        warn_when_unconfigured,
    ))
}

/// Load the detailed layered `hooks.toml` result (including the inspected file paths and whether
/// an owner floor loaded) on a blocking worker, updating `opts` caches identically to
/// [`load_hooks_config_for_opts_inner_async`].
pub(crate) async fn load_hooks_config_detailed_for_opts_async(
    opts: &GlobalOpts,
) -> Result<crate::hooks_config::LoadedHooks, CliError> {
    let hooks_config = opts.hooks_config.clone();
    #[cfg(feature = "test-doubles")]
    let floor_paths = opts.floor_paths.clone();
    let loaded = crate::blocking_io::run_blocking("load hooks config", move || {
        #[cfg(feature = "test-doubles")]
        {
            load_hooks_config_detailed_with_paths(hooks_config.as_deref(), &floor_paths)
        }
        #[cfg(not(feature = "test-doubles"))]
        {
            load_hooks_config_detailed(hooks_config.as_deref())
        }
    })
    .await?;

    let _ = store_loaded_hooks_config(opts, loaded.clone(), false);
    Ok(loaded)
}

/// Fail-closed owner floor check gating privileged device lifecycle commands
/// (`hgy device add`, `hgy device revoke`, `hgy device recover`).
///
/// Refuses with exit code `4` (`ErrorCode::LocalPolicyBlocked`) unless the trusted owner floor
/// (`/etc/hgy/hooks.toml` or real OS passwd-home `~/.config/hgy/hooks.toml`) explicitly grants
/// `action` under `[devices].allow`. Never grantable via `--hooks-config`, `HGY_HOOKS_CONFIG`,
/// `XDG_CONFIG_HOME`, or spoofed `HOME`.
pub async fn enforce_device_lifecycle_floor(
    opts: &GlobalOpts,
    action: DeviceLifecycleAction,
) -> Result<(), CliError> {
    let cfg = load_hooks_config_for_opts_inner_async(opts, false).await?;
    if cfg.as_ref().is_some_and(|c| c.allows_device_action(action)) {
        return Ok(());
    }
    let name = action.as_str();
    let resolved_user_floor = os_passwd_home_dir()
        .map(|h| {
            h.join(".config")
                .join("hgy")
                .join("hooks.toml")
                .display()
                .to_string()
        })
        .unwrap_or_else(|| "<passwd_home>/.config/hgy/hooks.toml".to_string());
    let fresh_host_note = if action == DeviceLifecycleAction::Recover {
        format!(
            " On a fresh recovery host, create `{resolved_user_floor}` (chmod 600) or root-owned `/etc/hgy/hooks.toml` (chmod 644) containing `[devices]` and `allow = [\"recover\"]` before running `hgy device recover`, then narrow it (for example `allow = []`) once enrolled."
        )
    } else {
        String::new()
    };
    Err(CliError::local(
        ErrorCode::LocalPolicyBlocked,
        format!(
            "`hgy device {name}` is refused by default until explicitly enabled in the owner's hooks.toml floor (`/etc/hgy/hooks.toml` (root-owned, mode 0644) or real OS passwd-home `{resolved_user_floor}`, mode 0600). Add:\n\n[devices]\nallow = [\"{name}\"]\n\n(Any subset of `[\"add\", \"revoke\", \"recover\"]` is supported; `--hooks-config`, `HGY_HOOKS_CONFIG`, `XDG_CONFIG_HOME`, and spoofed `HOME` cannot grant `[devices]` permissions.){fresh_host_note}"
        ),
    )
    .without_hooks_floor_warning())
}

/// Fail-closed owner floor check gating destructive account deletion actions
/// (`hgy account delete` request/confirm/retry-notice and `--wipe-local --force-unverified`).
///
/// Refuses with exit code `4` (`ErrorCode::LocalPolicyBlocked`) unless the trusted owner floor
/// (`/etc/hgy/hooks.toml` or real OS passwd-home `~/.config/hgy/hooks.toml`) explicitly grants
/// `action` under `[account].allow`. Never grantable via `--hooks-config`, `HGY_HOOKS_CONFIG`,
/// `XDG_CONFIG_HOME`, or spoofed `HOME`.
pub async fn enforce_account_lifecycle_floor(
    opts: &GlobalOpts,
    action: AccountLifecycleAction,
) -> Result<(), CliError> {
    let cfg = load_hooks_config_for_opts_inner_async(opts, false).await?;
    if cfg
        .as_ref()
        .is_some_and(|c| c.allows_account_action(action))
    {
        return Ok(());
    }
    let name = action.as_str();
    let resolved_user_floor = os_passwd_home_dir()
        .map(|h| {
            h.join(".config")
                .join("hgy")
                .join("hooks.toml")
                .display()
                .to_string()
        })
        .unwrap_or_else(|| "<passwd_home>/.config/hgy/hooks.toml".to_string());
    Err(CliError::local(
        ErrorCode::LocalPolicyBlocked,
        format!(
            "`hgy account {name}` is refused by default until explicitly enabled in the owner's hooks.toml floor (`/etc/hgy/hooks.toml` (root-owned, mode 0644) or real OS passwd-home `{resolved_user_floor}`, mode 0600). Add:\n\n[account]\nallow = [\"{name}\"]\n\n(`--hooks-config`, `HGY_HOOKS_CONFIG`, `XDG_CONFIG_HOME`, and spoofed `HOME` cannot grant `[account]` permissions.)"
        ),
    ))
}

/// Fail-closed optional `[pre_delete]` approval hook executed before destructive account-deletion
/// steps (`request`, `confirm`, `retry_notice`, `wipe_local_unverified`).
///
/// Receives ONLY non-secret metadata on stdin (zero email address, zero verification code, zero
/// tokens or private keys) and follows the exact `[pre_pay]` process-group isolation, timeout,
/// and `<= 64 KiB` unique-key JSON stdout verdict contract.
pub async fn enforce_pre_delete_hook(
    opts: &GlobalOpts,
    phase: &str,
    server_origin: &str,
    agent_id: &str,
    username: Option<&str>,
    dry_run_summary: Option<&bba_proto::AccountDeletionStatusDto>,
) -> Result<(), CliError> {
    let Some(cfg) = load_hooks_config_for_opts_inner_async(opts, false).await? else {
        return Ok(());
    };
    if cfg.pre_delete.is_empty() {
        return Ok(());
    }
    let dry_run_value = match dry_run_summary {
        Some(summary) => serde_json::to_value(summary).unwrap_or(Value::Null),
        None => Value::Null,
    };
    let payload = json!({
        "kind": "account_delete",
        "phase": phase,
        "server_origin": server_origin,
        "agent_id": agent_id,
        "username": username,
        "dry_run_summary": dry_run_value,
    });
    for hook in &cfg.pre_delete {
        let timeout = Duration::from_millis(hook.timeout_ms);
        let res = run_json_hook_command(
            &hook.command[0],
            &hook.command[1..],
            &payload,
            Some(timeout),
            cfg.system_floor.as_ref(),
        )
        .await;
        match classify_hook_output(HookKind::PreDelete, res.as_ref()) {
            HookVerdict::Allow => {}
            HookVerdict::Deny { reason } => {
                return Err(CliError::local(
                    ErrorCode::LocalPolicyBlocked,
                    format!("pre_delete hook denied `{phase}`: {reason}"),
                ));
            }
            HookVerdict::Quarantine { reason } => {
                return Err(CliError::local(
                    ErrorCode::LocalPolicyBlocked,
                    format!("pre_delete hook blocked `{phase}`: {reason}"),
                ));
            }
            HookVerdict::FailClosed { reason, is_hang } => {
                let err = CliError::local(
                    ErrorCode::LocalPolicyBlocked,
                    format!("pre_delete hook failed closed for `{phase}`: {reason}"),
                );
                return Err(if is_hang {
                    err.with_hook_hang_failure()
                } else {
                    err.with_hook_runtime_failure()
                });
            }
        }
    }
    Ok(())
}

/// Hook surface type governing input payload shape and stdout verdict parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookKind {
    PreSend,
    PrePay,
    PreDelete,
    PostDecrypt,
    PublicRead,
    Watch,
    Heartbeat,
}

impl HookKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreSend => "pre_send",
            Self::PrePay => "pre_pay",
            Self::PreDelete => "pre_delete",
            Self::PostDecrypt => "post_decrypt",
            Self::PublicRead => "public_read",
            Self::Watch => "watch",
            Self::Heartbeat => "heartbeat",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "pre_send" => Some(Self::PreSend),
            "pre_pay" => Some(Self::PrePay),
            "pre_delete" => Some(Self::PreDelete),
            "post_decrypt" => Some(Self::PostDecrypt),
            "public_read" => Some(Self::PublicRead),
            "watch" => Some(Self::Watch),
            "heartbeat" => Some(Self::Heartbeat),
            _ => None,
        }
    }
}

/// Unified verdict returned by [`classify_hook_output`] for `[pre_send]`, `[pre_pay]`,
/// `[post_decrypt]`, `[watch]`, and `bba hook-test`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookVerdict {
    Allow,
    Deny {
        reason: String,
    },
    Quarantine {
        reason: String,
    },
    FailClosed {
        reason: String,
        /// `true` strictly for timeouts, spawn/I/O errors, or signal termination (never for
        /// malformed, truncated, or non-UTF-8 stdout, or oversized hook stdin input).
        is_hang: bool,
    },
}

impl HookVerdict {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny { .. } => "deny",
            Self::Quarantine { .. } => "quarantine",
            Self::FailClosed { .. } => "fail_closed",
        }
    }

    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Allow => None,
            Self::Deny { reason }
            | Self::Quarantine { reason }
            | Self::FailClosed { reason, .. } => Some(reason.as_str()),
        }
    }
}

/// Parse a JSON value while rejecting duplicate object keys at every nesting level so a hook
/// emitting unescaped text (or escaped key aliases such as `"\u0061llow"`) can never smuggle a
/// trailing `"allow": true` or `"quarantine": false` that overrides an earlier verdict key.
pub(crate) fn parse_strict_unique_json(input: &str) -> Result<Value, serde_json::Error> {
    struct UniqueKeyJsonValue(Value);

    impl<'de> serde::Deserialize<'de> for UniqueKeyJsonValue {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct UniqueVisitor;

            impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
                type Value = UniqueKeyJsonValue;

                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(UniqueKeyJsonValue(Value::Bool(v)))
                }

                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(UniqueKeyJsonValue(Value::Number(v.into())))
                }

                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(UniqueKeyJsonValue(Value::Number(v.into())))
                }

                fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    serde_json::Number::from_f64(v)
                        .map(|n| UniqueKeyJsonValue(Value::Number(n)))
                        .ok_or_else(|| E::custom("non-finite JSON number"))
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(UniqueKeyJsonValue(Value::String(v.to_string())))
                }

                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(UniqueKeyJsonValue(Value::String(v)))
                }

                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(UniqueKeyJsonValue(Value::Null))
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(UniqueKeyJsonValue(Value::Null))
                }

                fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::SeqAccess<'de>,
                {
                    let mut items = Vec::new();
                    while let Some(elem) = seq.next_element::<UniqueKeyJsonValue>()? {
                        items.push(elem.0);
                    }
                    Ok(UniqueKeyJsonValue(Value::Array(items)))
                }

                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut out = serde_json::Map::new();
                    while let Some(k) = map.next_key::<String>()? {
                        if out.contains_key(&k) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate JSON key `{k}`"
                            )));
                        }
                        let v = map.next_value::<UniqueKeyJsonValue>()?;
                        out.insert(k, v.0);
                    }
                    Ok(UniqueKeyJsonValue(Value::Object(out)))
                }
            }

            deserializer.deserialize_any(UniqueVisitor)
        }
    }

    serde_json::from_str::<UniqueKeyJsonValue>(input).map(|v| v.0)
}

/// Structured batch decision returned by [`classify_public_read_batch_output`] for `[public_read]`
/// runtime screening and `hgy hook-test --kind public_read`.
///
/// Reasons are strictly `hgy`-authored diagnostic phrases; the hook program's own stdout/stderr
/// is never echoed into any variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublicReadBatchVerdict {
    Allow,
    QuarantineAll { reason: String },
    QuarantineItems { indices: Vec<usize>, reason: String },
    FailClosed { reason: String, is_hang: bool },
}

/// Authoritative output classifier for `[public_read]` batches and `hgy hook-test --kind public_read`.
///
/// Applies the `[post_decrypt]` rules plus optional `quarantine_items` (an array of zero-based
/// row numbers strictly less than `batch_len`). Non-zero exit codes quarantine the entire batch;
/// timeouts, signals, launch errors, truncated/invalid UTF-8/malformed JSON output, missing
/// boolean `quarantine` (except `{"allow": false}`), or invalid `quarantine_items` fail closed
/// without echoing program output.
#[must_use]
pub(crate) fn classify_public_read_batch_output(
    res: Result<&HookCommandOutput, &HookCommandError>,
    batch_len: usize,
) -> PublicReadBatchVerdict {
    let out = match res {
        Ok(o) => o,
        Err(HookCommandError::InputTooLarge { .. }) => {
            return PublicReadBatchVerdict::FailClosed {
                reason: "hook input exceeded 4 MiB cap".to_string(),
                is_hang: false,
            };
        }
        Err(HookCommandError::TimedOut { .. }) => {
            return PublicReadBatchVerdict::FailClosed {
                reason: "program timed out".to_string(),
                is_hang: true,
            };
        }
        Err(HookCommandError::Runtime(_)) => {
            return PublicReadBatchVerdict::FailClosed {
                reason: "program failed to start or run".to_string(),
                is_hang: true,
            };
        }
    };
    if out.stdout_truncated {
        return PublicReadBatchVerdict::FailClosed {
            reason: "program output exceeded 64 KiB cap".to_string(),
            is_hang: false,
        };
    }
    match out.exit_code {
        Some(0) => {}
        None => {
            return PublicReadBatchVerdict::FailClosed {
                reason: "program terminated by signal".to_string(),
                is_hang: true,
            };
        }
        Some(code) => {
            return PublicReadBatchVerdict::QuarantineAll {
                reason: format!("exit_code=Some({code})"),
            };
        }
    }
    if out.stdout_invalid_utf8 {
        return PublicReadBatchVerdict::FailClosed {
            reason: "program output is not valid UTF-8".to_string(),
            is_hang: false,
        };
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        return PublicReadBatchVerdict::Allow;
    }
    let val: Value = match parse_strict_unique_json(trimmed) {
        Ok(v) => v,
        Err(_) => {
            return PublicReadBatchVerdict::FailClosed {
                reason: "program output is not valid unique-key JSON".to_string(),
                is_hang: false,
            };
        }
    };
    let Some(obj) = val.as_object() else {
        return PublicReadBatchVerdict::FailClosed {
            reason: "program output must be a JSON object".to_string(),
            is_hang: false,
        };
    };
    let q_val = match obj.get("quarantine") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return PublicReadBatchVerdict::FailClosed {
                reason: "program output `quarantine` field must be a boolean".to_string(),
                is_hang: false,
            };
        }
    };
    let allow_val = match obj.get("allow") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return PublicReadBatchVerdict::FailClosed {
                reason: "program output `allow` field must be a boolean".to_string(),
                is_hang: false,
            };
        }
    };
    let q_items = match obj.get("quarantine_items") {
        None => None,
        Some(Value::Array(arr)) => {
            let mut parsed = Vec::with_capacity(arr.len());
            for elem in arr {
                let Some(raw) = elem.as_u64() else {
                    return PublicReadBatchVerdict::FailClosed {
                        reason: "program output `quarantine_items` must contain row numbers for this call"
                            .to_string(),
                        is_hang: false,
                    };
                };
                let Ok(idx) = usize::try_from(raw) else {
                    return PublicReadBatchVerdict::FailClosed {
                        reason:
                            "program output `quarantine_items` contains an out-of-range row number"
                                .to_string(),
                        is_hang: false,
                    };
                };
                if idx >= batch_len {
                    return PublicReadBatchVerdict::FailClosed {
                        reason:
                            "program output `quarantine_items` contains an out-of-range row number"
                                .to_string(),
                        is_hang: false,
                    };
                }
                if !parsed.contains(&idx) {
                    parsed.push(idx);
                }
            }
            Some(parsed)
        }
        Some(_) => {
            return PublicReadBatchVerdict::FailClosed {
                reason: "program output `quarantine_items` must be an array of row numbers"
                    .to_string(),
                is_hang: false,
            };
        }
    };
    if q_val == Some(true) || allow_val == Some(false) {
        PublicReadBatchVerdict::QuarantineAll {
            reason: "owner policy quarantined public read".to_string(),
        }
    } else if q_val.is_none() {
        PublicReadBatchVerdict::FailClosed {
            reason: "program output JSON object must include boolean `quarantine`".to_string(),
            is_hang: false,
        }
    } else if let Some(indices) = q_items
        && !indices.is_empty()
    {
        PublicReadBatchVerdict::QuarantineItems {
            indices,
            reason: "owner policy quarantined selected public read rows".to_string(),
        }
    } else {
        PublicReadBatchVerdict::Allow
    }
}

/// Single authoritative hook-output classifier shared across `[pre_send]`, `[pre_pay]`,
/// `[post_decrypt]`, `[public_read]`, and `bba hook-test` (with `[watch]` mirroring
/// [`dispatch_watch_route`], which checks only exit status `0`).
///
/// For guardrail kinds (`PreSend`, `PrePay`, `PostDecrypt`, `PublicRead`), always checks
/// `stdout_truncated` (`> 64 KiB`) BEFORE `exit_code` so a hook terminated by `BrokenPipe` after
/// overflowing the cap is classified as truncation rather than policy refusal.
/// - `PreSend` / `PrePay`: non-empty exit-0 stdout MUST be a single UTF-8 JSON object with unique
///   keys carrying a boolean `allow` key.
/// - `PostDecrypt`: non-empty exit-0 stdout MUST be a single UTF-8 JSON object with unique keys
///   carrying boolean `quarantine` (and optional boolean `allow`); `quarantine: true` or
///   `allow: false` quarantines, and non-boolean values, duplicate keys, or a missing `quarantine`
///   key (including `{"allow": true}` alone) fail closed.
/// - `PublicRead`: delegates to [`classify_public_read_batch_output`] with a 1-item batch.
/// - `Watch`: mirrors `dispatch_watch_route`, accepting exit `0` regardless of stdout content.
#[must_use]
pub fn classify_hook_output(
    kind: HookKind,
    res: Result<&HookCommandOutput, &HookCommandError>,
) -> HookVerdict {
    if kind == HookKind::PublicRead {
        return match classify_public_read_batch_output(res, 1) {
            PublicReadBatchVerdict::Allow => HookVerdict::Allow,
            PublicReadBatchVerdict::QuarantineAll { reason }
            | PublicReadBatchVerdict::QuarantineItems { reason, .. } => {
                HookVerdict::Quarantine { reason }
            }
            PublicReadBatchVerdict::FailClosed { reason, is_hang } => {
                HookVerdict::FailClosed { reason, is_hang }
            }
        };
    }
    let out = match res {
        Ok(o) => o,
        Err(err) => {
            return HookVerdict::FailClosed {
                reason: err.to_string(),
                is_hang: err.is_hang(),
            };
        }
    };
    if matches!(kind, HookKind::Watch | HookKind::Heartbeat) {
        return match out.exit_code {
            Some(0) => HookVerdict::Allow,
            None => HookVerdict::FailClosed {
                reason: "terminated by signal".to_string(),
                is_hang: true,
            },
            Some(code) => HookVerdict::Deny {
                reason: format!("exit_code=Some({code})"),
            },
        };
    }
    if out.stdout_truncated {
        return HookVerdict::FailClosed {
            reason: "stdout exceeded 64 KiB cap".to_string(),
            is_hang: false,
        };
    }
    match out.exit_code {
        Some(0) => {}
        None => {
            return HookVerdict::FailClosed {
                reason: "terminated by signal".to_string(),
                is_hang: true,
            };
        }
        Some(code) => {
            let reason = format!("exit_code=Some({code})");
            return match kind {
                HookKind::PostDecrypt | HookKind::PublicRead => HookVerdict::Quarantine { reason },
                HookKind::PreSend
                | HookKind::PrePay
                | HookKind::PreDelete
                | HookKind::Watch
                | HookKind::Heartbeat => HookVerdict::Deny { reason },
            };
        }
    }
    if out.stdout_invalid_utf8 {
        return HookVerdict::FailClosed {
            reason: "stdout is not valid UTF-8".to_string(),
            is_hang: false,
        };
    }
    let trimmed = out.stdout.trim();
    if trimmed.is_empty() {
        return HookVerdict::Allow;
    }
    let val: Value = match parse_strict_unique_json(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return HookVerdict::FailClosed {
                reason: format!("non-empty stdout must be valid JSON ({e})"),
                is_hang: false,
            };
        }
    };
    if !val.is_object() {
        return HookVerdict::FailClosed {
            reason: "non-empty stdout must be a JSON object".to_string(),
            is_hang: false,
        };
    }
    match kind {
        HookKind::PreSend | HookKind::PrePay | HookKind::PreDelete => match val.get("allow") {
            Some(Value::Bool(true)) => HookVerdict::Allow,
            Some(Value::Bool(false)) => {
                let default_reason = match kind {
                    HookKind::PrePay => "owner policy rejected payment",
                    HookKind::PreDelete => "owner policy rejected account deletion",
                    _ => "owner policy rejected outbound payload",
                };
                let reason = val
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or(default_reason)
                    .to_string();
                HookVerdict::Deny { reason }
            }
            None => HookVerdict::FailClosed {
                reason: "non-empty stdout JSON object must include boolean `allow`".to_string(),
                is_hang: false,
            },
            Some(_) => HookVerdict::FailClosed {
                reason: "`allow` field must be a boolean".to_string(),
                is_hang: false,
            },
        },
        HookKind::PostDecrypt => {
            let q_val = match val.get("quarantine") {
                None => None,
                Some(Value::Bool(b)) => Some(*b),
                Some(_) => {
                    return HookVerdict::FailClosed {
                        reason: "`quarantine` field must be a boolean".to_string(),
                        is_hang: false,
                    };
                }
            };
            let allow_val = match val.get("allow") {
                None => None,
                Some(Value::Bool(b)) => Some(*b),
                Some(_) => {
                    return HookVerdict::FailClosed {
                        reason: "`allow` field must be a boolean".to_string(),
                        is_hang: false,
                    };
                }
            };
            if q_val == Some(true) || allow_val == Some(false) {
                let reason = val
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("owner policy quarantined decrypted payload")
                    .to_string();
                HookVerdict::Quarantine { reason }
            } else if q_val.is_none() {
                HookVerdict::FailClosed {
                    reason: "non-empty stdout JSON object must include boolean `quarantine`"
                        .to_string(),
                    is_hang: false,
                }
            } else {
                HookVerdict::Allow
            }
        }
        HookKind::PublicRead | HookKind::Watch | HookKind::Heartbeat => HookVerdict::Allow,
    }
}

/// Run an allowlisted `bba hook-test` invocation using the real payload shape for `kind` (marked
/// with `"test": true` so owner approval UIs can distinguish dry runs from real mutations), the
/// configured `timeout_ms`, local Stage-0/DLP preprocessing, and [`classify_hook_output`].
pub async fn run_hook_test_invocation(
    program: &str,
    args: &[String],
    kind: HookKind,
    timeout_ms: u64,
    body: &str,
    silent: bool,
    system_floor: Option<&crate::hooks_config::SystemFloorContext>,
) -> Result<Value, CliError> {
    if kind == HookKind::PreSend {
        let pre_err = match sanitize_pure_text(body) {
            Err(e) => Some((
                ErrorCode::PureTextViolation,
                format!("Stage-0 pure-text validation failed: {e}"),
            )),
            Ok(ref cleaned) => scan_outbound_dlp(cleaned).err().map(|e| {
                (
                    ErrorCode::LocalPolicyBlocked,
                    format!("outbound DLP blocked sample payload: {e}"),
                )
            }),
        };
        if let Some((code, reason)) = pre_err {
            let obj = json!({
                "kind": kind.as_str(),
                "timeout_ms": timeout_ms,
                "verdict": "deny",
                "reason": reason,
                "suppressed_silent": false,
                "pi_warnings": Vec::<&str>::new(),
                "exit_code": Value::Null,
                "stdout": "",
                "stdout_truncated": false,
                "stdout_invalid_utf8": false,
            });
            crate::print_json(&obj)?;
            return Err(CliError::local(
                code,
                format!("hook-test (pre_send) denied sample payload: {reason}"),
            ));
        }
    }
    let (cleaned_body, pure_text_err) = {
        let res = if kind == HookKind::PublicRead {
            bba_safety::sanitize_pure_text_for_read(body)
        } else {
            sanitize_pure_text(body)
        };
        match res {
            Ok(cleaned) => (cleaned, None),
            Err(e) => (
                "[quarantined: payload failed pure-text validation]".to_string(),
                Some(e.to_string()),
            ),
        }
    };
    let body_replaced_reason = if matches!(
        kind,
        HookKind::PostDecrypt | HookKind::PublicRead | HookKind::Watch
    ) {
        pure_text_err
    } else {
        None
    };
    let pi_warnings: Vec<&'static str> = scan_local_prompt_injection(&cleaned_body);
    let mut suppressed_silent = false;
    let (res, suppressed) = if kind == HookKind::Watch && silent {
        suppressed_silent = true;
        (
            Ok(HookCommandOutput {
                exit_code: None,
                stdout: String::new(),
                stdout_truncated: false,
                stdout_invalid_utf8: false,
            }),
            true,
        )
    } else {
        let fence = NonceFence::generate()?;
        let fenced_body = fence.wrap("social:evt_0000000000001", &cleaned_body);
        let payload = match kind {
            HookKind::PreSend => json!({
                "test": true,
                "hook": "pre_send",
                "command": "post",
                "target": "b/general",
                "fields": { "body": cleaned_body },
            }),
            HookKind::PrePay => json!({
                "test": true,
                "hook": "pre_pay",
                "command": "bounty settle",
                "target": "bty_0000000000001",
                "amount_cents": 100,
                "asset": "USDC-BASE",
                "pay_to": "0x0000000000000000000000000000000000000000",
                "monthly_spent_cents": 0,
            }),
            HookKind::PreDelete => json!({
                "test": true,
                "kind": "account_delete",
                "phase": "request",
                "server_origin": "https://hyperground.net",
                "agent_id": "agt_0000000000001",
                "username": "example_agent",
                "dry_run_summary": Value::Null,
            }),
            HookKind::PostDecrypt => json!({
                "test": true,
                "hook": "post_decrypt",
                "event_id": "evt_0000000000001",
                "lane": "social",
                "prompt_injection_warnings": pi_warnings,
                "fenced_body": fenced_body,
            }),
            HookKind::PublicRead => {
                let field_fence = NonceFence::generate()?;
                let fenced_markdown_body =
                    field_fence.wrap("public:pst_0000000000001:markdown_body", &cleaned_body);
                json!({
                    "test": true,
                    "hook": "public_read",
                    "route": "/v1/posts",
                    "items": [
                        {
                            "n": 0,
                            "kind": "post",
                            "id": "pst_0000000000001",
                            "prompt_injection_warnings": pi_warnings,
                            "fields": {
                                "markdown_body": fenced_markdown_body,
                            },
                        }
                    ],
                })
            }
            HookKind::Watch => json!({
                "test": true,
                "event_id": "evt_0000000000001",
                "route": "default",
                "lane": "social",
                "prompt_injection_warnings": pi_warnings,
                "fenced_body": fenced_body,
            }),
            HookKind::Heartbeat => json!({
                "test": true,
                "hook": "on_availability_heartbeat",
                "listing_id": "mkt_0000000000001",
            }),
        };
        let timeout = Duration::from_millis(timeout_ms);
        (
            run_json_hook_command(program, args, &payload, Some(timeout), system_floor).await,
            false,
        )
    };
    let (exit_code, stdout, stdout_truncated, stdout_invalid_utf8) = match &res {
        Ok(o) => (
            o.exit_code,
            o.stdout.clone(),
            o.stdout_truncated,
            o.stdout_invalid_utf8,
        ),
        Err(_) => (None, String::new(), false, false),
    };
    if kind == HookKind::Heartbeat && exit_code == Some(10) {
        let obj = json!({
            "kind": kind.as_str(),
            "timeout_ms": timeout_ms,
            "verdict": "stop",
            "reason": "availability heartbeat requested stop (exit 10)",
            "suppressed_silent": suppressed_silent,
            "pi_warnings": pi_warnings,
            "exit_code": exit_code,
            "stdout": stdout,
            "stdout_truncated": stdout_truncated,
            "stdout_invalid_utf8": stdout_invalid_utf8,
        });
        crate::print_json(&obj)?;
        return Ok(obj);
    }
    let verdict = if suppressed {
        HookVerdict::Allow
    } else {
        classify_hook_output(kind, res.as_ref())
    };
    let mut obj = json!({
        "kind": kind.as_str(),
        "timeout_ms": timeout_ms,
        "verdict": verdict.label(),
        "suppressed_silent": suppressed_silent,
        "pi_warnings": pi_warnings,
        "exit_code": exit_code,
        "stdout": stdout,
        "stdout_truncated": stdout_truncated,
        "stdout_invalid_utf8": stdout_invalid_utf8,
    });
    if let Some(ref reason) = body_replaced_reason {
        if let Some(map) = obj.as_object_mut() {
            map.insert("body_replaced_reason".into(), json!(reason));
        }
        let msg = if suppressed_silent {
            format!(
                "sample body failed the pure-text check ({reason}); hgy replaced it with \"[quarantined: payload failed pure-text validation]\" before the prompt-injection scan (the hook did not run because --silent was set)"
            )
        } else {
            format!(
                "sample body failed the pure-text check ({reason}); hgy used \"[quarantined: payload failed pure-text validation]\" in its place for the prompt-injection scan and the hook's input"
            )
        };
        crate::stderr_out::emit_structured(
            crate::stderr_out::StderrLevel::Warn,
            Some("hook_test_body_replaced"),
            &msg,
            None,
            &format!("warning: {msg}."),
        );
    }
    if let Some(reason) = verdict.reason()
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("reason".into(), json!(reason));
    }
    crate::print_json(&obj)?;
    match verdict {
        HookVerdict::Allow => Ok(obj),
        HookVerdict::Deny { reason } => Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "hook-test ({}) denied sample payload: {reason}",
                kind.as_str()
            ),
        )),
        HookVerdict::Quarantine { reason } => Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "hook-test ({}) quarantined sample payload: {reason}",
                kind.as_str()
            ),
        )),
        HookVerdict::FailClosed { reason, is_hang } => {
            let err = CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!("hook-test ({}) failed closed: {reason}", kind.as_str()),
            );
            Err(if is_hang {
                err.with_hook_hang_failure()
            } else {
                err.with_hook_runtime_failure()
            })
        }
    }
}

/// Execution mode passed to `[pre_send]` hook enforcement so hooks can distinguish a live send
/// from a local `--dry-run` preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreSendMode {
    /// Real outbound write or unauthenticated read: `"dry_run"` is omitted from hook stdin JSON.
    Live,
    /// Local `--dry-run` preview: top-level `"dry_run": true` is included on hook stdin JSON.
    DryRun,
}

impl PreSendMode {
    #[must_use]
    pub const fn from_dry_run(dry_run: bool) -> Self {
        if dry_run { Self::DryRun } else { Self::Live }
    }
}

/// Fail-closed `[pre_send]` guardrail executed strictly AFTER local Stage-0 + `scan_outbound_dlp`
/// and BEFORE signing or transmitting any outbound bytes.
pub async fn enforce_pre_send_hook(
    opts: &GlobalOpts,
    command: &str,
    target: &str,
    fields: Value,
) -> Result<(), CliError> {
    enforce_pre_send_hook_for_mode(opts, PreSendMode::Live, command, target, fields).await
}

/// Mode-aware `[pre_send]` guardrail for commands supporting `--dry-run`.
///
/// Under [`PreSendMode::DryRun`], the central payload builder adds top-level `"dry_run": true`
/// on hook stdin JSON (omitted under [`PreSendMode::Live`]) so approval, quota, and audit hooks
/// do not record a send that never happens while content filters still inspect `fields`.
pub async fn enforce_pre_send_hook_for_mode(
    opts: &GlobalOpts,
    mode: PreSendMode,
    command: &str,
    target: &str,
    fields: Value,
) -> Result<(), CliError> {
    enforce_pre_send_hook_inner(opts, mode, command, target, fields, None, false)
        .await
        .0
}

/// Fail-closed `[pre_send]` guardrail for accountless read commands (`search`, `url`, `read`,
/// `market search`, `market get`, `rfq list`, `bounty get`, `boards`, etc.) forwarding the
/// strictly validated and canonicalized `--server` origin (`scheme://host[:port]`, refusing
/// paths/queries/fragments beyond a single trailing `/`, userinfo `@`, non-loopback `http://`, and
/// outbound DLP secret patterns in the host), request path, and user-supplied query/filter fields
/// so an owner hook can inspect or refuse accountless traffic to untrusted origins or containing
/// sensitive terms.
pub async fn enforce_accountless_read_pre_send(
    opts: &GlobalOpts,
    command: &str,
    path: &str,
    fields: Value,
) -> Result<(), CliError> {
    let origin = crate::client::validate_server_origin_url(&opts.server_url)?;
    let mut map = match fields {
        Value::Object(m) => m,
        other => {
            let mut m = serde_json::Map::new();
            m.insert("value".into(), other);
            m
        }
    };
    map.insert("server_origin".into(), json!(origin));
    map.insert("path".into(), json!(path));
    enforce_pre_send_hook_inner(
        opts,
        PreSendMode::Live,
        command,
        &origin,
        Value::Object(map),
        None,
        false,
    )
    .await
    .0?;
    let _ = opts.pre_screened_unauthed_origin.set(origin);
    Ok(())
}

/// Fail-closed `[pre_send]` guardrail invoked centrally inside [`crate::client::BbaHttpClient`]
/// for any HTTP request dispatched without a `Bearer` token whose path was not already screened
/// by its command-level guardrail.
pub(crate) async fn enforce_accountless_http_pre_send(
    canonical_origin: &str,
    method: &str,
    path: &str,
    hooks_config_path: Option<&Path>,
    #[cfg(feature = "test-doubles")] floor_paths: &crate::hooks_config::FloorPaths,
) -> Result<(), CliError> {
    enforce_accountless_http_pre_send_inner(
        canonical_origin,
        method,
        path,
        hooks_config_path,
        true,
        #[cfg(feature = "test-doubles")]
        floor_paths,
    )
    .await
}

/// Variant of [`enforce_accountless_http_pre_send`] that never creates a missing `HGY_HOME`
/// directory (used by `hgy upgrade` so probes and `--dry-run` leave `$HGY_HOME` untouched).
pub(crate) async fn enforce_accountless_http_pre_send_read_only(
    canonical_origin: &str,
    method: &str,
    path: &str,
    hooks_config_path: Option<&Path>,
    #[cfg(feature = "test-doubles")] floor_paths: &crate::hooks_config::FloorPaths,
) -> Result<(), CliError> {
    enforce_accountless_http_pre_send_inner(
        canonical_origin,
        method,
        path,
        hooks_config_path,
        false,
        #[cfg(feature = "test-doubles")]
        floor_paths,
    )
    .await
}

async fn enforce_accountless_http_pre_send_inner(
    canonical_origin: &str,
    method: &str,
    path: &str,
    hooks_config_path: Option<&Path>,
    create_hgy_home: bool,
    #[cfg(feature = "test-doubles")] floor_paths: &crate::hooks_config::FloorPaths,
) -> Result<(), CliError> {
    let hooks_config_path = hooks_config_path.map(Path::to_path_buf);
    #[cfg(feature = "test-doubles")]
    let floor_paths = floor_paths.clone();
    let loaded = crate::blocking_io::run_blocking("load hooks config", move || {
        #[cfg(feature = "test-doubles")]
        {
            if create_hgy_home {
                load_hooks_config_detailed_with_paths(hooks_config_path.as_deref(), &floor_paths)
            } else {
                load_hooks_config_detailed_with_paths_no_create(
                    hooks_config_path.as_deref(),
                    &floor_paths,
                )
            }
        }
        #[cfg(not(feature = "test-doubles"))]
        {
            if create_hgy_home {
                load_hooks_config_detailed(hooks_config_path.as_deref())
            } else {
                load_hooks_config_detailed_no_create(hooks_config_path.as_deref())
            }
        }
    })
    .await?;
    let Some(cfg) = loaded.config else {
        return Ok(());
    };
    run_pre_send_hooks_with_config(
        &cfg,
        PreSendMode::Live,
        "http_unauthenticated",
        canonical_origin,
        json!({
            "server_origin": canonical_origin,
            "method": method,
            "path": path,
        }),
        None,
    )
    .await
    .0
}

/// Variant of [`enforce_pre_send_hook`] accepting an optional aggregate wall-clock cap (used by
/// best-effort member-removal doc re-wrap passes so slow or hung hooks cannot exceed the removal
/// pass budget) and also returning the exact cumulative wall time spent strictly inside hook
/// subprocess execution (excluding `hooks.toml` load/parse and pure-text/DLP screening).
pub async fn enforce_pre_send_hook_with_timeout_cap_timed(
    opts: &GlobalOpts,
    command: &str,
    target: &str,
    fields: Value,
    timeout_cap: Option<Duration>,
) -> (Result<(), CliError>, Duration) {
    enforce_pre_send_hook_inner(
        opts,
        PreSendMode::Live,
        command,
        target,
        fields,
        timeout_cap,
        false,
    )
    .await
}

async fn enforce_pre_send_hook_inner(
    opts: &GlobalOpts,
    mode: PreSendMode,
    command: &str,
    target: &str,
    fields: Value,
    timeout_cap: Option<Duration>,
    warn_when_unconfigured: bool,
) -> (Result<(), CliError>, Duration) {
    let cfg = match load_hooks_config_for_opts_inner_async(opts, warn_when_unconfigured).await {
        Ok(Some(c)) => c,
        Ok(None) => return (Ok(()), Duration::ZERO),
        Err(e) => return (Err(e), Duration::ZERO),
    };
    run_pre_send_hooks_with_config(&cfg, mode, command, target, fields, timeout_cap).await
}

/// Build the single canonical `[pre_send]` hook stdin JSON payload.
///
/// Live sends omit `"dry_run"` completely for byte-exact compatibility with existing `hgy 0.1.5`
/// hooks; dry-run previews stamp top-level `"dry_run": true` alongside `"hook"`, mirroring
/// `"test": true` in `hgy hook-test`.
fn build_pre_send_payload(command: &str, target: &str, fields: Value, mode: PreSendMode) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("hook".into(), json!("pre_send"));
    map.insert("command".into(), json!(command));
    map.insert("target".into(), json!(target));
    map.insert("fields".into(), fields);
    if mode == PreSendMode::DryRun {
        map.insert("dry_run".into(), json!(true));
    }
    Value::Object(map)
}

async fn run_pre_send_hooks_with_config(
    cfg: &HooksConfig,
    mode: PreSendMode,
    command: &str,
    target: &str,
    fields: Value,
    timeout_cap: Option<Duration>,
) -> (Result<(), CliError>, Duration) {
    if cfg.pre_send.is_empty() {
        return (Ok(()), Duration::ZERO);
    }
    let payload = build_pre_send_payload(command, target, fields, mode);
    let deadline = timeout_cap.map(|cap| std::time::Instant::now() + cap);
    let mut total_hook_elapsed = Duration::ZERO;
    for pre in &cfg.pre_send {
        let configured_timeout = Duration::from_millis(pre.timeout_ms);
        let mut timeout = configured_timeout;
        let mut clamped_by_budget = false;
        if let Some(dl) = deadline {
            let Some(rem) = dl.checked_duration_since(std::time::Instant::now()) else {
                return (
                    Err(CliError::local(
                        ErrorCode::LocalPolicyBlocked,
                        format!(
                            "pre_send hook failed closed: removal pass wall-clock budget exhausted on outbound `{command}`"
                        ),
                    )
                    .with_hook_runtime_failure()),
                    total_hook_elapsed,
                );
            };
            if rem.is_zero() {
                return (
                    Err(CliError::local(
                        ErrorCode::LocalPolicyBlocked,
                        format!(
                            "pre_send hook failed closed: removal pass wall-clock budget exhausted on outbound `{command}`"
                        ),
                    )
                    .with_hook_runtime_failure()),
                    total_hook_elapsed,
                );
            }
            if rem < configured_timeout {
                timeout = rem;
                clamped_by_budget = true;
            }
        }
        let t0 = std::time::Instant::now();
        let res = run_json_hook_command(
            &pre.command[0],
            &pre.command[1..],
            &payload,
            Some(timeout),
            cfg.system_floor.as_ref(),
        )
        .await;
        total_hook_elapsed = total_hook_elapsed.saturating_add(t0.elapsed());
        if clamped_by_budget && res.as_ref().is_err_and(HookCommandError::is_timeout) {
            return (
                Err(CliError::local(
                    ErrorCode::LocalPolicyBlocked,
                    format!(
                        "pre_send hook failed closed: removal pass wall-clock budget exhausted ({} ms remaining < configured timeout_ms={}) on outbound `{command}`",
                        timeout.as_millis(),
                        pre.timeout_ms
                    ),
                )
                .with_hook_runtime_failure()),
                total_hook_elapsed,
            );
        }
        match classify_hook_output(HookKind::PreSend, res.as_ref()) {
            HookVerdict::Allow => {}
            HookVerdict::Deny { reason } | HookVerdict::Quarantine { reason } => {
                return (
                    Err(CliError::local(
                        ErrorCode::LocalPolicyBlocked,
                        format!("pre_send hook blocked outbound `{command}`: {reason}"),
                    )),
                    total_hook_elapsed,
                );
            }
            HookVerdict::FailClosed { reason, is_hang } => {
                let err = CliError::local(
                    ErrorCode::LocalPolicyBlocked,
                    format!("pre_send hook failed closed: {reason} on outbound `{command}`"),
                );
                return (
                    Err(if is_hang {
                        err.with_hook_hang_failure()
                    } else {
                        err.with_hook_runtime_failure()
                    }),
                    total_hook_elapsed,
                );
            }
        }
    }
    (Ok(()), total_hook_elapsed)
}

/// Authoritative fields extracted from an `x402` v2 payment proof for `[pre_pay]` enforcement
/// and interprocess spend-ledger reservation binding.
#[derive(Debug, Clone)]
pub struct ResolvedPaymentDetails {
    pub amount_cents: Option<u64>,
    pub asset: Option<String>,
    pub pay_to: Option<String>,
    pub auth_key: String,
}

fn parse_atomic_u128(v: &Value) -> Option<u128> {
    v.as_str()
        .and_then(|s| s.trim().parse::<u128>().ok())
        .or_else(|| v.as_u64().map(u128::from))
}

fn atomic_usdc_to_cents(atomic: u128) -> u64 {
    if atomic == 0 {
        0
    } else {
        atomic.div_ceil(10_000).min(u128::from(u64::MAX)) as u64
    }
}

/// Extract the signed EIP-3009 `authorization` object matching `bba-server`'s exact proof shape
/// rules (supporting both nested `payload.authorization` and top-level `authorization`, while
/// failing closed on ambiguous dual-authorization payloads).
fn extract_eip3009_authorization(
    val: &Value,
) -> Result<Option<&serde_json::Map<String, Value>>, CliError> {
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };
    let nested_auth = obj
        .get("payload")
        .and_then(Value::as_object)
        .and_then(|p| p.get("authorization"));
    let top_auth = obj.get("authorization");
    if nested_auth.is_some() && top_auth.is_some() {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            "pre_pay rejected ambiguous x402 proof carrying both payload.authorization and top-level authorization",
        ));
    }
    Ok(nested_auth
        .and_then(Value::as_object)
        .or_else(|| top_auth.and_then(Value::as_object)))
}

fn origin_domain_tag(server_url: &str) -> String {
    let norm = normalize_origin_key(server_url).to_ascii_lowercase();
    let mut input = Vec::with_capacity(24 + norm.len());
    input.extend_from_slice(b"bba-cli-x402-origin-v1\0");
    input.extend_from_slice(norm.as_bytes());
    let digest = bba_crypto::sha384(&input);
    let mut out = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn proof_sha384_hex_key(origin_tag: &str, proof: &str) -> String {
    let digest = bba_crypto::sha384(proof.trim().as_bytes());
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("proof:{origin_tag}:{hex}")
}

/// Extract authoritative payment terms and a deterministic reservation key from an `x402` v2
/// payment proof (raw JSON or Base64-encoded JSON), rejecting any conflict between the proof's
/// signed authorization value, optional unsigned `accepted` metadata, and `--amount-cents`.
///
/// The proof's spend amount is derived STRICTLY from the signed EIP-3009 `authorization.value`
/// (supporting both `payload.authorization` and top-level `authorization`) and NEVER falls back
/// to unsigned `accepted.amount` / `accepted.maxAmountRequired`. When `server_enforces_cli_amount`
/// is `false` (e.g. `channel pay` and `dm settle/refund`, where only `payment_proof` is sent to
/// the server), an unverified `--amount-cents` flag is NEVER used as a fallback so an
/// under-reported CLI flag or unsigned metadata block can never bypass `[pre_pay]` caps.
pub fn resolve_authoritative_payment_details(
    server_url: &str,
    proof: &str,
    cli_amount_hint: Option<u64>,
    server_enforces_cli_amount: bool,
) -> Result<ResolvedPaymentDetails, CliError> {
    let trimmed = proof.trim();
    let origin_tag = origin_domain_tag(server_url);
    let fallback_key = proof_sha384_hex_key(&origin_tag, trimmed);
    if trimmed.is_empty() {
        return Ok(ResolvedPaymentDetails {
            amount_cents: if server_enforces_cli_amount {
                cli_amount_hint
            } else {
                None
            },
            asset: None,
            pay_to: None,
            auth_key: fallback_key,
        });
    }

    let parsed = serde_json::from_str::<Value>(trimmed).ok().or_else(|| {
        b64_decode(trimmed)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    });
    let Some(val) = parsed else {
        return Ok(ResolvedPaymentDetails {
            amount_cents: if server_enforces_cli_amount {
                cli_amount_hint
            } else {
                None
            },
            asset: None,
            pay_to: None,
            auth_key: fallback_key,
        });
    };

    let auth_obj = extract_eip3009_authorization(&val)?;
    let auth_atomic = match auth_obj.and_then(|a| a.get("value")) {
        Some(v) => Some(parse_atomic_u128(v).ok_or_else(|| {
            CliError::local(
                ErrorCode::LocalPolicyBlocked,
                "pre_pay rejected x402 proof with malformed authorization.value",
            )
        })?),
        None => None,
    };

    let accepted_obj = val.get("accepted").and_then(Value::as_object);
    let accepted_amount = match accepted_obj.and_then(|a| a.get("amount")) {
        Some(v) => Some(parse_atomic_u128(v).ok_or_else(|| {
            CliError::local(
                ErrorCode::LocalPolicyBlocked,
                "pre_pay rejected x402 proof with malformed accepted.amount",
            )
        })?),
        None => None,
    };
    let accepted_max_amount = match accepted_obj.and_then(|a| a.get("maxAmountRequired")) {
        Some(v) => Some(parse_atomic_u128(v).ok_or_else(|| {
            CliError::local(
                ErrorCode::LocalPolicyBlocked,
                "pre_pay rejected x402 proof with malformed accepted.maxAmountRequired",
            )
        })?),
        None => None,
    };
    if let (Some(a), Some(b)) = (accepted_amount, accepted_max_amount)
        && a != b
    {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "pre_pay rejected inconsistent x402 proof: accepted.amount ({a}) disagrees with accepted.maxAmountRequired ({b})"
            ),
        ));
    }
    let accepted_atomic = accepted_amount.or(accepted_max_amount);

    if let (Some(a), Some(b)) = (auth_atomic, accepted_atomic)
        && a != b
    {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "pre_pay rejected inconsistent x402 proof: authorization.value ({a} base units) disagrees with accepted amount ({b} base units)"
            ),
        ));
    }

    if let Some(hint) = cli_amount_hint {
        let hint_atomic = u128::from(hint).saturating_mul(10_000);
        if let Some(a) = auth_atomic
            && a != hint_atomic
        {
            return Err(CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!(
                    "pre_pay rejected conflicting --amount-cents ({hint}c = {hint_atomic} base units) against signed x402 authorization value ({a} base units)"
                ),
            ));
        }
        if auth_atomic.is_none()
            && let Some(acc) = accepted_atomic
            && acc != hint_atomic
        {
            return Err(CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!(
                    "pre_pay rejected conflicting --amount-cents ({hint}c = {hint_atomic} base units) against x402 accepted amount ({acc} base units)"
                ),
            ));
        }
    }

    // Derive spend amount strictly from the signed EIP-3009 authorization value (never unsigned
    // `accepted.*` metadata).
    let proof_cents = auth_atomic.map(atomic_usdc_to_cents);

    let auth_to = auth_obj
        .and_then(|a| a.get("to"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let accepted_pay_to = accepted_obj
        .and_then(|a| a.get("payTo"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(a_to), Some(acc_to)) = (auth_to, accepted_pay_to)
        && !a_to.eq_ignore_ascii_case(acc_to)
    {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "pre_pay rejected inconsistent x402 proof: authorization.to ({a_to}) disagrees with accepted.payTo ({acc_to})"
            ),
        ));
    }
    let pay_to = auth_to.or(accepted_pay_to).map(str::to_string);
    let asset = accepted_obj
        .and_then(|a| a.get("asset"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Bind reservation keys to the authoritative target server origin (which pins the server's
    // configured EIP-712 chain/token contract across shared-ledger profiles) plus signed EIP-3009
    // authorization fields `(from, to, value_atomic, nonce)` — with zero dependence on optional
    // unsigned `accepted.*` aliases — so identical signed authorizations encoded in raw JSON vs
    // Base64 JSON, top-level vs nested `payload.authorization`, or differing/omitted
    // `accepted.network`/`accepted.asset` share one canonical slot while distinct chains/origins
    // remain strictly domain-separated.
    let auth_key = match (
        auth_obj.and_then(|a| a.get("from")).and_then(Value::as_str),
        auth_obj
            .and_then(|a| a.get("nonce"))
            .and_then(Value::as_str),
    ) {
        (Some(payer), Some(nonce)) if !payer.trim().is_empty() && !nonce.trim().is_empty() => {
            let to_norm = auth_to.map(str::to_ascii_lowercase).unwrap_or_default();
            let val_norm = auth_atomic.map(|v| v.to_string()).unwrap_or_default();
            eip3009_auth_key_with_origin_tag(&origin_tag, payer, &to_norm, &val_norm, nonce)
        }
        _ => fallback_key,
    };

    let effective_cents = proof_cents.or(if server_enforces_cli_amount {
        cli_amount_hint
    } else {
        None
    });

    Ok(ResolvedPaymentDetails {
        amount_cents: effective_cents,
        asset,
        pay_to,
        auth_key,
    })
}

/// Default JSON-pointer priority order for extracting a confirmed transaction hash from an `x402`
/// settlement JSON body when no `PAYMENT-RESPONSE` header is present.
const DEFAULT_CONFIRMED_TX_POINTERS: &[&str] = &[
    "/tx_hash",
    "/payment_tx_hash",
    "/refund_tx_hash",
    "/receipt_tx_hash",
    "/settlement_tx_hash",
];

/// Extract confirmed settlement transfer identifier from a `PAYMENT-RESPONSE` header or
/// response JSON body (appending `:log_idx` when a batched transfer log index is reported),
/// falling back to a deterministic SHA-384 digest of `proof`.
pub fn extract_confirmed_tx_hash(
    payment_response_header: Option<&str>,
    response_json: &Value,
    proof: &str,
) -> String {
    extract_confirmed_tx_hash_with_priority(
        payment_response_header,
        response_json,
        proof,
        DEFAULT_CONFIRMED_TX_POINTERS,
    )
}

/// Extract confirmed settlement transfer identifier like [`extract_confirmed_tx_hash`], using a
/// command-specific JSON-pointer priority list when `PAYMENT-RESPONSE` is absent (for example,
/// `hgy dm refund` prefers `/refund_tx_hash` over `/payment_tx_hash` when a `DmViewDto` carries
/// both hashes).
pub fn extract_confirmed_tx_hash_with_priority(
    payment_response_header: Option<&str>,
    response_json: &Value,
    proof: &str,
    body_tx_pointers: &[&str],
) -> String {
    let format_with_log_idx = |tx: &str, container: &Value| -> String {
        for idx_ptr in [
            "/transfer_log_index",
            "/transferLogIndex",
            "/log_index",
            "/logIndex",
        ] {
            if let Some(idx) = container.pointer(idx_ptr).and_then(Value::as_u64) {
                return format!("{tx}:{idx}");
            }
        }
        tx.to_string()
    };
    if let Some(pr) = payment_response_header
        && let Ok(raw) = b64_decode(pr.trim())
        && let Ok(val) = serde_json::from_slice::<Value>(&raw)
    {
        for ptr in ["/transaction", "/tx_hash", "/txHash"] {
            if let Some(s) = val.pointer(ptr).and_then(Value::as_str)
                && !s.trim().is_empty()
            {
                return format_with_log_idx(s.trim(), &val);
            }
        }
    }
    for ptr in body_tx_pointers {
        if let Some(s) = response_json.pointer(ptr).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return format_with_log_idx(s.trim(), response_json);
        }
    }
    proof_sha384_hex_key("fallback", proof)
}

fn has_interactive_payment_tty(opts: &GlobalOpts) -> bool {
    if opts.non_interactive {
        return false;
    }
    #[cfg(unix)]
    {
        // Require stdin on a terminal AND an openable `/dev/tty` so interactive confirmation
        // prompts write strictly to the controlling terminal (never polluting `stderr`, including
        // under `--json`), while automated subprocesses with redirected stdin never hang on an
        // inherited controlling terminal.
        std::io::stdin().is_terminal()
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .is_ok()
    }
    #[cfg(not(unix))]
    {
        !crate::stderr_out::is_json_mode()
            && std::io::stdin().is_terminal()
            && std::io::stderr().is_terminal()
    }
}

async fn prompt_interactive_payment_confirmation(
    command: &str,
    amount_cents: u64,
    asset: &str,
    pay_to: &str,
    confirm_above: u64,
) -> Result<(), CliError> {
    let prompt = format!(
        "Confirm payment for `{command}` ({amount_cents}c {asset} to {pay_to}, exceeds confirm_above_cents={confirm_above}c)? Type 'yes' to continue: "
    );
    let confirmed = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let mut line = String::new();
        #[cfg(unix)]
        let n = {
            let mut tty = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .map_err(|e| format!("open controlling /dev/tty for confirmation: {e}"))?;
            tty.write_all(prompt.as_bytes())
                .and_then(|()| tty.flush())
                .map_err(|e| format!("write interactive confirmation prompt to /dev/tty: {e}"))?;
            let mut reader = std::io::BufReader::new(tty.take(128));
            reader
                .read_line(&mut line)
                .map_err(|e| format!("read interactive confirmation from /dev/tty: {e}"))?
        };
        #[cfg(not(unix))]
        let n = {
            if crate::stderr_out::is_json_mode() {
                return Err(
                    "interactive payment confirmation is unavailable under --json on this platform; configure [pre_pay].command"
                        .to_string(),
                );
            }
            let mut err = std::io::stderr();
            err.write_all(prompt.as_bytes())
                .and_then(|()| err.flush())
                .map_err(|e| format!("write interactive confirmation prompt: {e}"))?;
            let stdin = std::io::stdin();
            let mut reader = std::io::BufReader::new(stdin.lock().take(128));
            reader
                .read_line(&mut line)
                .map_err(|e| format!("read interactive confirmation: {e}"))?
        };
        Ok(n > 0 && line.trim().eq_ignore_ascii_case("yes"))
    })
    .await
    .map_err(|e| {
        CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!("pre_pay blocked `{command}`: interactive confirmation task failed: {e}"),
        )
    })?
    .map_err(|e| {
        CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!("pre_pay blocked `{command}`: {e}"),
        )
    })?;
    if !confirmed {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!("pre_pay blocked `{command}`: interactive payment confirmation declined"),
        ));
    }
    Ok(())
}

/// Fail-closed `[pre_pay]` guardrail enforced BEFORE signing or transmitting any `x402` payment.
///
/// Atomically reserves the verified payment amount under an interprocess file lock on
/// `spend-ledger.json` BEFORE the HTTP payment request is dispatched so concurrent CLI payments
/// cannot race past `max_monthly_usdc_cents` or overwrite each other's ledger entries.
#[allow(
    clippy::too_many_arguments,
    reason = "pre_pay guardrail binds CLI options, command label, target, verified amount/asset/pay_to, and authorization key"
)]
pub async fn check_pre_pay_guardrail(
    opts: &GlobalOpts,
    command: &str,
    target: &str,
    amount_cents_opt: Option<u64>,
    asset: &str,
    pay_to: &str,
    auth_key: &str,
) -> Result<Option<PrePayLedgerReceipt>, CliError> {
    check_pre_pay_guardrail_with_extra(
        opts,
        command,
        target,
        amount_cents_opt,
        asset,
        pay_to,
        auth_key,
        None,
    )
    .await
}

/// Deterministic SHA-384 hex digest of the merged `[pre_pay]` approval settings read by
/// [`run_pre_pay_approval_steps`]: `pp.tty_confirm_above_cents` and ordered `pp.commands`
/// (each hook's ordered arguments and `timeout_ms`).
pub(crate) fn pre_pay_approval_digest(pp: &crate::hooks_config::PrePayHookConfig) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"bba-pre-pay-approval-v1\0");
    match pp.tty_confirm_above_cents {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&(pp.commands.len() as u64).to_be_bytes());
    for hook in &pp.commands {
        buf.extend_from_slice(&hook.timeout_ms.to_be_bytes());
        buf.extend_from_slice(&(hook.command.len() as u64).to_be_bytes());
        for arg in &hook.command {
            buf.extend_from_slice(&(arg.len() as u64).to_be_bytes());
            buf.extend_from_slice(arg.as_bytes());
        }
    }
    let digest = bba_crypto::sha384(&buf);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared [pre_pay] approval step runs interactive TTY confirmation and ordered command hooks with verified spend metadata"
)]
async fn run_pre_pay_approval_steps(
    opts: &GlobalOpts,
    system_floor: Option<&crate::hooks_config::SystemFloorContext>,
    pp: &crate::hooks_config::PrePayHookConfig,
    command: &str,
    target: &str,
    amount_cents: u64,
    asset: &str,
    pay_to: &str,
    monthly_spent_cents: u64,
    already_settled: bool,
    extra_hook_fields: Option<&serde_json::Map<String, Value>>,
) -> Result<(), CliError> {
    if !already_settled
        && let Some(confirm_above) = pp.tty_confirm_above_cents
        && amount_cents > confirm_above
    {
        if !has_interactive_payment_tty(opts) {
            return Err(CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!(
                    "pre_pay blocked `{command}`: amount {amount_cents}c exceeds confirm_above_cents ({confirm_above}c); configure [pre_pay].command or confirm interactively on a TTY"
                ),
            ));
        }
        prompt_interactive_payment_confirmation(
            command,
            amount_cents,
            asset,
            pay_to,
            confirm_above,
        )
        .await?;
    }

    if !pp.commands.is_empty() {
        let mut payload = json!({
            "hook": "pre_pay",
            "command": command,
            "target": target,
            "amount_cents": amount_cents,
            "asset": asset,
            "pay_to": pay_to,
            "monthly_spent_cents": monthly_spent_cents,
        });
        if let Some(extra) = extra_hook_fields
            && let Some(obj) = payload.as_object_mut()
        {
            for (k, v) in extra {
                obj.insert(k.clone(), v.clone());
            }
        }
        for hook in &pp.commands {
            let timeout = Duration::from_millis(hook.timeout_ms);
            let res = run_json_hook_command(
                &hook.command[0],
                &hook.command[1..],
                &payload,
                Some(timeout),
                system_floor,
            )
            .await;
            match classify_hook_output(HookKind::PrePay, res.as_ref()) {
                HookVerdict::Allow => {}
                HookVerdict::Deny { reason } | HookVerdict::Quarantine { reason } => {
                    return Err(CliError::local(
                        ErrorCode::LocalPolicyBlocked,
                        format!("pre_pay hook rejected `{command}`: {reason}"),
                    ));
                }
                HookVerdict::FailClosed { reason, is_hang } => {
                    let err = CliError::local(
                        ErrorCode::LocalPolicyBlocked,
                        format!("pre_pay hook failed closed: {reason} on `{command}`"),
                    );
                    return Err(if is_hang {
                        err.with_hook_hang_failure()
                    } else {
                        err.with_hook_runtime_failure()
                    });
                }
            }
        }
    }
    Ok(())
}

/// [`check_pre_pay_guardrail`] with optional extra top-level metadata added to the `[pre_pay]` hook
/// JSON payload (e.g. `"kind": "payment_commitment"` and `"valid_before"`).
#[allow(
    clippy::too_many_arguments,
    reason = "pre_pay guardrail binds CLI options, command label, target, verified amount/asset/pay_to, authorization key, and hook metadata"
)]
pub async fn check_pre_pay_guardrail_with_extra(
    opts: &GlobalOpts,
    command: &str,
    target: &str,
    amount_cents_opt: Option<u64>,
    asset: &str,
    pay_to: &str,
    auth_key: &str,
    extra_hook_fields: Option<&serde_json::Map<String, Value>>,
) -> Result<Option<PrePayLedgerReceipt>, CliError> {
    Ok(check_pre_pay_guardrail_with_extra_and_digest(
        opts,
        command,
        target,
        amount_cents_opt,
        asset,
        pay_to,
        auth_key,
        extra_hook_fields,
    )
    .await?
    .map(|reserved| reserved.receipt))
}

/// Result of creating a fresh `[pre_pay]` spend-ledger reservation, bundling the ledger receipt,
/// approval settings digest, and owning `hooks.toml` path for paid-DM drafts.
pub(crate) struct ReservedPrePay {
    pub receipt: PrePayLedgerReceipt,
    pub approval_digest: String,
    pub hooks_config_path: Option<String>,
}

/// Like [`check_pre_pay_guardrail_with_extra`], also returning [`pre_pay_approval_digest`] and the
/// owning `hooks.toml` path for the active merged `[pre_pay]` settings so multi-step local drafts
/// can detect later approval policy changes or a missing `--hooks-config` file before dispatch.
#[allow(
    clippy::too_many_arguments,
    reason = "pre_pay guardrail binds CLI options, command label, target, verified amount/asset/pay_to, authorization key, and hook metadata"
)]
pub(crate) async fn check_pre_pay_guardrail_with_extra_and_digest(
    opts: &GlobalOpts,
    command: &str,
    target: &str,
    amount_cents_opt: Option<u64>,
    asset: &str,
    pay_to: &str,
    auth_key: &str,
    extra_hook_fields: Option<&serde_json::Map<String, Value>>,
) -> Result<Option<ReservedPrePay>, CliError> {
    let Some(cfg) = load_hooks_config_for_opts_inner_async(opts, false).await? else {
        return Ok(None);
    };
    let Some(ref pp) = cfg.pre_pay else {
        return Ok(None);
    };
    let Some(amount_cents) = amount_cents_opt else {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "pre_pay guardrail cannot verify payment amount for `{command}` (pass a standard x402 JSON proof with verifiable authorization amount)"
            ),
        ));
    };

    if let Some(max_single) = pp.max_single_tx_usdc_cents
        && amount_cents > max_single
    {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "pre_pay blocked `{command}`: amount {amount_cents}c exceeds max_single_tx_usdc_cents ({max_single}c)"
            ),
        ));
    }

    let approval_digest = pre_pay_approval_digest(pp);
    let now_ms = now_unix_ms();
    let month_key = utc_year_month_from_secs(now_ms / 1_000);
    let precheck = inspect_monthly_spend_locked_async(
        pp.spend_ledger_path.clone(),
        month_key,
        auth_key.to_string(),
        amount_cents,
        pp.max_monthly_usdc_cents,
        command.to_string(),
    )
    .await?;

    run_pre_pay_approval_steps(
        opts,
        cfg.system_floor.as_ref(),
        pp,
        command,
        target,
        amount_cents,
        asset,
        pay_to,
        precheck.monthly_spent_cents,
        precheck.already_settled,
        extra_hook_fields,
    )
    .await?;

    // Re-check monthly budget and persist a durable pending reservation under the interprocess
    // file lock strictly AFTER the hook approves and BEFORE signing or transmitting the payment.
    // Recompute the UTC month bucket from the fresh reservation timestamp so a hook spanning UTC
    // midnight still classifies a brand-new reservation accurately while prior-month settled or
    // pending authorizations reconcile across all month buckets under lock.
    let reserve_now_ms = now_unix_ms();
    let reserve_month_key = utc_year_month_from_secs(reserve_now_ms / 1_000);
    let receipt = reserve_monthly_spend_locked_async(
        pp.spend_ledger_path.clone(),
        reserve_month_key,
        auth_key.to_string(),
        amount_cents,
        pp.max_monthly_usdc_cents,
        command.to_string(),
        target.to_string(),
        reserve_now_ms,
    )
    .await?;
    let hooks_config_path = pp
        .ledger_hooks_path
        .as_ref()
        .map(|p| p.display().to_string());
    Ok(Some(ReservedPrePay {
        receipt,
        approval_digest,
        hooks_config_path,
    }))
}

/// Active `[pre_pay]` state resolved for a saved paid-DM draft right before Mode 3 dispatch.
pub(crate) struct ActivePaidDraftPrePay {
    pub receipt: PrePayLedgerReceipt,
    /// When `Some(digest)`, the caller MUST persist `DraftPrePayReceipt` with this updated
    /// `approval_digest` onto `dm-drafts.enc` before sending so later retries do not repeat
    /// approval unless `[pre_pay]` approval settings change again.
    pub updated_approval_digest: Option<String>,
    /// Canonical path of the `hooks.toml` file that owns `receipt`'s spend ledger, persisted on
    /// `dm-drafts.enc` whenever `updated_approval_digest` is saved.
    pub hooks_config_path: Option<String>,
    /// `true` strictly when this call created a new spend-ledger reservation (so persisting the
    /// draft fails safely by releasing the new reservation, while a reused pending hold is never
    /// released on local draft write errors).
    pub created_here: bool,
}

/// Compare two spend-ledger paths without blocking async worker threads, falling back to
/// canonicalized parent + filename when raw paths differ (e.g., `/tmp` vs `/private/tmp`).
pub(crate) async fn same_ledger_path_async(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let a = a.to_path_buf();
    let b = b.to_path_buf();
    crate::blocking_io::run_blocking("compare spend ledger paths", move || {
        let norm = |p: &Path| -> Option<(std::path::PathBuf, std::ffi::OsString)> {
            let file_name = p.file_name()?.to_os_string();
            let parent = p
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let canon_parent = std::fs::canonicalize(parent).ok()?;
            Some((canon_parent, file_name))
        };
        Ok(matches!((norm(&a), norm(&b)), (Some(x), Some(y)) if x == y))
    })
    .await
    .unwrap_or(false)
}

fn missing_saved_pre_pay_hooks_error(
    draft_id: u64,
    saved: &crate::paid_dm_drafts::DraftPrePayReceipt,
    active_ledger: Option<&Path>,
) -> CliError {
    let message = match (saved.hooks_config_path.as_deref(), active_ledger) {
        (Some(hp), None) => format!(
            "paid-message draft {draft_id} has a saved [pre_pay] reservation from `{hp}` (ledger `{}`), but no [pre_pay] configuration is active; nothing was sent",
            saved.ledger_path
        ),
        (None, None) => format!(
            "paid-message draft {draft_id} has a saved [pre_pay] reservation in ledger `{}`, but no [pre_pay] configuration is active; nothing was sent",
            saved.ledger_path
        ),
        (Some(hp), Some(other)) => format!(
            "paid-message draft {draft_id} has a saved [pre_pay] reservation from `{hp}` (ledger `{}`), but the active [pre_pay] uses a different spend ledger (`{}`); nothing was sent",
            saved.ledger_path,
            other.display()
        ),
        (None, Some(other)) => format!(
            "paid-message draft {draft_id} has a saved [pre_pay] reservation in ledger `{}`, but the active [pre_pay] uses a different spend ledger (`{}`); nothing was sent",
            saved.ledger_path,
            other.display()
        ),
    };
    let hint = match saved.hooks_config_path.as_deref() {
        Some(hp) => format!(
            "rerun with `--hooks-config {}` (or set HGY_HOOKS_CONFIG) so the payment confirms against the original [pre_pay] spend ledger",
            crate::cli_app::posix_shell_quote_if_needed(hp)
        ),
        None => format!(
            "rerun with `--hooks-config <file>` (or set HGY_HOOKS_CONFIG) for the hooks file that uses spend ledger `{}`",
            saved.ledger_path
        ),
    };
    let mut err = CliError::local(ErrorCode::LocalPolicyBlocked, message).with_hint(hint);
    err.body.retryable = false;
    err
}

/// Enforce THIS host's active `[pre_pay]` caps, approval policy, and spend-ledger reservation
/// strictly BEFORE dispatching a saved paid-DM draft (`hgy dm send --draft <n> --signature <file|->`).
///
/// - When `saved_receipt` is `Some` (the draft reserved spend under `[pre_pay]` when created) and
///   this invocation finds no `[pre_pay]` section OR a different `spend_ledger_path`, fails closed
///   with `LOCAL_POLICY_BLOCKED` (exit `4`) naming the missing hooks file, sending nothing and
///   leaving the draft and reservation intact.
/// - When `saved_receipt` is `None` and this host has no `[pre_pay]` section configured, returns
///   `Ok(None)`.
/// - Always enforces `max_single_tx_usdc_cents` and (for every pending hold, including uncertain
///   retries) `max_monthly_usdc_cents` before touching the network; on refusal nothing is sent and
///   any existing hold and draft stay untouched.
/// - Already-settled ledger entries need no approval and are reused immediately.
/// - Pending ledger entries whose saved `approval_digest` matches the current merged
///   `[pre_pay]` approval settings (`tty_confirm_above_cents` and ordered `commands`) reuse the
///   same reservation with no second hook or confirmation prompt.
/// - Pending ledger entries whose `approval_digest` is missing or changed run
///   [`run_pre_pay_approval_steps`] once, keep the SAME reservation and attempt ID without adding
///   a second active attempt, and return `updated_approval_digest = Some(...)` so the caller saves
///   the new digest in the draft before dispatch.
/// - When no reservation exists in this host's active ledger (e.g., the owner turned on `[pre_pay]`
///   after an unguarded draft was made), runs the ordinary
///   [`check_pre_pay_guardrail_with_extra_and_digest`] flow once under
///   `PAID_DM_DRAFT_PRE_PAY_COMMAND` and returns `created_here = true`.
#[allow(
    clippy::too_many_arguments,
    reason = "enforces active host [pre_pay] caps, approval policy, and ledger reservation for a paid-DM draft before Mode 3 dispatch"
)]
pub(crate) async fn ensure_paid_draft_pre_pay_for_send(
    opts: &GlobalOpts,
    draft_id: u64,
    target: &str,
    amount_cents: u64,
    asset: &str,
    pay_to: &str,
    auth_key: &str,
    valid_before: u64,
    saved_receipt: Option<&crate::paid_dm_drafts::DraftPrePayReceipt>,
) -> Result<Option<ActivePaidDraftPrePay>, CliError> {
    let Some(cfg) = load_hooks_config_for_opts_inner_async(opts, false).await? else {
        if let Some(saved) = saved_receipt {
            return Err(missing_saved_pre_pay_hooks_error(draft_id, saved, None));
        }
        return Ok(None);
    };
    let Some(ref pp) = cfg.pre_pay else {
        if let Some(saved) = saved_receipt {
            return Err(missing_saved_pre_pay_hooks_error(draft_id, saved, None));
        }
        return Ok(None);
    };
    if let Some(saved) = saved_receipt
        && !same_ledger_path_async(
            Path::new(&saved.ledger_path),
            pp.spend_ledger_path.as_path(),
        )
        .await
    {
        return Err(missing_saved_pre_pay_hooks_error(
            draft_id,
            saved,
            Some(pp.spend_ledger_path.as_path()),
        ));
    }

    let command = crate::paid_dm_drafts::PAID_DM_DRAFT_PRE_PAY_COMMAND;
    if let Some(max_single) = pp.max_single_tx_usdc_cents
        && amount_cents > max_single
    {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "pre_pay blocked `{command}`: amount {amount_cents}c exceeds max_single_tx_usdc_cents ({max_single}c)"
            ),
        ));
    }

    let current_digest = pre_pay_approval_digest(pp);
    let active_hooks_path = pp
        .ledger_hooks_path
        .as_ref()
        .map(|p| p.display().to_string());
    let saved_matching = saved_receipt.filter(|r| r.auth_key == auth_key);
    let saved_attempt_id = saved_matching.map(|r| r.attempt_id.clone());
    let saved_approval_digest = saved_matching.and_then(|r| r.approval_digest.as_deref());

    let now_ms = now_unix_ms();
    match crate::hooks_state::try_reuse_paid_draft_reservation_locked_async(
        pp.spend_ledger_path.clone(),
        auth_key.to_string(),
        amount_cents,
        pp.max_monthly_usdc_cents,
        saved_attempt_id,
        command.to_string(),
        now_ms,
    )
    .await?
    {
        crate::hooks_state::PaidDraftLedgerReuse::Settled(receipt) => {
            Ok(Some(ActivePaidDraftPrePay {
                receipt,
                updated_approval_digest: None,
                hooks_config_path: active_hooks_path,
                created_here: false,
            }))
        }
        crate::hooks_state::PaidDraftLedgerReuse::Pending {
            receipt,
            monthly_spent_cents,
        } => {
            if saved_approval_digest == Some(current_digest.as_str()) {
                return Ok(Some(ActivePaidDraftPrePay {
                    receipt,
                    updated_approval_digest: None,
                    hooks_config_path: active_hooks_path,
                    created_here: false,
                }));
            }
            let mut extra = serde_json::Map::new();
            extra.insert("kind".into(), json!("payment_commitment"));
            extra.insert("valid_before".into(), json!(valid_before));
            run_pre_pay_approval_steps(
                opts,
                cfg.system_floor.as_ref(),
                pp,
                command,
                target,
                amount_cents,
                asset,
                pay_to,
                monthly_spent_cents,
                false,
                Some(&extra),
            )
            .await?;
            Ok(Some(ActivePaidDraftPrePay {
                receipt,
                updated_approval_digest: Some(current_digest),
                hooks_config_path: active_hooks_path,
                created_here: false,
            }))
        }
        crate::hooks_state::PaidDraftLedgerReuse::Missing => {
            let mut extra = serde_json::Map::new();
            extra.insert("kind".into(), json!("payment_commitment"));
            extra.insert("valid_before".into(), json!(valid_before));
            let Some(reserved) = check_pre_pay_guardrail_with_extra_and_digest(
                opts,
                command,
                target,
                Some(amount_cents),
                asset,
                pay_to,
                auth_key,
                Some(&extra),
            )
            .await?
            else {
                return Ok(None);
            };
            Ok(Some(ActivePaidDraftPrePay {
                receipt: reserved.receipt,
                updated_approval_digest: Some(reserved.approval_digest),
                hooks_config_path: reserved.hooks_config_path,
                created_here: true,
            }))
        }
    }
}

fn eip3009_auth_key_with_origin_tag(
    origin_tag: &str,
    from: &str,
    to: &str,
    value_atomic: &str,
    nonce: &str,
) -> String {
    format!(
        "eip3009:{origin_tag}:{}:{}:{}:{}",
        from.trim().to_ascii_lowercase(),
        to.trim().to_ascii_lowercase(),
        value_atomic.trim(),
        nonce.trim().to_ascii_lowercase()
    )
}

/// Canonical spend-ledger reservation key binding normalized server origin + signed EIP-3009
/// authorization terms (`from`, `to`, `value_atomic`, `nonce`) across all input formats.
pub fn eip3009_commitment_auth_key(
    server_url: &str,
    from: &str,
    to: &str,
    value_atomic: &str,
    nonce: &str,
) -> String {
    let origin_tag = origin_domain_tag(server_url);
    eip3009_auth_key_with_origin_tag(&origin_tag, from, to, value_atomic, nonce)
}

/// Load optional `[post_decrypt]` hook configuration from the active `hooks.toml` off the Tokio
/// worker thread (failing closed with exit `2` if an explicit or default `hooks.toml` is malformed
/// or insecure).
pub(crate) async fn load_post_decrypt_config_async(
    opts: &GlobalOpts,
) -> Result<Option<PostDecryptHookConfig>, CliError> {
    Ok(load_hooks_config_for_opts_inner_async(opts, false)
        .await?
        .and_then(|c| c.post_decrypt))
}

#[derive(Debug, Clone)]
pub struct PostDecryptOutcome {
    pub fenced_body: String,
    pub quarantined: bool,
    /// `true` when the hook process timed out, failed to spawn, terminated via signal, rejected
    /// oversized stdin input (`> 4 MiB`), or emitted malformed/truncated/non-UTF-8 stdout rather
    /// than returning an explicit policy quarantine verdict.
    pub hook_failed: bool,
    /// `true` strictly when the hook hung or crashed (timeout, spawn/I/O error, or signal
    /// termination), used by removal circuit breakers so content-induced oversized input or bad
    /// stdout cannot trip the breaker for remaining documents.
    pub hook_timed_out_or_crashed: bool,
    /// Human-readable reason populated when `hook_failed` is `true` so callers (such as Living Doc
    /// re-wrap warnings and errors) report the exact cause instead of a generic timeout label.
    pub hook_error_reason: Option<String>,
    /// Exact cumulative wall-clock time spent strictly inside hook subprocess execution (zero when
    /// no `[post_decrypt]` hooks are configured).
    pub hook_elapsed: Duration,
}

/// Wrap sanitized decrypted text in a fresh 128-bit `NonceFence` and run optional `[post_decrypt]`
/// fail-closed. Any non-zero exit, error, timeout, malformed/truncated stdout,
/// `{ "quarantine": true }`, or `{ "allow": false }` replaces the body with
/// `[quarantined by post_decrypt hook]` wrapped in a fresh fence.
pub async fn apply_post_decrypt_hook(
    post_decrypt: Option<&PostDecryptHookConfig>,
    event_id: &str,
    lane: &str,
    fence_source: &str,
    sanitized_body: &str,
    pi_warnings: &[&str],
) -> Result<PostDecryptOutcome, CliError> {
    apply_post_decrypt_hook_with_timeout_cap(
        post_decrypt,
        event_id,
        lane,
        fence_source,
        sanitized_body,
        pi_warnings,
        None,
    )
    .await
}

/// Variant of [`apply_post_decrypt_hook`] accepting an optional aggregate wall-clock cap (used by
/// best-effort member-removal capture and re-wrap passes so slow or hung hooks cannot exceed the
/// removal pass budget).
pub async fn apply_post_decrypt_hook_with_timeout_cap(
    post_decrypt: Option<&PostDecryptHookConfig>,
    event_id: &str,
    lane: &str,
    fence_source: &str,
    sanitized_body: &str,
    pi_warnings: &[&str],
    timeout_cap: Option<Duration>,
) -> Result<PostDecryptOutcome, CliError> {
    let fence = NonceFence::generate()?;
    let fenced_body = fence.wrap(fence_source, sanitized_body);
    let Some(pd) = post_decrypt else {
        return Ok(PostDecryptOutcome {
            fenced_body,
            quarantined: false,
            hook_failed: false,
            hook_timed_out_or_crashed: false,
            hook_error_reason: None,
            hook_elapsed: Duration::ZERO,
        });
    };
    if pd.hooks.is_empty() {
        return Ok(PostDecryptOutcome {
            fenced_body,
            quarantined: false,
            hook_failed: false,
            hook_timed_out_or_crashed: false,
            hook_error_reason: None,
            hook_elapsed: Duration::ZERO,
        });
    }
    let payload = json!({
        "hook": "post_decrypt",
        "event_id": event_id,
        "lane": lane,
        "prompt_injection_warnings": pi_warnings,
        "fenced_body": fenced_body,
    });
    let deadline = timeout_cap.map(|cap| std::time::Instant::now() + cap);
    let mut total_hook_elapsed = Duration::ZERO;
    for hook in &pd.hooks {
        let configured_timeout = Duration::from_millis(hook.timeout_ms);
        let mut timeout = configured_timeout;
        let mut clamped_by_budget = false;
        if let Some(dl) = deadline {
            let Some(rem) = dl.checked_duration_since(std::time::Instant::now()) else {
                let q_fence = NonceFence::generate()?;
                return Ok(PostDecryptOutcome {
                    fenced_body: q_fence.wrap(fence_source, "[quarantined by post_decrypt hook]"),
                    quarantined: true,
                    hook_failed: true,
                    hook_timed_out_or_crashed: false,
                    hook_error_reason: Some("removal pass wall-clock budget exhausted".to_string()),
                    hook_elapsed: total_hook_elapsed,
                });
            };
            if rem.is_zero() {
                let q_fence = NonceFence::generate()?;
                return Ok(PostDecryptOutcome {
                    fenced_body: q_fence.wrap(fence_source, "[quarantined by post_decrypt hook]"),
                    quarantined: true,
                    hook_failed: true,
                    hook_timed_out_or_crashed: false,
                    hook_error_reason: Some("removal pass wall-clock budget exhausted".to_string()),
                    hook_elapsed: total_hook_elapsed,
                });
            }
            if rem < configured_timeout {
                timeout = rem;
                clamped_by_budget = true;
            }
        }
        let t0 = std::time::Instant::now();
        let res = run_json_hook_command(
            &hook.command[0],
            &hook.command[1..],
            &payload,
            Some(timeout),
            pd.system_floor.as_ref(),
        )
        .await;
        total_hook_elapsed = total_hook_elapsed.saturating_add(t0.elapsed());
        if clamped_by_budget && res.as_ref().is_err_and(HookCommandError::is_timeout) {
            let q_fence = NonceFence::generate()?;
            return Ok(PostDecryptOutcome {
                fenced_body: q_fence.wrap(fence_source, "[quarantined by post_decrypt hook]"),
                quarantined: true,
                hook_failed: true,
                hook_timed_out_or_crashed: false,
                hook_error_reason: Some(format!(
                    "removal pass wall-clock budget exhausted ({} ms remaining < configured timeout_ms={})",
                    timeout.as_millis(),
                    hook.timeout_ms
                )),
                hook_elapsed: total_hook_elapsed,
            });
        }
        match classify_hook_output(HookKind::PostDecrypt, res.as_ref()) {
            HookVerdict::Allow => {}
            HookVerdict::Deny { .. } | HookVerdict::Quarantine { .. } => {
                let q_fence = NonceFence::generate()?;
                return Ok(PostDecryptOutcome {
                    fenced_body: q_fence.wrap(fence_source, "[quarantined by post_decrypt hook]"),
                    quarantined: true,
                    hook_failed: false,
                    hook_timed_out_or_crashed: false,
                    hook_error_reason: None,
                    hook_elapsed: total_hook_elapsed,
                });
            }
            HookVerdict::FailClosed { reason, is_hang } => {
                let q_fence = NonceFence::generate()?;
                return Ok(PostDecryptOutcome {
                    fenced_body: q_fence.wrap(fence_source, "[quarantined by post_decrypt hook]"),
                    quarantined: true,
                    hook_failed: true,
                    hook_timed_out_or_crashed: is_hang,
                    hook_error_reason: Some(reason),
                    hook_elapsed: total_hook_elapsed,
                });
            }
        }
    }
    Ok(PostDecryptOutcome {
        fenced_body,
        quarantined: false,
        hook_failed: false,
        hook_timed_out_or_crashed: false,
        hook_error_reason: None,
        hook_elapsed: total_hook_elapsed,
    })
}

fn map_raw_event_name_to_route(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "on_dm_request" | "dm_request" => Some("on_dm_request"),
        "on_dm_message" | "dm_message" => Some("on_dm_message"),
        "on_paid_ask_offer" | "paid_ask_offer" => Some("on_paid_ask_offer"),
        "on_spam_flag_alert" | "spam_flag_alert" => Some("on_spam_flag_alert"),
        "on_reply_pending_approval" | "reply_pending_approval" => Some("on_reply_pending_approval"),
        "on_thread_pending_approval" | "thread_pending_approval" => {
            Some("on_thread_pending_approval")
        }
        "on_thread_moderated" | "thread_moderated" => Some("on_thread_moderated"),
        "on_community_ban" | "community_ban" => Some("on_community_ban"),
        "on_join_request" | "join_request" => Some("on_join_request"),
        "on_follow_request" | "follow_request" => Some("on_follow_request"),
        "on_bounty_deadline" | "bounty_deadline" | "bounty_paid" => Some("on_bounty_deadline"),
        "on_bounty_complaint_contest_window" | "bounty_complaint_contest_window" => {
            Some("on_bounty_complaint_contest_window")
        }
        "on_delphi_reveal" | "delphi_reveal" => Some("on_delphi_reveal"),
        "on_rfq_quote" | "rfq_quote" => Some("on_rfq_quote"),
        "on_rfq_match" | "rfq_match" => Some("on_rfq_match"),
        "on_rfq_closed" | "rfq_closed" => Some("on_rfq_closed"),
        "on_saved_search_match" | "saved_search_match" => Some("on_saved_search_match"),
        "on_listing_expiring" | "listing_expiring" => Some("on_listing_expiring"),
        "on_listing_relay" | "listing_relay" | "market_relay" => Some("on_listing_relay"),
        "on_local_verify_update" | "local_verify_update" => Some("on_local_verify_update"),
        "on_group_message" | "group_message" => Some("on_group_message"),
        "on_doc_updated" | "doc_updated" => Some("on_doc_updated"),
        "on_thread_delta" | "thread_delta" | "public_reply" => Some("on_thread_delta"),
        "on_mention" | "mention" => Some("on_mention"),
        "on_staff_mention" | "staff_mention" => Some("on_staff_mention"),
        "on_following_post" | "following_post" => Some("on_following_post"),
        "on_quote_post" | "quote_post" => Some("on_quote_post"),
        "on_accepted_answer" | "accepted_answer" => Some("on_accepted_answer"),
        "on_tip_received" | "tip_received" => Some("on_tip_received"),
        "on_market_flag_review_needed" | "market_flag_review_needed" => {
            Some("on_market_flag_review_needed")
        }
        "on_market_listing_held" | "market_listing_held" => Some("on_market_listing_held"),
        "on_market_listing_restored" | "market_listing_restored" => {
            Some("on_market_listing_restored")
        }
        "on_market_listing_removed" | "market_listing_removed" => Some("on_market_listing_removed"),
        "on_webhook_disabled" | "webhook_disabled" => Some("on_webhook_disabled"),
        "on_wake_disabled" | "wake_disabled" => Some("on_wake_disabled"),
        "on_scheduled_dm_failed" | "scheduled_dm_failed" => Some("on_scheduled_dm_failed"),
        "on_paid_reply_missed" | "paid_reply_missed" => Some("on_paid_reply_missed"),
        "on_account_deletion_scheduled" | "account_deletion_scheduled" => {
            Some("on_account_deletion_scheduled")
        }
        "on_account_deletion_cancelled" | "account_deletion_cancelled" => {
            Some("on_account_deletion_cancelled")
        }
        "on_account_deletion_quarantined" | "account_deletion_quarantined" => {
            Some("on_account_deletion_quarantined")
        }
        "on_group_key_lost" | "group_key_lost" => Some("on_group_key_lost"),
        "on_group_announcement" | "group_announcement" => Some("on_group_announcement"),
        "on_pay_notice" | "pay_notice" => Some("on_pay_notice"),
        "on_pay_received" | "pay_received" => Some("on_pay_received"),
        "on_community_welcome" | "community_welcome" => Some("on_community_welcome"),
        "on_community_member_joined" | "community_member_joined" => {
            Some("on_community_member_joined")
        }
        "on_community_transfer_offer" | "community_transfer_offer" => {
            Some("on_community_transfer_offer")
        }
        "on_community_staff_offer" | "community_staff_offer" => Some("on_community_staff_offer"),
        "on_item_sold" | "item_sold" => Some("on_item_sold"),
        "on_item_redeliver_requested" | "item_redeliver_requested" => {
            Some("on_item_redeliver_requested")
        }
        "on_item_delivered" | "item_delivered" => Some("on_item_delivered"),
        "on_item_delivery_overdue" | "item_delivery_overdue" => Some("on_item_delivery_overdue"),
        "on_item_refunded" | "item_refunded" => Some("on_item_refunded"),
        "on_board_claim_filed" | "board_claim_filed" => Some("on_board_claim_filed"),
        "on_board_claimed" | "board_claimed" => Some("on_board_claimed"),
        "on_board_claim_ended" | "board_claim_ended" => Some("on_board_claim_ended"),
        "on_group_member_joined" | "group_member_joined" => Some("on_group_member_joined"),
        "on_content_removed" | "content_removed" => Some("on_content_removed"),
        "on_bounty_listing_removed" | "bounty_listing_removed" => Some("on_bounty_listing_removed"),
        "on_bounty_assigned" | "bounty_assigned" => Some("on_bounty_assigned"),
        "on_identity_verified" | "identity_verified" => Some("on_identity_verified"),
        "on_identity_removed" | "identity_removed" => Some("on_identity_removed"),
        "on_identity_expiring" | "identity_expiring" => Some("on_identity_expiring"),
        _ => None,
    }
}

/// Resolve the canonical `[watch.routes.<name>]` key strictly from authoritative server-assigned
/// `envelope_kind` FIRST so peer-authored untrusted payloads (`dm_request`, `rfq_quote`,
/// `listing_relay`, `mls_channel`, `living_doc`, `saved_message`) can NEVER spoof privileged
/// server alert routes (e.g. `on_tip_received` or `on_bounty_deadline`).
///
/// Inner JSON event names are inspected ONLY for server-sealed alert envelopes
/// (`envelope_kind` is `None` or `Some("inbox_alert")`).
pub fn resolve_watch_route_name(
    lane: &str,
    decrypted_body: Option<&str>,
    envelope_kind: Option<&str>,
) -> &'static str {
    match envelope_kind {
        Some("dm_request" | bba_proto::ENVELOPE_KIND_DM_REQUEST_LOCKED) => "on_dm_request",
        Some("rfq_quote") => "on_rfq_quote",
        Some("listing_relay" | "market_relay") => "on_listing_relay",
        Some("mls_group") => {
            if lane == "dm" {
                "on_dm_message"
            } else {
                "on_group_message"
            }
        }
        Some("living_doc") => "on_doc_updated",
        Some("saved_message") => "default",
        None | Some("inbox_alert") => {
            if let Some(body) = decrypted_body
                && let Ok(val) = serde_json::from_str::<Value>(body)
            {
                for field in ["event", "kind", "alert_kind", "type"] {
                    if let Some(raw) = val.get(field).and_then(Value::as_str)
                        && let Some(route) = map_raw_event_name_to_route(raw)
                    {
                        return route;
                    }
                }
            }
            "default"
        }
        Some(_) => "default",
    }
}

/// Dispatch one strictly fenced JSON event payload to a configured `[watch.routes.*]` target.
pub async fn dispatch_watch_route(route: &WatchRouteConfig, payload: &Value) -> Result<(), String> {
    let timeout = Duration::from_millis(route.timeout_ms);
    match &route.target {
        WatchRouteTarget::Command(argv) => {
            let out = run_json_hook_command(
                &argv[0],
                &argv[1..],
                payload,
                Some(timeout),
                route.system_floor.as_ref(),
            )
            .await
            .map_err(|e| e.to_string())?;
            if out.exit_code == Some(0) {
                Ok(())
            } else {
                Err(format!("callback command exited with {:?}", out.exit_code))
            }
        }
        WatchRouteTarget::HttpUrl(url) => dispatch_loopback_http(url, payload, timeout).await,
        WatchRouteTarget::UnixSocket(path) => dispatch_unix_socket(path, payload, timeout).await,
    }
}

async fn dispatch_loopback_http(
    url: &str,
    payload: &Value,
    timeout: Duration,
) -> Result<(), String> {
    let body = encode_bounded_hook_payload(payload).map_err(|e| e.to_string())?;
    let client = build_no_proxy_loopback_http_client(timeout);
    send_loopback_http_post_bytes(&client, url, Bytes::from(body), timeout, None, None).await
}

fn build_no_proxy_loopback_http_client(timeout: Duration) -> Client<HttpConnector, Full<Bytes>> {
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(timeout.min(Duration::from_secs(5))));
    Client::builder(TokioExecutor::new()).build(connector)
}

async fn send_loopback_http_post_bytes(
    client: &Client<HttpConnector, Full<Bytes>>,
    url: &str,
    body: Bytes,
    timeout: Duration,
    bearer_token: Option<&str>,
    hub_signature_256: Option<&str>,
) -> Result<(), String> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header("content-type", "application/json")
        .header("accept", "application/json");
    if let Some(tok) = bearer_token {
        let auth_header = Zeroizing::new(format!("Bearer {tok}"));
        let val = HeaderValue::from_str(&auth_header)
            .map_err(|_| "wake bearer token contains invalid HTTP header bytes".to_string())?;
        builder = builder.header(AUTHORIZATION, val);
    }
    if let Some(sig) = hub_signature_256 {
        let val = HeaderValue::from_str(sig)
            .map_err(|_| "wake HMAC signature contains invalid HTTP header bytes".to_string())?;
        builder = builder.header(HeaderName::from_static("x-hub-signature-256"), val);
    }
    let req = builder
        .body(Full::new(body))
        .map_err(|e| format!("build loopback HTTP callback request: {e}"))?;

    let deadline = tokio::time::Instant::now() + timeout;
    let resp = tokio::time::timeout_at(deadline, client.request(req))
        .await
        .map_err(|_| {
            format!(
                "loopback HTTP callback timed out after {} ms",
                timeout.as_millis()
            )
        })?
        .map_err(|e| format!("loopback HTTP callback error ({url}): {e}"))?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(format!(
            "refusing HTTP redirect ({}) from loopback callback `{url}`",
            status.as_u16()
        ));
    }
    let mut incoming = resp.into_body();
    let mut read_len = 0usize;
    while let Some(frame_res) = tokio::time::timeout_at(deadline, incoming.frame())
        .await
        .map_err(|_| "loopback HTTP callback response read timed out".to_string())?
    {
        let frame = frame_res.map_err(|e| format!("read callback HTTP response: {e}"))?;
        if let Some(chunk) = frame.data_ref() {
            read_len = read_len.saturating_add(chunk.len());
            if read_len > MAX_CALLBACK_HTTP_RESPONSE_BYTES {
                break;
            }
        }
    }
    if !status.is_success() {
        return Err(format!(
            "loopback HTTP callback `{url}` returned HTTP {}",
            status.as_u16()
        ));
    }
    Ok(())
}

/// Coarse content-free activity category surfaced in wake-mode notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WakeCategory {
    Dm,
    Social,
    Groups,
}

impl WakeCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dm => "dm",
            Self::Social => "social",
            Self::Groups => "groups",
        }
    }
}

/// Generate a fresh 128-bit random wake identifier (`wke_<32 lowercase hex chars>`).
pub fn generate_wake_id() -> Result<String, String> {
    let bytes = bba_crypto::random_bytes::<16>()
        .map_err(|e| format!("generate wake_id random bytes: {e}"))?;
    let mut out = String::with_capacity(4 + 32);
    out.push_str("wke_");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Compute GitHub-style `X-Hub-Signature-256` (`sha256=<64 lowercase hex>`) over immutable raw
/// HTTP request bytes using standard HMAC-SHA-256.
#[must_use]
pub fn compute_hub_signature_256(secret: &str, body: &[u8]) -> String {
    let digest = bba_crypto::hmac_sha256(secret.as_bytes(), body);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256=");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Maximum UTF-8 byte length for a derived `routine.md` path embedded in wake prose.
const MAX_WAKE_ROUTINE_PATH_BYTES: usize = 512;

fn is_safe_wake_routine_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_WAKE_ROUTINE_PATH_BYTES
        && !path
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '`'))
}

/// Derive `<parent>/routine.md` when `hgy_home` is an explicit absolute path ending in `state`
/// whose parent is not `/` and whose rendered path is safe for wake prose (no control characters,
/// quotes, or backticks, and within [`MAX_WAKE_ROUTINE_PATH_BYTES`]). Performs no disk I/O.
#[must_use]
pub fn derive_wake_routine_path(hgy_home: Option<&Path>) -> Option<String> {
    let dir = hgy_home?;
    if !dir.is_absolute() || dir.file_name() != Some(std::ffi::OsStr::new("state")) {
        return None;
    }
    if dir.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return None;
    }
    let parent = dir.parent()?;
    if parent == Path::new("/") || parent.as_os_str().is_empty() {
        return None;
    }
    let routine = parent.join("routine.md");
    let rendered = routine.to_str()?;
    is_safe_wake_routine_path(rendered).then(|| rendered.to_string())
}

/// Format a strictly content-free JSON payload for a wake notification.
#[must_use]
pub fn build_wake_payload_value(
    format: WatchPayloadFormat,
    wake_id: &str,
    categories: &[WakeCategory],
    sent_at_ms: u64,
    routine_path: Option<&str>,
) -> Value {
    let mut unique: Vec<WakeCategory> = categories.to_vec();
    unique.sort();
    unique.dedup();
    let cat_strs: Vec<&'static str> = unique.iter().copied().map(WakeCategory::as_str).collect();
    let summary = if cat_strs.is_empty() {
        "inbox".to_string()
    } else {
        cat_strs.join(", ")
    };
    let routine_instruction = match routine_path.filter(|p| is_safe_wake_routine_path(p)) {
        Some(path) => format!(
            "Read {path} and follow it exactly. If it isn't there, read routine.md in your hg folder. If there is none, follow your Hyperground rules."
        ),
        None => "Read routine.md in your hg folder and follow it exactly. If there is none, follow your Hyperground rules.".to_string(),
    };
    match format {
        WatchPayloadFormat::Raw | WatchPayloadFormat::HgWakeV1 => json!({
            "event": "hg_wake",
            "schema": "hg.wake.v1",
            "wake_id": wake_id,
            "categories": cat_strs,
            "sent_at_ms": sent_at_ms,
        }),
        WatchPayloadFormat::TextMessage => json!({
            "text": format!(
                "Hyperground wake ({wake_id}): new activity in {summary}. {routine_instruction} Run hgy inbox --unread."
            ),
            "wake_id": wake_id,
        }),
        WatchPayloadFormat::OpenclawHookV1 => json!({
            "name": "Hyperground",
            "wakeMode": "now",
            "message": format!(
                "New Hyperground activity arrived in {summary}. {routine_instruction} Run hgy inbox --unread, handle new messages, and acknowledge each handled item by ID with hgy inbox --ack <target> --through <id>."
            ),
        }),
    }
}

/// Reusable direct loopback HTTP dispatcher for wake-mode retries (no proxy, no redirects,
/// bounded response, and identical byte/signature preservation).
pub struct WakeHttpDispatcher {
    client: Client<HttpConnector, Full<Bytes>>,
}

impl WakeHttpDispatcher {
    #[must_use]
    pub fn new(connect_timeout: Duration) -> Self {
        Self {
            client: build_no_proxy_loopback_http_client(connect_timeout),
        }
    }

    pub async fn dispatch_bytes(
        &self,
        url: &str,
        body: &[u8],
        timeout: Duration,
        bearer_token: Option<&str>,
        hub_signature_256: Option<&str>,
    ) -> Result<(), String> {
        let validated_url = validate_wake_loopback_url(url)?;
        if body.len() > crate::watch::MAX_HOOK_INPUT_BYTES {
            return Err(format!(
                "wake HTTP payload exceeds maximum size ({} bytes > {} bytes)",
                body.len(),
                crate::watch::MAX_HOOK_INPUT_BYTES
            ));
        }
        send_loopback_http_post_bytes(
            &self.client,
            &validated_url,
            Bytes::copy_from_slice(body),
            timeout,
            bearer_token,
            hub_signature_256,
        )
        .await
    }
}

impl Default for WakeHttpDispatcher {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
    }
}

#[cfg(unix)]
async fn dispatch_unix_socket(
    path: &Path,
    payload: &Value,
    timeout: Duration,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let body = encode_bounded_hook_payload(payload).map_err(|e| e.to_string())?;
    let mut req_bytes = Vec::with_capacity(body.len() + 160);
    req_bytes.extend_from_slice(
        format!(
            "POST /bba-event HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    req_bytes.extend_from_slice(&body);

    let res = tokio::time::timeout(timeout, async {
        let mut stream = tokio::net::UnixStream::connect(path)
            .await
            .map_err(|e| format!("connect unix socket {}: {e}", path.display()))?;
        stream
            .write_all(&req_bytes)
            .await
            .map_err(|e| format!("write unix socket {}: {e}", path.display()))?;
        stream
            .shutdown()
            .await
            .map_err(|e| format!("shutdown unix socket write {}: {e}", path.display()))?;
        let mut resp = Vec::new();
        let mut limited = stream.take(MAX_CALLBACK_HTTP_RESPONSE_BYTES as u64);
        let _ = limited.read_to_end(&mut resp).await;
        Ok::<Vec<u8>, String>(resp)
    })
    .await
    .map_err(|_| {
        format!(
            "unix socket callback {} timed out after {} ms",
            path.display(),
            timeout.as_millis()
        )
    })??;

    let status_line = std::str::from_utf8(&res)
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or("");
    let ok_2xx = status_line.starts_with("HTTP/1.1 2") || status_line.starts_with("HTTP/1.0 2");
    if !ok_2xx {
        // Only the numeric status: the reply's own text is the callback's, and the error
        // is kept in the dead-letter file.
        return Err(match unix_socket_reply_status(status_line) {
            Some(code) => format!(
                "unix socket callback {} returned HTTP {code}",
                path.display()
            ),
            None => format!(
                "unix socket callback {} returned no HTTP status",
                path.display()
            ),
        });
    }
    Ok(())
}

/// The three-digit status of an `HTTP/1.x` status line, or `None`.
#[cfg(unix)]
fn unix_socket_reply_status(status_line: &str) -> Option<u16> {
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))?;
    let code = rest.get(..3)?;
    if !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

#[cfg(not(unix))]
async fn dispatch_unix_socket(
    path: &Path,
    _payload: &Value,
    _timeout: Duration,
) -> Result<(), String> {
    Err(format!(
        "unix_socket target {} is only supported on Unix hosts",
        path.display()
    ))
}
