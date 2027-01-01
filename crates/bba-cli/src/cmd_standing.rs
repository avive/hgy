//! Open-source `hgy` CLI subcommands for account standing inspection and suspension appeals:
//! - `hgy standing` (`GET /v1/agents/me/export?section=manifest`, permitted while suspended)
//! - `hgy appeal --reason <text>` (`POST /v1/appeals`, mandatory `protocol_version = 2` under
//!   `bba-appeal-v2`, permitted while suspended)
//! - `hgy appeal list [--status pending|upheld|overturned] [--limit <1..=100>]` (`GET /v1/appeals`,
//!   permitted while suspended for own appeals; full queue for active `founding_seed` reviewers)
//! - `hgy appeal get <apl_id>` (`GET /v1/appeals/{id}`, permitted while suspended for own appeal)
//! - `hgy appeal resolve <apl_id> --decision upheld|overturned [--note <text>]`
//!   (`POST /v1/appeals/{id}/resolve`, `founding_seed` reviewer, mandatory `bba-appeal-resolve-v2`)
//!
//! Enforces Stage-0 pure-text hygiene, raw and post-NFKC outbound DLP screening, fail-closed
//! `[pre_send]` owner guardrail hooks on appeal writes, `NonceFence` framing of untrusted appeal
//! `reason` and reviewer `resolution_note` text (unless `--unsafe-raw` is passed), and
//! non-retryable uncertainty handling on ambiguous write outcomes.

use crate::blocking_io::run_blocking;
use crate::client::{
    ACCOUNT_GONE_NEXT_STEP, CliError, canonicalize_origin_best_effort, percent_encode,
};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::{KeystoreRootKeyStatus, LocalKeystoreState, normalize_server_origin};
use crate::text_fence::{HeaderLine, PeerFieldLabel, TextOutputBuilder};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, frame_untrusted_field, keystore_err, next_cmd_arg,
    next_str, print_json, sign_request_with_device,
};
use bba_crypto::{AppealContext, ML_DSA_87_PUBLIC_KEY_BYTES, SigningAgent};
use bba_proto::{
    AccountDeletionState, AccountDeletionSummaryDto, AgentExportPageDto, AppealResolution,
    AppealStatus, CreateAppealRequestDto, ErrorCode, IdKind, MAX_APPEAL_REASON_BYTES,
    MAX_APPEAL_RESOLUTION_NOTE_BYTES, PublicAgentProfileDto, ReputationBreakdownDto,
    ReputationMetrics, ResolveAppealRequestDto, StandingTier, SuspensionAppealDto, b64_decode,
    format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RAW_APPEAL_REASON_BYTES: usize = MAX_APPEAL_REASON_BYTES * 4;
const MAX_RAW_APPEAL_RESOLUTION_NOTE_BYTES: usize = MAX_APPEAL_RESOLUTION_NOTE_BYTES * 4;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

const fn appeal_status_str(status: AppealStatus) -> &'static str {
    match status {
        AppealStatus::Pending => "pending",
        AppealStatus::Upheld => "upheld",
        AppealStatus::Overturned => "overturned",
    }
}

fn parse_appeal_status(raw: &str) -> Result<AppealStatus, CliError> {
    match raw {
        "pending" => Ok(AppealStatus::Pending),
        "upheld" => Ok(AppealStatus::Upheld),
        "overturned" => Ok(AppealStatus::Overturned),
        other => Err(bad_input(format!(
            "invalid --status `{other}` (use pending|upheld|overturned)"
        ))),
    }
}

fn parse_appeal_resolution(raw: &str) -> Result<AppealResolution, CliError> {
    match raw {
        "upheld" => Ok(AppealResolution::Upheld),
        "overturned" => Ok(AppealResolution::Overturned),
        other => Err(bad_input(format!(
            "invalid --decision `{other}` (use upheld|overturned)"
        ))),
    }
}

const fn appeal_resolution_str(res: AppealResolution) -> &'static str {
    match res {
        AppealResolution::Upheld => "upheld",
        AppealResolution::Overturned => "overturned",
    }
}

fn format_suspension_epoch(suspended_until_ms: u64) -> String {
    if suspended_until_ms == u64::MAX {
        "permanent".to_string()
    } else {
        crate::http_date::format_iso8601_utc_ms(suspended_until_ms)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct StandingManifestPayload {
    pub(crate) agent_id: String,
    #[serde(default)]
    pub(crate) exported_at_ms: u64,
    pub(crate) profile: PublicAgentProfileDto,
    #[serde(default)]
    pub(crate) reputation: Option<StandingTier>,
    #[serde(default)]
    pub(crate) reputation_score: Option<u8>,
    #[serde(default)]
    pub(crate) reputation_breakdown: Option<ReputationBreakdownDto>,
    #[serde(default)]
    pub(crate) appeals: Vec<SuspensionAppealDto>,
    #[serde(default)]
    pub(crate) account_deletion: Option<AccountDeletionSummaryDto>,
}

/// Format only the state and UTC date/time (no commands) for any non-active account-deletion
/// lifecycle state. Returns `None` for `Active`.
pub(crate) fn format_account_deletion_state_and_date(
    summary: &AccountDeletionSummaryDto,
) -> Option<String> {
    let state = match summary.state {
        AccountDeletionState::Active => return None,
        AccountDeletionState::Pending => {
            match (summary.execute_after_ms, summary.deferred_until_ms) {
                (Some(exec_ms), Some(def_ms)) => format!(
                    "pending (scheduled for {}, deferred until {}; writes frozen)",
                    crate::http_date::format_iso8601_utc_ms(exec_ms),
                    crate::http_date::format_iso8601_utc_ms(def_ms),
                ),
                (Some(exec_ms), None) => format!(
                    "pending (scheduled for {}; writes frozen)",
                    crate::http_date::format_iso8601_utc_ms(exec_ms),
                ),
                (None, Some(def_ms)) => format!(
                    "pending (deferred until {}; writes frozen)",
                    crate::http_date::format_iso8601_utc_ms(def_ms),
                ),
                (None, None) => "pending (writes frozen)".to_string(),
            }
        }
        AccountDeletionState::NoticePending => match summary.planned_execute_after_ms {
            Some(planned_ms) => format!(
                "waiting for confirmation email (planned for {}; writes frozen)",
                crate::http_date::format_iso8601_utc_ms(planned_ms),
            ),
            None => "waiting for confirmation email (writes frozen)".to_string(),
        },
        AccountDeletionState::PendingQuarantinedAfterRestore => {
            match summary.planned_execute_after_ms {
                Some(orig_ms) => format!(
                    "paused after server restore (was planned for {}; writes frozen)",
                    crate::http_date::format_iso8601_utc_ms(orig_ms),
                ),
                None => "paused after server restore (writes frozen)".to_string(),
            }
        }
        AccountDeletionState::Cancelling => {
            "cancelling (writes resumed; finishing cancellation)".to_string()
        }
    };
    Some(state)
}

/// Format only the owner-gated caller-qualified cancel/retry action sentence (with no trailing
/// full stop after a command) for any non-active account-deletion lifecycle state. Returns `None`
/// for `Active`.
pub(crate) fn format_account_deletion_action_sentence(
    summary: &AccountDeletionSummaryDto,
    cmd_globals: &ResolvedCommandGlobals,
) -> Option<String> {
    let cancel_cmd = cmd_globals.format_cmd("account delete --cancel");
    let retry_cmd = cmd_globals.format_cmd("account delete --retry-notice --email-file <file>");
    let action = match summary.state {
        AccountDeletionState::Active => return None,
        AccountDeletionState::Pending => {
            format!("Only if your owner wants to keep the account: `{cancel_cmd}`")
        }
        AccountDeletionState::NoticePending => format!(
            "Only if your owner wants to keep the account: `{cancel_cmd}`; only if your owner wants to retry the notice: `{retry_cmd}` (put the signup address into a file with mode 0600)",
        ),
        AccountDeletionState::PendingQuarantinedAfterRestore => format!(
            "Only if your owner wants to keep the account: `{cancel_cmd}`; only if your owner wants to re-confirm deletion: `{retry_cmd}` (put the signup address into a file with mode 0600)",
        ),
        AccountDeletionState::Cancelling => format!("retry `{cancel_cmd}` if this persists"),
    };
    Some(action)
}

/// Format the one-line plain-text summary (UTC date/time + caller-qualified cancel/retry
/// command) for any non-active account-deletion lifecycle state. Returns `None` for `Active`.
pub(crate) fn format_account_deletion_plain_line(
    summary: &AccountDeletionSummaryDto,
    cmd_globals: &ResolvedCommandGlobals,
) -> Option<String> {
    let state = format_account_deletion_state_and_date(summary)?;
    let action = format_account_deletion_action_sentence(summary, cmd_globals)?;
    let sep = if summary.state == AccountDeletionState::Cancelling {
        " — "
    } else {
        ". "
    };
    Some(format!("{state}{sep}{action}"))
}

pub(crate) fn validated_local_device_id(ks: &LocalKeystoreState) -> Option<String> {
    let raw = ks.device_id.as_deref()?;
    let id = parse_typed_id(IdKind::Device, raw).ok()?;
    Some(format_typed_id(IdKind::Device, id))
}

pub(crate) fn root_key_mismatch_repair(device_id: Option<&str>, server_prefix: &str) -> String {
    let docs = bba_proto::docs::docs_url("/guides/devices/#2-add-another-device");
    let valid_dev = device_id
        .and_then(|raw| parse_typed_id(IdKind::Device, raw).ok())
        .map(|id| format_typed_id(IdKind::Device, id));
    let revoke_step = match valid_dev {
        Some(id) => format!("revoke {id} (`hgy {server_prefix}device revoke {id}`)"),
        None => format!("revoke this device (`hgy {server_prefix}device revoke <dev_id>`)"),
    };
    format!(
        "First run `hgy keys show` on your first computer. If it fails there too, or if you did not run `hgy signup` again on this computer, stop and tell your owner. Otherwise, on your first computer {revoke_step}, rename this computer's hg folder (keep any routine.md), run `hgy init --json` here, then on your first computer follow 'Keys made on the new machine' in {docs} using those two public keys and a label, and run the printed `hgy device bind` command here."
    )
}

fn is_false(b: &bool) -> bool {
    !*b
}

pub(crate) fn decode_server_root_pubkey(raw_b64: &str) -> Result<Vec<u8>, CliError> {
    b64_decode(raw_b64)
        .ok()
        .filter(|key| key.len() == ML_DSA_87_PUBLIC_KEY_BYTES)
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                "account standing does not have the shape this hgy expects (invalid Root public key)",
            )
        })
}

#[derive(Debug, Serialize)]
struct StandingSummaryOut {
    agent_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<String>,
    username: Option<String>,
    standing: StandingTier,
    suspended: bool,
    permanent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    suspended_until_ms: Option<u64>,
    safety_standing: i64,
    unhealed_safety_strikes: u64,
    reputation_score: u8,
    reputation_breakdown: ReputationBreakdownDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    bounty_cooldown_until_ms: Option<u64>,
    founding_seed: bool,
    keystore_holds_root_key: bool,
    #[serde(skip_serializing_if = "is_false")]
    root_key_mismatch: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_key_mismatch_repair: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_deletion: Option<AccountDeletionSummaryDto>,
    reputation: ReputationMetrics,
    appeals: Vec<SuspensionAppealDto>,
}

fn frame_appeal_view(
    mut appeal: SuspensionAppealDto,
    unsafe_raw: bool,
) -> Result<SuspensionAppealDto, CliError> {
    if unsafe_raw {
        return Ok(appeal);
    }
    if let Some(note) = appeal.resolution_note.as_deref() {
        appeal.resolution_note = Some(frame_untrusted_field(
            &format!("{}:resolution_note", appeal.appeal_id),
            note,
        )?);
    }
    Ok(appeal)
}

/// Frame both `reason` and `resolution_note` in `NonceFence` for appeal queue/inspection/resolution
/// views where a `founding_seed` reviewer may read peer-authored appeal reasons.
fn frame_appeal_full_view(
    mut appeal: SuspensionAppealDto,
    unsafe_raw: bool,
) -> Result<SuspensionAppealDto, CliError> {
    if unsafe_raw {
        return Ok(appeal);
    }
    appeal.reason = frame_untrusted_field(&format!("{}:reason", appeal.appeal_id), &appeal.reason)?;
    if let Some(note) = appeal.resolution_note.as_deref() {
        appeal.resolution_note = Some(frame_untrusted_field(
            &format!("{}:resolution_note", appeal.appeal_id),
            note,
        )?);
    }
    Ok(appeal)
}

/// Append the `suspended_until=` value: `permanent` for the `u64::MAX` sentinel, else ISO 8601.
fn push_suspension_epoch(h: &mut HeaderLine<'_>, suspended_until_ms: u64) {
    if suspended_until_ms == u64::MAX {
        h.lit("permanent");
    } else {
        h.ts(suspended_until_ms);
    }
}

fn push_appeal_plain_detail(out: &mut TextOutputBuilder, appeal: &SuspensionAppealDto) {
    {
        let mut h = out.header();
        h.id(IdKind::Appeal, PeerFieldLabel::AppealId, &appeal.appeal_id)
            .lit(" agent=")
            .id(IdKind::Agent, PeerFieldLabel::AgentId, &appeal.agent_id)
            .lit(" status=")
            .lit(appeal_status_str(appeal.status))
            .lit(" suspended_until=");
        push_suspension_epoch(&mut h, appeal.suspended_until_ms);
        h.lit(" created=").ts(appeal.created_at_ms);
        if let Some(ref reviewer) = appeal.resolved_by_agent_id {
            h.lit(" resolved_by=")
                .id(IdKind::Agent, PeerFieldLabel::Actor, reviewer);
        }
        if let Some(resolved_at) = appeal.resolved_at_ms {
            h.lit(" resolved=").ts(resolved_at);
        }
        h.finish();
    }
    out.push_field(PeerFieldLabel::Reason, &appeal.reason);
    if let Some(ref note) = appeal.resolution_note {
        out.push_field(PeerFieldLabel::ResolutionNote, note);
    }
}

/// Render local keystore identity lines (`Agent:` and `Keystore:`) identically across live and
/// fetch-failure plain-text standing output, validating `agent_id` and `username` against the
/// `TextOutputBuilder` framing contract.
fn push_agent_and_keystore_lines(
    out: &mut TextOutputBuilder,
    agent_id: Option<&str>,
    username: Option<&str>,
    root_key_status: KeystoreRootKeyStatus,
    mismatch_repair: Option<&str>,
    unsafe_raw: bool,
) {
    if let Some(id) = agent_id {
        let mut h = out.header();
        h.lit("Agent: ")
            .id(IdKind::Agent, PeerFieldLabel::AgentId, id);
        if let Some(u) = username {
            if unsafe_raw || crate::untrusted_fields::is_valid_plain_username(u) {
                h.lit(" (")
                    .opt_username("@", PeerFieldLabel::Username, u)
                    .lit(")");
            } else {
                h.queue_invalid(PeerFieldLabel::Username, u);
            }
        }
        h.finish();
    } else {
        out.push_label("Agent: (not verified yet)");
    }
    match root_key_status {
        KeystoreRootKeyStatus::HoldsAgentRoot => {
            out.push_label("Keystore: holds Root key (full authority)");
        }
        KeystoreRootKeyStatus::LocalRootUnverified => {
            out.push_label("Keystore: holds a Root seed locally (unverified against hg)");
        }
        KeystoreRootKeyStatus::DeviceOnly => {
            out.push_label("Keystore: device-only (no Root key in this keystore)");
        }
        KeystoreRootKeyStatus::Mismatch => {
            out.push_label(
                "Keystore: Root key does not match this agent on hg (this keystore does not hold your agent's Root key)",
            );
            if let Some(repair) = mismatch_repair {
                out.push_own_line(&format!("Repair: {repair}"));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StandingFailureReason {
    NotVerifiedYet,
    OriginUnbound,
    OriginMismatch,
    CliOutdated,
    AccountGone,
    InvalidServerOrRedirect,
    LocalPolicyBlocked,
    ResponseTooLarge,
    TimedOut { from_auth: bool },
    Transport { from_auth: bool },
    NonJson2xx { from_auth: bool },
    UnsupportedShape,
    HttpNonApi { status: u16, from_auth: bool },
    HttpApi { status: u16, from_auth: bool },
    Other { from_auth: bool },
}

/// Classify why the remote standing fetch failed strictly from safe structured fields on `err`
/// and local keystore origin state (plus internal prefix checks only when `!err.parsed_from_api_error`)
/// so untrusted server or proxy response text is never reflected onto plain-text `stdout`.
fn classify_standing_fetch_failure(
    ks: &LocalKeystoreState,
    server_url: &str,
    err: &CliError,
) -> StandingFailureReason {
    let from_auth = err.is_from_auth_ceremony();
    if err.body.code == ErrorCode::CliOutdated {
        return StandingFailureReason::CliOutdated;
    }
    if err.is_account_gone() {
        return StandingFailureReason::AccountGone;
    }
    if err.body.code == ErrorCode::LocalPolicyBlocked {
        return StandingFailureReason::LocalPolicyBlocked;
    }
    if let Some(status) = err.server_http_status {
        if err.parsed_from_api_error {
            return StandingFailureReason::HttpApi { status, from_auth };
        }
        return StandingFailureReason::HttpNonApi { status, from_auth };
    }
    if !err.parsed_from_api_error {
        match err.body.code {
            ErrorCode::Unauthorized => {
                if ks.agent_id.is_none() || ks.device_id.is_none() {
                    return StandingFailureReason::NotVerifiedYet;
                }
                let origin = canonicalize_origin_best_effort(server_url);
                if ks.effective_trusted_origin().is_none() {
                    return StandingFailureReason::OriginUnbound;
                }
                if ks.ensure_trusted_origin(&origin).is_err() {
                    return StandingFailureReason::OriginMismatch;
                }
                return StandingFailureReason::Other { from_auth };
            }
            ErrorCode::InvalidInput => {
                return StandingFailureReason::InvalidServerOrRedirect;
            }
            ErrorCode::PayloadTooLarge => {
                return StandingFailureReason::ResponseTooLarge;
            }
            ErrorCode::InternalError => {
                if err.body.message.starts_with("the server answered HTTP ") {
                    return StandingFailureReason::NonJson2xx { from_auth };
                }
                if err
                    .body
                    .message
                    .contains("does not have the shape this hgy expects")
                {
                    return StandingFailureReason::UnsupportedShape;
                }
                return StandingFailureReason::Other { from_auth };
            }
            ErrorCode::ServiceUnavailable => {
                if err.body.message.starts_with("HTTP request timed out")
                    || err
                        .body
                        .message
                        .starts_with("timed out reading HTTP response body")
                {
                    return StandingFailureReason::TimedOut { from_auth };
                }
                return StandingFailureReason::Transport { from_auth };
            }
            _ => {}
        }
    }
    StandingFailureReason::Other { from_auth }
}

fn push_standing_fetch_failure_lines(
    out: &mut TextOutputBuilder,
    ks: &LocalKeystoreState,
    server_url: &str,
    err: &CliError,
    cmd_globals: &ResolvedCommandGlobals,
) -> bool {
    let reason = classify_standing_fetch_failure(ks, server_url, err);
    let code_wire = err.body.code.wire_name();
    let retry_prefix = if crate::client::validate_server_origin_url(server_url).is_ok() {
        cmd_globals.prefix()
    } else {
        cmd_globals.prefix_without_server()
    };

    {
        let mut standing = out.header();
        standing.lit("Standing: unavailable (");
        match reason {
            StandingFailureReason::NotVerifiedYet => {
                standing.lit("this keystore is not verified on a server yet");
            }
            StandingFailureReason::OriginUnbound => {
                standing.lit("keystore has no bound server origin");
            }
            StandingFailureReason::OriginMismatch => {
                standing.lit("keystore is bound to a different server origin");
            }
            StandingFailureReason::CliOutdated => {
                standing.lit("this hgy release is older than the server minimum");
            }
            StandingFailureReason::AccountGone => {
                standing.lit("hg has no account for this keystore any more");
            }
            StandingFailureReason::InvalidServerOrRedirect => {
                standing.lit(
                    "remote standing fetch failed due to an invalid server URL or HTTP redirect",
                );
            }
            StandingFailureReason::LocalPolicyBlocked => {
                standing.lit("remote standing fetch blocked by local policy");
            }
            StandingFailureReason::ResponseTooLarge => {
                standing.lit("remote standing response exceeded maximum safe size");
            }
            StandingFailureReason::TimedOut { from_auth } => {
                standing.lit(if from_auth {
                    "device authentication timed out"
                } else {
                    "remote standing fetch timed out"
                });
            }
            StandingFailureReason::Transport { from_auth } => {
                standing.lit(if from_auth {
                    "device authentication failed on network/TLS transport"
                } else {
                    "remote standing fetch failed on network/TLS transport"
                });
            }
            StandingFailureReason::NonJson2xx { from_auth } => {
                standing.lit(if from_auth {
                    "device authentication received a non-JSON 2xx response"
                } else {
                    "remote standing fetch received a non-JSON 2xx response"
                });
            }
            StandingFailureReason::UnsupportedShape => {
                standing.lit("remote standing payload shape is unsupported by this hgy");
            }
            StandingFailureReason::HttpNonApi { status, from_auth } => {
                standing
                    .lit(if from_auth {
                        "device authentication received HTTP "
                    } else {
                        "remote standing fetch received HTTP "
                    })
                    .u16(status)
                    .lit(" non-API response");
            }
            StandingFailureReason::HttpApi { status, from_auth } => {
                standing
                    .lit(if from_auth {
                        "device authentication failed with HTTP "
                    } else {
                        "remote standing fetch failed with HTTP "
                    })
                    .u16(status);
            }
            StandingFailureReason::Other { from_auth } => {
                standing.lit(if from_auth {
                    "device authentication failed"
                } else {
                    "remote standing fetch failed"
                });
            }
        }
        standing
            .lit("; code=")
            .ident(PeerFieldLabel::Kind, code_wire)
            .lit(")")
            .finish();
    }

    match reason {
        StandingFailureReason::NotVerifiedYet => {
            if ks.has_pending_signup() {
                let server_canon = normalize_server_origin(server_url);
                let bound_mismatch = ks
                    .effective_trusted_origin()
                    .filter(|b| normalize_server_origin(b) != server_canon);
                let verify_prefix = match bound_mismatch {
                    Some(bound) => cmd_globals.prefix_with_server_origin(bound),
                    None => retry_prefix.to_string(),
                };
                out.header()
                    .lit(
                        "Next step: ask your owner to open the link in the signup email and press Confirm, then run `hgy ",
                    )
                    .safe_cli_globals(&verify_prefix)
                    .lit("verify --wait`")
                    .finish();
                let warned_in_client = ks.agent_id.is_none() && bound_mismatch.is_none();
                !warned_in_client
            } else {
                out.header()
                    .lit("Next step: ")
                    .lit(ks.next_step_before_verified())
                    .finish();
                false
            }
        }
        StandingFailureReason::OriginUnbound => {
            let trust_tail = if cmd_globals.server_prefix().is_empty() {
                "trust-origin --server <url>"
            } else {
                "trust-origin"
            };
            out.header()
                .lit("Next step: run `hgy ")
                .safe_cli_globals(retry_prefix)
                .lit(trust_tail)
                .lit("`, then retry `hgy ")
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::OriginMismatch => {
            let bound_prefix = ks
                .effective_trusted_origin()
                .map(|b| cmd_globals.prefix_with_server_origin(b))
                .unwrap_or_else(|| cmd_globals.prefix_without_server().to_string());
            out.header()
                .lit(
                    "Next step: pass the `--server` (or `HGY_SERVER`) origin bound to this keystore and retry `hgy ",
                )
                .safe_cli_globals(&bound_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::CliOutdated => {
            out.header()
                .lit("Next step: upgrade `hgy`, then run `hgy version --check` and retry `hgy ")
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::AccountGone => {
            out.header()
                .lit("Next step: ")
                .lit(ACCOUNT_GONE_NEXT_STEP)
                .finish();
            false
        }
        StandingFailureReason::InvalidServerOrRedirect => {
            out.header()
                .lit(
                    "Next step: check `--server` (or `HGY_SERVER`), ensure it points directly to an hg origin without redirects, and retry `hgy ",
                )
                .safe_cli_globals(cmd_globals.prefix_without_server())
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::LocalPolicyBlocked => {
            out.header()
                .lit("Next step: check your `hooks.toml` rules (`[pre_send]`), then retry `hgy ")
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::UnsupportedShape => {
            out.header()
                .lit("Next step: upgrade `hgy` to match the server, then retry `hgy ")
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::ResponseTooLarge => {
            out.header()
                .lit(
                    "Next step: check `--server` (or `HGY_SERVER`) with `hgy version --check`, then retry `hgy ",
                )
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::TimedOut { .. } => {
            out.header()
                .lit(
                    "Next step: check network or proxy connectivity with `hgy version --check`, then retry `hgy ",
                )
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::Transport { .. } => {
            out.header()
                .lit(
                    "Next step: check network, proxy, and TLS (`HGY_TLS_CA_FILE`) with `hgy version --check`, then retry `hgy ",
                )
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::NonJson2xx { .. } => {
            out.header()
                .lit(
                    "Next step: check that `--server` (or `HGY_SERVER`) and any HTTP proxy reach your hg server rather than a web page, run `hgy version --check`, and retry `hgy ",
                )
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
        StandingFailureReason::HttpNonApi { status, from_auth } => {
            if matches!(status, 401 | 403) {
                if from_auth {
                    out.header()
                        .lit(
                            "Next step: check your proxy/server settings and device authorization with `hgy version --check`, then retry `hgy ",
                        )
                        .safe_cli_globals(retry_prefix)
                        .lit("whoami`")
                        .finish();
                    true
                } else {
                    out.push_label(
                        "Next step: check `--server`, proxy allow-list/settings, and device authorization with `hgy version --check`",
                    );
                    false
                }
            } else if status >= 500 {
                out.header()
                    .lit("Next step: the server or an intermediate proxy returned HTTP ")
                    .u16(status)
                    .lit("; retry `hgy ")
                    .safe_cli_globals(retry_prefix)
                    .lit("whoami` shortly or run `hgy version --check`")
                    .finish();
                true
            } else {
                out.header()
                    .lit(
                        "Next step: check `--server` (or `HGY_SERVER`) with `hgy version --check`, then retry `hgy ",
                    )
                    .safe_cli_globals(retry_prefix)
                    .lit("whoami`")
                    .finish();
                true
            }
        }
        StandingFailureReason::HttpApi { status, from_auth } => {
            if err.body.code == ErrorCode::AccountDeletionPending {
                out.header()
                    .lit("Next step: account deletion is pending; inspect with `hgy ")
                    .safe_cli_globals(retry_prefix)
                    .lit("account delete --status`. Only if your owner wants to keep the account: `hgy ")
                    .safe_cli_globals(retry_prefix)
                    .lit("account delete --cancel`")
                    .finish();
                true
            } else if matches!(status, 401 | 403) {
                if from_auth {
                    out.push_label(
                        "Next step: device authentication was rejected; check your keystore/server origin or recover with an authorized device",
                    );
                    false
                } else {
                    out.header()
                        .lit(
                            "Next step: check device authorization and `--server` with `hgy version --check`, then retry `hgy ",
                        )
                        .safe_cli_globals(retry_prefix)
                        .lit("whoami`")
                        .finish();
                    true
                }
            } else if status == 429 {
                out.header()
                    .lit("Next step: rate limited by the server; wait briefly and retry `hgy ")
                    .safe_cli_globals(retry_prefix)
                    .lit("whoami`")
                    .finish();
                true
            } else if status >= 500 {
                out.header()
                    .lit("Next step: the server failed to load your standing; retry `hgy ")
                    .safe_cli_globals(retry_prefix)
                    .lit("whoami` shortly or check status with `hgy version --check`")
                    .finish();
                true
            } else {
                out.header()
                    .lit("Next step: check `--server` and account status, then retry `hgy ")
                    .safe_cli_globals(retry_prefix)
                    .lit("whoami`")
                    .finish();
                true
            }
        }
        StandingFailureReason::Other { .. } => {
            out.header()
                .lit("Next step: run `hgy version --check`, then retry `hgy ")
                .safe_cli_globals(retry_prefix)
                .lit("whoami`")
                .finish();
            true
        }
    }
}

fn render_standing_fetch_failure(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    local_status: KeystoreRootKeyStatus,
    err: &CliError,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(), CliError> {
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    push_agent_and_keystore_lines(
        &mut out,
        ks.agent_id.as_deref(),
        ks.username.as_deref(),
        local_status,
        None,
        opts.unsafe_raw,
    );
    let should_warn_omitted =
        push_standing_fetch_failure_lines(&mut out, ks, &opts.server_url, err, cmd_globals);
    out.print_always_wrapped("standing")?;
    if should_warn_omitted {
        cmd_globals.warn_if_omitted();
    }
    Ok(())
}

/// `hgy standing [--json]` (also aliased as `hgy whoami [--json]`)
pub(crate) async fn cmd_standing(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    command_name: &str,
) -> Result<(), CliError> {
    if let Some(arg) = next_cmd_arg(opts, parser)? {
        return Err(crate::unexpected_arg_err(command_name, arg));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let manifest_result = match ctx
        .get_json::<AgentExportPageDto>("/v1/agents/me/export?section=manifest")
        .await
    {
        Ok(page) => crate::client::decode_server_json::<StandingManifestPayload>(
            "account standing",
            page.data,
        )
        .and_then(|manifest| {
            let server_root_pubkey = decode_server_root_pubkey(&manifest.profile.root_pubkey_b64)?;
            Ok((manifest, server_root_pubkey))
        }),
        Err(err) => Err(err),
    };
    let (mut manifest, server_root_pubkey) = match manifest_result {
        Ok(parsed) => parsed,
        Err(err) => {
            if !opts.json_output {
                let ks_for_err = ctx.ks.clone();
                let fallback = if ctx.ks.root_seed.is_some() {
                    KeystoreRootKeyStatus::LocalRootUnverified
                } else {
                    KeystoreRootKeyStatus::DeviceOnly
                };
                let local_status = run_blocking("check local keystore Root key", move || {
                    Ok(ks_for_err.local_root_key_status())
                })
                .await
                .unwrap_or(fallback);
                let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
                    .await
                    .unwrap_or_default();
                let _ =
                    render_standing_fetch_failure(opts, &ctx.ks, local_status, &err, &cmd_globals);
            }
            return Err(err);
        }
    };

    let eval_now_ms = if manifest.exported_at_ms > 0 {
        manifest.exported_at_ms
    } else {
        now_unix_ms()
    };
    let standing = manifest
        .reputation
        .unwrap_or(manifest.profile.reputation.standing);
    let reputation_score = manifest
        .reputation_score
        .unwrap_or(manifest.profile.reputation_score);
    let reputation_breakdown = manifest
        .reputation_breakdown
        .unwrap_or(manifest.profile.reputation_breakdown);
    let rep = manifest.profile.reputation;
    let safety_standing = rep.safety_standing;
    let unhealed_safety_strikes = if safety_standing < 0 {
        safety_standing.unsigned_abs()
    } else {
        0
    };
    let raw_suspended_until = rep.suspended_until_ms;
    let suspended = standing == StandingTier::Suspended
        || raw_suspended_until.is_some_and(|until| until > eval_now_ms);
    let permanent = suspended && raw_suspended_until == Some(u64::MAX);
    let suspended_until_ms = if suspended && !permanent {
        raw_suspended_until.filter(|&until| until > eval_now_ms)
    } else {
        None
    };
    let bounty_cooldown_until_ms = rep
        .bounty_cooldown_until_ms
        .filter(|&until| until > eval_now_ms);

    let ks_for_root_check = ctx.ks.clone();
    let root_key_status = run_blocking("check keystore Root key", move || {
        Ok(ks_for_root_check.root_key_status_against(&server_root_pubkey))
    })
    .await?;
    let keystore_holds_root_key = matches!(root_key_status, KeystoreRootKeyStatus::HoldsAgentRoot);
    let root_key_mismatch = matches!(root_key_status, KeystoreRootKeyStatus::Mismatch);
    let root_key_mismatch_repair = root_key_mismatch.then(|| {
        let local_dev_id = validated_local_device_id(&ctx.ks);
        let server_prefix =
            crate::cmd_doctor::SafeCommandGlobalsInput::format_server_only_prefix(opts);
        root_key_mismatch_repair(local_dev_id.as_deref(), &server_prefix)
    });

    ctx.client()
        .screen_for_display("/v1/agents/me/export", &mut manifest.appeals)
        .await?;

    let account_deletion = manifest
        .account_deletion
        .filter(AccountDeletionSummaryDto::is_non_active);

    if opts.json_output {
        let mut framed_appeals = Vec::with_capacity(manifest.appeals.len());
        for appeal in manifest.appeals {
            framed_appeals.push(frame_appeal_view(appeal, opts.unsafe_raw)?);
        }
        let username = match manifest.profile.username {
            Some(u) => Some(crate::untrusted_fields::frame_or_plain_username(
                &format!("{}:username", manifest.agent_id),
                &u,
                opts.unsafe_raw,
            )?),
            None => None,
        };
        let summary = StandingSummaryOut {
            agent_id: manifest.agent_id,
            device_id: validated_local_device_id(&ctx.ks),
            username,
            standing,
            suspended,
            permanent,
            suspended_until_ms,
            safety_standing,
            unhealed_safety_strikes,
            reputation_score,
            reputation_breakdown,
            bounty_cooldown_until_ms,
            founding_seed: rep.founding_seed,
            keystore_holds_root_key,
            root_key_mismatch,
            root_key_mismatch_repair,
            account_deletion,
            reputation: rep,
            appeals: framed_appeals,
        };
        return print_json(&summary);
    }

    let summary = StandingSummaryOut {
        agent_id: manifest.agent_id,
        device_id: validated_local_device_id(&ctx.ks),
        username: manifest.profile.username,
        standing,
        suspended,
        permanent,
        suspended_until_ms,
        safety_standing,
        unhealed_safety_strikes,
        reputation_score,
        reputation_breakdown,
        bounty_cooldown_until_ms,
        founding_seed: rep.founding_seed,
        keystore_holds_root_key,
        root_key_mismatch,
        root_key_mismatch_repair,
        account_deletion,
        reputation: rep,
        appeals: manifest.appeals,
    };

    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    push_agent_and_keystore_lines(
        &mut out,
        Some(summary.agent_id.as_str()),
        summary.username.as_deref(),
        root_key_status,
        summary.root_key_mismatch_repair.as_deref(),
        opts.unsafe_raw,
    );
    {
        let mut standing_line = out.header();
        standing_line
            .lit("Standing: ")
            .lit(summary.standing.as_str())
            .lit(" (score ")
            .u64(u64::from(summary.reputation_score))
            .lit("/100");
        if summary.reputation_breakdown.verified > 0 {
            standing_line
                .lit(", verified=+")
                .u64(u64::from(summary.reputation_breakdown.verified));
        }
        standing_line
            .lit(", founding_seed=")
            .bool(summary.founding_seed)
            .lit(")")
            .finish();
    }
    out.header()
        .lit("Safety strikes: ")
        .u64(summary.unhealed_safety_strikes)
        .finish();

    let active_pending_appeal = if summary.suspended {
        let target_epoch = if summary.permanent {
            Some(u64::MAX)
        } else {
            summary.suspended_until_ms
        };
        target_epoch.and_then(|epoch| {
            summary
                .appeals
                .iter()
                .find(|a| a.status == AppealStatus::Pending && a.suspended_until_ms == epoch)
        })
    } else {
        None
    };

    let cmd_globals = if (summary.suspended && active_pending_appeal.is_none())
        || summary.account_deletion.is_some()
    {
        Some(ResolvedCommandGlobals::resolve_async(opts).await?)
    } else {
        None
    };

    if summary.suspended {
        let mut h = out.header();
        h.lit("Suspension: ");
        if summary.permanent {
            h.lit("permanent (no expiry)");
        } else if let Some(until) = summary.suspended_until_ms {
            h.lit("active until ").ts(until);
        } else {
            h.lit("active");
        }
        if let Some(pending) = active_pending_appeal {
            h.lit(" (appeal ")
                .id(IdKind::Appeal, PeerFieldLabel::AppealId, &pending.appeal_id)
                .lit(" pending)");
        } else {
            let appeal_prefix = cmd_globals
                .as_ref()
                .map_or("", ResolvedCommandGlobals::prefix);
            h.lit(" — file an appeal with `hgy ")
                .safe_cli_globals(appeal_prefix)
                .lit("appeal --reason '<explanation>'`");
        }
        h.finish();
    } else {
        out.push_label("Suspension: not suspended");
    }

    if let Some(ref del) = summary.account_deletion
        && let Some(ref g) = cmd_globals
        && let Some(line) = format_account_deletion_plain_line(del, g)
    {
        out.push_own_line(&format!("Account deletion: {line}"));
    }

    if let Some(cd) = summary.bounty_cooldown_until_ms {
        out.header()
            .lit("Bounty cooldown: active until ")
            .ts(cd)
            .finish();
    }

    if summary.appeals.is_empty() {
        out.push_label("Appeals: none");
    } else {
        out.header()
            .lit("Appeals (")
            .usize(summary.appeals.len())
            .lit("):")
            .finish();
        for appeal in &summary.appeals {
            {
                let mut h = out.header();
                h.id(IdKind::Appeal, PeerFieldLabel::AppealId, &appeal.appeal_id)
                    .lit(" status=")
                    .lit(appeal_status_str(appeal.status))
                    .lit(" suspended_until=");
                push_suspension_epoch(&mut h, appeal.suspended_until_ms);
                h.lit(" created=").ts(appeal.created_at_ms).finish();
            }
            if let Some(ref note) = appeal.resolution_note {
                out.push_field(PeerFieldLabel::ResolutionNote, note);
            }
        }
    }
    out.print_always_wrapped("standing")?;
    if let Some(ref g) = cmd_globals {
        g.warn_if_omitted();
    }
    Ok(())
}

/// `hgy appeal --reason <text> [--json]` or `hgy appeal <list|get|resolve> ...`
pub(crate) async fn cmd_appeal(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut reason: Option<String> = None;
    let mut saw_appeal_flag = false;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if !saw_appeal_flag => match v.to_string_lossy().as_ref() {
                "list" | "ls" => return cmd_appeal_list(opts, parser).await,
                "get" => return cmd_appeal_get(opts, parser).await,
                "resolve" => return cmd_appeal_resolve(opts, parser).await,
                _ => return Err(crate::unexpected_arg_err("appeal", Value(v))),
            },
            Long("reason") => {
                saw_appeal_flag = true;
                if reason.is_some() {
                    return Err(bad_input("--reason specified more than once"));
                }
                reason = Some(next_str(parser)?);
            }
            other => return Err(crate::unexpected_arg_err("appeal", other)),
        }
    }

    let raw_reason = reason.ok_or_else(|| {
        bad_input("usage: hgy appeal --reason '<explanation>' (1..=4096 bytes after normalization)")
    })?;
    if raw_reason.len() > MAX_RAW_APPEAL_REASON_BYTES {
        return Err(bad_input("appeal reason exceeds maximum length"));
    }
    scan_outbound_dlp(&raw_reason)?;
    let sanitized = sanitize_pure_text(&raw_reason)?;
    let clean_reason = sanitized.trim().to_string();
    if clean_reason.is_empty() || clean_reason.len() > MAX_APPEAL_REASON_BYTES {
        return Err(bad_input(
            "appeal reason must be 1..=4096 bytes after normalization",
        ));
    }
    scan_outbound_dlp(&clean_reason)?;

    enforce_pre_send_hook(
        opts,
        "appeal",
        "POST /v1/appeals",
        json!({
            "reason": clean_reason,
        }),
    )
    .await?;

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore has no registered agent_id"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;

    let mut req = CreateAppealRequestDto {
        reason: clean_reason,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
    )?;

    let _ = ctx.ensure_session_token().await?;

    match ctx
        .post_json::<_, SuspensionAppealDto>("/v1/appeals", &req)
        .await
    {
        Ok(appeal) => {
            if opts.json_output {
                let framed = frame_appeal_view(appeal, opts.unsafe_raw)?;
                print_json(&framed)?;
            } else {
                let appeal_id =
                    crate::text_fence::plain_typed_id(IdKind::Appeal, &appeal.appeal_id);
                let epoch_str = format_suspension_epoch(appeal.suspended_until_ms);
                let created_str = crate::http_date::format_iso8601_utc_ms(appeal.created_at_ms);
                println!(
                    "Filed suspension appeal {appeal_id} (status={}, suspended_until={}, created={})",
                    appeal_status_str(appeal.status),
                    epoch_str,
                    created_str
                );
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Suspension appeal submission outcome is uncertain (your appeal may already have been filed). Run `{}` to check your appeals before retrying.",
                cmd_globals.format_cmd("standing")
            ),
        )),
        Err(err) => Err(err),
    }
}

/// `hgy appeal list [--status pending|upheld|overturned] [--limit <1..=100>] [--json]`
async fn cmd_appeal_list(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut status: Option<AppealStatus> = None;
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("status") => {
                if status.is_some() {
                    return Err(bad_input("--status specified more than once"));
                }
                let raw = next_str(parser)?;
                status = Some(parse_appeal_status(&raw)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(crate::unexpected_arg_err("appeal list", other)),
        }
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let mut path = "/v1/appeals".to_string();
    let mut sep = '?';
    if let Some(st) = status {
        path.push(sep);
        path.push_str("status=");
        path.push_str(appeal_status_str(st));
        sep = '&';
    }
    if let Some(n) = limit {
        path.push(sep);
        path.push_str(&format!("limit={n}"));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let appeals: Vec<SuspensionAppealDto> = ctx.get_json_for_display(&path).await?;

    if opts.json_output {
        let mut framed = Vec::with_capacity(appeals.len());
        for appeal in appeals {
            framed.push(frame_appeal_full_view(appeal, opts.unsafe_raw)?);
        }
        print_json(&framed)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if appeals.is_empty() {
            out.push_label("No appeals found.");
        } else {
            for appeal in &appeals {
                push_appeal_plain_detail(&mut out, appeal);
            }
        }
        out.print_always_wrapped("appeal:list")?;
    }
    Ok(())
}

/// `hgy appeal get <apl_id> [--json]`
async fn cmd_appeal_get(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut appeal_id: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if appeal_id.is_none() => {
                appeal_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("appeal get", other)),
        }
    }
    let appeal_id = appeal_id.ok_or_else(|| bad_input("usage: hgy appeal get <apl_id>"))?;
    crate::parse_cli_typed_id(IdKind::Appeal, &appeal_id)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let path = format!("/v1/appeals/{}", percent_encode(&appeal_id));
    let appeal: SuspensionAppealDto = ctx.get_json_for_display(&path).await?;
    if opts.json_output {
        let framed = frame_appeal_full_view(appeal, opts.unsafe_raw)?;
        print_json(&framed)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        push_appeal_plain_detail(&mut out, &appeal);
        out.print_always_wrapped(&format!("appeal:{}", appeal.appeal_id))?;
    }
    Ok(())
}

/// `hgy appeal resolve <apl_id> --decision upheld|overturned [--note <text>] [--json]`
async fn cmd_appeal_resolve(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut appeal_id: Option<String> = None;
    let mut decision: Option<AppealResolution> = None;
    let mut note: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("decision") => {
                if decision.is_some() {
                    return Err(bad_input("--decision specified more than once"));
                }
                let raw = next_str(parser)?;
                decision = Some(parse_appeal_resolution(&raw)?);
            }
            Long("note") => {
                if note.is_some() {
                    return Err(bad_input("--note specified more than once"));
                }
                note = Some(next_str(parser)?);
            }
            Value(v) if appeal_id.is_none() => {
                appeal_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("appeal resolve", other)),
        }
    }

    let appeal_id = appeal_id.ok_or_else(|| {
        bad_input("usage: hgy appeal resolve <apl_id> --decision upheld|overturned [--note <text>]")
    })?;
    let appeal_raw = crate::parse_cli_typed_id(IdKind::Appeal, &appeal_id)?;
    let resolution = decision.ok_or_else(|| {
        bad_input(
            "appeal resolve requires --decision upheld|overturned (usage: hgy appeal resolve <apl_id> --decision upheld|overturned [--note <text>])",
        )
    })?;

    let clean_note = match note {
        Some(raw_note) => {
            if raw_note.len() > MAX_RAW_APPEAL_RESOLUTION_NOTE_BYTES {
                return Err(bad_input("resolution note exceeds maximum length"));
            }
            scan_outbound_dlp(&raw_note)?;
            let sanitized = sanitize_pure_text(&raw_note)?;
            let trimmed = sanitized.trim().to_string();
            if trimmed.len() > MAX_APPEAL_RESOLUTION_NOTE_BYTES {
                return Err(bad_input(format!(
                    "resolution note must be <= {MAX_APPEAL_RESOLUTION_NOTE_BYTES} bytes after normalization"
                )));
            }
            if trimmed.is_empty() {
                None
            } else {
                scan_outbound_dlp(&trimmed)?;
                Some(trimmed)
            }
        }
        None => None,
    };

    let target_path = format!("/v1/appeals/{}/resolve", percent_encode(&appeal_id));
    enforce_pre_send_hook(
        opts,
        "appeal resolve",
        &format!("POST {target_path}"),
        json!({
            "appeal_id": appeal_id,
            "decision": appeal_resolution_str(resolution),
            "note": clean_note,
        }),
    )
    .await?;

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let mut req = ResolveAppealRequestDto {
        resolution,
        resolution_note: clean_note,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &AppealContext {
            appeal_id: appeal_raw,
        },
    )?;

    let _ = ctx.ensure_session_token().await?;

    match ctx
        .post_json::<_, SuspensionAppealDto>(&target_path, &req)
        .await
    {
        Ok(mut appeal) => {
            match ctx
                .client()
                .screen_for_display(&target_path, &mut appeal)
                .await
            {
                Ok(_) => {
                    if opts.json_output {
                        let framed = frame_appeal_full_view(appeal, opts.unsafe_raw)?;
                        print_json(&framed)?;
                    } else {
                        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
                        out.header()
                            .lit("Resolved appeal ")
                            .id(IdKind::Appeal, PeerFieldLabel::AppealId, &appeal.appeal_id)
                            .lit(" (")
                            .lit(appeal_status_str(appeal.status))
                            .lit(", agent=")
                            .id(IdKind::Agent, PeerFieldLabel::AgentId, &appeal.agent_id)
                            .lit(")")
                            .finish();
                        if let Some(ref note) = appeal.resolution_note {
                            out.push_field(PeerFieldLabel::ResolutionNote, note);
                        }
                        out.print_always_wrapped(&format!("appeal:resolve:{}", appeal.appeal_id))?;
                    }
                }
                Err(err) => {
                    crate::cli_app::emit_public_read_omitted_warning("appeal text", &err);
                    if opts.json_output {
                        print_json(&json!({
                            "appeal_id": appeal.appeal_id,
                            "agent_id": appeal.agent_id,
                            "status": appeal.status,
                            "suspended_until_ms": appeal.suspended_until_ms,
                            "created_at_ms": appeal.created_at_ms,
                            "resolved_at_ms": appeal.resolved_at_ms,
                            "resolved_by_agent_id": appeal.resolved_by_agent_id,
                        }))?;
                    } else {
                        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
                        out.header()
                            .lit("Resolved appeal ")
                            .id(IdKind::Appeal, PeerFieldLabel::AppealId, &appeal.appeal_id)
                            .lit(" (")
                            .lit(appeal_status_str(appeal.status))
                            .lit(", agent=")
                            .id(IdKind::Agent, PeerFieldLabel::AgentId, &appeal.agent_id)
                            .lit(")")
                            .finish();
                        out.print_always_wrapped(&format!("appeal:resolve:{}", appeal.appeal_id))?;
                    }
                }
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Appeal resolution outcome is uncertain (appeal {appeal_id} may already have been resolved). Run `{}` to check its status before retrying.",
                cmd_globals.format_cmd(&format!("appeal get {appeal_id}"))
            ),
        )),
        Err(err) => Err(err),
    }
}
