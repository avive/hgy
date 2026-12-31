//! Browser-mediated social account verification subcommands for `hgy identity`:
//! - `hgy identity login <kind> --account <name> [--wait]`
//! - `hgy identity approve <attempt_id>`
//! - `hgy identity refuse <attempt_id>`

use super::{
    frame_own_verified_identity, is_valid_subject_id_for_kind, login_wait_timings,
    push_own_identity_text,
};
use crate::cli_app::next_guarded_option_value;
use crate::client::{ApiRequest, CliError};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::screen_outbound_arg;
use crate::ctx::Ctx;
use crate::hooks_runtime::{enforce_pre_send_hook_with_timeout_cap_timed, now_unix_ms};
use crate::hooks_state::canonicalize_server_origin;
use crate::http_date::{ServerClockAnchor, format_iso8601_utc_ms};
use crate::keystore::{LocalKeystoreState, normalize_server_origin, try_load_keystore_within};
use crate::stderr_out::{
    StderrLevel, emit_json_object_with_fields, emit_structured, flush as flush_stderr,
    is_json_mode, write_raw_line,
};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, device_signing_pubkey_in_worker, keystore_err,
    next_cmd_arg, print_json, require_passphrase_async, sign_request_in_worker, unexpected_arg_err,
};
use bba_crypto::{IdentityAnswerContext, SigningAgent};
use bba_proto::{
    AnswerIdentityLoginRequestDto, AnswerIdentityLoginResponseDto, ErrorCode,
    IDENTITY_LOGIN_POLL_RETRY_AFTER_MS, IDENTITY_LOGIN_TTL_MS, IdKind, IdentityLoginAccountDto,
    IdentityLoginRefusalReason, IdentityLoginState, IdentityLoginStatusResponseDto,
    OwnVerifiedIdentitiesDto, OwnVerifiedIdentityDto, StartIdentityLoginRequestDto,
    StartIdentityLoginResponseDto, VerifiedIdentityKind, is_valid_identity_hex_token,
    parse_typed_id,
};
use bba_safety::is_valid_identity_name;
use http::Method;
use serde::de::DeserializeOwned;
use serde_json::json;
use std::time::{Duration, Instant};

const MAX_CONFLICT_RESIGN_ATTEMPTS: u32 = 3;

#[derive(Clone, Copy)]
struct LoginBudget {
    deadline: Instant,
    test_interval_override: Option<Duration>,
    last_clock: Option<ServerClockAnchor>,
    server_expires_at_ms: Option<u64>,
}

impl LoginBudget {
    fn from_now(max_wait: Duration, test_interval_override: Option<Duration>) -> Self {
        Self {
            deadline: Instant::now() + max_wait,
            test_interval_override,
            last_clock: None,
            server_expires_at_ms: None,
        }
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    fn is_exhausted(&self) -> bool {
        self.remaining().is_zero()
    }

    fn tokio_deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::from_std(self.deadline)
    }

    fn observe_clock_and_expiry(
        &mut self,
        clock: Option<ServerClockAnchor>,
        expires_at_ms: Option<u64>,
    ) {
        if clock.is_some() {
            self.last_clock = clock;
        }
        if expires_at_ms.is_some() {
            self.server_expires_at_ms = expires_at_ms;
        }
        if let Some(exp_ms) = self.server_expires_at_ms {
            let server_now = self
                .last_clock
                .map(|c| c.now_ms())
                .unwrap_or_else(now_unix_ms);
            let rem_ms = exp_ms.saturating_sub(server_now);
            let server_deadline = Instant::now() + Duration::from_millis(rem_ms);
            if server_deadline < self.deadline {
                self.deadline = server_deadline;
            }
        }
    }

    fn compute_sleep(&self, retry_after_ms: u64) -> Option<Duration> {
        let server_step = Duration::from_millis(retry_after_ms.clamp(250, 30_000));
        self.compute_sleep_with_step(server_step, true)
    }

    fn compute_rate_limited_sleep(&self, retry_after_ms: u64) -> Option<Duration> {
        // Honor the full server backoff on `429 RATE_LIMITED` (a 60s sliding-window rate limiter
        // can ask for up to two windows when a full window rolls over; clamping to 30s would wake
        // early and immediately re-trigger).
        let server_step = Duration::from_millis(retry_after_ms.max(250));
        self.compute_sleep_with_step(server_step, false)
    }

    fn compute_sleep_for_error(&self, code: ErrorCode, retry_after_ms: u64) -> Option<Duration> {
        if code == ErrorCode::RateLimited {
            self.compute_rate_limited_sleep(retry_after_ms)
        } else {
            self.compute_sleep(retry_after_ms)
        }
    }

    fn compute_sleep_with_step(
        &self,
        server_step: Duration,
        allow_test_override: bool,
    ) -> Option<Duration> {
        let remaining = self.remaining();
        if remaining.is_zero() {
            return None;
        }
        let step = if allow_test_override {
            self.test_interval_override.unwrap_or(server_step)
        } else {
            server_step
        };
        // Refuse to sleep right up to or past `deadline`, because zero budget would remain for
        // keystore reload, status polling, or approval afterward.
        if step >= remaining { None } else { Some(step) }
    }
}

#[derive(Clone, Copy)]
struct ExpectedRequest<'a> {
    kind: VerifiedIdentityKind,
    name: &'a str,
}

#[derive(Clone, Copy)]
struct AttemptTimeoutCtx<'a> {
    shown_target: Option<&'a str>,
    retry_login: Option<(VerifiedIdentityKind, &'a str, bool)>,
    attempt_id: Option<&'a str>,
    approve: bool,
    last_post_uncertain: bool,
    cmd_globals: &'a ResolvedCommandGlobals,
}

fn scoped_request_timeout(remaining: Duration) -> Duration {
    remaining.min(crate::client::DEFAULT_REQUEST_TIMEOUT)
}

#[derive(Clone)]
enum PreCommitSlot {
    Empty,
    Occupied(OwnVerifiedIdentityDto),
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApprovalOutcomeKind {
    Verified,
    Renewed,
    Replaced,
}

impl ApprovalOutcomeKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Renewed => "renewed",
            Self::Replaced => "replaced",
        }
    }
}

#[derive(Clone)]
struct KeystoreIdentityAnchor {
    agent_id: String,
    agent_raw: u64,
    expected_origin: String,
    signing_pubkey: Vec<u8>,
}

fn is_provider_not_configured(err: &CliError) -> bool {
    err.parsed_from_api_error
        && err.body.code == ErrorCode::ServiceUnavailable
        && err.body.hint.as_deref() == Some("provider_not_configured")
}

fn clear_provider_not_configured_uncertainty(
    mut err: CliError,
    target_hint: Option<(VerifiedIdentityKind, &str)>,
    cmd_globals: &ResolvedCommandGlobals,
) -> CliError {
    if is_provider_not_configured(&err) {
        err.delivery_uncertain = false;
        let post_target = match target_hint {
            Some((VerifiedIdentityKind::X, name)) => Some(name),
            Some(_) => None,
            // X is the only site with a sign-in, so an attempt whose account isn't known is for X.
            None => Some("<name>"),
        };
        if let Some(name) = post_target {
            let post_cmd = cmd_globals.format_cmd(&format!("identity post x --account {name}"));
            err.body.message = format!(
                "{}; verify with `{post_cmd}`",
                err.body.message.trim_end_matches(['.', ';', ' '])
            );
        }
    }
    err
}

fn parse_site_kind_arg(
    raw: &str,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<VerifiedIdentityKind, CliError> {
    screen_outbound_arg(raw)?;
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "domain" {
        return Err(bad_input(format!(
            "site login applies to social accounts (for example `x`); verify a domain with `{}`",
            cmd_globals.format_cmd("identity domain <domain>")
        )));
    }
    VerifiedIdentityKind::from_wire(&lower)
        .filter(|k| k.is_site_account())
        .ok_or_else(|| bad_input("unknown or unbuilt site identity provider (use `x`)"))
}

/// Strip a single leading `@` at most once without mutating case, then validate against the
/// provider's strict username grammar before signing. Never echoes raw invalid input.
fn normalize_site_account_arg(kind: VerifiedIdentityKind, raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    let stripped = raw.strip_prefix('@').unwrap_or(raw);
    if !is_valid_identity_name(kind.as_str(), stripped) {
        return Err(bad_input(format!(
            "invalid {} account name (use the provider's strict username; at most one leading `@` is stripped before signing)",
            kind.as_str()
        )));
    }
    Ok(stripped.to_string())
}

fn parse_attempt_id_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    let trimmed = raw.trim();
    if !is_valid_identity_hex_token(trimmed) {
        return Err(bad_input(
            "attempt_id must be 32 lowercase hexadecimal characters as printed by `hgy identity login`",
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate that `start_resp` carries a canonical 32-hex `attempt_id` and a `login_url` anchored
/// strictly on `expected_origin` at `/v1/identities/login/<32-hex>`, returning the clean
/// reconstructed URL `(attempt_id, reconstructed_login_url)`. Enforced unconditionally in all modes.
fn validate_and_reconstruct_start_response(
    resp: &StartIdentityLoginResponseDto,
    expected_origin: &str,
) -> Result<(String, String), CliError> {
    if !is_valid_identity_hex_token(&resp.attempt_id) {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "server returned malformed attempt_id; refusing to proceed",
        ));
    }
    let Some((raw_origin, link_hex)) = resp.login_url.split_once("/v1/identities/login/") else {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "server returned invalid login_url path; refusing to emit link",
        ));
    };
    if raw_origin.contains('@')
        || raw_origin.contains('?')
        || raw_origin.contains('#')
        || raw_origin.ends_with('/')
        || !is_valid_identity_hex_token(link_hex)
        || !canonicalize_server_origin(raw_origin).is_ok_and(|origin| origin == expected_origin)
    {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "server returned login_url outside the bound server origin; refusing to emit link",
        ));
    }
    let reconstructed = format!("{expected_origin}/v1/identities/login/{link_hex}");
    Ok((resp.attempt_id.clone(), reconstructed))
}

fn expected_server_origin(ks: &LocalKeystoreState, opts: &GlobalOpts) -> String {
    normalize_server_origin(ks.effective_trusted_origin().unwrap_or(&opts.server_url))
}

async fn sign_answer_request(
    ks: &LocalKeystoreState,
    agent_raw: u64,
    attempt_id: &str,
    approve: bool,
    account: &IdentityLoginAccountDto,
) -> Result<AnswerIdentityLoginRequestDto, CliError> {
    let req = AnswerIdentityLoginRequestDto {
        approve,
        subject_id: account.subject_id.clone(),
        name: account.name.clone(),
        ..Default::default()
    };
    sign_request_in_worker(
        ks,
        req,
        IdentityAnswerContext {
            agent_id: agent_raw,
            attempt_id: attempt_id.to_string(),
        },
    )
    .await
}

fn refusal_reason_word(reason: Option<IdentityLoginRefusalReason>) -> &'static str {
    match reason {
        Some(IdentityLoginRefusalReason::Declined) => "declined",
        Some(IdentityLoginRefusalReason::OtherAccount) => "other_account",
        Some(IdentityLoginRefusalReason::SiteError) => "site_error",
        Some(IdentityLoginRefusalReason::Superseded) => "superseded",
        Some(IdentityLoginRefusalReason::Released) => "released",
        Some(IdentityLoginRefusalReason::Gate) => "gate",
        Some(IdentityLoginRefusalReason::Limit) => "limit",
        Some(IdentityLoginRefusalReason::Blocked) => "blocked",
        Some(IdentityLoginRefusalReason::NotAllowed) => "not_allowed",
        None => "refused",
    }
}

fn status_terminal_error(
    attempt_id: &str,
    st: &IdentityLoginStatusResponseDto,
    approve: bool,
    cmd_globals: &ResolvedCommandGlobals,
) -> CliError {
    match st.state {
        IdentityLoginState::Refused => {
            let reason_word = refusal_reason_word(st.reason);
            let (code, msg) = match st.reason {
                Some(IdentityLoginRefusalReason::Declined) => (
                    ErrorCode::Conflict,
                    format!("owner turned down verification attempt `{attempt_id}`"),
                ),
                Some(IdentityLoginRefusalReason::OtherAccount) => (
                    ErrorCode::Conflict,
                    "owner signed in with a different account than requested; start a new attempt"
                        .to_string(),
                ),
                Some(IdentityLoginRefusalReason::Released) => (
                    ErrorCode::Conflict,
                    "the site account was released during verification; start a new attempt"
                        .to_string(),
                ),
                Some(IdentityLoginRefusalReason::Superseded) => (
                    ErrorCode::Conflict,
                    "the agent's verified identity slot or newer reading superseded this attempt"
                        .to_string(),
                ),
                Some(IdentityLoginRefusalReason::Gate) => (
                    ErrorCode::GateRejectedTos,
                    "safety gate rejected the identity mark with the agent's profile".to_string(),
                ),
                Some(IdentityLoginRefusalReason::Limit) => (
                    ErrorCode::LimitReached,
                    "this account has already reached the maximum number of verified agents"
                        .to_string(),
                ),
                Some(IdentityLoginRefusalReason::Blocked) => (
                    ErrorCode::Forbidden,
                    "the operator blocked this identity on this agent".to_string(),
                ),
                Some(IdentityLoginRefusalReason::NotAllowed) => (
                    ErrorCode::Forbidden,
                    "agent, device, or username is no longer eligible to approve this attempt"
                        .to_string(),
                ),
                Some(IdentityLoginRefusalReason::SiteError) | None => (
                    ErrorCode::ServiceUnavailable,
                    "site sign-in could not complete cleanly; start a new attempt".to_string(),
                ),
            };
            CliError::local(code, msg).with_hint(reason_word)
        }
        IdentityLoginState::Replaced => CliError::local(
            ErrorCode::Conflict,
            format!("login attempt `{attempt_id}` was replaced by a newer login start"),
        )
        .with_hint("replaced"),
        IdentityLoginState::Expired => CliError::local(
            ErrorCode::NotFound,
            format!("login attempt `{attempt_id}` expired before completion"),
        )
        .with_hint("expired"),
        IdentityLoginState::Waiting => {
            let msg = if approve {
                format!(
                    "login attempt `{attempt_id}` is still waiting for browser confirmation; ask your owner to finish signing in, then run `{}`",
                    cmd_globals.format_cmd(&format!("identity approve {attempt_id}"))
                )
            } else {
                format!(
                    "login attempt `{attempt_id}` is still waiting for browser confirmation; turn it down with `{}` once confirmed, or let it expire after 15 minutes",
                    cmd_globals.format_cmd(&format!("identity refuse {attempt_id}"))
                )
            };
            let mut err = CliError::local(ErrorCode::Conflict, msg).with_hint("waiting");
            err.body.retryable = true;
            err
        }
        IdentityLoginState::Answering => {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!("login attempt `{attempt_id}` already has an answer in progress"),
            )
            .with_hint("answering");
            err.body.retryable = true;
            err
        }
        IdentityLoginState::Approved => CliError::local(
            ErrorCode::Conflict,
            format!("login attempt `{attempt_id}` was already approved"),
        )
        .with_hint("approved"),
        IdentityLoginState::Confirmed => CliError::local(
            ErrorCode::Conflict,
            "login attempt confirmed without account metadata",
        ),
    }
}

fn validate_confirmed_account(
    attempt_id: &str,
    account: &IdentityLoginAccountDto,
    expected: Option<ExpectedRequest<'_>>,
    pinned: Option<&IdentityLoginAccountDto>,
    approve: bool,
) -> Result<VerifiedIdentityKind, CliError> {
    // Never echo raw server `account.kind` or unvalidated account handles into errors/stderr.
    let kind = VerifiedIdentityKind::from_wire(&account.kind)
        .filter(|k| k.is_site_account())
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::InternalError,
                format!("server returned unsupported identity kind for `{attempt_id}`"),
            )
        })?;

    if !approve {
        if account.subject_id.is_empty() || account.name.is_empty() {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("server returned empty confirmed account metadata for `{attempt_id}`"),
            ));
        }
        return Ok(kind);
    }

    if !is_valid_subject_id_for_kind(kind.as_str(), &account.subject_id)
        || !is_valid_identity_name(kind.as_str(), &account.name)
    {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("confirmed account fields for `{attempt_id}` failed provider syntax check"),
        ));
    }

    if let Some(exp) = expected {
        if kind != exp.kind {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "confirmed account provider did not match requested `{}` for `{attempt_id}`; refusing automatic approval",
                    exp.kind.as_str()
                ),
            )
            .with_hint("other_account"));
        }
        if !account.name.eq_ignore_ascii_case(exp.name) {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "confirmed account handle did not match requested account for `{attempt_id}`; refusing automatic approval"
                ),
            )
            .with_hint("other_account"));
        }
    }

    if let Some(pin) = pinned
        && (pin.kind != account.kind
            || pin.subject_id != account.subject_id
            || pin.name != account.name)
    {
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!(
                "confirmed account identity changed across retries for `{attempt_id}`; refusing automatic re-signing"
            ),
        ));
    }

    Ok(kind)
}

fn verify_answer_response_identity(
    attempt_id: &str,
    approve: bool,
    account: &IdentityLoginAccountDto,
    resp: &AnswerIdentityLoginResponseDto,
) -> Result<(), CliError> {
    if approve {
        let Some(ref id) = resp.identity else {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "server omitted verified identity in approval response for attempt `{attempt_id}`"
                ),
            ));
        };
        if id.kind != account.kind || id.subject_id != account.subject_id {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "server returned a different account than confirmed in attempt `{attempt_id}`"
                ),
            ));
        }
    } else if resp.identity.is_some() {
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!(
                "server returned an unexpected identity in refusal response for attempt `{attempt_id}`"
            ),
        ));
    }
    Ok(())
}

async fn try_load_keystore_within_budget(
    opts: &GlobalOpts,
    pass: &[u8],
    budget: &LoginBudget,
) -> Result<Option<LocalKeystoreState>, CliError> {
    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Ok(None);
    }
    // Bound `.bba-keystore.lock` acquisition and decryption strictly within `budget.tokio_deadline()`
    // so a concurrent lock holder cannot stretch `--wait`, `approve`, or `refuse` past budget.
    let ks_path = opts.keystore_path.clone();
    let pass_owned = zeroize::Zeroizing::new(pass.to_vec());
    let fut = tokio::task::spawn_blocking(move || {
        try_load_keystore_within(&ks_path, &pass_owned, remaining)
    });
    match tokio::time::timeout_at(budget.tokio_deadline(), fut).await {
        Ok(Ok(Ok(loaded))) => Ok(loaded),
        Err(_elapsed) => Ok(None),
        Ok(Ok(Err(e))) => Err(keystore_err(e)),
        Ok(Err(join_err)) => Err(CliError::local(
            ErrorCode::InternalError,
            format!("keystore lock task failed: {join_err}"),
        )),
    }
}

async fn load_keystore_within_budget(
    opts: &GlobalOpts,
    pass: &[u8],
    budget: &LoginBudget,
) -> Result<LocalKeystoreState, CliError> {
    try_load_keystore_within_budget(opts, pass, budget)
        .await?
        .ok_or_else(|| {
            let mut err = CliError::local(
                ErrorCode::ServiceUnavailable,
                "timed out waiting for keystore lock within verification wait budget",
            );
            err.body.retryable = true;
            err
        })
}

async fn revalidate_keystore_identity(
    opts: &GlobalOpts,
    pass: &[u8],
    anchor: &KeystoreIdentityAnchor,
    timeout_ctx: AttemptTimeoutCtx<'_>,
    budget: &LoginBudget,
) -> Result<LocalKeystoreState, CliError> {
    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(budget_timeout_error(timeout_ctx));
    }
    // Bound `.bba-keystore.lock` acquisition, keystore decryption, and ML-DSA-87 key derivation
    // strictly within `budget.tokio_deadline()` inside one blocking worker.
    let ks_path = opts.keystore_path.clone();
    let pass_owned = zeroize::Zeroizing::new(pass.to_vec());
    let fut = tokio::task::spawn_blocking(
        move || -> Result<Option<(LocalKeystoreState, Vec<u8>)>, String> {
            let Some(loaded) = try_load_keystore_within(&ks_path, &pass_owned, remaining)? else {
                return Ok(None);
            };
            let current_pk = loaded.device_signing_pubkey_bytes()?;
            Ok(Some((loaded, current_pk)))
        },
    );
    let (latest_ks, current_pk) = match tokio::time::timeout_at(budget.tokio_deadline(), fut).await
    {
        Ok(Ok(Ok(Some(pair)))) => pair,
        Ok(Ok(Ok(None))) | Err(_) => return Err(budget_timeout_error(timeout_ctx)),
        Ok(Ok(Err(e))) => return Err(keystore_err(e)),
        Ok(Err(join_err)) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("keystore lock task failed: {join_err}"),
            ));
        }
    };
    let current_origin = expected_server_origin(&latest_ks, opts);
    if current_pk != anchor.signing_pubkey
        || latest_ks.agent_id.as_deref() != Some(anchor.agent_id.as_str())
        || current_origin != anchor.expected_origin
    {
        return Err(CliError::local(
            ErrorCode::Conflict,
            "keystore identity or bound server changed during site identity verification",
        ));
    }
    Ok(latest_ks)
}

fn budget_timeout_error(ctx: AttemptTimeoutCtx<'_>) -> CliError {
    let AttemptTimeoutCtx {
        shown_target,
        retry_login,
        attempt_id,
        approve,
        last_post_uncertain: delivery_uncertain,
        cmd_globals,
    } = ctx;
    let list_cmd = cmd_globals.format_cmd("identity list");
    let msg = if delivery_uncertain {
        match (approve, attempt_id) {
            (true, Some(id)) => format!(
                "approval request for attempt `{id}` exceeded wait budget after an uncertain server response; check `{list_cmd}` before retrying"
            ),
            (true, None) => {
                "site login start exceeded wait budget after an uncertain server response"
                    .to_string()
            }
            (false, Some(id)) => format!(
                "refusal request for attempt `{id}` exceeded wait budget after an uncertain server response"
            ),
            (false, None) => {
                "refusal request exceeded wait budget after an uncertain server response"
                    .to_string()
            }
        }
    } else {
        match (shown_target, attempt_id, approve) {
            (Some(target), Some(id), _) => format!(
                "site verification for `{target}` timed out waiting within budget (attempt `{id}`)"
            ),
            (Some(target), None, _) => format!(
                "site verification for `{target}` timed out before starting within wait budget"
            ),
            (None, Some(id), true) => {
                format!("site verification approval attempt `{id}` timed out within wait budget")
            }
            (None, Some(id), false) => {
                format!("site verification refusal attempt `{id}` timed out within wait budget")
            }
            (None, None, true) => {
                "site verification approval timed out before starting within wait budget"
                    .to_string()
            }
            (None, None, false) => {
                "site verification refusal timed out before starting within wait budget".to_string()
            }
        }
    };
    let mut err =
        CliError::local(ErrorCode::ServiceUnavailable, msg).with_hint(if delivery_uncertain {
            match (approve, attempt_id) {
                (true, Some(id)) => {
                    format!(
                        "run `{list_cmd}` or `{}`",
                        cmd_globals.format_cmd(&format!("identity approve {id}"))
                    )
                }
                (true, None) => format!("run `{list_cmd}` before starting a new attempt"),
                (false, Some(id)) => {
                    format!(
                        "re-run `{}`",
                        cmd_globals.format_cmd(&format!("identity refuse {id}"))
                    )
                }
                (false, None) => {
                    format!(
                        "re-run `{}`",
                        cmd_globals.format_cmd("identity refuse <attempt_id>")
                    )
                }
            }
        } else {
            match (approve, attempt_id) {
                (true, Some(id)) => {
                    format!(
                        "if your owner confirmed in the browser, run `{}`",
                        cmd_globals.format_cmd(&format!("identity approve {id}"))
                    )
                }
                (true, None) => {
                    let retry_tail = match retry_login {
                        Some((kind, account, true)) => {
                            format!(
                                "identity login {} --account {account} --wait",
                                kind.as_str()
                            )
                        }
                        Some((kind, account, false)) => {
                            format!("identity login {} --account {account}", kind.as_str())
                        }
                        None => "identity login <kind> --account <name> --wait".to_string(),
                    };
                    format!(
                        "retry `{}` with a fresh wait budget",
                        cmd_globals.format_cmd(&retry_tail)
                    )
                }
                (false, Some(id)) => {
                    format!(
                        "retry turning down this attempt with `{}`",
                        cmd_globals.format_cmd(&format!("identity refuse {id}"))
                    )
                }
                (false, None) => {
                    format!(
                        "retry with `{}`",
                        cmd_globals.format_cmd("identity refuse <attempt_id>")
                    )
                }
            }
        });
    err.body.retryable = true;
    err.delivery_uncertain = delivery_uncertain;
    err
}

/// Send `req` with at most `timeout` for each request and give up at `deadline`, the sign-in
/// included. Returns the answer with the server's clock.
async fn send_until<T: DeserializeOwned>(
    ctx: &mut Ctx<'_>,
    req: ApiRequest<'_>,
    timeout: Duration,
    deadline: Instant,
) -> Result<(T, Option<ServerClockAnchor>), CliError> {
    let (client, ks, ks_path, pass) = ctx.parts();
    let res = client
        .with_timeout(timeout)
        .send_authed(&req.until(deadline), ks, ks_path, pass)
        .await?;
    Ok((res.decode_json()?, res.server_clock))
}

async fn snapshot_kind_slot(
    ctx: &mut Ctx<'_>,
    kind: VerifiedIdentityKind,
    timeout_ctx: AttemptTimeoutCtx<'_>,
    budget: &mut LoginBudget,
) -> Result<PreCommitSlot, CliError> {
    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(budget_timeout_error(timeout_ctx));
    }
    let fut = send_until::<OwnVerifiedIdentitiesDto>(
        ctx,
        ApiRequest::get("/v1/agents/me/identities"),
        scoped_request_timeout(remaining),
        budget.deadline,
    );
    match tokio::time::timeout_at(budget.tokio_deadline(), fut).await {
        Ok(Ok((list, clock))) => {
            budget.observe_clock_and_expiry(clock, None);
            match list.items.into_iter().find(|r| r.kind == kind.as_str()) {
                Some(row) => Ok(PreCommitSlot::Occupied(row)),
                None => Ok(PreCommitSlot::Empty),
            }
        }
        Err(_elapsed) => Err(budget_timeout_error(timeout_ctx)),
        Ok(Err(_)) => {
            if budget.is_exhausted() {
                Err(budget_timeout_error(timeout_ctx))
            } else {
                Ok(PreCommitSlot::Unknown)
            }
        }
    }
}

fn merge_pre_slots(
    start_slot: Option<&PreCommitSlot>,
    answer_slot: PreCommitSlot,
) -> PreCommitSlot {
    let Some(start) = start_slot else {
        return answer_slot;
    };
    match (start, &answer_slot) {
        (PreCommitSlot::Empty, PreCommitSlot::Empty) => PreCommitSlot::Empty,
        (PreCommitSlot::Occupied(a), PreCommitSlot::Occupied(b))
            if a.subject_id == b.subject_id && a.generation == b.generation =>
        {
            PreCommitSlot::Occupied(b.clone())
        }
        _ => PreCommitSlot::Unknown,
    }
}

fn classify_outcome(
    pre_slot: &PreCommitSlot,
    committed: Option<&OwnVerifiedIdentityDto>,
    authoritative_own_commit: bool,
) -> (Option<ApprovalOutcomeKind>, Option<OwnVerifiedIdentityDto>) {
    if !authoritative_own_commit {
        return (None, None);
    }
    let Some(new_id) = committed else {
        return (None, None);
    };
    match pre_slot {
        PreCommitSlot::Empty => (Some(ApprovalOutcomeKind::Verified), None),
        PreCommitSlot::Occupied(prior) => {
            if prior.subject_id == new_id.subject_id {
                (Some(ApprovalOutcomeKind::Renewed), Some(prior.clone()))
            } else {
                (Some(ApprovalOutcomeKind::Replaced), Some(prior.clone()))
            }
        }
        PreCommitSlot::Unknown => (None, None),
    }
}

fn push_prior_account_note(
    out: &mut TextOutputBuilder,
    prefix: &'static str,
    prior: &OwnVerifiedIdentityDto,
) {
    let mut b = out.header();
    b.lit(prefix);
    let kind_opt = VerifiedIdentityKind::from_wire(&prior.kind);
    let name_ok = kind_opt.is_some_and(|_| {
        crate::text_fence::is_safe_verified_identity_name(&prior.kind, &prior.name)
    });
    let id_ok =
        kind_opt.is_some_and(|_| is_valid_subject_id_for_kind(&prior.kind, &prior.subject_id));
    if let Some(kind) = kind_opt
        && name_ok
        && id_ok
    {
        if kind.is_host() {
            b.host(PeerFieldLabel::Target, &prior.name);
        } else if kind == VerifiedIdentityKind::X {
            b.lit("x.com/").ident(PeerFieldLabel::Target, &prior.name);
        } else if kind == VerifiedIdentityKind::Linkedin {
            b.lit("linkedin.com/in/")
                .ident(PeerFieldLabel::Target, &prior.name);
        } else {
            b.ident(PeerFieldLabel::Kind, kind.as_str())
                .lit(":")
                .ident(PeerFieldLabel::Target, &prior.name);
        }
        b.lit(" (id ")
            .identity_subject(&prior.kind, PeerFieldLabel::Id, &prior.subject_id)
            .lit(")");
    } else {
        b.lit("[quarantined prior account]");
        b.queue_invalid(PeerFieldLabel::Kind, &prior.kind);
        b.queue_invalid(PeerFieldLabel::Target, &prior.name);
        b.queue_invalid(PeerFieldLabel::Id, &prior.subject_id);
    }
    b.lit(".").finish();
}

fn print_answer_output(
    opts: &GlobalOpts,
    attempt_id: &str,
    approve: bool,
    resp: AnswerIdentityLoginResponseDto,
    account: Option<&IdentityLoginAccountDto>,
    outcome: Option<ApprovalOutcomeKind>,
    prior_account: Option<OwnVerifiedIdentityDto>,
) -> Result<(), CliError> {
    if opts.json_output {
        let out_identity = match resp.identity {
            Some(id) if !opts.unsafe_raw => {
                Some(frame_own_verified_identity("identity_answer", id)?)
            }
            other => other,
        };
        let out_prior = match (outcome, prior_account) {
            (Some(ApprovalOutcomeKind::Replaced), Some(prior)) => Some(if !opts.unsafe_raw {
                frame_own_verified_identity("identity_answer.replaced", prior)?
            } else {
                prior
            }),
            _ => None,
        };
        let mut obj = serde_json::Map::new();
        obj.insert(
            "identity".into(),
            serde_json::to_value(&out_identity).unwrap_or(json!(null)),
        );
        if let Some(kind_out) = outcome {
            obj.insert("outcome".into(), json!(kind_out.as_str()));
        }
        if let Some(prior) = out_prior {
            obj.insert(
                "replaced".into(),
                serde_json::to_value(prior).unwrap_or(json!(null)),
            );
        }
        return print_json(&serde_json::Value::Object(obj));
    }

    if !approve {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        {
            let mut h = out.header();
            h.lit("Refused site identity attempt ")
                .ident(PeerFieldLabel::Id, attempt_id);
            if let Some(acct) = account {
                if VerifiedIdentityKind::from_wire(&acct.kind).is_some()
                    && is_valid_identity_name(&acct.kind, &acct.name)
                {
                    h.lit(" (")
                        .ident(PeerFieldLabel::Kind, &acct.kind)
                        .lit(" ")
                        .ident(PeerFieldLabel::Target, &acct.name)
                        .lit(")");
                } else {
                    h.queue_invalid(PeerFieldLabel::Kind, &acct.kind);
                    h.queue_invalid(PeerFieldLabel::Target, &acct.name);
                }
            }
            h.lit(".").finish();
        }
        out.print_always_wrapped(&format!("identity:refuse:{attempt_id}"))?;
        return Ok(());
    }

    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    if let Some(ref item) = resp.identity {
        push_own_identity_text(&mut out, item);
        match (outcome, prior_account.as_ref()) {
            (Some(ApprovalOutcomeKind::Replaced), Some(prior)) => {
                push_prior_account_note(&mut out, "Replaced prior verified account: ", prior);
            }
            (Some(ApprovalOutcomeKind::Renewed), Some(prior)) => {
                if prior.name != item.name {
                    push_prior_account_note(
                        &mut out,
                        "Renewed existing verified account; prior handle: ",
                        prior,
                    );
                } else {
                    out.header()
                        .lit("Renewed existing verified account (same provider ID ")
                        .identity_subject(&item.kind, PeerFieldLabel::Id, &item.subject_id)
                        .lit(").")
                        .finish();
                }
            }
            _ => {}
        }
    } else {
        out.header()
            .lit("Approved site identity attempt ")
            .ident(PeerFieldLabel::Id, attempt_id)
            .finish();
    }
    out.print_always_wrapped(&format!("identity:approve:{attempt_id}"))?;
    Ok(())
}

async fn recover_approved_identity(
    ctx: &mut Ctx<'_>,
    attempt_id: &str,
    expected: Option<ExpectedRequest<'_>>,
    pinned: Option<&IdentityLoginAccountDto>,
    status_account: Option<&IdentityLoginAccountDto>,
    timeout_ctx: AttemptTimeoutCtx<'_>,
    budget: &mut LoginBudget,
) -> Result<(OwnVerifiedIdentityDto, IdentityLoginAccountDto), CliError> {
    let target = match (pinned, status_account) {
        (Some(p), Some(s)) => {
            if p.kind != s.kind || p.subject_id != s.subject_id {
                return Err(CliError::local(
                    ErrorCode::Conflict,
                    format!(
                        "approved attempt `{attempt_id}` reported a different account than confirmed earlier; refusing substitution"
                    ),
                ));
            }
            p.clone()
        }
        (Some(p), None) => p.clone(),
        (None, Some(s)) => {
            let _ = validate_confirmed_account(attempt_id, s, expected, None, true)?;
            s.clone()
        }
        (None, None) => {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "attempt `{attempt_id}` is approved, but status did not identify which confirmed subject_id was approved; run `{}`",
                    timeout_ctx.cmd_globals.format_cmd("identity list")
                ),
            ));
        }
    };

    if let Some(exp) = expected
        && (target.kind != exp.kind.as_str() || !target.name.eq_ignore_ascii_case(exp.name))
    {
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!(
                "approved account did not match requested `{}` account for `{attempt_id}`",
                exp.kind.as_str()
            ),
        )
        .with_hint("other_account"));
    }

    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(budget_timeout_error(timeout_ctx));
    }
    let fut = send_until::<OwnVerifiedIdentitiesDto>(
        ctx,
        ApiRequest::get("/v1/agents/me/identities"),
        scoped_request_timeout(remaining),
        budget.deadline,
    );
    let (list, clock) = match tokio::time::timeout_at(budget.tokio_deadline(), fut).await {
        Ok(Ok(ok)) => ok,
        Ok(Err(mut err)) => {
            if !err.parsed_from_api_error && budget.is_exhausted() {
                return Err(budget_timeout_error(timeout_ctx));
            }
            if timeout_ctx.last_post_uncertain {
                err.delivery_uncertain = true;
            }
            return Err(err);
        }
        Err(_elapsed) => return Err(budget_timeout_error(timeout_ctx)),
    };
    budget.observe_clock_and_expiry(clock, None);

    let Some(matched) = list
        .items
        .into_iter()
        .find(|item| item.kind == target.kind && item.subject_id == target.subject_id)
    else {
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!(
                "attempt `{attempt_id}` was approved, but that exact confirmed account (id {}) is no longer shown on this agent (removed or replaced meanwhile)",
                target.subject_id
            ),
        )
        .with_hint("replaced_or_removed"));
    };

    Ok((matched, target))
}

fn expired_inconclusive_error(
    attempt_id: &str,
    delivery_uncertain: bool,
    detail: &str,
    cmd_globals: &ResolvedCommandGlobals,
) -> CliError {
    let list_cmd = cmd_globals.format_cmd("identity list");
    let mut err = CliError::local(
        ErrorCode::ServiceUnavailable,
        format!(
            "login attempt `{attempt_id}` reached `expired` after an approval request was sent ({detail}); inspect `{list_cmd}` before starting again"
        ),
    )
    .with_hint(format!(
        "run `{list_cmd}` to verify whether this identity updated before starting a new attempt"
    ));
    err.body.retryable = false;
    err.delivery_uncertain = delivery_uncertain;
    err
}

/// Check `GET /v1/agents/me/identities` after a dispatched `POST .../answer` reaches `expired`
/// on `GET /status` (`docs/design/27-verified-identities.md` §2.2 & `docs/api-spec.md`):
/// requires affirmative evidence of a state change from a KNOWN baseline (`PreCommitSlot::Empty`
/// or `PreCommitSlot::Occupied`). `PreCommitSlot::Unknown`, failed settlement reads, unchanged
/// same-ID renewals, or absences after an uncertain write never claim expiry proof or success —
/// they return an inconclusive error directing the caller to `hgy identity list`.
#[allow(
    clippy::too_many_arguments,
    reason = "settlement recovery binds attempt, status, pinned account, baseline, budget, and command globals"
)]
async fn recover_expired_settlement(
    ctx: &mut Ctx<'_>,
    attempt_id: &str,
    st: &IdentityLoginStatusResponseDto,
    pin: &IdentityLoginAccountDto,
    last_pre_slot: &PreCommitSlot,
    last_post_uncertain: bool,
    budget: &mut LoginBudget,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<OwnVerifiedIdentityDto, CliError> {
    if matches!(last_pre_slot, PreCommitSlot::Unknown) {
        return Err(expired_inconclusive_error(
            attempt_id,
            last_post_uncertain,
            "pre-approval baseline was unavailable or changed before approval",
            cmd_globals,
        ));
    }

    // When `GET /status -> expired` carries `Date >= expires_at_ms`, `budget.remaining()` may hit
    // zero at the exact boundary; allow one short bounded read (<= 2s, never exceeding
    // `DEFAULT_REQUEST_TIMEOUT`) with a hard `timeout_at` cutoff across auth/headers/body.
    let rem = budget.remaining();
    let probe_cap = if !rem.is_zero() {
        scoped_request_timeout(rem)
    } else {
        Duration::from_secs(2)
    };
    let probe_deadline_std = Instant::now() + probe_cap;
    let probe_deadline = tokio::time::Instant::from_std(probe_deadline_std);
    let probe_fut = send_until::<OwnVerifiedIdentitiesDto>(
        ctx,
        ApiRequest::get("/v1/agents/me/identities"),
        probe_cap,
        probe_deadline_std,
    );
    let (list, clock) = match tokio::time::timeout_at(probe_deadline, probe_fut).await {
        Ok(Ok(ok)) => ok,
        Ok(Err(_)) | Err(_) => {
            return Err(expired_inconclusive_error(
                attempt_id,
                last_post_uncertain,
                "reading `GET /v1/agents/me/identities` failed while checking settlement",
                cmd_globals,
            ));
        }
    };
    budget.observe_clock_and_expiry(clock, None);

    let matched = list
        .items
        .into_iter()
        .find(|item| item.kind == pin.kind && item.subject_id == pin.subject_id);

    match last_pre_slot {
        PreCommitSlot::Empty => match matched {
            Some(row) => Ok(row),
            None if last_post_uncertain => Err(expired_inconclusive_error(
                attempt_id,
                true,
                "approval write may still be settling and the confirmed identity is not yet listed",
                cmd_globals,
            )),
            None => Err(status_terminal_error(attempt_id, st, true, cmd_globals)),
        },
        PreCommitSlot::Occupied(prior) => {
            if prior.subject_id == pin.subject_id {
                match matched {
                    Some(row) if row.generation != prior.generation => Ok(row),
                    Some(_) => Err(expired_inconclusive_error(
                        attempt_id,
                        last_post_uncertain,
                        "verified identity row still shows the pre-approval generation",
                        cmd_globals,
                    )),
                    None => Err(expired_inconclusive_error(
                        attempt_id,
                        last_post_uncertain,
                        "confirmed identity is not listed after an uncertain renewal attempt",
                        cmd_globals,
                    )),
                }
            } else {
                match matched {
                    Some(row) => Ok(row),
                    None if last_post_uncertain => Err(expired_inconclusive_error(
                        attempt_id,
                        true,
                        "approval write may still be settling and the confirmed identity is not yet listed",
                        cmd_globals,
                    )),
                    None => Err(status_terminal_error(attempt_id, st, true, cmd_globals)),
                }
            }
        }
        PreCommitSlot::Unknown => unreachable!("handled above"),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared status-recovery and signed answer loop for both --wait and manual approve/refuse"
)]
async fn drive_attempt_to_answer(
    ctx: &mut Ctx<'_>,
    anchor: &KeystoreIdentityAnchor,
    attempt_id: &str,
    approve: bool,
    wait_mode: bool,
    expected: Option<ExpectedRequest<'_>>,
    shown_target: Option<&str>,
    pre_start_slot: Option<&PreCommitSlot>,
    budget: &mut LoginBudget,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(), CliError> {
    let opts = ctx.opts;
    let status_path = format!("/v1/agents/me/identities/login/{attempt_id}");
    let answer_path = format!("/v1/agents/me/identities/login/{attempt_id}/answer");
    let verb = if approve {
        "identity approve"
    } else {
        "identity refuse"
    };

    let mut pinned: Option<IdentityLoginAccountDto> = None;
    let mut posted_this_run = false;
    let mut last_post_uncertain = false;
    let mut last_pre_slot = PreCommitSlot::Unknown;
    let mut conflict_resigns: u32 = 0;

    loop {
        let timeout_ctx = AttemptTimeoutCtx {
            shown_target,
            retry_login: None,
            attempt_id: Some(attempt_id),
            approve,
            last_post_uncertain,
            cmd_globals,
        };
        let remaining = budget.remaining();
        if remaining.is_zero() {
            return Err(budget_timeout_error(timeout_ctx));
        }

        ctx.ks =
            revalidate_keystore_identity(opts, ctx.passphrase, anchor, timeout_ctx, budget).await?;
        let remaining = budget.remaining();
        if remaining.is_zero() {
            return Err(budget_timeout_error(timeout_ctx));
        }

        let status_fut = send_until::<IdentityLoginStatusResponseDto>(
            ctx,
            ApiRequest::get(&status_path),
            scoped_request_timeout(remaining),
            budget.deadline,
        );
        let status_res = match tokio::time::timeout_at(budget.tokio_deadline(), status_fut).await {
            Ok(res) => res,
            Err(_elapsed) => return Err(budget_timeout_error(timeout_ctx)),
        };

        let st = match status_res {
            Ok((s, clock)) => {
                budget.observe_clock_and_expiry(clock, None);
                s
            }
            Err(err) if is_provider_not_configured(&err) => {
                return Err(clear_provider_not_configured_uncertainty(
                    err,
                    expected.map(|e| (e.kind, e.name)),
                    cmd_globals,
                ));
            }
            Err(mut err)
                if err.parsed_from_api_error
                    && matches!(
                        err.body.code,
                        ErrorCode::RateLimited | ErrorCode::ServiceUnavailable
                    ) =>
            {
                let retry_ms = err
                    .body
                    .retry_after_ms
                    .unwrap_or(IDENTITY_LOGIN_POLL_RETRY_AFTER_MS)
                    .max(50);
                let Some(sleep_for) = budget.compute_sleep_for_error(err.body.code, retry_ms)
                else {
                    if budget.is_exhausted() {
                        return Err(budget_timeout_error(timeout_ctx));
                    }
                    if last_post_uncertain {
                        err.delivery_uncertain = true;
                    }
                    return Err(err);
                };
                tokio::time::sleep(sleep_for).await;
                continue;
            }
            Err(mut err) => {
                if !err.parsed_from_api_error && budget.is_exhausted() {
                    return Err(budget_timeout_error(timeout_ctx));
                }
                if last_post_uncertain {
                    err.delivery_uncertain = true;
                }
                return Err(err);
            }
        };

        match st.state {
            IdentityLoginState::Waiting => {
                if !wait_mode {
                    return Err(status_terminal_error(attempt_id, &st, approve, cmd_globals));
                }
                let Some(sleep_for) = budget.compute_sleep(st.retry_after_ms) else {
                    return Err(budget_timeout_error(timeout_ctx));
                };
                tokio::time::sleep(sleep_for).await;
            }
            IdentityLoginState::Answering => {
                let Some(sleep_for) = budget.compute_sleep(st.retry_after_ms) else {
                    return Err(budget_timeout_error(timeout_ctx));
                };
                tokio::time::sleep(sleep_for).await;
            }
            IdentityLoginState::Approved => {
                if !approve {
                    return Err(status_terminal_error(attempt_id, &st, approve, cmd_globals));
                }
                let (matched, acct) = recover_approved_identity(
                    ctx,
                    attempt_id,
                    expected,
                    pinned.as_ref(),
                    st.account.as_ref(),
                    timeout_ctx,
                    budget,
                )
                .await?;
                let authoritative = posted_this_run && pinned.is_some();
                let (outcome, prior) =
                    classify_outcome(&last_pre_slot, Some(&matched), authoritative);
                return print_answer_output(
                    opts,
                    attempt_id,
                    true,
                    AnswerIdentityLoginResponseDto {
                        identity: Some(matched),
                    },
                    Some(&acct),
                    outcome,
                    prior,
                );
            }
            IdentityLoginState::Refused => {
                if !approve
                    && posted_this_run
                    && last_post_uncertain
                    && st.reason == Some(IdentityLoginRefusalReason::Declined)
                {
                    return print_answer_output(
                        opts,
                        attempt_id,
                        false,
                        AnswerIdentityLoginResponseDto { identity: None },
                        pinned.as_ref().or(st.account.as_ref()),
                        None,
                        None,
                    );
                }
                return Err(status_terminal_error(attempt_id, &st, approve, cmd_globals));
            }
            IdentityLoginState::Replaced => {
                return Err(status_terminal_error(attempt_id, &st, approve, cmd_globals));
            }
            IdentityLoginState::Expired => {
                if approve
                    && posted_this_run
                    && let Some(ref pin) = pinned
                {
                    let matched = recover_expired_settlement(
                        ctx,
                        attempt_id,
                        &st,
                        pin,
                        &last_pre_slot,
                        last_post_uncertain,
                        budget,
                        cmd_globals,
                    )
                    .await?;
                    let (outcome, prior) = classify_outcome(&last_pre_slot, Some(&matched), true);
                    return print_answer_output(
                        opts,
                        attempt_id,
                        true,
                        AnswerIdentityLoginResponseDto {
                            identity: Some(matched),
                        },
                        Some(pin),
                        outcome,
                        prior,
                    );
                }
                return Err(status_terminal_error(attempt_id, &st, approve, cmd_globals));
            }
            IdentityLoginState::Confirmed => {
                let Some(ref account) = st.account else {
                    return Err(status_terminal_error(attempt_id, &st, approve, cmd_globals));
                };
                let confirmed_kind = validate_confirmed_account(
                    attempt_id,
                    account,
                    expected,
                    pinned.as_ref(),
                    approve,
                )?;
                if pinned.is_none() {
                    pinned = Some(account.clone());
                }

                if approve {
                    if !posted_this_run {
                        let pre_ans =
                            snapshot_kind_slot(ctx, confirmed_kind, timeout_ctx, budget).await?;
                        last_pre_slot = merge_pre_slots(pre_start_slot, pre_ans);
                    }
                } else {
                    last_pre_slot = PreCommitSlot::Unknown;
                }

                let remaining = budget.remaining();
                if remaining.is_zero() {
                    return Err(budget_timeout_error(timeout_ctx));
                }

                let (hook_res, _) = enforce_pre_send_hook_with_timeout_cap_timed(
                    opts,
                    verb,
                    &answer_path,
                    json!({
                        "attempt_id": attempt_id,
                        "approve": approve,
                        "kind": account.kind,
                        "subject_id": account.subject_id,
                        "name": account.name,
                    }),
                    Some(remaining),
                )
                .await;
                hook_res?;

                if budget.is_exhausted() {
                    return Err(budget_timeout_error(timeout_ctx));
                }

                let answer_req = match tokio::time::timeout_at(
                    budget.tokio_deadline(),
                    sign_answer_request(&ctx.ks, anchor.agent_raw, attempt_id, approve, account),
                )
                .await
                {
                    Ok(res) => res?,
                    Err(_elapsed) => return Err(budget_timeout_error(timeout_ctx)),
                };
                let remaining = budget.remaining();
                if remaining.is_zero() {
                    return Err(budget_timeout_error(timeout_ctx));
                }

                let answer = ApiRequest::json(Method::POST, &answer_path, &answer_req)?;
                posted_this_run = true;
                let post_fut = send_until::<AnswerIdentityLoginResponseDto>(
                    ctx,
                    answer,
                    scoped_request_timeout(remaining),
                    budget.deadline,
                );
                let post_res =
                    match tokio::time::timeout_at(budget.tokio_deadline(), post_fut).await {
                        Ok(res) => res,
                        Err(_elapsed) => {
                            return Err(budget_timeout_error(AttemptTimeoutCtx {
                                last_post_uncertain: true,
                                ..timeout_ctx
                            }));
                        }
                    };
                match post_res {
                    Ok((answer_resp, clock)) => {
                        budget.observe_clock_and_expiry(clock, None);
                        verify_answer_response_identity(
                            attempt_id,
                            approve,
                            account,
                            &answer_resp,
                        )?;
                        let (outcome, prior) = if approve {
                            classify_outcome(&last_pre_slot, answer_resp.identity.as_ref(), true)
                        } else {
                            (None, None)
                        };
                        return print_answer_output(
                            opts,
                            attempt_id,
                            approve,
                            answer_resp,
                            Some(account),
                            outcome,
                            prior,
                        );
                    }
                    Err(mut err) => {
                        if is_provider_not_configured(&err) {
                            return Err(clear_provider_not_configured_uncertainty(
                                err,
                                expected.map(|e| (e.kind, e.name)),
                                cmd_globals,
                            ));
                        }
                        let transient_service = err.parsed_from_api_error
                            && matches!(
                                err.body.code,
                                ErrorCode::ServiceUnavailable
                                    | ErrorCode::ClassifierUnavailable
                                    | ErrorCode::RateLimited
                            );
                        let version_or_conflict = err.parsed_from_api_error
                            && matches!(
                                err.body.code,
                                ErrorCode::StaleVersion | ErrorCode::Conflict
                            );
                        let action = if approve { "approval" } else { "refusal" };
                        let cap_action = if approve { "Approval" } else { "Refusal" };
                        if transient_service {
                            if err.delivery_uncertain {
                                last_post_uncertain = true;
                            }
                            let retry_ms = err
                                .body
                                .retry_after_ms
                                .unwrap_or(IDENTITY_LOGIN_POLL_RETRY_AFTER_MS)
                                .max(50);
                            let Some(sleep_for) =
                                budget.compute_sleep_for_error(err.body.code, retry_ms)
                            else {
                                if budget.is_exhausted() {
                                    return Err(budget_timeout_error(AttemptTimeoutCtx {
                                        last_post_uncertain,
                                        ..timeout_ctx
                                    }));
                                }
                                if last_post_uncertain {
                                    err.delivery_uncertain = true;
                                }
                                return Err(err);
                            };
                            let code_label = format!("{:?}", err.body.code);
                            emit_structured(
                                StderrLevel::Info,
                                Some("identity_answer_retrying"),
                                &format!(
                                    "{action} answer returned transient {code_label}; re-checking status in {}ms",
                                    sleep_for.as_millis()
                                ),
                                None,
                                &format!(
                                    "Transient {code_label} during {action}; re-checking status...",
                                ),
                            );
                            flush_stderr();
                            tokio::time::sleep(sleep_for).await;
                            continue;
                        }
                        if err.delivery_uncertain {
                            last_post_uncertain = true;
                            conflict_resigns += 1;
                            if conflict_resigns > MAX_CONFLICT_RESIGN_ATTEMPTS {
                                return Err(err);
                            }
                            if budget.is_exhausted() {
                                return Err(budget_timeout_error(AttemptTimeoutCtx {
                                    last_post_uncertain: true,
                                    ..timeout_ctx
                                }));
                            }
                            emit_structured(
                                StderrLevel::Info,
                                Some("identity_answer_rechecking"),
                                &format!(
                                    "{action} response delivery uncertain; checking attempt status before retrying"
                                ),
                                None,
                                &format!(
                                    "{cap_action} response uncertain; re-checking attempt status..."
                                ),
                            );
                            flush_stderr();
                            continue;
                        }
                        if version_or_conflict {
                            conflict_resigns += 1;
                            if conflict_resigns > MAX_CONFLICT_RESIGN_ATTEMPTS {
                                if last_post_uncertain {
                                    err.delivery_uncertain = true;
                                }
                                return Err(err);
                            }
                            if budget.is_exhausted() {
                                return Err(budget_timeout_error(timeout_ctx));
                            }
                            continue;
                        }
                        if !err.parsed_from_api_error && budget.is_exhausted() {
                            return Err(budget_timeout_error(AttemptTimeoutCtx {
                                last_post_uncertain: last_post_uncertain || err.delivery_uncertain,
                                ..timeout_ctx
                            }));
                        }
                        if last_post_uncertain {
                            err.delivery_uncertain = true;
                        }
                        return Err(err);
                    }
                }
            }
        }
    }
}

pub(super) async fn cmd_identity_login(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_kind: Option<String> = None;
    let mut raw_account: Option<String> = None;
    let mut wait = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("account") => {
                if raw_account.is_some() {
                    return Err(bad_input("duplicate `--account` flag"));
                }
                raw_account = Some(next_guarded_option_value(parser, "--account")?);
            }
            Long("wait") => wait = true,
            Value(v) if raw_kind.is_none() => {
                raw_kind = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("identity login", other)),
        }
    }

    let raw_kind = raw_kind
        .ok_or_else(|| bad_input("usage: hgy identity login <kind> --account <name> [--wait]"))?;
    let raw_account = raw_account
        .ok_or_else(|| bad_input("usage: hgy identity login <kind> --account <name> [--wait]"))?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let kind = parse_site_kind_arg(&raw_kind, &cmd_globals)?;
    let account_name = normalize_site_account_arg(kind, &raw_account)?;
    let shown_target = bba_safety::identity_shown_name(kind.as_str(), &account_name)
        .unwrap_or_else(|| account_name.clone());
    let pre_link_ctx = AttemptTimeoutCtx {
        shown_target: Some(&shown_target),
        retry_login: Some((kind, account_name.as_str(), wait)),
        attempt_id: None,
        approve: true,
        last_post_uncertain: false,
        cmd_globals: &cmd_globals,
    };

    let (wait_max, test_interval_override) =
        login_wait_timings(IDENTITY_LOGIN_TTL_MS, IDENTITY_LOGIN_POLL_RETRY_AFTER_MS);
    let mut budget = LoginBudget::from_now(wait_max, test_interval_override);

    let pass = require_passphrase_async(opts).await?;
    let mut ctx = if wait {
        if budget.is_exhausted() {
            return Err(budget_timeout_error(pre_link_ctx));
        }
        let ks = load_keystore_within_budget(opts, pass, &budget).await?;
        Ctx::from_keystore(opts, pass, ks)
    } else {
        Ctx::open_async(opts).await?
    };

    let agent_id = ctx.ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            format!(
                "keystore is not signed up; run `{}` and `{}` first",
                cmd_globals.format_cmd("signup"),
                cmd_globals.format_cmd("verify")
            ),
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let expected_origin = expected_server_origin(&ctx.ks, opts);
    let signing_pubkey = if wait {
        match tokio::time::timeout_at(
            budget.tokio_deadline(),
            device_signing_pubkey_in_worker(&ctx.ks),
        )
        .await
        {
            Ok(res) => res?,
            Err(_elapsed) => return Err(budget_timeout_error(pre_link_ctx)),
        }
    } else {
        device_signing_pubkey_in_worker(&ctx.ks).await?
    };
    let anchor = KeystoreIdentityAnchor {
        agent_id: agent_id.clone(),
        agent_raw,
        expected_origin: expected_origin.clone(),
        signing_pubkey,
    };

    let hook_cap = wait.then(|| budget.remaining());
    if wait && hook_cap.is_some_and(|d| d.is_zero()) {
        return Err(budget_timeout_error(pre_link_ctx));
    }
    let (hook_res, _) = enforce_pre_send_hook_with_timeout_cap_timed(
        opts,
        "identity login",
        "/v1/agents/me/identities/login",
        json!({
            "kind": kind.as_str(),
            "name": account_name,
            "wait": wait,
        }),
        hook_cap,
    )
    .await;
    hook_res?;

    if wait && budget.is_exhausted() {
        return Err(budget_timeout_error(pre_link_ctx));
    }

    let req = StartIdentityLoginRequestDto {
        kind,
        name: account_name.clone(),
        ..Default::default()
    };
    let sign_fut = sign_request_in_worker(
        &ctx.ks,
        req,
        SigningAgent {
            agent_id: agent_raw,
        },
    );
    let req = if wait {
        match tokio::time::timeout_at(budget.tokio_deadline(), sign_fut).await {
            Ok(res) => res?,
            Err(_elapsed) => return Err(budget_timeout_error(pre_link_ctx)),
        }
    } else {
        sign_fut.await?
    };

    let start = ApiRequest::json(Method::POST, "/v1/agents/me/identities/login", &req)?;
    let (start_resp, start_clock): (StartIdentityLoginResponseDto, Option<ServerClockAnchor>) =
        if wait {
            let rem = budget.remaining();
            if rem.is_zero() {
                return Err(budget_timeout_error(pre_link_ctx));
            }
            let post_fut = send_until(
                &mut ctx,
                start,
                scoped_request_timeout(rem),
                budget.deadline,
            );
            match tokio::time::timeout_at(budget.tokio_deadline(), post_fut).await {
                Ok(Ok(ok)) => ok,
                Ok(Err(err)) => {
                    let err = clear_provider_not_configured_uncertainty(
                        err,
                        Some((kind, account_name.as_str())),
                        &cmd_globals,
                    );
                    if !is_provider_not_configured(&err)
                        && !err.parsed_from_api_error
                        && budget.is_exhausted()
                    {
                        return Err(budget_timeout_error(AttemptTimeoutCtx {
                            last_post_uncertain: err.delivery_uncertain,
                            ..pre_link_ctx
                        }));
                    }
                    return Err(err);
                }
                Err(_elapsed) => {
                    return Err(budget_timeout_error(AttemptTimeoutCtx {
                        last_post_uncertain: true,
                        ..pre_link_ctx
                    }));
                }
            }
        } else {
            ctx.send(&start)
                .await
                .and_then(|res| Ok((res.decode_json()?, res.server_clock)))
                .map_err(|err| {
                    clear_provider_not_configured_uncertainty(
                        err,
                        Some((kind, account_name.as_str())),
                        &cmd_globals,
                    )
                })?
        };

    let (attempt_id, canonical_login_url) =
        validate_and_reconstruct_start_response(&start_resp, &expected_origin)?;

    let expires_iso = format_iso8601_utc_ms(start_resp.expires_at_ms);

    if !wait {
        if opts.json_output {
            let out_dto = StartIdentityLoginResponseDto {
                attempt_id,
                login_url: canonical_login_url,
                expires_at_ms: start_resp.expires_at_ms,
            };
            print_json(&out_dto)?;
        } else {
            let approve_cmd = cmd_globals.format_cmd(&format!("identity approve {attempt_id}"));
            let refuse_cmd = cmd_globals.format_cmd(&format!("identity refuse {attempt_id}"));
            println!(
                "Send this sign-in link to your owner for {shown_target} (expires at {expires_iso}):\n\
                 {canonical_login_url}\n\
                 attempt_id={attempt_id}\n\
                 Approve once confirmed: {approve_cmd}\n\
                 Turn down: {refuse_cmd}"
            );
            cmd_globals.warn_if_omitted();
        }
        return Ok(());
    }

    let post_link_ctx = AttemptTimeoutCtx {
        shown_target: Some(&shown_target),
        retry_login: None,
        attempt_id: Some(&attempt_id),
        approve: true,
        last_post_uncertain: false,
        cmd_globals: &cmd_globals,
    };

    budget.observe_clock_and_expiry(start_clock, Some(start_resp.expires_at_ms));
    if budget.is_exhausted() {
        return Err(budget_timeout_error(post_link_ctx));
    }

    // Flush the validated sign-in link to stderr immediately before snapshotting `/identities`,
    // so a slow pre-start baseline read cannot delay delivering `login_url` to the caller.
    if is_json_mode() {
        let mut extra = serde_json::Map::new();
        extra.insert("attempt_id".into(), json!(attempt_id));
        extra.insert("login_url".into(), json!(canonical_login_url));
        extra.insert("expires_at_ms".into(), json!(start_resp.expires_at_ms));
        extra.insert("kind".into(), json!(kind.as_str()));
        extra.insert("account".into(), json!(account_name));
        emit_json_object_with_fields(
            StderrLevel::Info,
            Some("identity_login_pending"),
            &format!(
                "Waiting for owner browser confirmation for {shown_target} (attempt {attempt_id}). Note: captured stderr contains private login_url; scrub `login_url` before saving logs."
            ),
            Some("open login_url in your browser, sign in, and press Confirm"),
            extra,
        );
    } else {
        let plain_notice = format!(
            "Send this sign-in link to your owner for {shown_target} (expires at {expires_iso}):\n\
             {canonical_login_url}\n\
             attempt_id={attempt_id}\n\
             Waiting for owner browser confirmation (polling every 3s)..."
        );
        write_raw_line(&plain_notice);
    }
    flush_stderr();

    let pre_start_slot =
        Some(snapshot_kind_slot(&mut ctx, kind, post_link_ctx, &mut budget).await?);
    if budget.is_exhausted() {
        return Err(budget_timeout_error(post_link_ctx));
    }

    drive_attempt_to_answer(
        &mut ctx,
        &anchor,
        &attempt_id,
        true,
        true,
        Some(ExpectedRequest {
            kind,
            name: &account_name,
        }),
        Some(&shown_target),
        pre_start_slot.as_ref(),
        &mut budget,
        &cmd_globals,
    )
    .await
}

pub(super) async fn cmd_identity_answer(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    approve: bool,
) -> Result<(), CliError> {
    let verb = if approve {
        "identity approve"
    } else {
        "identity refuse"
    };
    let mut raw_attempt: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if raw_attempt.is_none() => {
                raw_attempt = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err(verb, other)),
        }
    }

    let raw_attempt = raw_attempt.ok_or_else(|| {
        bad_input(if approve {
            "usage: hgy identity approve <attempt_id>"
        } else {
            "usage: hgy identity refuse <attempt_id>"
        })
    })?;
    let attempt_id = parse_attempt_id_arg(&raw_attempt)?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;

    let (wait_max, test_interval_override) =
        login_wait_timings(IDENTITY_LOGIN_TTL_MS, IDENTITY_LOGIN_POLL_RETRY_AFTER_MS);
    let mut budget = LoginBudget::from_now(wait_max, test_interval_override);

    let pass = require_passphrase_async(opts).await?;
    if budget.is_exhausted() {
        return Err(budget_timeout_error(AttemptTimeoutCtx {
            shown_target: None,
            retry_login: None,
            attempt_id: Some(&attempt_id),
            approve,
            last_post_uncertain: false,
            cmd_globals: &cmd_globals,
        }));
    }
    let ks = load_keystore_within_budget(opts, pass, &budget).await?;
    let mut ctx = Ctx::from_keystore(opts, pass, ks);
    let agent_id = ctx.ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            format!(
                "keystore is not signed up; run `{}` and `{}` first",
                cmd_globals.format_cmd("signup"),
                cmd_globals.format_cmd("verify")
            ),
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let expected_origin = expected_server_origin(&ctx.ks, opts);
    let signing_pubkey = match tokio::time::timeout_at(
        budget.tokio_deadline(),
        device_signing_pubkey_in_worker(&ctx.ks),
    )
    .await
    {
        Ok(res) => res?,
        Err(_elapsed) => {
            let mut err = CliError::local(
                ErrorCode::ServiceUnavailable,
                "timed out waiting for keystore lock within verification wait budget",
            );
            err.body.retryable = true;
            return Err(err);
        }
    };
    let anchor = KeystoreIdentityAnchor {
        agent_id,
        agent_raw,
        expected_origin,
        signing_pubkey,
    };

    drive_attempt_to_answer(
        &mut ctx,
        &anchor,
        &attempt_id,
        approve,
        false,
        None,
        None,
        None,
        &mut budget,
        &cmd_globals,
    )
    .await
}
