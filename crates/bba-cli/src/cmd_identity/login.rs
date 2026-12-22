//! Browser-mediated social account verification subcommands for `hgy identity`:
//! - `hgy identity login <kind> --account <name> [--wait]`
//! - `hgy identity approve <attempt_id>`
//! - `hgy identity refuse <attempt_id>`

use super::{
    frame_own_verified_identity, fresh_v2_nonce, is_valid_subject_id_for_kind, login_wait_timings,
    now_unix_ms, push_own_identity_text,
};
use crate::cli_app::next_guarded_option_value;
use crate::client::{BbaHttpClient, CliError};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_pre_send_hook_with_timeout_cap_timed;
use crate::hooks_state::canonicalize_server_origin;
use crate::http_date::{ServerClockAnchor, format_iso8601_utc_ms};
use crate::keystore::{
    LocalKeystoreState, load_keystore, normalize_server_origin, try_load_keystore_within,
};
use crate::stderr_out::{
    StderrLevel, emit_json_object_with_fields, emit_structured, flush as flush_stderr,
    is_json_mode, write_raw_line,
};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, parse_arg_err,
    require_passphrase, unexpected_arg_err,
};
use bba_crypto::{
    IdentityAnswerV2SignInput, IdentityLoginV2SignInput, canonical_identity_answer_v2_bytes,
    canonical_identity_login_v2_bytes,
};
use bba_proto::{
    AnswerIdentityLoginRequestDto, AnswerIdentityLoginResponseDto, CipherSuiteId, ErrorCode,
    IDENTITY_LOGIN_POLL_RETRY_AFTER_MS, IDENTITY_LOGIN_TTL_MS, IdKind, IdentityLoginAccountDto,
    IdentityLoginRefusalReason, IdentityLoginState, IdentityLoginStatusResponseDto,
    OwnVerifiedIdentitiesDto, OwnVerifiedIdentityDto, StartIdentityLoginRequestDto,
    StartIdentityLoginResponseDto, VerifiedIdentityKind, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    is_valid_identity_hex_token, parse_typed_id,
};
use bba_safety::is_valid_identity_name;
use lexopt::prelude::*;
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
        // Honor the full server backoff on `429 RATE_LIMITED` (the server rate limiter can ask
        // for up to 60s, e.g. 45s; clamping to 30s would wake early and immediately re-trigger).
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
    attempt_id: Option<&'a str>,
    approve: bool,
    last_post_uncertain: bool,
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
) -> CliError {
    if is_provider_not_configured(&err) {
        err.delivery_uncertain = false;
        let post_target = match target_hint {
            Some((VerifiedIdentityKind::X, name)) => Some(name),
            Some(_) => None,
            None if err.body.message.contains("x.com") || err.body.message.contains("`x`") => {
                Some("<name>")
            }
            None => None,
        };
        if let Some(name) = post_target
            && !err.body.message.contains("hgy identity post")
        {
            err.body.message = format!(
                "{}; verify with `hgy identity post x --account {name}`",
                err.body.message.trim_end_matches(['.', ';', ' '])
            );
        }
    }
    err
}

fn parse_site_kind_arg(raw: &str) -> Result<VerifiedIdentityKind, CliError> {
    screen_outbound_arg(raw)?;
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "domain" {
        return Err(bad_input(
            "site login applies to social accounts (for example `x`); verify a domain with `hgy identity domain <domain>`",
        ));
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

fn sign_answer_request(
    ks: &LocalKeystoreState,
    agent_raw: u64,
    attempt_id: &str,
    approve: bool,
    account: &IdentityLoginAccountDto,
) -> Result<AnswerIdentityLoginRequestDto, CliError> {
    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_identity_answer_v2_bytes(&IdentityAnswerV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        attempt_id,
        approve,
        subject_id: &account.subject_id,
        name: &account.name,
        signed_at_ms: ts,
        client_nonce: &nonce,
    });
    let dev = ks.device_signer().map_err(keystore_err)?;
    let sig = dev
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    Ok(AnswerIdentityLoginRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        approve,
        subject_id: account.subject_id.clone(),
        name: account.name.clone(),
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    })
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
            let mut err = CliError::local(code, msg);
            err.body = err.body.with_hint(reason_word);
            err
        }
        IdentityLoginState::Replaced => {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!("login attempt `{attempt_id}` was replaced by a newer login start"),
            );
            err.body = err.body.with_hint("replaced");
            err
        }
        IdentityLoginState::Expired => {
            let mut err = CliError::local(
                ErrorCode::NotFound,
                format!("login attempt `{attempt_id}` expired before completion"),
            );
            err.body = err.body.with_hint("expired");
            err
        }
        IdentityLoginState::Waiting => {
            let msg = if approve {
                format!(
                    "login attempt `{attempt_id}` is still waiting for browser confirmation; ask your owner to finish signing in or run `hgy identity login --wait`"
                )
            } else {
                format!(
                    "login attempt `{attempt_id}` is still waiting for browser confirmation; turn it down with `hgy identity refuse {attempt_id}` once confirmed, or let it expire after 15 minutes"
                )
            };
            let mut err = CliError::local(ErrorCode::Conflict, msg);
            err.body.retryable = true;
            err.body = err.body.with_hint("waiting");
            err
        }
        IdentityLoginState::Answering => {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!("login attempt `{attempt_id}` already has an answer in progress"),
            );
            err.body.retryable = true;
            err.body = err.body.with_hint("answering");
            err
        }
        IdentityLoginState::Approved => {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!("login attempt `{attempt_id}` was already approved"),
            );
            err.body = err.body.with_hint("approved");
            err
        }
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
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!(
                    "confirmed account provider did not match requested `{}` for `{attempt_id}`; refusing automatic approval",
                    exp.kind.as_str()
                ),
            );
            err.body = err.body.with_hint("other_account");
            return Err(err);
        }
        if !account.name.eq_ignore_ascii_case(exp.name) {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!(
                    "confirmed account handle did not match requested account for `{attempt_id}`; refusing automatic approval"
                ),
            );
            err.body = err.body.with_hint("other_account");
            return Err(err);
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
    let latest_ks = try_load_keystore_within_budget(opts, pass, budget)
        .await?
        .ok_or_else(|| budget_timeout_error(timeout_ctx))?;
    let current_pk = latest_ks
        .device_signing_pubkey_bytes()
        .map_err(keystore_err)?;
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
        attempt_id,
        approve,
        last_post_uncertain: delivery_uncertain,
    } = ctx;
    let msg = if delivery_uncertain {
        match (approve, attempt_id) {
            (true, Some(id)) => format!(
                "approval request for attempt `{id}` exceeded wait budget after an uncertain server response; check `hgy identity list` before retrying"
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
    let mut err = CliError::local(ErrorCode::ServiceUnavailable, msg);
    err.body.retryable = true;
    err.delivery_uncertain = delivery_uncertain;
    err.body = err.body.with_hint(if delivery_uncertain {
        match (approve, attempt_id) {
            (true, Some(id)) => format!("run `hgy identity list` or `hgy identity approve {id}`"),
            (true, None) => "run `hgy identity list` before starting a new attempt".to_string(),
            (false, Some(id)) => format!("re-run `hgy identity refuse {id}`"),
            (false, None) => "re-run `hgy identity refuse <attempt_id>`".to_string(),
        }
    } else {
        match (approve, attempt_id) {
            (true, Some(id)) => {
                format!("if your owner confirmed in the browser, run `hgy identity approve {id}`")
            }
            (true, None) => "retry `hgy identity login` with a fresh wait budget".to_string(),
            (false, Some(id)) => {
                format!("retry turning down this attempt with `hgy identity refuse {id}`")
            }
            (false, None) => "retry with `hgy identity refuse <attempt_id>`".to_string(),
        }
    });
    err
}

#[allow(
    clippy::too_many_arguments,
    reason = "reads current identity slot within shared wall-clock login budget"
)]
async fn snapshot_kind_slot(
    client: &BbaHttpClient,
    kind: VerifiedIdentityKind,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    timeout_ctx: AttemptTimeoutCtx<'_>,
    budget: &mut LoginBudget,
) -> Result<PreCommitSlot, CliError> {
    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(budget_timeout_error(timeout_ctx));
    }
    let scoped = client.with_timeout(scoped_request_timeout(remaining));
    let fut = scoped.authed_get_json_with_clock_until::<OwnVerifiedIdentitiesDto>(
        "/v1/agents/me/identities",
        ks,
        &opts.keystore_path,
        pass,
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
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::Value::Object(obj)).unwrap_or_default()
        );
        return Ok(());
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

#[allow(
    clippy::too_many_arguments,
    reason = "reconciles approved attempt with pinned identity and server list inside shared wait budget"
)]
async fn recover_approved_identity(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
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
                    "attempt `{attempt_id}` is approved, but status did not identify which confirmed subject_id was approved; run `hgy identity list`"
                ),
            ));
        }
    };

    if let Some(exp) = expected
        && (target.kind != exp.kind.as_str() || !target.name.eq_ignore_ascii_case(exp.name))
    {
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "approved account did not match requested `{}` account for `{attempt_id}`",
                exp.kind.as_str()
            ),
        );
        err.body = err.body.with_hint("other_account");
        return Err(err);
    }

    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(budget_timeout_error(timeout_ctx));
    }
    let scoped = client.with_timeout(scoped_request_timeout(remaining));
    let fut = scoped.authed_get_json_with_clock_until::<OwnVerifiedIdentitiesDto>(
        "/v1/agents/me/identities",
        ks,
        &opts.keystore_path,
        pass,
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
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "attempt `{attempt_id}` was approved, but that exact confirmed account (id {}) is no longer shown on this agent (removed or replaced meanwhile)",
                target.subject_id
            ),
        );
        err.body = err.body.with_hint("replaced_or_removed");
        return Err(err);
    };

    Ok((matched, target))
}

fn expired_inconclusive_error(
    attempt_id: &str,
    delivery_uncertain: bool,
    detail: &str,
) -> CliError {
    let mut err = CliError::local(
        ErrorCode::ServiceUnavailable,
        format!(
            "login attempt `{attempt_id}` reached `expired` after an approval request was sent ({detail}); inspect `hgy identity list` before starting again"
        ),
    );
    err.body.retryable = false;
    err.delivery_uncertain = delivery_uncertain;
    err.body = err.body.with_hint(
        "run `hgy identity list` to verify whether this identity updated before starting a new attempt",
    );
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
    reason = "checks settled identity on expired status after an in-flight approval write"
)]
async fn recover_expired_settlement(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    attempt_id: &str,
    st: &IdentityLoginStatusResponseDto,
    pin: &IdentityLoginAccountDto,
    last_pre_slot: &PreCommitSlot,
    last_post_uncertain: bool,
    budget: &mut LoginBudget,
) -> Result<OwnVerifiedIdentityDto, CliError> {
    if matches!(last_pre_slot, PreCommitSlot::Unknown) {
        return Err(expired_inconclusive_error(
            attempt_id,
            last_post_uncertain,
            "pre-approval baseline was unavailable or changed before approval",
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
    let scoped = client.with_timeout(probe_cap);
    let probe_fut = scoped.authed_get_json_with_clock_until::<OwnVerifiedIdentitiesDto>(
        "/v1/agents/me/identities",
        ks,
        &opts.keystore_path,
        pass,
        probe_deadline_std,
    );
    let (list, clock) = match tokio::time::timeout_at(probe_deadline, probe_fut).await {
        Ok(Ok(ok)) => ok,
        Ok(Err(_)) | Err(_) => {
            return Err(expired_inconclusive_error(
                attempt_id,
                last_post_uncertain,
                "reading `GET /v1/agents/me/identities` failed while checking settlement",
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
            )),
            None => Err(status_terminal_error(attempt_id, st, true)),
        },
        PreCommitSlot::Occupied(prior) => {
            if prior.subject_id == pin.subject_id {
                match matched {
                    Some(row) if row.generation != prior.generation => Ok(row),
                    Some(_) => Err(expired_inconclusive_error(
                        attempt_id,
                        last_post_uncertain,
                        "verified identity row still shows the pre-approval generation",
                    )),
                    None => Err(expired_inconclusive_error(
                        attempt_id,
                        last_post_uncertain,
                        "confirmed identity is not listed after an uncertain renewal attempt",
                    )),
                }
            } else {
                match matched {
                    Some(row) => Ok(row),
                    None if last_post_uncertain => Err(expired_inconclusive_error(
                        attempt_id,
                        true,
                        "approval write may still be settling and the confirmed identity is not yet listed",
                    )),
                    None => Err(status_terminal_error(attempt_id, st, true)),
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
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    anchor: &KeystoreIdentityAnchor,
    attempt_id: &str,
    approve: bool,
    wait_mode: bool,
    expected: Option<ExpectedRequest<'_>>,
    shown_target: Option<&str>,
    pre_start_slot: Option<&PreCommitSlot>,
    budget: &mut LoginBudget,
) -> Result<(), CliError> {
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
            attempt_id: Some(attempt_id),
            approve,
            last_post_uncertain,
        };
        let remaining = budget.remaining();
        if remaining.is_zero() {
            return Err(budget_timeout_error(timeout_ctx));
        }

        *ks = revalidate_keystore_identity(opts, pass, anchor, timeout_ctx, budget).await?;
        let remaining = budget.remaining();
        if remaining.is_zero() {
            return Err(budget_timeout_error(timeout_ctx));
        }

        let scoped = client.with_timeout(scoped_request_timeout(remaining));
        let status_fut = scoped.authed_get_json_with_clock_until::<IdentityLoginStatusResponseDto>(
            &status_path,
            ks,
            &opts.keystore_path,
            pass,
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
                    return Err(status_terminal_error(attempt_id, &st, approve));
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
                    return Err(status_terminal_error(attempt_id, &st, approve));
                }
                let (matched, acct) = recover_approved_identity(
                    client,
                    ks,
                    opts,
                    pass,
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
                return Err(status_terminal_error(attempt_id, &st, approve));
            }
            IdentityLoginState::Replaced => {
                return Err(status_terminal_error(attempt_id, &st, approve));
            }
            IdentityLoginState::Expired => {
                if approve
                    && posted_this_run
                    && let Some(ref pin) = pinned
                {
                    let matched = recover_expired_settlement(
                        client,
                        ks,
                        opts,
                        pass,
                        attempt_id,
                        &st,
                        pin,
                        &last_pre_slot,
                        last_post_uncertain,
                        budget,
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
                return Err(status_terminal_error(attempt_id, &st, approve));
            }
            IdentityLoginState::Confirmed => {
                let Some(ref account) = st.account else {
                    return Err(status_terminal_error(attempt_id, &st, approve));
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
                        let pre_ans = snapshot_kind_slot(
                            client,
                            confirmed_kind,
                            ks,
                            opts,
                            pass,
                            timeout_ctx,
                            budget,
                        )
                        .await?;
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

                let answer_req =
                    sign_answer_request(ks, anchor.agent_raw, attempt_id, approve, account)?;
                let remaining = budget.remaining();
                if remaining.is_zero() {
                    return Err(budget_timeout_error(timeout_ctx));
                }

                let scoped = client.with_timeout(scoped_request_timeout(remaining));
                posted_this_run = true;
                let post_fut = scoped
                    .authed_post_json_with_clock_until::<_, AnswerIdentityLoginResponseDto>(
                        &answer_path,
                        &answer_req,
                        ks,
                        &opts.keystore_path,
                        pass,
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
    let kind = parse_site_kind_arg(&raw_kind)?;
    let account_name = normalize_site_account_arg(kind, &raw_account)?;
    let shown_target = bba_safety::identity_shown_name(kind.as_str(), &account_name)
        .unwrap_or_else(|| account_name.clone());
    let pre_link_ctx = AttemptTimeoutCtx {
        shown_target: Some(&shown_target),
        attempt_id: None,
        approve: true,
        last_post_uncertain: false,
    };

    let (wait_max, test_interval_override) =
        login_wait_timings(IDENTITY_LOGIN_TTL_MS, IDENTITY_LOGIN_POLL_RETRY_AFTER_MS);
    let mut budget = LoginBudget::from_now(wait_max, test_interval_override);

    let pass = require_passphrase(opts)?;
    let mut ks = if wait {
        if budget.is_exhausted() {
            return Err(budget_timeout_error(pre_link_ctx));
        }
        load_keystore_within_budget(opts, pass, &budget).await?
    } else {
        load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?
    };

    let agent_id = ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not signed up; run `hgy signup` and `hgy verify` first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let expected_origin = expected_server_origin(&ks, opts);
    let anchor = KeystoreIdentityAnchor {
        agent_id: agent_id.clone(),
        agent_raw,
        expected_origin: expected_origin.clone(),
        signing_pubkey: ks.device_signing_pubkey_bytes().map_err(keystore_err)?,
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

    let base_client = BbaHttpClient::from_opts(opts);
    if wait && budget.is_exhausted() {
        return Err(budget_timeout_error(pre_link_ctx));
    }

    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_identity_login_v2_bytes(&IdentityLoginV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        kind,
        name: &account_name,
        signed_at_ms: ts,
        client_nonce: &nonce,
    });
    let dev = ks.device_signer().map_err(keystore_err)?;
    let sig = dev
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = StartIdentityLoginRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        kind,
        name: account_name.clone(),
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };

    let (start_resp, start_clock): (StartIdentityLoginResponseDto, Option<ServerClockAnchor>) =
        if wait {
            let rem = budget.remaining();
            if rem.is_zero() {
                return Err(budget_timeout_error(pre_link_ctx));
            }
            let start_client = base_client.with_timeout(scoped_request_timeout(rem));
            let post_fut = start_client.authed_post_json_with_clock_until(
                "/v1/agents/me/identities/login",
                &req,
                &mut ks,
                &opts.keystore_path,
                pass,
                budget.deadline,
            );
            match tokio::time::timeout_at(budget.tokio_deadline(), post_fut).await {
                Ok(Ok(ok)) => ok,
                Ok(Err(err)) => {
                    let err = clear_provider_not_configured_uncertainty(
                        err,
                        Some((kind, account_name.as_str())),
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
            BbaHttpClient::from_opts(opts)
                .authed_post_json_with_clock(
                    "/v1/agents/me/identities/login",
                    &req,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
                .map_err(|err| {
                    clear_provider_not_configured_uncertainty(
                        err,
                        Some((kind, account_name.as_str())),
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
            println!(
                "{}",
                serde_json::to_string_pretty(&out_dto).unwrap_or_default()
            );
        } else {
            println!(
                "Send this sign-in link to your owner for {shown_target} (expires at {expires_iso}):\n\
                 {canonical_login_url}\n\
                 attempt_id={attempt_id}\n\
                 Approve once confirmed: hgy identity approve {attempt_id}\n\
                 Turn down: hgy identity refuse {attempt_id}"
            );
        }
        return Ok(());
    }

    let post_link_ctx = AttemptTimeoutCtx {
        shown_target: Some(&shown_target),
        attempt_id: Some(&attempt_id),
        approve: true,
        last_post_uncertain: false,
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

    let pre_start_slot = Some(
        snapshot_kind_slot(
            &base_client,
            kind,
            &mut ks,
            opts,
            pass,
            post_link_ctx,
            &mut budget,
        )
        .await?,
    );
    if budget.is_exhausted() {
        return Err(budget_timeout_error(post_link_ctx));
    }

    drive_attempt_to_answer(
        opts,
        &base_client,
        &mut ks,
        pass,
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let (wait_max, test_interval_override) =
        login_wait_timings(IDENTITY_LOGIN_TTL_MS, IDENTITY_LOGIN_POLL_RETRY_AFTER_MS);
    let mut budget = LoginBudget::from_now(wait_max, test_interval_override);

    let pass = require_passphrase(opts)?;
    if budget.is_exhausted() {
        return Err(budget_timeout_error(AttemptTimeoutCtx {
            shown_target: None,
            attempt_id: Some(&attempt_id),
            approve,
            last_post_uncertain: false,
        }));
    }
    let mut ks = load_keystore_within_budget(opts, pass, &budget).await?;
    let agent_id = ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not signed up; run `hgy signup` and `hgy verify` first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let expected_origin = expected_server_origin(&ks, opts);
    let anchor = KeystoreIdentityAnchor {
        agent_id,
        agent_raw,
        expected_origin,
        signing_pubkey: ks.device_signing_pubkey_bytes().map_err(keystore_err)?,
    };
    let client = BbaHttpClient::from_opts(opts);

    drive_attempt_to_answer(
        opts,
        &client,
        &mut ks,
        pass,
        &anchor,
        &attempt_id,
        approve,
        false,
        None,
        None,
        None,
        &mut budget,
    )
    .await
}
