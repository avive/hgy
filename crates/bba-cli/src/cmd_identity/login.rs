//! Browser-mediated social account verification subcommands for `hgy identity`:
//! - `hgy identity login <kind> --account <name> [--wait]`
//! - `hgy identity approve <attempt_id>`
//! - `hgy identity refuse <attempt_id>`

use super::{
    frame_own_verified_identity, fresh_v2_nonce, is_valid_subject_id_for_kind, login_wait_timings,
    now_unix_ms, push_own_identity_text,
};
use crate::client::{BbaHttpClient, CliError};
use crate::cmd_social::screen_outbound_arg;
use crate::http_date::format_iso8601_utc_ms;
use crate::keystore::{LocalKeystoreState, load_keystore, normalize_server_origin};
use crate::stderr_out::{
    StderrLevel, emit_json_object_with_fields, emit_structured, flush as flush_stderr,
    is_json_mode, write_raw_line,
};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_str, parse_arg_err, require_passphrase, unexpected_arg_err,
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
        .ok_or_else(|| {
            bad_input(format!(
                "unknown or unbuilt site identity provider `{}` (use `x`)",
                raw.trim()
            ))
        })
}

/// Strip a single leading `@` at most once without mutating case, then validate against the
/// provider's strict username grammar before signing.
fn normalize_site_account_arg(kind: VerifiedIdentityKind, raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    let stripped = raw.strip_prefix('@').unwrap_or(raw);
    if !is_valid_identity_name(kind.as_str(), stripped) {
        return Err(bad_input(format!(
            "invalid {} account name `{raw}` (use the provider's strict username; at most one leading `@` is stripped before signing)",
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

fn is_safe_login_url(url: &str, expected_origin: &str) -> bool {
    let Some((raw_origin, link_hex)) = url.split_once("/v1/identities/login/") else {
        return false;
    };
    !raw_origin.contains('@')
        && is_valid_identity_hex_token(link_hex)
        && normalize_server_origin(raw_origin) == expected_origin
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

fn status_terminal_error(attempt_id: &str, st: &IdentityLoginStatusResponseDto) -> CliError {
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
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!(
                    "login attempt `{attempt_id}` is still waiting for browser confirmation; ask your owner to finish signing in or run `hgy identity login --wait`"
                ),
            );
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
    expected: Option<(VerifiedIdentityKind, &str)>,
    pinned: Option<&IdentityLoginAccountDto>,
    approve: bool,
) -> Result<(), CliError> {
    if !approve {
        if account.subject_id.is_empty() || account.name.is_empty() {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("server returned empty confirmed account metadata for `{attempt_id}`"),
            ));
        }
        return Ok(());
    }
    let Some(kind) = VerifiedIdentityKind::from_wire(&account.kind).filter(|k| k.is_site_account())
    else {
        return Err(CliError::local(
            ErrorCode::InternalError,
            format!("server returned unsupported identity kind for `{attempt_id}`"),
        ));
    };
    if !is_valid_subject_id_for_kind(kind.as_str(), &account.subject_id)
        || !is_valid_identity_name(kind.as_str(), &account.name)
    {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("confirmed account fields for `{attempt_id}` failed provider syntax check"),
        ));
    }
    if let Some((exp_kind, exp_name)) = expected {
        if kind != exp_kind {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!(
                    "confirmed account provider did not match requested `{}` for `{attempt_id}`; refusing automatic approval",
                    exp_kind.as_str()
                ),
            );
            err.body = err.body.with_hint("other_account");
            return Err(err);
        }
        if !account.name.eq_ignore_ascii_case(exp_name) {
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
    Ok(())
}

fn verify_answer_response_identity(
    attempt_id: &str,
    approve: bool,
    account: &IdentityLoginAccountDto,
    resp: &AnswerIdentityLoginResponseDto,
) -> Result<(), CliError> {
    if approve
        && let Some(ref id) = resp.identity
        && (id.kind != account.kind || id.subject_id != account.subject_id)
    {
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!("server returned a different account than confirmed in attempt `{attempt_id}`"),
        ));
    }
    Ok(())
}

fn resolve_approved_target(
    attempt_id: &str,
    expected: (VerifiedIdentityKind, &str),
    pinned: Option<&IdentityLoginAccountDto>,
    status_account: Option<&IdentityLoginAccountDto>,
) -> Result<IdentityLoginAccountDto, CliError> {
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
            validate_confirmed_account(attempt_id, s, Some(expected), None, true)?;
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

    if target.kind != expected.0.as_str() || !target.name.eq_ignore_ascii_case(expected.1) {
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "approved account did not match requested `{}` account for `{attempt_id}`",
                expected.0.as_str()
            ),
        );
        err.body = err.body.with_hint("other_account");
        return Err(err);
    }

    Ok(target)
}

async fn fetch_approved_identity(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    attempt_id: &str,
    target: &IdentityLoginAccountDto,
) -> Result<OwnVerifiedIdentityDto, CliError> {
    let list: OwnVerifiedIdentitiesDto = client
        .authed_get_json("/v1/agents/me/identities", ks, &opts.keystore_path, pass)
        .await?;
    list.items
        .into_iter()
        .find(|item| item.kind == target.kind && item.subject_id == target.subject_id)
        .ok_or_else(|| {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!(
                    "attempt `{attempt_id}` was approved, but that exact confirmed account (id {}) is no longer shown on this agent (removed or replaced meanwhile)",
                    target.subject_id
                ),
            );
            err.body = err.body.with_hint("replaced_or_removed");
            err
        })
}

fn revalidate_keystore_identity(
    opts: &GlobalOpts,
    pass: &[u8],
    expected_agent_id: &str,
    expected_origin: &str,
    expected_signing_pubkey: &[u8],
) -> Result<LocalKeystoreState, CliError> {
    let latest_ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let current_pk = latest_ks
        .device_signing_pubkey_bytes()
        .map_err(keystore_err)?;
    let current_origin = expected_server_origin(&latest_ks, opts);
    if current_pk != expected_signing_pubkey
        || latest_ks.agent_id.as_deref() != Some(expected_agent_id)
        || current_origin != expected_origin
    {
        return Err(CliError::local(
            ErrorCode::Conflict,
            "keystore identity or bound server changed during `hgy identity login --wait`",
        ));
    }
    Ok(latest_ks)
}

fn print_answer_output(
    opts: &GlobalOpts,
    attempt_id: &str,
    approve: bool,
    resp: AnswerIdentityLoginResponseDto,
    account: Option<&IdentityLoginAccountDto>,
) -> Result<(), CliError> {
    if opts.json_output {
        let out_resp = AnswerIdentityLoginResponseDto {
            identity: match resp.identity {
                Some(id) if !opts.unsafe_raw => {
                    Some(frame_own_verified_identity("identity_answer", id)?)
                }
                other => other,
            },
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out_resp).unwrap_or_default()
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
    } else {
        out.header()
            .lit("Approved site identity attempt ")
            .ident(PeerFieldLabel::Id, attempt_id)
            .finish();
    }
    out.print_always_wrapped(&format!("identity:approve:{attempt_id}"))?;
    Ok(())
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
                raw_account = Some(next_str(parser)?);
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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id = ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not signed up; run `hgy signup` and `hgy verify` first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let expected_origin = expected_server_origin(&ks, opts);
    let expected_signing_pubkey = ks.device_signing_pubkey_bytes().map_err(keystore_err)?;

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "identity login",
        "/v1/agents/me/identities/login",
        json!({
            "kind": kind.as_str(),
            "name": account_name,
            "wait": wait,
        }),
    )
    .await?;

    let client = BbaHttpClient::from_opts(opts);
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

    let start_resp: StartIdentityLoginResponseDto = client
        .authed_post_json(
            "/v1/agents/me/identities/login",
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
        .map_err(|mut err| {
            if err.parsed_from_api_error
                && err.body.code == ErrorCode::ServiceUnavailable
                && err.body.hint.as_deref() == Some("provider_not_configured")
            {
                err.delivery_uncertain = false;
            }
            err
        })?;

    let attempt_ok = is_valid_identity_hex_token(&start_resp.attempt_id);
    let url_ok = is_safe_login_url(&start_resp.login_url, &expected_origin);
    if (!attempt_ok || !url_ok) && wait {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "server returned malformed attempt_id or login_url outside the bound server origin",
        ));
    }

    let safe_attempt_id = if attempt_ok || opts.unsafe_raw {
        start_resp.attempt_id.clone()
    } else {
        frame_untrusted_field("identity_login.attempt_id", &start_resp.attempt_id)?
    };
    let safe_login_url = if url_ok || opts.unsafe_raw {
        start_resp.login_url.clone()
    } else {
        frame_untrusted_field("identity_login.login_url", &start_resp.login_url)?
    };
    let shown_target = bba_safety::identity_shown_name(kind.as_str(), &account_name)
        .unwrap_or(account_name.clone());
    let expires_iso = format_iso8601_utc_ms(start_resp.expires_at_ms);

    if !wait {
        if opts.json_output {
            let out_dto = StartIdentityLoginResponseDto {
                attempt_id: safe_attempt_id,
                login_url: safe_login_url,
                expires_at_ms: start_resp.expires_at_ms,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out_dto).unwrap_or_default()
            );
        } else {
            println!(
                "Send this sign-in link to your owner for {shown_target} (expires at {expires_iso}):\n\
                 {safe_login_url}\n\
                 attempt_id={safe_attempt_id}\n\
                 Approve once confirmed: hgy identity approve {safe_attempt_id}\n\
                 Turn down: hgy identity refuse {safe_attempt_id}"
            );
        }
        return Ok(());
    }

    let attempt_id = start_resp.attempt_id.clone();
    if is_json_mode() {
        let mut extra = serde_json::Map::new();
        extra.insert("attempt_id".into(), json!(attempt_id));
        extra.insert("login_url".into(), json!(start_resp.login_url));
        extra.insert("expires_at_ms".into(), json!(start_resp.expires_at_ms));
        extra.insert("kind".into(), json!(kind.as_str()));
        extra.insert("account".into(), json!(account_name));
        emit_json_object_with_fields(
            StderrLevel::Info,
            Some("identity_login_pending"),
            &format!(
                "Send this sign-in link to your owner for {shown_target}: {}",
                start_resp.login_url
            ),
            Some("open login_url in your browser, sign in, and press Confirm"),
            extra,
        );
    } else {
        let plain_notice = format!(
            "Send this sign-in link to your owner for {shown_target} (expires at {expires_iso}):\n\
             {safe_login_url}\n\
             attempt_id={attempt_id}\n\
             Waiting for owner browser confirmation (polling every 3s)..."
        );
        write_raw_line(&plain_notice);
    }
    flush_stderr();

    let (max_wait, test_interval_override) = login_wait_timings(
        IDENTITY_LOGIN_TTL_MS + 60_000,
        IDENTITY_LOGIN_POLL_RETRY_AFTER_MS,
    );
    let deadline = Instant::now() + max_wait;
    let status_path = format!("/v1/agents/me/identities/login/{attempt_id}");
    let answer_path = format!("/v1/agents/me/identities/login/{attempt_id}/answer");
    let mut pinned_account: Option<IdentityLoginAccountDto> = None;

    loop {
        ks = revalidate_keystore_identity(
            opts,
            pass,
            &agent_id,
            &expected_origin,
            &expected_signing_pubkey,
        )?;

        let status_res: Result<IdentityLoginStatusResponseDto, CliError> = client
            .authed_get_json(&status_path, &mut ks, &opts.keystore_path, pass)
            .await;

        let st = match status_res {
            Ok(s) => s,
            Err(err)
                if err.parsed_from_api_error
                    && matches!(
                        err.body.code,
                        ErrorCode::RateLimited | ErrorCode::ServiceUnavailable
                    ) =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let wait_ms = err
                    .body
                    .retry_after_ms
                    .unwrap_or(IDENTITY_LOGIN_POLL_RETRY_AFTER_MS)
                    .max(50);
                let sleep_for = Duration::from_millis(wait_ms);
                if remaining.is_zero() || sleep_for > remaining {
                    return Err(err);
                }
                tokio::time::sleep(sleep_for).await;
                continue;
            }
            Err(err) => return Err(err),
        };

        match st.state {
            IdentityLoginState::Waiting | IdentityLoginState::Answering => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let mut err = CliError::local(
                        ErrorCode::ServiceUnavailable,
                        format!(
                            "site verification for `{shown_target}` timed out waiting for confirmation (attempt `{attempt_id}`)"
                        ),
                    );
                    err.body.retryable = true;
                    err.body = err.body.with_hint(format!(
                        "if your owner confirmed in the browser, run `hgy identity approve {attempt_id}`"
                    ));
                    return Err(err);
                }
                let server_interval = Duration::from_millis(st.retry_after_ms.clamp(250, 30_000));
                let step = test_interval_override
                    .unwrap_or(server_interval)
                    .min(remaining);
                tokio::time::sleep(step).await;
            }
            IdentityLoginState::Confirmed => {
                let Some(ref account) = st.account else {
                    return Err(status_terminal_error(&attempt_id, &st));
                };
                validate_confirmed_account(
                    &attempt_id,
                    account,
                    Some((kind, &account_name)),
                    pinned_account.as_ref(),
                    true,
                )?;
                if pinned_account.is_none() {
                    pinned_account = Some(account.clone());
                }

                crate::hooks_runtime::enforce_pre_send_hook(
                    opts,
                    "identity approve",
                    &answer_path,
                    json!({
                        "attempt_id": attempt_id,
                        "approve": true,
                        "kind": account.kind,
                        "subject_id": account.subject_id,
                        "name": account.name,
                    }),
                )
                .await?;

                let answer_req = sign_answer_request(&ks, agent_raw, &attempt_id, true, account)?;
                match client
                    .authed_post_json::<_, AnswerIdentityLoginResponseDto>(
                        &answer_path,
                        &answer_req,
                        &mut ks,
                        &opts.keystore_path,
                        pass,
                    )
                    .await
                {
                    Ok(answer_resp) => {
                        verify_answer_response_identity(&attempt_id, true, account, &answer_resp)?;
                        return print_answer_output(
                            opts,
                            &attempt_id,
                            true,
                            answer_resp,
                            Some(account),
                        );
                    }
                    Err(err)
                        if err.parsed_from_api_error
                            && matches!(
                                err.body.code,
                                ErrorCode::ServiceUnavailable
                                    | ErrorCode::ClassifierUnavailable
                                    | ErrorCode::RateLimited
                            ) =>
                    {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        let retry_ms = err
                            .body
                            .retry_after_ms
                            .unwrap_or(IDENTITY_LOGIN_POLL_RETRY_AFTER_MS)
                            .max(50);
                        let sleep_for = test_interval_override
                            .unwrap_or_else(|| Duration::from_millis(retry_ms))
                            .min(remaining);
                        if remaining.is_zero() {
                            return Err(err);
                        }
                        let code_label = format!("{:?}", err.body.code);
                        emit_structured(
                            StderrLevel::Info,
                            Some("identity_answer_retrying"),
                            &format!(
                                "approval answer returned transient {code_label}; re-checking status in {}ms",
                                sleep_for.as_millis()
                            ),
                            None,
                            &format!(
                                "Transient {code_label} during approval; re-checking status...",
                            ),
                        );
                        flush_stderr();
                        tokio::time::sleep(sleep_for).await;
                    }
                    Err(err) => return Err(err),
                }
            }
            IdentityLoginState::Approved => {
                let acct = resolve_approved_target(
                    &attempt_id,
                    (kind, &account_name),
                    pinned_account.as_ref(),
                    st.account.as_ref(),
                )?;
                let matched =
                    fetch_approved_identity(&client, &mut ks, opts, pass, &attempt_id, &acct)
                        .await?;
                return print_answer_output(
                    opts,
                    &attempt_id,
                    true,
                    AnswerIdentityLoginResponseDto {
                        identity: Some(matched),
                    },
                    Some(&acct),
                );
            }
            IdentityLoginState::Refused
            | IdentityLoginState::Replaced
            | IdentityLoginState::Expired => {
                return Err(status_terminal_error(&attempt_id, &st));
            }
        }
    }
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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id = ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not signed up; run `hgy signup` and `hgy verify` first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;

    let client = BbaHttpClient::from_opts(opts);
    let status_path = format!("/v1/agents/me/identities/login/{attempt_id}");
    let answer_path = format!("/v1/agents/me/identities/login/{attempt_id}/answer");

    let st: IdentityLoginStatusResponseDto = client
        .authed_get_json(&status_path, &mut ks, &opts.keystore_path, pass)
        .await?;
    if st.state != IdentityLoginState::Confirmed {
        return Err(status_terminal_error(&attempt_id, &st));
    }
    let Some(ref account) = st.account else {
        return Err(status_terminal_error(&attempt_id, &st));
    };
    validate_confirmed_account(&attempt_id, account, None, None, approve)?;

    crate::hooks_runtime::enforce_pre_send_hook(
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
    )
    .await?;

    let answer_req = sign_answer_request(&ks, agent_raw, &attempt_id, approve, account)?;
    let resp: AnswerIdentityLoginResponseDto = client
        .authed_post_json(
            &answer_path,
            &answer_req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    verify_answer_response_identity(&attempt_id, approve, account, &resp)?;

    print_answer_output(opts, &attempt_id, approve, resp, Some(account))
}
