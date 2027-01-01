//! Open-source `hgy` CLI subcommands for Verified Identities (Design Docs 27 & 28):
//! - `hgy identity domain <domain> [--check [--wait]]` — print DNS TXT setup or verify (`POST /v1/agents/me/identities`, `bba-identity-domain-v2`)
//! - `hgy identity post <x|linkedin|website> --account <name> [--check [--url <address>]]` — posted-code social/website verification (`POST /v1/agents/me/identities/post`, `/post/check`)
//! - `hgy identity login <kind> --account <name> [--wait]` — start browser sign-in flow (`POST /v1/agents/me/identities/login`, `bba-identity-login-v2`)
//! - `hgy identity approve <attempt_id>` / `refuse <attempt_id>` — approve or refuse confirmed site account (`POST /v1/agents/me/identities/login/{attempt_id}/answer`, `bba-identity-answer-v2`)
//! - `hgy identity list` — list the calling agent's own verified identities (`GET /v1/agents/me/identities`)
//! - `hgy identity remove <domain|kind:id>` — read list first, then remove exact `(kind, subject_id, generation)` (`POST /v1/agents/me/identities/remove`, `bba-identity-remove-v2`)
//! - `hgy identity find <domain> [--after <agt_id>] [--limit <1..=64>]` — accountless lookup (`GET /v1/identities`)

mod login;
mod post;

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::screen_outbound_arg;
use crate::ctx::Ctx;
use crate::hooks_runtime::enforce_accountless_read_pre_send;
use crate::keystore::normalize_server_origin;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, device_signing_pubkey_in_worker, frame_untrusted_field,
    keystore_err, next_cmd_arg, next_str, parse_cli_id_arg, print_json, sign_request_in_worker,
    sign_request_with_device,
};
use bba_crypto::SigningAgent;
use bba_proto::{
    CheckIdentityRequestDto, CheckIdentityResponseDto, ErrorCode, IdKind, IdentityCheckResult,
    IdentityFailState, IdentityHolderDto, IdentityLookupDto, OwnVerifiedIdentitiesDto,
    OwnVerifiedIdentityDto, RemoveIdentityRequestDto, RemoveIdentityResponseDto,
    VerifiedIdentityKind, parse_identity_generation, parse_typed_id,
};
use bba_safety::normalize_identity_domain;
use serde_json::json;
use std::time::{Duration, Instant};

const DEFAULT_DOMAIN_WAIT_MAX_MS: u64 = 3_600_000;
const DEFAULT_DOMAIN_WAIT_INTERVAL_MS: u64 = 600_000;

pub(super) fn login_wait_timings(
    default_max_ms: u64,
    default_interval_ms: u64,
) -> (Duration, Option<Duration>) {
    #[cfg(feature = "test-doubles")]
    {
        let max_ms = std::env::var("HGY_TEST_IDENTITY_WAIT_MAX_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(default_max_ms);
        let interval = std::env::var("HGY_TEST_IDENTITY_WAIT_INTERVAL_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&ms| ms >= 1)
            .map(Duration::from_millis);
        let _ = default_interval_ms;
        (Duration::from_millis(max_ms), interval)
    }
    #[cfg(not(feature = "test-doubles"))]
    {
        let _ = default_interval_ms;
        (Duration::from_millis(default_max_ms), None)
    }
}

fn domain_wait_timings() -> (Duration, Duration) {
    #[cfg(feature = "test-doubles")]
    {
        let max_ms = std::env::var("HGY_TEST_IDENTITY_WAIT_MAX_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&ms| ms >= 1)
            .unwrap_or(DEFAULT_DOMAIN_WAIT_MAX_MS);
        let interval_ms = std::env::var("HGY_TEST_IDENTITY_WAIT_INTERVAL_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&ms| ms >= 1)
            .unwrap_or(DEFAULT_DOMAIN_WAIT_INTERVAL_MS);
        (
            Duration::from_millis(max_ms),
            Duration::from_millis(interval_ms),
        )
    }
    #[cfg(not(feature = "test-doubles"))]
    {
        (
            Duration::from_millis(DEFAULT_DOMAIN_WAIT_MAX_MS),
            Duration::from_millis(DEFAULT_DOMAIN_WAIT_INTERVAL_MS),
        )
    }
}

fn check_result_wire(result: IdentityCheckResult) -> &'static str {
    match result {
        IdentityCheckResult::Verified => "verified",
        IdentityCheckResult::NotFound => "not_found",
        IdentityCheckResult::NamesOtherAgent => "names_other_agent",
        IdentityCheckResult::Unreachable => "unreachable",
    }
}

fn fail_state_wire(state: IdentityFailState) -> &'static str {
    match state {
        IdentityFailState::Absent => "absent",
        IdentityFailState::Unreachable => "unreachable",
    }
}

pub(super) fn is_valid_subject_id_for_kind(kind: &str, subject_id: &str) -> bool {
    bba_safety::is_valid_identity_subject(kind, subject_id)
}

pub(super) fn frame_own_verified_identity(
    source_prefix: &str,
    mut item: OwnVerifiedIdentityDto,
) -> Result<OwnVerifiedIdentityDto, CliError> {
    let raw_kind = item.kind.clone();
    let kind_known = VerifiedIdentityKind::from_wire(&raw_kind).is_some();
    let subject_ok = kind_known && is_valid_subject_id_for_kind(&raw_kind, &item.subject_id);
    let name_ok =
        kind_known && crate::text_fence::is_safe_verified_identity_name(&raw_kind, &item.name);
    let url_ok = kind_known
        && crate::text_fence::is_safe_verified_identity_url(&raw_kind, &item.name, &item.url);
    if !kind_known {
        item.kind = frame_untrusted_field(&format!("{source_prefix}.kind"), &item.kind)?;
    }
    if !subject_ok {
        item.subject_id =
            frame_untrusted_field(&format!("{source_prefix}.subject_id"), &item.subject_id)?;
    }
    if !name_ok {
        item.name = frame_untrusted_field(&format!("{source_prefix}.name"), &item.name)?;
    }
    if !url_ok {
        item.url = frame_untrusted_field(&format!("{source_prefix}.url"), &item.url)?;
    }
    if parse_identity_generation(&item.generation).is_err() {
        item.generation =
            frame_untrusted_field(&format!("{source_prefix}.generation"), &item.generation)?;
    }
    Ok(item)
}

fn frame_identity_lookup(
    mut dto: IdentityLookupDto,
    unsafe_raw: bool,
) -> Result<IdentityLookupDto, CliError> {
    if unsafe_raw {
        return Ok(dto);
    }
    if let Some(nc) = dto.next_cursor.as_deref()
        && !crate::text_fence::is_safe_typed_id(IdKind::Agent, nc)
    {
        dto.next_cursor = Some(frame_untrusted_field("identity_lookup:next_cursor", nc)?);
    }
    for (idx, holder) in dto.items.iter_mut().enumerate() {
        if !crate::text_fence::is_safe_typed_id(IdKind::Agent, &holder.agent_id) {
            holder.agent_id = frame_untrusted_field(
                &format!("identity_lookup:item[{idx}].agent_id"),
                &holder.agent_id,
            )?;
        }
        if let Some(username) = holder.username.take() {
            holder.username = Some(crate::untrusted_fields::frame_or_plain_username(
                &format!("identity_lookup:item[{idx}].username"),
                &username,
                false,
            )?);
        }
    }
    Ok(dto)
}

pub(super) fn push_own_identity_text(out: &mut TextOutputBuilder, item: &OwnVerifiedIdentityDto) {
    let mut h = out.header();
    if !h.verified_identity_mark("", &item.kind, &item.name, &item.url, item.checked_at_ms) {
        if VerifiedIdentityKind::from_wire(&item.kind).is_some() {
            h.ident(PeerFieldLabel::Kind, &item.kind);
        } else {
            h.lit("[unsafe_kind]");
            h.queue_invalid(PeerFieldLabel::Kind, &item.kind);
        }
        h.lit(" ");
        if crate::text_fence::is_safe_verified_identity_name(&item.kind, &item.name) {
            h.ident(PeerFieldLabel::Target, &item.name);
        } else {
            h.queue_invalid(PeerFieldLabel::Target, &item.name);
            h.lit("[unsafe_name]");
        }
        if !crate::text_fence::is_safe_verified_identity_url(&item.kind, &item.name, &item.url) {
            h.queue_invalid(PeerFieldLabel::LinkUrl, &item.url);
        }
    }
    if is_valid_subject_id_for_kind(&item.kind, &item.subject_id) {
        if let Some(k) = VerifiedIdentityKind::from_wire(&item.kind)
            && k.is_site_account()
        {
            h.lit(" | subject=")
                .lit(k.as_str())
                .lit(":")
                .identity_subject(&item.kind, PeerFieldLabel::Target, &item.subject_id);
        } else {
            h.lit(" | subject=").identity_subject(
                &item.kind,
                PeerFieldLabel::Target,
                &item.subject_id,
            );
        }
    } else {
        h.lit(" | subject=[unsafe_subject]");
        h.queue_invalid(PeerFieldLabel::Target, &item.subject_id);
    }
    h.lit(" | verified=")
        .ts(item.verified_at_ms)
        .lit(" | checked=")
        .ts(item.checked_at_ms);
    if parse_identity_generation(&item.generation).is_ok() {
        h.lit(" | generation=")
            .ident(PeerFieldLabel::Id, &item.generation);
    } else {
        h.lit(" | generation=[unsafe_generation]");
        h.queue_invalid(PeerFieldLabel::Id, &item.generation);
    }
    if item.hidden {
        h.lit(" | hidden=true");
    }
    if let Some(fs) = item.fail_state {
        h.lit(" | fail_state=").lit(fail_state_wire(fs));
        if let Some(since) = item.fail_since_ms {
            h.lit(" (since ").ts(since).lit(")");
        }
    }
    h.finish();
}

fn parse_domain_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    normalize_identity_domain(raw).ok_or_else(|| {
        bad_input(
            "domain must be a public domain such as acme.com, at most 240 bytes, without a scheme, port, path or final dot; write a non-ASCII name in its xn-- form",
        )
    })
}

pub async fn cmd_identity(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "identity",
        "usage: hgy identity <domain|post|login|approve|refuse|list|remove|find> ...",
    )?;

    match action.as_str() {
        "domain" => cmd_identity_domain(opts, parser).await,
        "post" => post::cmd_identity_post(opts, parser).await,
        "login" => login::cmd_identity_login(opts, parser).await,
        "approve" => login::cmd_identity_answer(opts, parser, true).await,
        "refuse" => login::cmd_identity_answer(opts, parser, false).await,
        "list" | "ls" => cmd_identity_list(opts, parser).await,
        "remove" | "rm" => cmd_identity_remove(opts, parser).await,
        "find" => cmd_identity_find(opts, parser).await,
        other => Err(crate::help::unknown_group_subcommand_error(
            &["identity"],
            other,
            format!(
                "unknown identity action `{other}` (use domain, post, login, approve, refuse, list, remove, or find)"
            ),
        )),
    }
}

fn domain_wait_timeout_error(
    domain: &str,
    record_line: &str,
    last_result: Option<IdentityCheckResult>,
    uncertain_in_flight: bool,
    cmd_globals: &ResolvedCommandGlobals,
) -> CliError {
    let list_cmd = cmd_globals.format_cmd("identity list");
    let check_cmd = cmd_globals.format_cmd(&format!("identity domain {domain} --check"));
    if uncertain_in_flight {
        let mut err = CliError::local(
            ErrorCode::ServiceUnavailable,
            format!(
                "domain verification for `{domain}` timed out while a check request was in flight; it may already have completed on the server — inspect `{list_cmd}` before retrying"
            ),
        )
        .with_hint(format!(
            "run `{list_cmd}`; if `{domain}` is not listed, retry `{check_cmd}`"
        ));
        err.body.retryable = false;
        err.delivery_uncertain = true;
        err
    } else {
        let res_word = last_result.map_or("pending", check_result_wire);
        let mut err = CliError::local(
            ErrorCode::ServiceUnavailable,
            format!("domain verification for `{domain}` timed out with result `{res_word}`"),
        )
        .with_hint(format!(
            "ensure `{record_line}` is published and run `{check_cmd}`"
        ));
        err.body.retryable = true;
        err
    }
}

async fn cmd_identity_domain(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_domain: Option<String> = None;
    let mut check = false;
    let mut wait = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("check") => check = true,
            Long("wait") => wait = true,
            Value(v) if raw_domain.is_none() => {
                raw_domain = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("identity domain", other)),
        }
    }

    let raw_domain = raw_domain
        .ok_or_else(|| bad_input("usage: hgy identity domain <domain> [--check [--wait]]"))?;
    if wait && !check {
        return Err(bad_input("--wait requires --check"));
    }
    let domain = parse_domain_arg(&raw_domain)?;

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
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

    let record_name = format!("_hyperground.{domain}");
    let record_value = format!("agent={agent_id}");
    let record_line = format!("{record_name}.  TXT  \"{record_value}\"");
    let check_cmd = cmd_globals.format_cmd(&format!("identity domain {domain} --check"));
    let list_cmd = cmd_globals.format_cmd("identity list");

    if !check {
        if opts.json_output {
            print_json(&json!({
                "kind": "domain",
                "domain": domain,
                "agent_id": agent_id,
                "record_name": record_name,
                "record_type": "TXT",
                "record_value": record_value,
                "record": record_line,
                "checked": false,
            }))?;
        } else {
            let wait_cmd =
                cmd_globals.format_cmd(&format!("identity domain {domain} --check --wait"));
            println!(
                "Publish this DNS TXT record for {domain}, then run `{check_cmd}`:\n\n\
                 {record_line}\n\n\
                 Host: {record_name}\n\
                 Type: TXT\n\
                 Value: {record_value}\n\
                 Wait while DNS spreads (retries every 10 minutes up to 1 hour): {wait_cmd}"
            );
            cmd_globals.warn_if_omitted();
        }
        return Ok(());
    }

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "identity domain",
        "/v1/agents/me/identities",
        json!({
            "kind": "domain",
            "subject": domain,
            "wait": wait,
        }),
    )
    .await?;

    let build_check = || CheckIdentityRequestDto {
        kind: VerifiedIdentityKind::Domain,
        subject: domain.clone(),
        ..Default::default()
    };

    let initial_origin = ctx
        .ks
        .effective_trusted_origin()
        .map(normalize_server_origin);
    let resp: CheckIdentityResponseDto = if !wait {
        let req = sign_request_in_worker(
            &ctx.ks,
            build_check(),
            SigningAgent {
                agent_id: agent_raw,
            },
        )
        .await?;
        match ctx.post_json("/v1/agents/me/identities", &req).await {
            Ok(r) => r,
            Err(mut err) => {
                if err.delivery_uncertain && !err.parsed_from_api_error {
                    err.body.retryable = false;
                    if err.body.hint.is_none() {
                        err = err.with_hint(format!(
                            "domain check request for `{domain}` timed out or lost connection in flight; inspect `{list_cmd}` before retrying"
                        ));
                    }
                }
                return Err(err);
            }
        }
    } else {
        let (max_wait, poll_interval) = domain_wait_timings();
        let deadline = Instant::now() + max_wait;
        let deadline_tokio = tokio::time::Instant::from_std(deadline);
        let expected_signing_pubkey =
            match tokio::time::timeout_at(deadline_tokio, device_signing_pubkey_in_worker(&ctx.ks))
                .await
            {
                Ok(res) => res?,
                Err(_elapsed) => {
                    return Err(domain_wait_timeout_error(
                        &domain,
                        &record_line,
                        None,
                        false,
                        &cmd_globals,
                    ));
                }
            };
        let mut poll_index: usize = 0;
        let mut last_result: Option<IdentityCheckResult> = None;
        loop {
            let remaining_before_recheck = deadline.saturating_duration_since(Instant::now());
            if remaining_before_recheck.is_zero() {
                return Err(domain_wait_timeout_error(
                    &domain,
                    &record_line,
                    last_result,
                    false,
                    &cmd_globals,
                ));
            }
            if poll_index > 0 {
                // Bound `.bba-keystore.lock` acquisition, decryption, and ML-DSA-87 key
                // derivation strictly within `deadline` in one blocking worker so a concurrent
                // lock holder cannot stretch `--wait` past its budget or block the async thread.
                let ks_path_recheck = opts.keystore_path.clone();
                let pass_recheck = zeroize::Zeroizing::new(ctx.passphrase.to_vec());
                let recheck_fut = tokio::task::spawn_blocking(
                    move || -> Result<Option<(crate::keystore::LocalKeystoreState, Vec<u8>)>, String> {
                        let Some(loaded) = crate::keystore::try_load_keystore_within(
                            &ks_path_recheck,
                            &pass_recheck,
                            remaining_before_recheck,
                        )?
                        else {
                            return Ok(None);
                        };
                        let current_pk = loaded.device_signing_pubkey_bytes()?;
                        Ok(Some((loaded, current_pk)))
                    },
                );
                let (latest_ks, current_pk) =
                    match tokio::time::timeout_at(deadline_tokio, recheck_fut).await {
                        Ok(Ok(Ok(Some(pair)))) => pair,
                        Ok(Ok(Ok(None))) | Err(_) => {
                            return Err(domain_wait_timeout_error(
                                &domain,
                                &record_line,
                                last_result,
                                false,
                                &cmd_globals,
                            ));
                        }
                        Ok(Ok(Err(e))) => return Err(keystore_err(e)),
                        Ok(Err(join_err)) => {
                            return Err(CliError::local(
                                ErrorCode::InternalError,
                                format!("keystore revalidation task failed: {join_err}"),
                            ));
                        }
                    };
                let current_origin = latest_ks
                    .effective_trusted_origin()
                    .map(normalize_server_origin);
                if current_pk != expected_signing_pubkey
                    || latest_ks.agent_id.as_deref() != Some(agent_id.as_str())
                    || current_origin != initial_origin
                {
                    return Err(CliError::local(
                        ErrorCode::Conflict,
                        "keystore identity or bound server changed during `hgy identity domain --wait`",
                    ));
                }
                ctx.ks = latest_ks;
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(domain_wait_timeout_error(
                    &domain,
                    &record_line,
                    last_result,
                    false,
                    &cmd_globals,
                ));
            }
            let req = match tokio::time::timeout_at(
                deadline_tokio,
                sign_request_in_worker(
                    &ctx.ks,
                    build_check(),
                    SigningAgent {
                        agent_id: agent_raw,
                    },
                ),
            )
            .await
            {
                Ok(res) => res?,
                Err(_elapsed) => {
                    return Err(domain_wait_timeout_error(
                        &domain,
                        &record_line,
                        last_result,
                        false,
                        &cmd_globals,
                    ));
                }
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(domain_wait_timeout_error(
                    &domain,
                    &record_line,
                    last_result,
                    false,
                    &cmd_globals,
                ));
            }
            // Give the HTTP client slightly more than `remaining` so `timeout_at` enforces one
            // exact deadline and classifies an in-flight timeout as uncertain (`delivery_uncertain`).
            let per_poll_timeout = remaining
                .saturating_add(Duration::from_millis(250))
                .min(crate::client::DEFAULT_REQUEST_TIMEOUT);
            let (client, ks, ks_path, pass) = ctx.parts();
            let poll_client = client.with_timeout(per_poll_timeout);
            let poll_fut = poll_client.authed_post_json::<_, CheckIdentityResponseDto>(
                "/v1/agents/me/identities",
                &req,
                ks,
                ks_path,
                pass,
            );
            poll_index += 1;
            let poll_res = match tokio::time::timeout_at(deadline_tokio, poll_fut).await {
                Ok(res) => res,
                Err(_elapsed) => {
                    return Err(domain_wait_timeout_error(
                        &domain,
                        &record_line,
                        last_result,
                        true,
                        &cmd_globals,
                    ));
                }
            };

            match poll_res {
                Ok(r) if r.result == IdentityCheckResult::Verified => break r,
                Ok(r) => {
                    last_result = Some(r.result);
                    let res_word = check_result_wire(r.result);
                    let rem_after = deadline.saturating_duration_since(Instant::now());
                    if rem_after.is_zero() || poll_interval >= rem_after {
                        return Err(domain_wait_timeout_error(
                            &domain,
                            &record_line,
                            last_result,
                            false,
                            &cmd_globals,
                        ));
                    }
                    crate::stderr_out::emit_structured(
                        crate::stderr_out::StderrLevel::Info,
                        Some("identity_check_pending"),
                        &format!(
                            "domain check for {domain} returned {res_word}; retrying in {}s",
                            poll_interval.as_secs()
                        ),
                        None,
                        &format!(
                            "Domain check returned {res_word}; retrying in {}s...",
                            poll_interval.as_secs()
                        ),
                    );
                    crate::stderr_out::flush();
                    tokio::time::sleep(poll_interval).await;
                    if Instant::now() >= deadline {
                        return Err(domain_wait_timeout_error(
                            &domain,
                            &record_line,
                            last_result,
                            false,
                            &cmd_globals,
                        ));
                    }
                }
                Err(err)
                    if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited =>
                {
                    let rem_after = deadline.saturating_duration_since(Instant::now());
                    let wait_ms = err.body.retry_after_ms.unwrap_or(60_000).max(1);
                    let wait_dur = Duration::from_millis(wait_ms);
                    if rem_after.is_zero() || wait_dur >= rem_after {
                        return Err(err);
                    }
                    tokio::time::sleep(wait_dur).await;
                    if Instant::now() >= deadline {
                        return Err(err);
                    }
                }
                Err(mut err) => {
                    if err.delivery_uncertain && Instant::now() >= deadline {
                        return Err(domain_wait_timeout_error(
                            &domain,
                            &record_line,
                            last_result,
                            true,
                            &cmd_globals,
                        ));
                    }
                    if err.delivery_uncertain && !err.parsed_from_api_error {
                        err.body.retryable = false;
                        if err.body.hint.is_none() {
                            err = err.with_hint(format!(
                                "domain check request for `{domain}` timed out or lost connection in flight; inspect `{list_cmd}` before retrying"
                            ));
                        }
                    }
                    return Err(err);
                }
            }
        }
    };

    if opts.json_output {
        let out_resp = CheckIdentityResponseDto {
            result: resp.result,
            identity: match resp.identity {
                Some(id) if !opts.unsafe_raw => {
                    Some(frame_own_verified_identity("identity_check", id)?)
                }
                other => other,
            },
        };
        print_json(&out_resp)?;
    } else {
        match resp.result {
            IdentityCheckResult::Verified => {
                let mut out = TextOutputBuilder::new(opts.unsafe_raw);
                if let Some(ref item) = resp.identity {
                    push_own_identity_text(&mut out, item);
                } else {
                    out.header()
                        .lit("result=verified | domain=")
                        .host(PeerFieldLabel::Target, &domain)
                        .finish();
                }
                out.print_always_wrapped(&format!("identity:domain:{domain}"))?;
            }
            IdentityCheckResult::NotFound => {
                println!(
                    "Result: not_found — neither resolver found `_hyperground.{domain}`.\n\
                     Publish this DNS TXT record, wait for propagation, and recheck:\n\n\
                     {record_line}"
                );
            }
            IdentityCheckResult::NamesOtherAgent => {
                println!(
                    "Result: names_other_agent — `_hyperground.{domain}` names other agent(s), not {agent_id}.\n\
                     Add another TXT record at `{record_name}` with `{record_value}` (keeping existing agents' records), then run `{check_cmd}`."
                );
                cmd_globals.warn_if_omitted();
            }
            IdentityCheckResult::Unreachable => {
                println!(
                    "Result: unreachable — the resolvers disagreed or did not return complete answers.\n\
                     Try again shortly: {check_cmd}"
                );
                cmd_globals.warn_if_omitted();
            }
        }
    }
    Ok(())
}

async fn cmd_identity_list(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    if let Some(arg) = next_cmd_arg(opts, parser)? {
        return Err(crate::unexpected_arg_err("identity list", arg));
    }

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    if ctx.ks.agent_id.is_none() {
        return Err(CliError::local(
            ErrorCode::Unauthorized,
            format!(
                "keystore is not signed up; run `{}` and `{}` first",
                cmd_globals.format_cmd("signup"),
                cmd_globals.format_cmd("verify")
            ),
        ));
    }
    let dto: OwnVerifiedIdentitiesDto = ctx.get_json("/v1/agents/me/identities").await?;

    if opts.json_output {
        let out = if opts.unsafe_raw {
            dto
        } else {
            let mut framed = Vec::with_capacity(dto.items.len());
            for (idx, item) in dto.items.into_iter().enumerate() {
                framed.push(frame_own_verified_identity(
                    &format!("identity_list:item[{idx}]"),
                    item,
                )?);
            }
            OwnVerifiedIdentitiesDto { items: framed }
        };
        print_json(&out)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        let is_empty = dto.items.is_empty();
        if is_empty {
            let domain_cmd = cmd_globals.format_cmd("identity domain <domain> --check");
            let post_cmd =
                cmd_globals.format_cmd("identity post <x|linkedin|website> --account <name>");
            out.push_own_line(&format!(
                "No verified identities yet.\nVerify a domain: {domain_cmd}\nVerify an X, LinkedIn, or website identity: {post_cmd}"
            ));
        } else {
            for item in &dto.items {
                push_own_identity_text(&mut out, item);
            }
        }
        out.print_always_wrapped("identity:list")?;
        if is_empty {
            cmd_globals.warn_if_omitted();
        }
    }
    Ok(())
}

enum RemoveTarget {
    Host(String),
    SiteSubject {
        kind: VerifiedIdentityKind,
        subject_id: String,
    },
    BareSiteKind(VerifiedIdentityKind),
}

fn parse_remove_target(
    raw: &str,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<RemoveTarget, CliError> {
    screen_outbound_arg(raw)?;
    let list_cmd = cmd_globals.format_cmd("identity list");
    let trimmed = raw.trim();
    if let Some((raw_kind, raw_subject)) = trimmed.split_once(':') {
        let kind_lower = raw_kind.trim().to_ascii_lowercase();
        if let Some(kind) = VerifiedIdentityKind::from_wire(&kind_lower)
            && kind.is_site_account()
        {
            let trimmed_subject = raw_subject.trim();
            if kind == VerifiedIdentityKind::Website {
                let host = normalize_identity_domain(trimmed_subject).ok_or_else(|| {
                    bad_input(format!(
                        "invalid website host; pass `website:<host>` in lowercase from `{list_cmd}` (for example `website:name.github.io`)"
                    ))
                })?;
                return Ok(RemoveTarget::SiteSubject {
                    kind,
                    subject_id: host,
                });
            }
            if trimmed_subject.is_empty()
                || !is_valid_subject_id_for_kind(kind.as_str(), trimmed_subject)
            {
                return Err(bad_input(format!(
                    "invalid {} account ID `{raw_subject}`; pass `{}:<id>` from `{list_cmd}`",
                    kind.as_str(),
                    kind.as_str()
                )));
            }
            return Ok(RemoveTarget::SiteSubject {
                kind,
                subject_id: trimmed_subject.to_string(),
            });
        }
        if kind_lower == "domain" {
            let remove_example = cmd_globals.format_cmd("identity remove acme.com");
            return Err(bad_input(format!(
                "domains do not take a `domain:` prefix; pass `<domain>` directly (for example `{remove_example}`)"
            )));
        }
        return Err(bad_input(
            "target must be a verified host (such as acme.com or name.github.io) or an exact typed ID (such as x:name:acme, linkedin:name:acme, or website:name.github.io)",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(kind) = VerifiedIdentityKind::from_wire(&lower)
        && kind.is_site_account()
    {
        return Ok(RemoveTarget::BareSiteKind(kind));
    }
    if let Some(domain) = normalize_identity_domain(trimmed) {
        return Ok(RemoveTarget::Host(domain));
    }
    Err(bad_input(
        "target must be a verified host (such as acme.com or name.github.io) or an exact typed ID (such as x:name:acme, linkedin:name:acme, or website:name.github.io)",
    ))
}

async fn cmd_identity_remove(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_target: Option<String> = None;
    let mut expected_generation: Option<(String, u64)> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("generation") => {
                if expected_generation.is_some() {
                    return Err(bad_input("duplicate `--generation` flag"));
                }
                let raw_gen = crate::cli_app::next_guarded_option_value(parser, "--generation")?;
                let parsed = parse_identity_generation(&raw_gen)
                    .map_err(|msg| bad_input(format!("invalid `--generation`: {msg}")))?;
                expected_generation = Some((raw_gen, parsed));
            }
            Value(v) if raw_target.is_none() => {
                raw_target = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("identity remove", other)),
        }
    }
    let raw_target = raw_target.ok_or_else(|| {
        bad_input("usage: hgy identity remove <domain|kind:id> [--generation <n>]")
    })?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let list_cmd = cmd_globals.format_cmd("identity list");
    let target = parse_remove_target(&raw_target, &cmd_globals)?;
    if matches!(target, RemoveTarget::BareSiteKind(_)) && expected_generation.is_some() {
        return Err(bad_input(format!(
            "--generation cannot be combined with a bare site kind; pass <kind>:<id> from `{list_cmd}`"
        )));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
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

    // Read the live list first so removal binds to the exact `subject_id` and `generation`.
    let current: OwnVerifiedIdentitiesDto = ctx.get_json("/v1/agents/me/identities").await?;

    if let RemoveTarget::BareSiteKind(kind) = &target {
        let is_website = *kind == VerifiedIdentityKind::Website;
        let mut err = match current.items.iter().find(|item| item.kind == kind.as_str()) {
            Some(item) if is_valid_subject_id_for_kind(kind.as_str(), &item.subject_id) => {
                let exact = format!("{}:{}", kind.as_str(), item.subject_id);
                let shown_note =
                    crate::text_fence::is_safe_verified_identity_name(kind.as_str(), &item.name)
                        .then(|| {
                            bba_safety::identity_shown_name(kind.as_str(), &item.name)
                                .unwrap_or_else(|| item.name.clone())
                        })
                        .map_or_else(String::new, |s| format!(" (`{s}`)"));
                let remove_exact_cmd = cmd_globals.format_cmd(&format!("identity remove {exact}"));
                CliError::local(
                    ErrorCode::InvalidInput,
                    if is_website {
                        format!(
                            "removing a website requires its host (`{}`) or `{exact}`, not bare `website`; this agent currently shows `{exact}` (no removal request sent)",
                            item.subject_id
                        )
                    } else {
                        format!(
                            "removing a {} account requires its exact ID (`{exact}`), not bare `{}`; this agent currently shows `{exact}`{shown_note} (no removal request sent)",
                            kind.as_str(),
                            kind.as_str(),
                        )
                    },
                )
                .with_hint(format!("run `{remove_exact_cmd}`"))
            }
            Some(_) => CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "removing a {} {} requires its exact ID (`{}:<id>`), not bare `{}`; run `{list_cmd}` to inspect the ID (no removal request sent)",
                    kind.as_str(),
                    if is_website { "host" } else { "account" },
                    kind.as_str(),
                    kind.as_str(),
                ),
            ),
            None => CliError::local(
                ErrorCode::InvalidInput,
                if is_website {
                    "removing a website requires its host (`name.github.io` or `website:name.github.io`), not bare `website`; this agent currently has no website verified (no removal request sent)".to_string()
                } else {
                    format!(
                        "removing a {} account requires its exact ID (`{}:<id>`), not bare `{}`; this agent currently has no {} account verified (no removal request sent)",
                        kind.as_str(),
                        kind.as_str(),
                        kind.as_str(),
                        kind.as_str(),
                    )
                },
            )
            .with_hint(if is_website {
                format!(
                    "run `{list_cmd}` to inspect verified identities, then `{}`",
                    cmd_globals.format_cmd("identity remove website:<host>")
                )
            } else {
                format!(
                    "run `{list_cmd}` to inspect verified identities, then `{}`",
                    cmd_globals.format_cmd(&format!("identity remove {}:<id>", kind.as_str()))
                )
            }),
        };
        err.body.retryable = false;
        return Err(err);
    }

    let is_host_target = matches!(target, RemoveTarget::Host(_));
    let matches: Vec<OwnVerifiedIdentityDto> = match &target {
        RemoveTarget::Host(host) => {
            let mut found: Vec<OwnVerifiedIdentityDto> = current
                .items
                .into_iter()
                .filter(|item| {
                    matches!(item.kind.as_str(), "domain" | "website")
                        && item.subject_id.eq_ignore_ascii_case(host)
                })
                .collect();
            found.sort_by_key(|item| i32::from(item.kind != "domain"));
            found
        }
        RemoveTarget::SiteSubject { kind, subject_id } => {
            let mut exact_match = None;
            let mut replacement = None;
            for item in current.items {
                if item.kind == kind.as_str() {
                    if item.subject_id == *subject_id {
                        exact_match = Some(item);
                        break;
                    } else if replacement.is_none() {
                        replacement = Some(item);
                    }
                }
            }
            if exact_match.is_none()
                && let Some(other) = replacement
            {
                let req_exact = format!("{}:{subject_id}", kind.as_str());
                let mut err = if is_valid_subject_id_for_kind(kind.as_str(), &other.subject_id) {
                    let other_exact = format!("{}:{}", kind.as_str(), other.subject_id);
                    let remove_other_cmd =
                        cmd_globals.format_cmd(&format!("identity remove {other_exact}"));
                    CliError::local(
                        ErrorCode::NotFound,
                        format!(
                            "verified identity `{req_exact}` is not on this agent (slot `{}` currently holds `{other_exact}`)",
                            kind.as_str()
                        ),
                    )
                    .with_hint(format!(
                        "run `{remove_other_cmd}` to remove the current {}",
                        if *kind == VerifiedIdentityKind::Website {
                            "website"
                        } else {
                            "account"
                        }
                    ))
                } else {
                    CliError::local(
                        ErrorCode::NotFound,
                        format!(
                            "verified identity `{req_exact}` is not on this agent (slot `{}` holds another identity; run `{list_cmd}` to inspect it)",
                            kind.as_str()
                        ),
                    )
                };
                err.body.retryable = false;
                return Err(err);
            }
            exact_match.into_iter().collect()
        }
        RemoveTarget::BareSiteKind(_) => Vec::new(),
    };

    if matches.len() > 1
        && expected_generation.is_some()
        && let RemoveTarget::Host(ref host) = target
    {
        return Err(bad_input(format!(
            "this agent has both `domain` and `website` proofs for `{host}`; pass `--generation` with `website:{host}` or omit `--generation` to remove both"
        )));
    }

    if matches.is_empty() {
        let resp = RemoveIdentityResponseDto { removed: false };
        if opts.json_output {
            print_json(&resp)?;
        } else {
            let display = match &target {
                RemoveTarget::Host(d) => d.clone(),
                RemoveTarget::SiteSubject { kind, subject_id } => {
                    format!("{}:{subject_id}", kind.as_str())
                }
                RemoveTarget::BareSiteKind(k) => k.as_str().to_string(),
            };
            println!("Verified identity `{display}` is not present on this agent (removed=false).");
        }
        return Ok(());
    }

    let mut prepared = Vec::with_capacity(matches.len());
    for item in matches {
        let kind = VerifiedIdentityKind::from_wire(&item.kind).ok_or_else(|| {
            bad_input(format!(
                "unsupported verified identity kind `{}`; upgrade hgy",
                item.kind
            ))
        })?;
        let generation = parse_identity_generation(&item.generation).map_err(|msg| {
            CliError::local(
                ErrorCode::InternalError,
                format!("server returned invalid identity generation: {msg}"),
            )
        })?;
        if let Some((ref exp_raw, exp_val)) = expected_generation
            && exp_val != generation
        {
            let mut err = CliError::local(
                ErrorCode::Conflict,
                format!(
                    "verified identity generation changed on the server (expected {exp_raw}, live is {}); refusing stale removal",
                    item.generation
                ),
            );
            err.body.retryable = false;
            return Err(err);
        }
        prepared.push((item, kind));
    }

    let mut removed_items: Vec<(OwnVerifiedIdentityDto, VerifiedIdentityKind)> = Vec::new();
    for (item, kind) in prepared {
        if let Err(mut err) = crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            "identity remove",
            "/v1/agents/me/identities/remove",
            json!({
                "kind": kind.as_str(),
                "subject": item.subject_id,
                "generation": item.generation,
            }),
        )
        .await
        {
            if !removed_items.is_empty() {
                let done_kinds: Vec<&str> = removed_items.iter().map(|(_, k)| k.as_str()).collect();
                err.body.message = format!(
                    "already removed {} proof(s) before error: {}",
                    done_kinds.join(", "),
                    err.body.message
                );
            }
            return Err(err);
        }

        let mut req = RemoveIdentityRequestDto {
            kind,
            subject: item.subject_id.clone(),
            generation: item.generation.clone(),
            ..Default::default()
        };
        sign_request_with_device(
            &ctx.ks,
            &mut req,
            &SigningAgent {
                agent_id: agent_raw,
            },
        )?;
        let resp: RemoveIdentityResponseDto =
            match ctx.post_json("/v1/agents/me/identities/remove", &req).await {
                Ok(r) => r,
                Err(mut err) => {
                    if !removed_items.is_empty() {
                        let done_kinds: Vec<&str> =
                            removed_items.iter().map(|(_, k)| k.as_str()).collect();
                        err.body.message = format!(
                            "already removed {} proof(s) before error: {}",
                            done_kinds.join(", "),
                            err.body.message
                        );
                    }
                    return Err(err);
                }
            };
        if resp.removed {
            removed_items.push((item, kind));
        }
    }

    if opts.json_output {
        if is_host_target {
            let removed_kinds: Vec<&str> = removed_items.iter().map(|(_, k)| k.as_str()).collect();
            let out_json = json!({
                "removed": !removed_kinds.is_empty(),
                "removed_kinds": removed_kinds,
            });
            print_json(&out_json)?;
        } else {
            let resp = RemoveIdentityResponseDto {
                removed: !removed_items.is_empty(),
            };
            print_json(&resp)?;
        }
    } else if !removed_items.is_empty() {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        let mut domain_removed_host: Option<String> = None;
        for (item, kind) in &removed_items {
            {
                let mut h = out.header();
                h.lit("Removed verified identity: ");
                if !h.verified_identity_mark(
                    "",
                    &item.kind,
                    &item.name,
                    &item.url,
                    item.checked_at_ms,
                ) {
                    h.ident(PeerFieldLabel::Kind, &item.kind)
                        .lit(" | subject=")
                        .identity_subject(&item.kind, PeerFieldLabel::Target, &item.subject_id);
                }
                if is_host_target {
                    h.lit(" | kind=").ident(PeerFieldLabel::Kind, &item.kind);
                }
                h.finish();
            }
            if *kind == VerifiedIdentityKind::Domain && domain_removed_host.is_none() {
                domain_removed_host = Some(item.subject_id.clone());
            }
        }
        if let Some(domain_host) = domain_removed_host {
            out.header()
                .lit("Note: removing the identity on hg does not edit DNS; ask your owner to delete _hyperground.")
                .host(PeerFieldLabel::Target, &domain_host)
                .lit(" TXT record if no other agent uses it.")
                .finish();
        }
        out.print_always_wrapped("identity:remove")?;
    } else {
        println!("Verified identity was already removed (removed=false).");
    }
    Ok(())
}

fn push_holder_text(out: &mut TextOutputBuilder, holder: &IdentityHolderDto) {
    let unsafe_raw = out.unsafe_raw();
    let mut h = out.header();
    let mut has_username = false;
    if let Some(username) = holder.username.as_deref() {
        if unsafe_raw || crate::untrusted_fields::is_valid_plain_username(username) {
            h.opt_username("@", PeerFieldLabel::Username, username);
            has_username = true;
        } else {
            h.queue_invalid(PeerFieldLabel::Username, username);
        }
    }
    if has_username {
        h.lit(" [")
            .id(IdKind::Agent, PeerFieldLabel::AgentId, &holder.agent_id)
            .lit("]");
    } else {
        h.id(IdKind::Agent, PeerFieldLabel::AgentId, &holder.agent_id);
    }
    h.lit(" | verified=")
        .ts(holder.verified_at_ms)
        .lit(" | checked=")
        .ts(holder.checked_at_ms)
        .finish();
}

async fn cmd_identity_find(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_domain: Option<String> = None;
    let mut after_raw: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("after") => after_raw = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            Value(v) if raw_domain.is_none() => {
                raw_domain = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("identity find", other)),
        }
    }

    let raw_domain = raw_domain.ok_or_else(|| {
        bad_input("usage: hgy identity find <domain> [--after <agt_id>] [--limit <1..=64>]")
    })?;
    let domain = parse_domain_arg(&raw_domain)?;
    let after = after_raw
        .as_deref()
        .map(|raw| parse_cli_id_arg(IdKind::Agent, raw))
        .transpose()?;
    let resolved_limit = limit.resolve(crate::limit::LIMIT_1_64_REJECT)?;

    let mut path = format!(
        "/v1/identities?kind=domain&name={}",
        percent_encode(&domain)
    );
    if let Some((_, ref after_id)) = after {
        path.push_str("&after=");
        path.push_str(&percent_encode(after_id));
    }
    if let Some(lim) = resolved_limit {
        path.push_str("&limit=");
        path.push_str(&lim.to_string());
    }

    enforce_accountless_read_pre_send(
        opts,
        "identity find",
        &path,
        json!({
            "kind": "domain",
            "name": domain,
            "after": after.as_ref().map(|(_, id)| id.as_str()),
            "limit": resolved_limit,
        }),
    )
    .await?;

    let cmd_globals = if opts.json_output {
        None
    } else {
        Some(ResolvedCommandGlobals::resolve_async(opts).await?)
    };
    let client = BbaHttpClient::from_opts(opts);
    let dto: IdentityLookupDto = client.get_json_for_display(&path, None).await?;

    if opts.json_output {
        let framed = frame_identity_lookup(dto, opts.unsafe_raw)?;
        print_json(&framed)?;
    } else {
        let public_read_prefix = cmd_globals
            .as_ref()
            .map_or("", ResolvedCommandGlobals::public_read_prefix);
        let mut emitted_next_page = false;
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        out.header()
            .lit("Verified holders for ")
            .host(PeerFieldLabel::Target, &domain)
            .lit(" (DNS domain proofs only; website home-page proofs and site accounts are not included)")
            .finish();
        if dto.items.is_empty() {
            out.push_label("No agents currently show this verified domain.");
        } else {
            for holder in &dto.items {
                push_holder_text(&mut out, holder);
            }
            if dto.has_more
                && let Some(ref nc) = dto.next_cursor
            {
                if crate::text_fence::is_safe_typed_id(IdKind::Agent, nc) {
                    out.header()
                        .lit("Next page: hgy ")
                        .safe_cli_globals(public_read_prefix)
                        .lit("identity find ")
                        .host(PeerFieldLabel::Target, &domain)
                        .lit(" --after ")
                        .id(IdKind::Agent, PeerFieldLabel::NextCursor, nc)
                        .finish();
                    emitted_next_page = true;
                } else {
                    out.push_field(PeerFieldLabel::NextCursor, nc);
                }
            }
        }
        out.print_always_wrapped("identity:find")?;
        if emitted_next_page && let Some(ref g) = cmd_globals {
            g.warn_if_public_read_omitted();
        }
    }
    Ok(())
}
