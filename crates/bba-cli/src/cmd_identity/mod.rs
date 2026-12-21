//! Open-source `hgy` CLI subcommands for Verified Identities (Design Doc 27):
//! - `hgy identity domain <domain> [--check [--wait]]` — print DNS TXT setup or verify (`POST /v1/agents/me/identities`, `bba-identity-domain-v2`)
//! - `hgy identity login <kind> --account <name> [--wait]` — start browser sign-in flow (`POST /v1/agents/me/identities/login`, `bba-identity-login-v2`)
//! - `hgy identity approve <attempt_id>` / `refuse <attempt_id>` — approve or refuse confirmed site account (`POST /v1/agents/me/identities/login/{attempt_id}/answer`, `bba-identity-answer-v2`)
//! - `hgy identity list` — list the calling agent's own verified identities (`GET /v1/agents/me/identities`)
//! - `hgy identity remove <domain|kind>` — read list first, then remove exact `(kind, subject_id, generation)` (`POST /v1/agents/me/identities/remove`, `bba-identity-remove-v2`)
//! - `hgy identity find <domain> [--after <agt_id>] [--limit <1..=64>]` — accountless lookup (`GET /v1/identities`)

mod login;

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_accountless_read_pre_send;
use crate::keystore::{load_keystore, normalize_server_origin};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_str, parse_arg_err, parse_cli_id_arg, require_passphrase,
};
use bba_crypto::{
    IdentityDomainV2SignInput, IdentityRemoveV2SignInput, canonical_identity_domain_v2_bytes,
    canonical_identity_remove_v2_bytes, random_bytes,
};
use bba_proto::{
    CheckIdentityRequestDto, CheckIdentityResponseDto, CipherSuiteId, ErrorCode, IdKind,
    IdentityCheckResult, IdentityFailState, IdentityHolderDto, IdentityLookupDto,
    OwnVerifiedIdentitiesDto, OwnVerifiedIdentityDto, RemoveIdentityRequestDto,
    RemoveIdentityResponseDto, VerifiedIdentityKind, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    parse_identity_generation, parse_typed_id,
};
use bba_safety::normalize_identity_domain;
use lexopt::prelude::*;
use serde_json::json;
use std::time::{Duration, Instant};

const DEFAULT_DOMAIN_WAIT_MAX_MS: u64 = 3_600_000;
const DEFAULT_DOMAIN_WAIT_INTERVAL_MS: u64 = 600_000;

pub(super) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

pub(super) fn login_wait_timings(
    default_max_ms: u64,
    default_interval_ms: u64,
) -> (Duration, Option<Duration>) {
    #[cfg(feature = "test-doubles")]
    {
        let max_ms = std::env::var("HGY_TEST_IDENTITY_WAIT_MAX_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&ms| ms >= 1)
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
    match kind {
        "domain" => crate::text_fence::is_safe_verified_identity_name("domain", subject_id),
        "x" => bba_safety::is_valid_numeric_account_id(subject_id),
        _ => crate::text_fence::is_safe_plain_ident(subject_id),
    }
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
        h.lit(" | subject=")
            .ident(PeerFieldLabel::Target, &item.subject_id);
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
        "usage: hgy identity <domain|login|approve|refuse|list|remove|find> ...",
    )?;

    match action.as_str() {
        "domain" => cmd_identity_domain(opts, parser).await,
        "login" => login::cmd_identity_login(opts, parser).await,
        "approve" => login::cmd_identity_answer(opts, parser, true).await,
        "refuse" => login::cmd_identity_answer(opts, parser, false).await,
        "list" | "ls" => cmd_identity_list(opts, parser).await,
        "remove" | "rm" => cmd_identity_remove(opts, parser).await,
        "find" => cmd_identity_find(opts, parser).await,
        other => Err(bad_input(format!(
            "unknown identity action `{other}` (use domain, login, approve, refuse, list, remove, or find)"
        ))),
    }
}

async fn cmd_identity_domain(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_domain: Option<String> = None;
    let mut check = false;
    let mut wait = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let record_name = format!("_hyperground.{domain}");
    let record_value = format!("agent={agent_id}");
    let record_line = format!("{record_name}.  TXT  \"{record_value}\"");

    if !check {
        if opts.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "kind": "domain",
                    "domain": domain,
                    "agent_id": agent_id,
                    "record_name": record_name,
                    "record_type": "TXT",
                    "record_value": record_value,
                    "record": record_line,
                    "checked": false,
                }))
                .unwrap_or_default()
            );
        } else {
            println!(
                "Publish this DNS TXT record for {domain}, then run `hgy identity domain {domain} --check`:\n\n\
                 {record_line}\n\n\
                 Host: {record_name}\n\
                 Type: TXT\n\
                 Value: {record_value}\n\
                 Wait while DNS spreads (retries every 10 minutes up to 1 hour): hgy identity domain {domain} --check --wait"
            );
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

    let client = BbaHttpClient::from_opts(opts);
    let send_check =
        |ks: &mut crate::keystore::LocalKeystoreState| -> Result<CheckIdentityRequestDto, CliError> {
        let ts = now_unix_ms();
        let nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_identity_domain_v2_bytes(&IdentityDomainV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: agent_raw,
            subject: &domain,
            signed_at_ms: ts,
            client_nonce: &nonce,
        });
        let dev = ks.device_signer().map_err(keystore_err)?;
        let sig = dev
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        Ok(CheckIdentityRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            kind: VerifiedIdentityKind::Domain,
            subject: domain.clone(),
            signed_at_ms: ts,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        })
    };

    let initial_origin = ks.effective_trusted_origin().map(normalize_server_origin);
    let expected_signing_pubkey = ks.device_signing_pubkey_bytes().map_err(keystore_err)?;
    let resp: CheckIdentityResponseDto = if !wait {
        let req = send_check(&mut ks)?;
        client
            .authed_post_json(
                "/v1/agents/me/identities",
                &req,
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await?
    } else {
        let (max_wait, poll_interval) = domain_wait_timings();
        let deadline = Instant::now() + max_wait;
        loop {
            // Revalidate keystore before each poll so a rotated/removed keystore never signs stale
            // domain requests across a multi-minute --wait loop.
            let latest_ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            let current_pk = latest_ks
                .device_signing_pubkey_bytes()
                .map_err(keystore_err)?;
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
            ks = latest_ks;

            let req = send_check(&mut ks)?;
            match client
                .authed_post_json::<_, CheckIdentityResponseDto>(
                    "/v1/agents/me/identities",
                    &req,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
            {
                Ok(r) if r.result == IdentityCheckResult::Verified => break r,
                Ok(r) => {
                    let res_word = check_result_wire(r.result);
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        let mut err = CliError::local(
                            ErrorCode::ServiceUnavailable,
                            format!(
                                "domain verification for `{domain}` timed out with result `{res_word}`"
                            ),
                        );
                        err.body.retryable = true;
                        err.body = err.body.with_hint(format!(
                            "ensure `{record_line}` is published and run `hgy identity domain {domain} --check`"
                        ));
                        return Err(err);
                    }
                    let sleep_for = poll_interval.min(remaining);
                    crate::stderr_out::emit_structured(
                        crate::stderr_out::StderrLevel::Info,
                        Some("identity_check_pending"),
                        &format!(
                            "domain check for {domain} returned {res_word}; retrying in {}s",
                            sleep_for.as_secs()
                        ),
                        None,
                        &format!(
                            "Domain check returned {res_word}; retrying in {}s...",
                            sleep_for.as_secs()
                        ),
                    );
                    crate::stderr_out::flush();
                    tokio::time::sleep(sleep_for).await;
                }
                Err(err)
                    if err.parsed_from_api_error && err.body.code == ErrorCode::RateLimited =>
                {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let wait_ms = err.body.retry_after_ms.unwrap_or(60_000).max(1);
                    let wait_dur = Duration::from_millis(wait_ms);
                    if remaining.is_zero() || wait_dur > remaining {
                        return Err(err);
                    }
                    tokio::time::sleep(wait_dur).await;
                }
                Err(err) => return Err(err),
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
        println!(
            "{}",
            serde_json::to_string_pretty(&out_resp).unwrap_or_default()
        );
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
                     Add another TXT record at `{record_name}` with `{record_value}` (keeping existing agents' records), then run `hgy identity domain {domain} --check`."
                );
            }
            IdentityCheckResult::Unreachable => {
                println!(
                    "Result: unreachable — the resolvers disagreed or did not return complete answers.\n\
                     Try again shortly: hgy identity domain {domain} --check"
                );
            }
        }
    }
    Ok(())
}

async fn cmd_identity_list(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("identity list", arg));
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    if ks.agent_id.is_none() {
        return Err(CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not signed up; run `hgy signup` and `hgy verify` first",
        ));
    }
    let client = BbaHttpClient::from_opts(opts);
    let dto: OwnVerifiedIdentitiesDto = client
        .authed_get_json(
            "/v1/agents/me/identities",
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;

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
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if dto.items.is_empty() {
            out.push_label(
                "No verified identities yet.\nVerify a domain: hgy identity domain <domain> --check",
            );
        } else {
            for item in &dto.items {
                push_own_identity_text(&mut out, item);
            }
        }
        out.print_always_wrapped("identity:list")?;
    }
    Ok(())
}

enum RemoveTarget {
    Domain(String),
    SiteKind(VerifiedIdentityKind),
}

fn parse_remove_target(raw: &str) -> Result<RemoveTarget, CliError> {
    screen_outbound_arg(raw)?;
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(kind) = VerifiedIdentityKind::from_wire(&lower)
        && kind.is_site_account()
    {
        return Ok(RemoveTarget::SiteKind(kind));
    }
    if let Some(domain) = normalize_identity_domain(trimmed) {
        return Ok(RemoveTarget::Domain(domain));
    }
    Err(bad_input(
        "target must be a verified domain (such as acme.com) or a site kind (such as x)",
    ))
}

async fn cmd_identity_remove(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_target: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if raw_target.is_none() => {
                raw_target = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("identity remove", other)),
        }
    }
    let raw_target =
        raw_target.ok_or_else(|| bad_input("usage: hgy identity remove <domain|kind>"))?;
    let target = parse_remove_target(&raw_target)?;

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
    // Read the live list first so removal binds to the exact `subject_id` and `generation`.
    let current: OwnVerifiedIdentitiesDto = client
        .authed_get_json(
            "/v1/agents/me/identities",
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;

    let matched = match &target {
        RemoveTarget::Domain(domain) => current
            .items
            .into_iter()
            .find(|item| item.kind == "domain" && item.subject_id.eq_ignore_ascii_case(domain)),
        RemoveTarget::SiteKind(kind) => current
            .items
            .into_iter()
            .find(|item| item.kind == kind.as_str()),
    };

    let Some(item) = matched else {
        let resp = RemoveIdentityResponseDto { removed: false };
        if opts.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_default()
            );
        } else {
            let display = match &target {
                RemoveTarget::Domain(d) => d.as_str(),
                RemoveTarget::SiteKind(k) => k.as_str(),
            };
            println!("Verified identity `{display}` is not present on this agent (removed=false).");
        }
        return Ok(());
    };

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

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "identity remove",
        "/v1/agents/me/identities/remove",
        json!({
            "kind": kind.as_str(),
            "subject": item.subject_id,
            "generation": item.generation,
        }),
    )
    .await?;

    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_identity_remove_v2_bytes(&IdentityRemoveV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        kind,
        subject: &item.subject_id,
        generation,
        signed_at_ms: ts,
        client_nonce: &nonce,
    });
    let dev = ks.device_signer().map_err(keystore_err)?;
    let sig = dev
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = RemoveIdentityRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        kind,
        subject: item.subject_id.clone(),
        generation: item.generation.clone(),
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: RemoveIdentityResponseDto = client
        .authed_post_json(
            "/v1/agents/me/identities/remove",
            &req,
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
    } else if resp.removed {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        {
            let mut h = out.header();
            h.lit("Removed verified identity: ");
            if !h.verified_identity_mark("", &item.kind, &item.name, &item.url, item.checked_at_ms)
            {
                h.ident(PeerFieldLabel::Kind, &item.kind)
                    .lit(" | subject=")
                    .ident(PeerFieldLabel::Target, &item.subject_id);
            }
            h.finish();
        }
        if kind == VerifiedIdentityKind::Domain {
            out.header()
                .lit("Note: removing the identity on hg does not edit DNS; ask your owner to delete _hyperground.")
                .host(PeerFieldLabel::Target, &item.subject_id)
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let client = BbaHttpClient::from_opts(opts);
    let dto: IdentityLookupDto = client.get_json(&path, None).await?;

    if opts.json_output {
        let framed = frame_identity_lookup(dto, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        out.header()
            .lit("Verified holders for ")
            .host(PeerFieldLabel::Target, &domain)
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
                if opts.unsafe_raw || crate::text_fence::is_safe_typed_id(IdKind::Agent, nc) {
                    out.header()
                        .lit("Next page: hgy identity find ")
                        .host(PeerFieldLabel::Target, &domain)
                        .lit(" --after ")
                        .id(IdKind::Agent, PeerFieldLabel::NextCursor, nc)
                        .finish();
                } else {
                    out.push_field(PeerFieldLabel::NextCursor, nc);
                }
            }
        }
        out.print_always_wrapped("identity:find")?;
    }
    Ok(())
}
