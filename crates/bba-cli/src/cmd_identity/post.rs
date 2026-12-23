//! Posted-code identity verification subcommand (`hgy identity post`):
//! - `hgy identity post <x|linkedin> --account <name> [--check --url '<address>']`
//! - `hgy identity post website --account <host> [--check]`

use super::{frame_own_verified_identity, fresh_v2_nonce, now_unix_ms, push_own_identity_text};
use crate::cli_app::{format_signup_next_command_globals, next_guarded_option_value};
use crate::client::{BbaHttpClient, CliError};
use crate::cmd_social::screen_outbound_arg;
use crate::http_date::format_iso8601_utc_ms;
use crate::keystore::load_keystore;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, parse_arg_err, require_passphrase, unexpected_arg_err,
};
use bba_crypto::{
    IdentityPostCheckV2SignInput, IdentityPostStartV2SignInput,
    canonical_identity_post_check_v2_bytes, canonical_identity_post_start_v2_bytes,
};
use bba_proto::{
    CheckIdentityPostRequestDto, CheckIdentityPostResponseDto, CipherSuiteId, ErrorCode, IdKind,
    IdentityPostResult, StartIdentityPostRequestDto, StartIdentityPostResponseDto,
    VerifiedIdentityKind, WIRE_PROTOCOL_VERSION_V2, b64_encode, parse_typed_id,
};
use bba_safety::{
    identity_shown_name, is_valid_identity_name, is_valid_identity_post_code,
    is_valid_linkedin_name, normalize_identity_domain, normalize_x_username,
    parse_identity_post_url,
};
use lexopt::prelude::*;
use serde_json::json;
use std::time::{Duration, Instant};

const POST_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

fn clear_site_not_enabled_uncertainty(mut err: CliError) -> CliError {
    if err.parsed_from_api_error
        && err.body.code == ErrorCode::ServiceUnavailable
        && err.body.hint.as_deref() == Some("site_not_enabled")
    {
        err.delivery_uncertain = false;
    }
    err
}

fn parse_post_site_kind_arg(raw: &str) -> Result<VerifiedIdentityKind, CliError> {
    screen_outbound_arg(raw)?;
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "domain" {
        return Err(bad_input(
            "verifying a domain uses a DNS TXT record; run `hgy identity domain <domain>`",
        ));
    }
    match VerifiedIdentityKind::from_wire(&lower) {
        Some(
            k @ (VerifiedIdentityKind::X
            | VerifiedIdentityKind::Linkedin
            | VerifiedIdentityKind::Website),
        ) => Ok(k),
        _ => Err(bad_input(
            "supported kinds for posted-code verification are `x`, `linkedin`, and `website` (verify domains with `hgy identity domain <domain>`)",
        )),
    }
}

fn invalid_website_host_error(trimmed: &str) -> CliError {
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .unwrap_or(trimmed);
    let authority_end = without_scheme
        .find(['/', '?', '#'])
        .unwrap_or(without_scheme.len());
    let (raw_authority, raw_tail) = without_scheme.split_at(authority_end);
    let host = raw_authority
        .split_once(':')
        .map_or(raw_authority, |(h, _)| h)
        .to_ascii_lowercase();
    let host = host
        .strip_prefix("www.")
        .or_else(|| host.strip_prefix("mobile."))
        .unwrap_or(&host);
    let clean_path = raw_tail
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches('/');

    if host == "linkedin.com" {
        let suggested = clean_path
            .strip_prefix("in/")
            .filter(|rest| !rest.is_empty() && !rest.contains('/'))
            .filter(|seg| is_valid_linkedin_name(seg))
            .unwrap_or("<name>");
        return bad_input(format!(
            "a LinkedIn profile is verified as a `linkedin` account, not a `website`; run `hgy identity post linkedin --account {suggested}`"
        ));
    }
    if host == "x.com" || host == "twitter.com" {
        let segs: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
        let candidate = match segs.as_slice() {
            [user] => Some(*user),
            [user, kind_seg, post_num]
                if kind_seg.eq_ignore_ascii_case("status")
                    && post_num.bytes().all(|b| b.is_ascii_digit()) =>
            {
                Some(*user)
            }
            _ => None,
        };
        let suggested = candidate
            .filter(|u| {
                !matches!(
                    u.to_ascii_lowercase().as_str(),
                    "i" | "home" | "explore" | "search" | "settings" | "messages" | "intent"
                )
            })
            .and_then(normalize_x_username)
            .unwrap_or("<name>");
        return bad_input(format!(
            "an X account is verified as an `x` account, not a `website`; run `hgy identity post x --account {suggested}`"
        ));
    }
    if trimmed.contains("://") || trimmed.contains('/') {
        return bad_input(
            "invalid website host: give a bare public lowercase host such as `name.github.io` with no scheme, path, or port (`https://<host>/` is read); accounts on sites or pages under shared hosts such as Linktree are not supported yet (verify `x` or `linkedin` with `hgy identity post <x|linkedin> --account <name>`)",
        );
    }
    bad_input(
        "invalid website host: must be a public multi-label hostname such as `name.github.io` (at most 240 bytes, no scheme, port, path, IP address, or trailing dot; write non-ASCII names in `xn--` form)",
    )
}

/// Strip at most one leading `@` for `x`/`linkedin` without changing case, or lowercase and validate
/// a bare public DNS host for `website`. Never echoes invalid input.
fn normalize_post_account_arg(kind: VerifiedIdentityKind, raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    if kind == VerifiedIdentityKind::Website {
        let trimmed = raw.trim();
        return normalize_identity_domain(trimmed)
            .ok_or_else(|| invalid_website_host_error(trimmed));
    }
    let stripped = raw.strip_prefix('@').unwrap_or(raw);
    if !is_valid_identity_name(kind.as_str(), stripped) {
        let msg = match kind {
            VerifiedIdentityKind::X => {
                "invalid x account name (use 1 to 15 ASCII letters, digits, or `_`; at most one leading `@` is stripped before signing)"
            }
            VerifiedIdentityKind::Linkedin => {
                "invalid linkedin account name (use the part of your profile address after `/in/`: 3 to 100 ASCII letters, digits, or `-`; LinkedIn names with non-ASCII letters are not supported yet; at most one leading `@` is stripped before signing)"
            }
            _ => "invalid site account name",
        };
        return Err(bad_input(msg));
    }
    Ok(stripped.to_string())
}

fn invalid_post_url_error(kind: VerifiedIdentityKind) -> CliError {
    let msg = match kind {
        VerifiedIdentityKind::X => {
            "post URL must be a full post address on x.com or twitter.com (for example https://x.com/acme/status/2135198701941313552); short links such as t.co are not supported — paste the full address from the post's \"Copy link\" menu"
        }
        VerifiedIdentityKind::Linkedin => {
            "post URL must be a full post address on linkedin.com (for example https://www.linkedin.com/feed/update/urn:li:activity:7540964495171645440/ or https://www.linkedin.com/posts/...); short links such as lnkd.in are not supported — paste the full address from the post's \"Copy link\" menu"
        }
        _ => "post URL must be the full address from the post's \"Copy link\" menu",
    };
    bad_input(msg)
}

pub(super) async fn cmd_identity_post(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_kind: Option<String> = None;
    let mut raw_account: Option<String> = None;
    let mut check = false;
    let mut raw_url: Option<String> = None;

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
            Long("check") => check = true,
            Long("url") => {
                if raw_url.is_some() {
                    return Err(bad_input("duplicate `--url` flag"));
                }
                raw_url = Some(next_guarded_option_value(parser, "--url")?);
            }
            Value(v) if raw_kind.is_none() => {
                raw_kind = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("identity post", other)),
        }
    }

    let raw_kind = raw_kind.ok_or_else(|| {
        bad_input(
            "usage: hgy identity post <x|linkedin|website> --account <name> [--check --url '<address>']",
        )
    })?;
    let raw_account = raw_account.ok_or_else(|| {
        bad_input(
            "usage: hgy identity post <x|linkedin|website> --account <name> [--check --url '<address>']",
        )
    })?;
    let kind = parse_post_site_kind_arg(&raw_kind)?;
    if raw_url.is_some() && kind == VerifiedIdentityKind::Website {
        return Err(bad_input(
            "--url is not allowed for `website`: hg reads the home page `https://<host>/` of the host in `--account`",
        ));
    }
    if raw_url.is_some() && !check {
        return Err(bad_input("--url requires --check"));
    }
    let account_name = normalize_post_account_arg(kind, &raw_account)?;
    let post_id = if check && kind != VerifiedIdentityKind::Website {
        let raw_url = raw_url.ok_or_else(|| {
            bad_input(
                "--check requires --url '<address>' (paste the full address from the post's \"Copy link\" menu)",
            )
        })?;
        screen_outbound_arg(&raw_url)?;
        Some(
            parse_identity_post_url(kind.as_str(), &raw_url)
                .ok_or_else(|| invalid_post_url_error(kind))?,
        )
    } else {
        None
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let agent_id = ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not signed up; run `hgy signup` and `hgy verify` first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;

    let site = kind.as_str();
    let is_website = kind == VerifiedIdentityKind::Website;
    let shown_target =
        identity_shown_name(site, &account_name).unwrap_or_else(|| account_name.clone());
    let (global_flags, omitted_path_flags) = format_signup_next_command_globals(opts);
    let omitted_suffix = if omitted_path_flags.is_empty() {
        String::new()
    } else {
        format!(
            " (also re-pass your explicit {} flags)",
            omitted_path_flags.join(", ")
        )
    };
    let emit_omitted_path_note = || {
        if !omitted_path_flags.is_empty() {
            let joined = omitted_path_flags.join(", ");
            let message = format!(
                "explicit {joined} path was omitted from printed command because it is non-UTF-8 or contains control characters"
            );
            let hint = "pass the same explicit path flags (or environment variables) when running the next command so it does not open the default keystore or fall back to defaults";
            crate::stderr_out::emit_structured(
                crate::stderr_out::StderrLevel::Warn,
                None,
                &message,
                Some(hint),
                &format!("note: {message}; {hint}"),
            );
        }
    };
    let start_cmd = format!("hgy {global_flags}identity post {site} --account {account_name}");
    let recheck_cmd = if is_website {
        format!("hgy {global_flags}identity post website --account {account_name} --check")
    } else {
        format!(
            "hgy {global_flags}identity post {site} --account {account_name} --check --url '<post-url>'"
        )
    };

    if check {
        let pre_send_payload = match post_id.as_deref() {
            Some(pid) => json!({
                "kind": site,
                "name": account_name,
                "post_id": pid,
            }),
            None => json!({
                "kind": site,
                "name": account_name,
            }),
        };
        crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            "identity post check",
            "/v1/agents/me/identities/post/check",
            pre_send_payload,
        )
        .await?;

        let ts = now_unix_ms();
        let nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_identity_post_check_v2_bytes(&IdentityPostCheckV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: agent_raw,
            kind,
            name: &account_name,
            post_id: post_id.as_deref().unwrap_or(""),
            signed_at_ms: ts,
            client_nonce: &nonce,
        });
        let dev = ks.device_signer().map_err(keystore_err)?;
        let sig = dev
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let req = CheckIdentityPostRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            kind,
            name: account_name.clone(),
            post_id,
            signed_at_ms: ts,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        };

        let check_client = BbaHttpClient::from_opts(opts).with_timeout(POST_CHECK_TIMEOUT);
        let deadline = Instant::now() + POST_CHECK_TIMEOUT;
        let (resp, _): (CheckIdentityPostResponseDto, _) = match check_client
            .authed_post_json_with_clock_until(
                "/v1/agents/me/identities/post/check",
                &req,
                &mut ks,
                &opts.keystore_path,
                pass,
                deadline,
            )
            .await
        {
            Ok(ok) => ok,
            Err(err) => {
                let mut err = clear_site_not_enabled_uncertainty(err);
                if err.is_confirmed_api_not_found() {
                    if !err.body.message.contains("hgy ")
                        || !err.body.message.contains("identity post")
                    {
                        err.body.message = format!(
                            "{}; start again with `{start_cmd}` for a new code{omitted_suffix}",
                            err.body.message.trim_end_matches(['.', ';', ' ']),
                        );
                    }
                    if err.body.hint.is_none() {
                        err.body = err.body.with_hint(format!(
                            "start again for a new code: {start_cmd}{omitted_suffix}"
                        ));
                    }
                } else if err.delivery_uncertain && !err.parsed_from_api_error {
                    let list_cmd = format!("hgy {global_flags}identity list");
                    err.body.retryable = true;
                    if err.body.hint.is_none() {
                        err.body = err.body.with_hint(format!(
                            "the check timed out or lost connection; run `{list_cmd}` or safely repeat `{recheck_cmd}`{omitted_suffix}"
                        ));
                    }
                }
                return Err(err);
            }
        };

        let code_ok = is_valid_identity_post_code(&resp.code);
        if opts.json_output {
            let out_resp = if opts.unsafe_raw {
                resp
            } else {
                let code = if code_ok {
                    resp.code
                } else {
                    frame_untrusted_field("identity_post_check:code", &resp.code)?
                };
                let identity = match resp.identity {
                    Some(id) => Some(frame_own_verified_identity("identity_post_check", id)?),
                    None => None,
                };
                let seen_name = match resp.seen_name {
                    Some(seen) if !is_valid_identity_name(site, &seen) => Some(
                        frame_untrusted_field("identity_post_check:seen_name", &seen)?,
                    ),
                    other => other,
                };
                CheckIdentityPostResponseDto {
                    result: resp.result,
                    code,
                    identity,
                    seen_name,
                }
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out_resp).unwrap_or_default()
            );
            return Ok(());
        }

        let display_code = if opts.unsafe_raw || code_ok {
            resp.code.clone()
        } else {
            frame_untrusted_field("identity_post_check:code", &resp.code)?
        };
        let unexpected_code_note = if !opts.unsafe_raw && !code_ok {
            format!("\n\nServer returned unexpected code:\n\n{display_code}")
        } else {
            String::new()
        };
        let meta_or_unexpected = if opts.unsafe_raw || code_ok {
            format!("<meta name=\"hyperground\" content=\"{display_code}\">")
        } else {
            format!("Server returned unexpected code:\n\n{display_code}")
        };

        match resp.result {
            IdentityPostResult::Verified => {
                let mut out = TextOutputBuilder::new(opts.unsafe_raw);
                if let Some(ref item) = resp.identity {
                    push_own_identity_text(&mut out, item);
                } else {
                    out.header()
                        .lit("result=verified | ")
                        .ident(PeerFieldLabel::Kind, site)
                        .lit("=")
                        .lit(match kind {
                            VerifiedIdentityKind::X => "x.com/",
                            VerifiedIdentityKind::Linkedin => "linkedin.com/in/",
                            _ => "",
                        })
                        .ident(PeerFieldLabel::Target, &account_name)
                        .finish();
                }
                if !opts.unsafe_raw && !code_ok {
                    out.push_field(PeerFieldLabel::Message, &resp.code);
                }
                out.push_label(if is_website {
                    "Verification succeeded; the owner may now remove the hyperground meta tag."
                } else {
                    "Verification succeeded; the owner may now delete the public post."
                });
                out.print_always_wrapped(&format!("identity:post:{site}:{account_name}"))?;
            }
            IdentityPostResult::NotFound => {
                if is_website {
                    println!(
                        "Result: not_found — `https://{account_name}/` did not return a home page with the hyperground meta tag.\n\
                         Only public pages anyone can open without signing in are supported (private or password-protected pages are not supported). Put this tag directly in `<head>` of `https://{account_name}/` (visible text and comments do not count), then recheck:\n\n\
                         {meta_or_unexpected}\n\n\
                         Recheck:\n  \
                         {recheck_cmd}"
                    );
                } else {
                    println!(
                        "Result: not_found — the site showed no such public post for {shown_target}.\n\
                         Only public pages anyone can open without signing in are supported (private accounts and friends-only posts are not supported). If the post is public and was just posted, wait a minute and try again; or publish this code alone on the first line of a public post from {shown_target}, paste the address from its \"Copy link\" menu, and recheck:\n\n\
                         {display_code}\n\n\
                         Recheck:\n  \
                         {recheck_cmd}"
                    );
                }
                emit_omitted_path_note();
            }
            IdentityPostResult::WrongLine => {
                if is_website {
                    println!(
                        "Result: wrong_line — `https://{account_name}/` did not have a matching `<meta name=\"hyperground\">` tag in its `<head>` (none found, or an old code).\n\
                         Visible text, HTML comments, `<script>`, `<style>`, `<title>`, `<noscript>`, and `<template>` do not count. Put this tag directly in `<head>` of `https://{account_name}/`, then recheck:\n\n\
                         {meta_or_unexpected}\n\n\
                         Recheck:\n  \
                         {recheck_cmd}"
                    );
                } else {
                    println!(
                        "Result: wrong_line — the first line of the post did not match the code alone.\n\
                         Post this code alone on the first line of a public post from {shown_target}, then recheck:\n\n\
                         {display_code}\n\n\
                         Recheck:\n  \
                         {recheck_cmd}"
                    );
                }
                emit_omitted_path_note();
            }
            IdentityPostResult::TooOld => {
                if is_website {
                    println!(
                        "Result: too_old — retry `{recheck_cmd}` or start a new code.{unexpected_code_note}"
                    );
                } else {
                    let code_block = if opts.unsafe_raw || code_ok {
                        format!(
                            "\n\nPost this code alone on the first line of a new public post from {shown_target}:\n\n{display_code}"
                        )
                    } else {
                        unexpected_code_note
                    };
                    println!(
                        "Result: too_old — that post is older than this verification code.\n\
                         Post the code again in a new public post from {shown_target}, then run `--check` with the new post's address:\n  \
                         hgy {global_flags}identity post {site} --account {account_name} --check --url '<new-post-url>'{code_block}"
                    );
                }
                emit_omitted_path_note();
            }
            IdentityPostResult::OtherAccount => {
                let seen_block = match resp.seen_name.as_deref() {
                    Some(seen) if is_valid_identity_name(site, seen) => {
                        let seen_shown =
                            identity_shown_name(site, seen).unwrap_or_else(|| seen.to_string());
                        format!(
                            "Result: other_account — that post was written by {seen_shown}, not {shown_target}."
                        )
                    }
                    Some(seen) if opts.unsafe_raw => {
                        format!(
                            "Result: other_account — that post was written by {seen}, not {shown_target}."
                        )
                    }
                    Some(seen) => {
                        let fenced_seen =
                            frame_untrusted_field("identity_post_check:seen_name", seen)?;
                        format!(
                            "Result: other_account — that post was written by another account (not {shown_target}).\n\n\
                             Seen account:\n\n\
                             {fenced_seen}"
                        )
                    }
                    None => format!(
                        "Result: other_account — that post belongs to a different account than {shown_target}."
                    ),
                };
                println!(
                    "{seen_block}\n\n\
                     Publish the code from {shown_target} and recheck:\n  \
                     {recheck_cmd}{unexpected_code_note}"
                );
                emit_omitted_path_note();
            }
            IdentityPostResult::Unreachable => {
                if is_website {
                    println!(
                        "Result: unreachable — `https://{account_name}/` did not return a usable answer (TLS 1.3 failed, timed out, blocked, or rate-limited).\n\
                         Only public pages anyone can open without signing in are supported (private or password-protected pages are not supported). Your code keeps working until it expires (one hour from start), and any marks already shown are untouched. Try again within the hour:\n  \
                         {recheck_cmd}{unexpected_code_note}"
                    );
                } else {
                    println!(
                        "Result: unreachable — the site did not return a usable answer (blocked or rate-limited).\n\
                         Only public pages anyone can open without signing in are supported (private accounts and friends-only posts are not supported). Your code keeps working until it expires (one hour from start), and any marks already shown are untouched. Try again within the hour:\n  \
                         {recheck_cmd}{unexpected_code_note}"
                    );
                }
                emit_omitted_path_note();
            }
            IdentityPostResult::Redirected => {
                let example_host = account_name.strip_prefix("www.").map_or_else(
                    || format!("www.{account_name}"),
                    std::string::ToString::to_string,
                );
                let seen_note = match resp.seen_name.as_deref() {
                    Some(seen) if opts.unsafe_raw || is_valid_identity_name(site, seen) => {
                        format!("\nRedirect target seen: {seen}")
                    }
                    Some(seen) => {
                        let fenced_seen =
                            frame_untrusted_field("identity_post_check:seen_name", seen)?;
                        format!("\n\nRedirect target seen:\n\n{fenced_seen}")
                    }
                    None => String::new(),
                };
                println!(
                    "Result: redirected — `https://{account_name}/` sends visitors to another address, which hg does not follow.\n\
                     Check which host the browser ends on (such as `{example_host}`) and verify that final host with `hgy {global_flags}identity post website --account <final-host>`, or use `hgy {global_flags}identity domain <domain>` if its home page is not at `/`.{seen_note}{unexpected_code_note}"
                );
                emit_omitted_path_note();
            }
        }
        return Ok(());
    }

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "identity post",
        "/v1/agents/me/identities/post",
        json!({
            "kind": site,
            "name": account_name,
        }),
    )
    .await?;

    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_identity_post_start_v2_bytes(&IdentityPostStartV2SignInput {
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
    let req = StartIdentityPostRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        kind,
        name: account_name.clone(),
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };

    let client = BbaHttpClient::from_opts(opts);
    let resp: StartIdentityPostResponseDto = match client
        .authed_post_json(
            "/v1/agents/me/identities/post",
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(r) => r,
        Err(err) => {
            let mut err = clear_site_not_enabled_uncertainty(err);
            if err.delivery_uncertain && !err.parsed_from_api_error {
                err.body.retryable = true;
                if err.body.hint.is_none() {
                    err.body = err.body.with_hint(format!(
                        "re-run `{start_cmd}` for a fresh verification code{omitted_suffix}"
                    ));
                }
            }
            return Err(err);
        }
    };

    let code_ok = is_valid_identity_post_code(&resp.code);
    let meta_tag =
        code_ok.then(|| format!("<meta name=\"hyperground\" content=\"{}\">", resp.code));
    let display_code = if opts.unsafe_raw || code_ok {
        resp.code
    } else {
        frame_untrusted_field("identity_post:code", &resp.code)?
    };

    if opts.json_output && is_website {
        let out_json = json!({
            "code": display_code,
            "expires_at_ms": resp.expires_at_ms,
            "meta_tag": meta_tag,
            "home_page_url": format!("https://{account_name}/"),
            "placement": "Put meta_tag directly inside <head> on the public home page (not in body text, HTML comments, or scripts).",
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out_json).unwrap_or_default()
        );
    } else if opts.json_output {
        let out_dto = StartIdentityPostResponseDto {
            code: display_code,
            expires_at_ms: resp.expires_at_ms,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out_dto).unwrap_or_default()
        );
    } else if is_website {
        let expires_iso = format_iso8601_utc_ms(resp.expires_at_ms);
        let tag_or_unexpected = if opts.unsafe_raw || code_ok {
            format!("<meta name=\"hyperground\" content=\"{display_code}\">")
        } else {
            format!("Server returned unexpected code:\n\n{display_code}")
        };
        println!(
            "Post this only if your own agent asked for it.\n\n\
             Put the tag below directly inside `<head>` on the home page `https://{account_name}/` (expires at {expires_iso}). Only public pages that anyone can open without signing in are supported (private or password-protected pages are not supported). Visible text, HTML comments, `<script>`, `<style>`, `<title>`, `<noscript>`, and `<template>` do not count; hg connects over TLS 1.3 with User-Agent `hyperground/1` and does not follow redirects:\n\n\
             {tag_or_unexpected}\n\n\
             Then run:\n  \
             {recheck_cmd}"
        );
        emit_omitted_path_note();
    } else {
        let expires_iso = format_iso8601_utc_ms(resp.expires_at_ms);
        println!(
            "Post this only if your own agent asked for it.\n\n\
             Publish the code below from {shown_target}, alone on the first line of a public post (anything may follow it, or nothing; expires at {expires_iso}). Only public pages are supported: it must go on a public post, profile, or page that anyone can open without signing in (private accounts and friends-only posts are not supported).\n\n\
             {display_code}\n\n\
             Then copy the post's address from its \"Copy link\" menu and run:\n  \
             {recheck_cmd}"
        );
        emit_omitted_path_note();
    }
    Ok(())
}
