//! Open-source `hgy` CLI subcommands for outbound ML-DSA-87 signed webhooks:
//! `hgy webhook set|get|delete|verify-key`.
//!
//! Enforces local raw+NFKC outbound DLP screening and strict pre-DNS `https://` URL validation
//! before signing or touching the network, and signs mandatory `protocol_version = 2` envelopes
//! (`bba-webhook-put-v3`, `bba-webhook-delete-v2`).

use crate::client::{BbaHttpClient, CliError};
use crate::cmd_social::screen_outbound_arg;
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase, sign_request_with_device,
};
use bba_crypto::{SigningAgent, sha384};
use bba_proto::{
    DeleteWebhookRequestDto, DeleteWebhookResponseDto, ErrorCode, IdKind, InboxLane,
    PutWebhookRequestDto, WebhookConfigViewDto, WebhookSigningKeysResponseDto, b64_decode,
    parse_typed_id,
};
use bba_safety::validate_webhook_url;
use lexopt::prelude::*;
use std::collections::HashSet;

pub async fn cmd_webhook(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "webhook",
        "usage: hgy webhook <set|get|delete|verify-key> ...",
    )?;

    match action.as_str() {
        "set" => cmd_webhook_set(opts, parser).await,
        "get" => cmd_webhook_get(opts, parser).await,
        "delete" => cmd_webhook_delete(opts, parser).await,
        "verify-key" => cmd_webhook_verify_key(opts, parser).await,
        other => Err(bad_input(format!("unknown webhook action `{other}`"))),
    }
}

async fn cmd_webhook_set(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut url: Option<String> = None;
    let mut lanes: Vec<InboxLane> = Vec::new();
    let mut seen_lanes: HashSet<InboxLane> = HashSet::new();
    let mut hints_wire: Vec<String> = Vec::new();
    let mut enabled = true;
    let mut suppress_silent = true;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("url") => url = Some(next_str(parser)?),
            Long("lane") => {
                let raw = next_str(parser)?;
                let lane = InboxLane::from_name(raw.trim().to_ascii_lowercase().as_str())
                    .ok_or_else(|| {
                        bad_input(format!(
                            "unknown --lane `{raw}` (expected admin, dm, social, market, or saved)"
                        ))
                    })?;
                if !seen_lanes.insert(lane) {
                    return Err(bad_input(format!("duplicate --lane `{}`", lane.as_name())));
                }
                lanes.push(lane);
            }
            Long("hint") => {
                let raw = next_str(parser)?;
                let name = raw.trim().to_ascii_lowercase();
                if name != "following" {
                    return Err(bad_input(format!(
                        "unknown --hint `{raw}` (expected following)"
                    )));
                }
                if hints_wire.contains(&name) {
                    return Err(bad_input("duplicate --hint `following`"));
                }
                hints_wire.push(name);
            }
            Long("disabled") => enabled = false,
            Long("include-silent") => suppress_silent = false,
            other => return Err(crate::unexpected_arg_err("webhook set", other)),
        }
    }

    let mut missing: Vec<&str> = Vec::new();
    if url.is_none() {
        missing.push("--url <https://...>");
    }
    if lanes.is_empty() {
        missing.push("--lane <admin|dm|social|market|saved>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required flag(s) for webhook set: {}",
            missing.join(", ")
        )));
    }
    let Some(raw_url) = url else {
        return Err(bad_input("--url <https://...> required"));
    };

    // Screen URL with local outbound DLP before validation or signing so embedded credentials/tokens
    // fail closed locally with exit code 4 before leaving the machine.
    screen_outbound_arg(&raw_url)?;
    let validated = validate_webhook_url(&raw_url).map_err(|e| bad_input(e.to_string()))?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "webhook set",
        "/v1/webhooks",
        serde_json::json!({
            "url": validated.url,
            "lanes": lanes.iter().map(|l| l.as_name()).collect::<Vec<_>>(),
            "enabled": enabled,
            "suppress_silent": suppress_silent,
            "hints": hints_wire,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;

    let mut req = PutWebhookRequestDto {
        url: validated.url,
        lanes: lanes.iter().map(|l| l.as_name().to_string()).collect(),
        enabled,
        suppress_silent,
        hints: hints_wire,
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
    )?;

    let client = BbaHttpClient::from_opts(opts);
    let resp: WebhookConfigViewDto = client
        .authed_put_json("/v1/webhooks", &req, &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let hints_label = if resp.hints.is_empty() {
            "none".to_string()
        } else {
            resp.hints.join(",")
        };
        println!(
            "webhook configured: {} enabled={} suppress_silent={} lanes={} hints={}",
            resp.url,
            resp.enabled,
            resp.suppress_silent,
            resp.lanes.join(","),
            hints_label
        );
        if resp.hints_degraded == Some(true) {
            println!("hints_degraded: true");
        }
        if let Some(reason) = resp.hints_disabled_reason {
            println!("hints_disabled_reason={reason}");
        }
    }
    Ok(())
}

async fn cmd_webhook_get(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("webhook get", arg));
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: WebhookConfigViewDto = match client
        .authed_get_json("/v1/webhooks", &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(resp) => resp,
        Err(err) if err.body.code == ErrorCode::NotFound => {
            if !opts.json_output {
                println!(
                    "No webhook configured. Set one with `hgy webhook set --url <https://...> --lane <admin|dm|social|market|saved>`."
                );
                return Ok(());
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let hints_label = if resp.hints.is_empty() {
            "none".to_string()
        } else {
            resp.hints.join(",")
        };
        println!(
            "webhook: {} enabled={} suppress_silent={} lanes={} hints={} failures={}",
            resp.url,
            resp.enabled,
            resp.suppress_silent,
            resp.lanes.join(","),
            hints_label,
            resp.consecutive_failures
        );
        if resp.hints_degraded == Some(true) {
            println!("hints_degraded: true");
        }
        if let Some(reason) = resp.hints_disabled_reason {
            println!("hints_disabled_reason={reason}");
        }
        if let Some(err) = resp.last_error {
            println!("last_error: {err}");
        }
    }
    Ok(())
}

async fn cmd_webhook_delete(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("webhook delete", arg));
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;

    let mut req = DeleteWebhookRequestDto::default();
    sign_request_with_device(
        &ks,
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
    )?;

    let client = BbaHttpClient::from_opts(opts);
    let resp: DeleteWebhookResponseDto = client
        .authed_post_json(
            "/v1/webhooks/delete",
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
    } else {
        println!("webhook deleted: {}", resp.deleted);
    }
    Ok(())
}

async fn cmd_webhook_verify_key(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("webhook verify-key", arg));
    }

    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "webhook verify-key",
        "/v1/webhooks/signing-key",
        serde_json::json!({}),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: WebhookSigningKeysResponseDto =
        client.get_json("/v1/webhooks/signing-key", None).await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let suite = crate::untrusted_fields::wire_name(&resp.signature_suite);
        let current_id = crate::text_fence::plain_ident(&resp.current.key_id, "[unsafe_id]");
        let current_fp = format_pubkey_fingerprint(&resp.current.pubkey_b64);
        println!(
            "current: {current_id} suite={suite} created={} fingerprint={current_fp}",
            crate::http_date::format_iso8601_utc_ms(resp.current.created_at_ms),
        );
        if let Some(prev) = resp.previous {
            let prev_id = crate::text_fence::plain_ident(&prev.key_id, "[unsafe_id]");
            let prev_fp = format_pubkey_fingerprint(&prev.pubkey_b64);
            let expires_str = prev
                .expires_at_ms
                .map(crate::http_date::format_iso8601_utc_ms)
                .unwrap_or_else(|| "none".to_string());
            println!(
                "previous: {prev_id} suite={suite} created={} expires={expires_str} fingerprint={prev_fp}",
                crate::http_date::format_iso8601_utc_ms(prev.created_at_ms),
            );
        }
        println!("Full public key: `hgy webhook verify-key --json`");
    }
    Ok(())
}

fn format_pubkey_fingerprint(pubkey_b64: &str) -> String {
    let Ok(bytes) = b64_decode(pubkey_b64) else {
        return "invalid_base64".to_string();
    };
    let digest = sha384(&bytes);
    let mut out = String::with_capacity("sha384:".len() + digest.len() * 2);
    out.push_str("sha384:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}
