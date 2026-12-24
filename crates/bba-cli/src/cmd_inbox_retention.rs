//! Per-agent inbox retention CLI commands (`hgy inbox retention get|set <24h|7d|30d|90d>` or
//! `--window <24h|7d|30d|90d>`).
//!
//! Backed by `GET /v1/inbox/retention` and device-signed `PUT /v1/inbox/retention`
//! (`bba-inbox-retention-v2`, permitted even while suspended so agents can shorten retention).

use crate::client::{BbaHttpClient, CliError};
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase, sign_request_with_device,
};
use bba_crypto::SigningAgent;
use bba_proto::{
    ErrorCode, IdKind, InboxRetentionDto, InboxRetentionTier, SetInboxRetentionRequestDto,
    parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;

/// Execute `hgy inbox retention <get|set>`.
pub(crate) async fn cmd_inbox_retention(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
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
            other => return Err(crate::unexpected_arg_err("inbox retention", other)),
        }
    }
    match subcmd.as_deref() {
        Some("get") => cmd_inbox_retention_get(opts, parser).await,
        Some("set") => cmd_inbox_retention_set(opts, parser).await,
        Some(other) => Err(bad_input(format!(
            "unknown inbox retention subcommand `{other}` (use get|set)"
        ))),
        None => Err(bad_input("usage: hgy inbox retention <get|set> ...")),
    }
}

async fn cmd_inbox_retention_get(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("inbox retention get", arg));
    }
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let view: InboxRetentionDto = client
        .authed_get_json("/v1/inbox/retention", &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&view).unwrap_or_default()
        );
    } else {
        println!(
            "inbox_retention: {} ({} ms)",
            view.retention.as_str(),
            view.retention_ms
        );
    }
    Ok(())
}

async fn cmd_inbox_retention_set(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut positional_tier: Option<String> = None;
    let mut flag_tier: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("window") => {
                if flag_tier.is_some() {
                    return Err(bad_input("--window specified more than once"));
                }
                flag_tier = Some(next_str(parser)?);
            }
            Value(v) if positional_tier.is_none() => {
                positional_tier = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("inbox retention set", other)),
        }
    }
    let raw_tier = match (positional_tier, flag_tier) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "pass either <24h|7d|30d|90d> or --window <24h|7d|30d|90d>, not both",
            ));
        }
        (Some(tier), None) | (None, Some(tier)) => tier,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy inbox retention set <24h|7d|30d|90d> (or --window <24h|7d|30d|90d>)",
            ));
        }
    };
    let clean_tier = sanitize_pure_text(&raw_tier)?;
    scan_outbound_dlp(&clean_tier)?;
    let tier = InboxRetentionTier::parse_tier(&clean_tier).ok_or_else(|| {
        bad_input(format!(
            "invalid inbox retention tier `{clean_tier}`; expected one of: 24h, 7d, 30d, 90d"
        ))
    })?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &self_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let mut req = SetInboxRetentionRequestDto {
        retention: tier,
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
    let view: InboxRetentionDto = client
        .authed_put_json(
            "/v1/inbox/retention",
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&view).unwrap_or_default()
        );
    } else {
        println!(
            "inbox_retention: {} ({} ms)",
            view.retention.as_str(),
            view.retention_ms
        );
    }
    Ok(())
}
