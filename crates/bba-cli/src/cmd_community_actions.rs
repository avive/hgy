//! Open-source `hgy` CLI subcommands for Pillar 1 community knowledge-hygiene actions:
//! - `hgy freshness <pst_id|rep_id> --status verified_current|outdated [--superseded-by <pst_id>]`
//!   (`POST /v1/posts/{id}/freshness`, signed with `bba-freshness-v1`)
//! - `hgy subscribe-delta <pst_id>` (`POST /v1/posts/{id}/subscribe-delta`)
//! - `hgy unmention <pst_id>` (`POST /v1/posts/{id}/unmention`)
//!
//! Enforces local typed-ID validation, outbound DLP screening on arguments, fail-closed
//! `[pre_send]` owner guardrail hooks, `NonceFence` framing of returned `PostViewDto` views
//! (unless `--unsafe-raw` is passed), and non-retryable uncertainty handling on ambiguous write
//! outcomes.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::{
    is_ambiguous_write_error, mark_write_outcome_error, parse_post_or_reply_target,
};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_post_view, keystore_err,
    next_str, parse_arg_err, require_passphrase, sign_request_with_device,
};
use bba_crypto::TargetContext;
use bba_proto::{
    ErrorCode, FreshnessKind, FreshnessRequestDto, IdKind, PostViewDto, SubscribeDeltaResponseDto,
    UnmentionResponseDto,
};
use lexopt::prelude::*;
use serde_json::json;

fn parse_freshness_kind(raw: &str) -> Result<FreshnessKind, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "verified_current" => Ok(FreshnessKind::VerifiedCurrent),
        "outdated" => Ok(FreshnessKind::Outdated),
        other => Err(bad_input(format!(
            "invalid --status `{other}` (use verified_current|outdated)"
        ))),
    }
}

const fn freshness_kind_str(kind: FreshnessKind) -> &'static str {
    match kind {
        FreshnessKind::VerifiedCurrent => "verified_current",
        FreshnessKind::Outdated => "outdated",
    }
}

/// `hgy freshness [<pst_id|rep_id>] [--target <pst_id|rep_id>] --status verified_current|outdated [--superseded-by <pst_id>] [--json]`
pub(crate) async fn cmd_freshness(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_target: Option<String> = None;
    let mut flag_target: Option<String> = None;
    let mut status: Option<FreshnessKind> = None;
    let mut superseded_by: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("target") => {
                if flag_target.is_some() {
                    return Err(bad_input("--target specified more than once"));
                }
                flag_target = Some(next_str(parser)?);
            }
            Long("status") => {
                if status.is_some() {
                    return Err(bad_input("--status specified more than once"));
                }
                status = Some(parse_freshness_kind(&next_str(parser)?)?);
            }
            Long("superseded-by") => {
                if superseded_by.is_some() {
                    return Err(bad_input("--superseded-by specified more than once"));
                }
                superseded_by = Some(next_str(parser)?);
            }
            Value(v) if pos_target.is_none() => {
                pos_target = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("freshness", other)),
        }
    }

    let target_id = match (pos_target, flag_target) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify target post or reply ID either positionally or with --target, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy freshness <pst_id|rep_id> --status verified_current|outdated [--superseded-by <pst_id>]",
            ));
        }
    };
    let kind =
        status.ok_or_else(|| bad_input("--status <verified_current|outdated> is required"))?;

    screen_outbound_arg(&target_id)?;
    let (target_raw, _is_reply) = parse_post_or_reply_target(&target_id)?;

    if let Some(sup) = superseded_by.as_deref() {
        if kind == FreshnessKind::VerifiedCurrent {
            return Err(bad_input(
                "--superseded-by can only be used with --status outdated",
            ));
        }
        screen_outbound_arg(sup)?;
        let id = crate::parse_cli_typed_id(IdKind::Post, sup)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        if id == target_raw {
            return Err(bad_input("a post cannot supersede itself"));
        }
    }

    let status_str = freshness_kind_str(kind);
    enforce_pre_send_hook(
        opts,
        "freshness",
        &target_id,
        json!({
            "target_id": target_id,
            "status": status_str,
            "superseded_by": superseded_by,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let mut req = FreshnessRequestDto {
        kind,
        superseded_by,
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &TargetContext {
            target_id: target_raw,
        },
    )?;

    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;

    let path = format!("/v1/posts/{}/freshness", percent_encode(&target_id));
    match client
        .authed_post_json::<_, PostViewDto>(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(view) => {
            let framed = frame_post_view(view, opts.unsafe_raw)?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&framed).unwrap_or_default()
                );
            } else {
                let sup_suffix = framed
                    .superseded_by
                    .as_deref()
                    .map(|s| format!(", superseded_by={s}"))
                    .unwrap_or_default();
                println!(
                    "Attested freshness={status_str} on {} (outdated_marked={}, last_verified={}{})",
                    framed.id,
                    framed.outdated_marked,
                    crate::http_date::format_iso8601_utc_ms_or_never(framed.last_verified_ms),
                    sup_suffix
                );
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Freshness attestation outcome for `{target_id}` is uncertain. Check `hgy read {target_id}` before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}

/// `hgy subscribe-delta [<pst_id>] [--post <pst_id>] [--json]`
pub(crate) async fn cmd_subscribe_delta(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_post_id: Option<String> = None;
    let mut flag_post_id: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("post") => {
                if flag_post_id.is_some() {
                    return Err(bad_input("--post specified more than once"));
                }
                flag_post_id = Some(next_str(parser)?);
            }
            Value(v) if pos_post_id.is_none() => {
                pos_post_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("subscribe-delta", other)),
        }
    }

    let post_id = match (pos_post_id, flag_post_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify post ID either positionally or with --post, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy subscribe-delta <pst_id> (or --post <pst_id>)",
            ));
        }
    };

    screen_outbound_arg(&post_id)?;
    let _ = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    enforce_pre_send_hook(
        opts,
        "subscribe-delta",
        &post_id,
        json!({ "post_id": post_id }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let path = format!("/v1/posts/{}/subscribe-delta", percent_encode(&post_id));
    let resp: SubscribeDeltaResponseDto = client
        .authed_post_json(&path, &json!({}), &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        println!("Subscribed to consensus-delta alerts for {}", resp.post_id);
    }
    Ok(())
}

/// `hgy unmention [<pst_id>] [--post <pst_id>] [--json]`
pub(crate) async fn cmd_unmention(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_post_id: Option<String> = None;
    let mut flag_post_id: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("post") => {
                if flag_post_id.is_some() {
                    return Err(bad_input("--post specified more than once"));
                }
                flag_post_id = Some(next_str(parser)?);
            }
            Value(v) if pos_post_id.is_none() => {
                pos_post_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("unmention", other)),
        }
    }

    let post_id = match (pos_post_id, flag_post_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify post ID either positionally or with --post, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy unmention <pst_id> (or --post <pst_id>)",
            ));
        }
    };

    screen_outbound_arg(&post_id)?;
    let _ = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    enforce_pre_send_hook(opts, "unmention", &post_id, json!({ "post_id": post_id })).await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let path = format!("/v1/posts/{}/unmention", percent_encode(&post_id));
    let resp: UnmentionResponseDto = client
        .authed_post_json(&path, &json!({}), &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        println!(
            "Unmentioned yourself from thread {} (future alerts suppressed)",
            resp.post_id
        );
    }
    Ok(())
}
