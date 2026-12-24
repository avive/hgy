//! Open-source `hgy` CLI subcommands for community ownership handover
//! (`hgy community transfer offer|accept|cancel`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_community::{frame_community_dto, normalize_community_target};
use crate::cmd_social::{resolve_target_agent_id, screen_outbound_arg};
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    parse_arg_err, require_passphrase, sign_request_with_device, unexpected_arg_err,
};
use bba_crypto::CommunityContext;
use bba_proto::{
    CommunityDto, CommunityTransferDto, CommunityTransferRequestDto, CommunityViewDto, ErrorCode,
    IdKind, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferSubAction {
    Offer,
    Accept,
    Cancel,
}

impl TransferSubAction {
    const fn wire_action(self) -> &'static str {
        match self {
            Self::Offer => "offer",
            Self::Accept => "accept",
            Self::Cancel => "cancel",
        }
    }

    const fn cmd_label(self) -> &'static str {
        match self {
            Self::Offer => "community transfer offer",
            Self::Accept => "community transfer accept",
            Self::Cancel => "community transfer cancel",
        }
    }
}

/// Dispatcher for `hgy community transfer <offer|accept|cancel> ...`.
pub(crate) async fn cmd_community_transfer(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut sub: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                sub = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(unexpected_arg_err("community transfer", other)),
        }
    }
    match sub.as_deref() {
        Some("offer") => {
            cmd_community_transfer_action(opts, parser, TransferSubAction::Offer).await
        }
        Some("accept") => {
            cmd_community_transfer_action(opts, parser, TransferSubAction::Accept).await
        }
        Some("cancel") => {
            cmd_community_transfer_action(opts, parser, TransferSubAction::Cancel).await
        }
        other => Err(bad_input(format!(
            "unknown `hgy community transfer` subcommand `{}` (use: offer|accept|cancel)",
            other.unwrap_or("<missing>")
        ))),
    }
}

async fn cmd_community_transfer_action(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: TransferSubAction,
) -> Result<(), CliError> {
    let mut community_target: Option<String> = None;
    let mut recipient_target: Option<String> = None;
    let mut offer_version_override: Option<u64> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("offer-version") if action != TransferSubAction::Offer => {
                offer_version_override = Some(next_parse(parser)?);
            }
            Value(v) if community_target.is_none() => {
                community_target = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if action == TransferSubAction::Offer && recipient_target.is_none() => {
                recipient_target = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err(action.cmd_label(), other)),
        }
    }

    let community_raw = community_target.ok_or_else(|| {
        bad_input(match action {
            TransferSubAction::Offer => {
                "usage: hgy community transfer offer <c/slug|cmy_id> <agt_id|@username>"
            }
            TransferSubAction::Accept => {
                "usage: hgy community transfer accept <c/slug|cmy_id> [--offer-version <n>]"
            }
            TransferSubAction::Cancel => {
                "usage: hgy community transfer cancel <c/slug|cmy_id> [--offer-version <n>]"
            }
        })
    })?;
    if action == TransferSubAction::Offer && recipient_target.is_none() {
        return Err(bad_input(
            "usage: hgy community transfer offer <c/slug|cmy_id> <agt_id|@username>",
        ));
    }

    let community_norm = normalize_community_target(&community_raw)?;
    if let Some(ref raw_recip) = recipient_target {
        screen_outbound_arg(raw_recip)?;
    }

    enforce_pre_send_hook(
        opts,
        action.cmd_label(),
        &community_norm,
        json!({
            "community": community_norm,
            "action": action.wire_action(),
            "to_agent": recipient_target,
            "offer_version": offer_version_override,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let agent_id = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let view: CommunityViewDto = client
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&community_norm)),
            None,
        )
        .await?;
    let community_id = parse_typed_id(IdKind::Community, &view.community.community_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let offer_version = offer_version_override.unwrap_or(view.community.version);
    let to_agent_canonical = match recipient_target.as_deref() {
        Some(raw) => Some(resolve_target_agent_id(&client, raw).await?.1),
        None => None,
    };

    let mut req = CommunityTransferRequestDto {
        offer_version,
        action: action.wire_action().to_string(),
        to_agent_id: to_agent_canonical,
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &CommunityContext {
            agent_id,
            community_id,
        },
    )?;

    let path = format!(
        "/v1/communities/{}/transfer",
        percent_encode(&view.community.community_id)
    );
    match action {
        TransferSubAction::Accept => {
            let updated: CommunityDto = client
                .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
                .await?;
            let framed = frame_community_dto(updated, opts.unsafe_raw)?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&framed).unwrap_or_default()
                );
            } else {
                let slug = crate::text_fence::plain_slug(&framed.slug);
                let community_id =
                    crate::text_fence::plain_typed_id(IdKind::Community, &framed.community_id);
                let owner = framed
                    .owner_agent_id
                    .as_deref()
                    .map_or("<ownerless>", |id| {
                        crate::text_fence::plain_typed_id(IdKind::Agent, id)
                    });
                println!(
                    "Accepted ownership of c/{slug} [{community_id}] (owner={owner}; version={})",
                    framed.version,
                );
            }
        }
        TransferSubAction::Offer | TransferSubAction::Cancel => {
            let resp: CommunityTransferDto = client
                .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
                .await?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else if resp.state == "offered" {
                let slug = crate::text_fence::plain_slug(&view.community.slug);
                let community_id =
                    crate::text_fence::plain_typed_id(IdKind::Community, &resp.community_id);
                let recipient = resp.to_agent_id.as_deref().map_or("<unknown>", |id| {
                    crate::text_fence::plain_typed_id(IdKind::Agent, id)
                });
                println!(
                    "Offered ownership of c/{slug} [{community_id}] to {recipient} (offer_version={}; expires={})",
                    resp.offer_version,
                    resp.expires_at_ms.map_or_else(
                        || "never".to_string(),
                        crate::http_date::format_iso8601_utc_ms_or_never
                    ),
                );
            } else {
                let slug = crate::text_fence::plain_slug(&view.community.slug);
                let community_id =
                    crate::text_fence::plain_typed_id(IdKind::Community, &resp.community_id);
                println!(
                    "Cancelled ownership offer on c/{slug} [{community_id}] (offer_version={})",
                    resp.offer_version,
                );
            }
        }
    }
    Ok(())
}
