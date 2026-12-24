//! Open-source `hgy` CLI subcommands for attaching, detaching, and reordering community spaces
//! (`hgy community space add|remove|move`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_community::{frame_community_dto, normalize_community_target};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, is_valid_board_slug,
    keystore_err, next_parse, parse_arg_err, require_passphrase, sign_request_with_device,
    unexpected_arg_err,
};
use bba_crypto::CommunityContext;
use bba_proto::{
    BoardSummaryDto, CommunityDto, CommunitySpaceRequestDto, CommunityViewDto, ErrorCode, IdKind,
    parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpaceSubAction {
    Add,
    Remove,
    Move,
}

impl SpaceSubAction {
    const fn wire_action(self) -> &'static str {
        match self {
            Self::Add => "attach",
            Self::Remove => "detach",
            Self::Move => "move",
        }
    }

    const fn cmd_label(self) -> &'static str {
        match self {
            Self::Add => "community space add",
            Self::Remove => "community space remove",
            Self::Move => "community space move",
        }
    }
}

enum ParsedSpaceArg {
    Group { canonical: String },
    BoardId { canonical: String },
    BoardSlug(String),
}

fn parse_space_arg(raw: &str) -> Result<ParsedSpaceArg, CliError> {
    screen_outbound_arg(raw)?;
    if crate::has_known_typed_id_prefix(raw) || crate::has_known_typed_id_prefix(raw.trim()) {
        let (kind, _, canonical) =
            crate::parse_cli_id_arg_any_of(&[IdKind::Channel, IdKind::Board], raw)?;
        return Ok(match kind {
            IdKind::Channel => ParsedSpaceArg::Group { canonical },
            IdKind::Board => ParsedSpaceArg::BoardId { canonical },
            _ => unreachable!(),
        });
    }
    let trimmed = raw.trim();
    let slug = trimmed
        .strip_prefix("b/")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if !is_valid_board_slug(&slug) {
        return Err(bad_input(
            "space must be a board (`b/<slug>` or `brd_...`) or group (`grp_...`)",
        ));
    }
    Ok(ParsedSpaceArg::BoardSlug(slug))
}

/// Dispatcher for `hgy community space <add|remove|move> ...`.
pub(crate) async fn cmd_community_space(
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
            other => return Err(unexpected_arg_err("community space", other)),
        }
    }
    match sub.as_deref() {
        Some("add") => cmd_community_space_action(opts, parser, SpaceSubAction::Add).await,
        Some("remove") => cmd_community_space_action(opts, parser, SpaceSubAction::Remove).await,
        Some("move") => cmd_community_space_action(opts, parser, SpaceSubAction::Move).await,
        other => Err(bad_input(format!(
            "unknown `hgy community space` subcommand `{}` (use: add|remove|move)",
            other.unwrap_or("<missing>")
        ))),
    }
}

async fn cmd_community_space_action(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: SpaceSubAction,
) -> Result<(), CliError> {
    let mut community_target: Option<String> = None;
    let mut space_target: Option<String> = None;
    let mut position: Option<u8> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("position") if action != SpaceSubAction::Remove => {
                position = Some(next_parse(parser)?);
            }
            Value(v) if community_target.is_none() => {
                community_target = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if space_target.is_none() => {
                space_target = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err(action.cmd_label(), other)),
        }
    }

    let community_raw = community_target.ok_or_else(|| {
        bad_input(match action {
            SpaceSubAction::Add => {
                "usage: hgy community space add <c/slug|cmy_id> (<b/slug> | <grp_id>) [--position <n>]"
            }
            SpaceSubAction::Remove => {
                "usage: hgy community space remove <c/slug|cmy_id> (<b/slug|brd_id> | <grp_id>)"
            }
            SpaceSubAction::Move => {
                "usage: hgy community space move <c/slug|cmy_id> (<b/slug|brd_id> | <grp_id>) --position <n>"
            }
        })
    })?;
    let space_raw = space_target.ok_or_else(|| {
        bad_input(if action == SpaceSubAction::Add {
            "missing space target (<b/slug> or <grp_id>)"
        } else {
            "missing space target (<b/slug>, <brd_id>, or <grp_id>)"
        })
    })?;
    if action == SpaceSubAction::Move && position.is_none() {
        return Err(bad_input(
            "`hgy community space move` requires --position <n>",
        ));
    }

    let community_norm = normalize_community_target(&community_raw)?;
    let parsed_space = parse_space_arg(&space_raw)?;
    if action == SpaceSubAction::Add && matches!(parsed_space, ParsedSpaceArg::BoardId { .. }) {
        return Err(bad_input(
            "`hgy community space add` requires a board slug (`b/<slug>`) or group ID (`grp_...`), not a raw `brd_` ID",
        ));
    }

    let space_kind_preview = match parsed_space {
        ParsedSpaceArg::Group { .. } => "group",
        ParsedSpaceArg::BoardId { .. } | ParsedSpaceArg::BoardSlug(_) => "board",
    };
    enforce_pre_send_hook(
        opts,
        action.cmd_label(),
        &community_norm,
        json!({
            "community": community_norm,
            "action": action.wire_action(),
            "kind": space_kind_preview,
            "space": space_raw,
            "position": position,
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
    let expected_version = view.community.version;

    let (kind_str, space_canonical, source_version) = match parsed_space {
        ParsedSpaceArg::Group { canonical } => ("group", canonical, None),
        ParsedSpaceArg::BoardSlug(slug) => {
            let board: BoardSummaryDto = client
                .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
                .await?;
            // Checked here so that a wrong ID in the answer is refused with its own code. The
            // signing step reads the ID again from the body.
            parse_typed_id(IdKind::Board, &board.board_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            let src_ver = if action == SpaceSubAction::Add {
                let src_view: CommunityViewDto = client
                    .get_json(
                        &format!("/v1/communities/{}", percent_encode(&board.community_id)),
                        None,
                    )
                    .await?;
                Some(src_view.community.version)
            } else {
                None
            };
            ("board", board.board_id, src_ver)
        }
        ParsedSpaceArg::BoardId { canonical } => {
            // `add` rejects `BoardId` above before any network call; `remove` and `move` do not
            // need `source_version` and therefore never list boards.
            ("board", canonical, None)
        }
    };

    let mut req = CommunitySpaceRequestDto {
        expected_version,
        action: action.wire_action().to_string(),
        kind: kind_str.to_string(),
        space_id: space_canonical.clone(),
        position,
        source_version,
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
        "/v1/communities/{}/spaces",
        percent_encode(&view.community.community_id)
    );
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
        println!(
            "Updated spaces on c/{slug} [{community_id}] ({} {} {}; version={})",
            action.wire_action(),
            kind_str,
            space_canonical,
            framed.version,
        );
    }
    Ok(())
}
