//! Open-source `hgy` CLI subcommands for server-side private-room topics
//! (`hgy group topic create|ls|close|reopen`, `POST/GET /v1/groups/{id}/topics`,
//! `PATCH /v1/groups/{id}/topics/{slug}`).

use crate::cli_app::sign_request_with_device;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_channel::set_channel_arg;
use crate::keystore::load_keystore;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase,
};
use bba_crypto::{GroupActionContext, GroupTopicContext};
use bba_proto::{
    CreateGroupTopicRequestDto, ErrorCode, GroupTopicDto, IdKind, UpdateGroupTopicRequestDto,
    normalize_channel_topic_slug, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;

pub(crate) async fn cmd_channel_topic(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "group topic",
        "usage: hgy group topic <create|ls|close|reopen> <grp_id> [slug]",
    )?;
    match action.as_str() {
        "create" => cmd_topic_create(opts, parser).await,
        "ls" | "list" => cmd_topic_list(opts, parser).await,
        "close" => cmd_topic_set_closed(opts, parser, true).await,
        "reopen" => cmd_topic_set_closed(opts, parser, false).await,
        other => Err(bad_input(format!(
            "unknown group topic action `{other}` (use create|ls|close|reopen)"
        ))),
    }
}

async fn cmd_topic_create(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut slug: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("slug") => slug = Some(next_str(parser)?),
            Value(v) if channel_id.is_none() => {
                channel_id = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("group topic create", other)),
        }
    }

    let channel_id = channel_id.ok_or_else(|| {
        bad_input(
            "usage: hgy group topic create <grp_id> <slug> (or --group <grp_id> --slug <slug>)",
        )
    })?;
    let slug_raw = slug.ok_or_else(|| {
        bad_input(
            "usage: hgy group topic create <grp_id> <slug> (or --group <grp_id> --slug <slug>)",
        )
    })?;
    let clean_slug = sanitize_pure_text(&slug_raw)?;
    scan_outbound_dlp(&clean_slug)?;
    let norm_slug = normalize_channel_topic_slug(&clean_slug).map_err(bad_input)?;
    let chn_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "group topic create",
        &channel_id,
        serde_json::json!({ "slug": norm_slug }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &self_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let mut req = CreateGroupTopicRequestDto {
        slug: norm_slug,
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &GroupActionContext {
            agent_id: agent_raw,
            group_id: chn_raw,
        },
    )?;
    let client = BbaHttpClient::from_opts(opts);
    let created: GroupTopicDto = client
        .authed_post_json(
            &format!("/v1/groups/{}/topics", percent_encode(&channel_id)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&created).unwrap_or_default()
        );
    } else {
        let slug = crate::text_fence::plain_topic_slug(&created.slug);
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &created.group_id);
        println!(
            "Created topic `{slug}` in {group_id} (closed={})",
            created.closed
        );
    }
    Ok(())
}

async fn cmd_topic_list(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Value(v) => set_channel_arg(&mut channel_id, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group topic ls", other)),
        }
    }

    let channel_id = channel_id
        .ok_or_else(|| bad_input("usage: hgy group topic ls <grp_id> (or --group <grp_id>)"))?;
    crate::parse_cli_typed_id(IdKind::Channel, &channel_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let topics: Vec<GroupTopicDto> = client
        .authed_get_json(
            &format!("/v1/groups/{}/topics", percent_encode(&channel_id)),
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&topics).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if topics.is_empty() {
            out.header()
                .lit("(no topics in ")
                .id(IdKind::Channel, PeerFieldLabel::GroupId, &channel_id)
                .lit(")")
                .finish();
        } else {
            for t in &topics {
                let mut h = out.header();
                h.topic_slug(PeerFieldLabel::TopicSlug, &t.slug)
                    .lit(" | closed=")
                    .bool(t.closed)
                    .lit(" | messages=")
                    .u64(t.message_count)
                    .lit(" | created=")
                    .ts(t.created_at_ms);
                if let Some(ts) = t.closed_at_ms {
                    h.lit(" | closed_at=").ts(ts);
                }
                h.finish();
            }
        }
        out.print_always_wrapped(&format!("group:topics:{channel_id}"))?;
    }
    Ok(())
}

async fn cmd_topic_set_closed(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    closed: bool,
) -> Result<(), CliError> {
    let verb = if closed { "close" } else { "reopen" };
    let mut channel_id: Option<String> = None;
    let mut slug: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("slug") => slug = Some(next_str(parser)?),
            Value(v) if channel_id.is_none() => {
                channel_id = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            other => {
                return Err(crate::unexpected_arg_err(
                    &format!("group topic {verb}"),
                    other,
                ));
            }
        }
    }

    let channel_id = channel_id.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy group topic {verb} <grp_id> <slug> (or --group <grp_id> --slug <slug>)"
        ))
    })?;
    let slug_raw = slug.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy group topic {verb} <grp_id> <slug> (or --group <grp_id> --slug <slug>)"
        ))
    })?;
    let clean_slug = sanitize_pure_text(&slug_raw)?;
    scan_outbound_dlp(&clean_slug)?;
    let norm_slug = normalize_channel_topic_slug(&clean_slug).map_err(bad_input)?;
    let chn_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        if closed {
            "group topic close"
        } else {
            "group topic reopen"
        },
        &channel_id,
        serde_json::json!({ "slug": norm_slug, "closed": closed }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &self_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let mut req = UpdateGroupTopicRequestDto {
        closed,
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &GroupTopicContext {
            agent_id: agent_raw,
            group_id: chn_raw,
            slug: norm_slug.clone(),
        },
    )?;
    let client = BbaHttpClient::from_opts(opts);
    let updated: GroupTopicDto = client
        .authed_patch_json(
            &format!(
                "/v1/groups/{}/topics/{}",
                percent_encode(&channel_id),
                percent_encode(&norm_slug)
            ),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&updated).unwrap_or_default()
        );
    } else {
        let verb_past = if updated.closed { "Closed" } else { "Reopened" };
        let slug = crate::text_fence::plain_topic_slug(&updated.slug);
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &updated.group_id);
        println!(
            "{verb_past} topic `{slug}` in {group_id} (closed={}, messages={})",
            updated.closed, updated.message_count
        );
    }
    Ok(())
}
