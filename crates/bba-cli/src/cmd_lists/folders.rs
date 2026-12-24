//! Open-source `hgy` CLI subcommands for Public Shareable Folder Links
//! (`hgy folder create|ls|show|update|delete`).
//!
//! Security & privacy invariants:
//! - Screens every outbound text input locally with Stage-0 pure-text validation and outbound DLP
//!   before any network call.
//! - Signs mandatory `protocol_version = 2` ML-DSA-87 envelopes (`bba-folder-*-v2`) over raw wire
//!   bytes and immutable resolved `agt_...` IDs.
//! - Enforces fail-closed `--mode facts_only` verification before output and wraps peer/untrusted
//!   text in fresh 128-bit `NonceFence` boundaries alongside prompt-injection scanning unless
//!   `--unsafe-raw` is passed.

use super::{collect_text_pi_warnings, parse_strict_typed_id};
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::{
    resolve_target_agent_id, screen_outbound_arg, validate_agent_target_syntax,
};
use crate::keystore::load_keystore;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    is_valid_board_slug, keystore_err, next_str, parse_arg_err, parse_read_mode,
    require_passphrase, sign_request_with_device,
};
use bba_crypto::{FolderContext, SigningAgent};
use bba_proto::{
    CreateShareableFolderRequestDto, DeleteShareableFolderRequestDto,
    DeleteShareableFolderResponseDto, ErrorCode, IdKind, ListVisibility, MAX_FOLDER_LISTS,
    NamedListViewDto, ShareableFolderDirectoryResponseDto, ShareableFolderViewDto,
    UpdateShareableFolderRequestDto, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;
use std::collections::{HashMap, HashSet};

fn frame_folder_view(
    mut view: ShareableFolderViewDto,
    unsafe_raw: bool,
    pi_seen: &mut HashSet<String>,
    pi_warnings: &mut Vec<String>,
) -> Result<ShareableFolderViewDto, CliError> {
    let id = view.folder_id.clone();
    if let Some(t) = view.title.as_deref() {
        collect_text_pi_warnings(&format!("{id}:title"), t, pi_seen, pi_warnings);
        if !unsafe_raw {
            view.title = Some(frame_untrusted_field(&format!("{id}:title"), t)?);
        }
    }
    if let Some(d) = view.description.as_deref() {
        collect_text_pi_warnings(&format!("{id}:description"), d, pi_seen, pi_warnings);
        if !unsafe_raw {
            view.description = Some(frame_untrusted_field(&format!("{id}:description"), d)?);
        }
    }
    if !view.tags.is_empty() {
        let mut framed = Vec::with_capacity(view.tags.len());
        for (idx, tag) in view.tags.iter().enumerate() {
            collect_text_pi_warnings(&format!("{id}:tag:{idx}"), tag, pi_seen, pi_warnings);
            if unsafe_raw {
                framed.push(tag.clone());
            } else {
                framed.push(crate::untrusted_fields::frame_or_plain_tag(
                    &format!("{id}:tag:{idx}"),
                    tag,
                    false,
                )?);
            }
        }
        view.tags = framed;
    }
    Ok(view)
}

fn validate_folder_facts_only(view: &ShareableFolderViewDto) -> Result<(), CliError> {
    let fail = || {
        CliError::local(
            ErrorCode::InternalError,
            "server response violated requested --mode facts_only zero-prose contract; refusing to display untrusted text",
        )
    };
    if parse_typed_id(IdKind::Folder, &view.folder_id).is_err()
        || parse_typed_id(IdKind::Agent, &view.owner_agent_id).is_err()
        || view.title.is_some()
        || view.description.is_some()
        || !view.tags.is_empty()
        || view.board_slugs.iter().any(|s| !is_valid_board_slug(s))
        || view
            .list_ids
            .iter()
            .any(|id| parse_typed_id(IdKind::List, id).is_err())
        || view
            .agent_ids
            .iter()
            .any(|id| parse_typed_id(IdKind::Agent, id).is_err())
    {
        return Err(fail());
    }
    Ok(())
}

pub(crate) async fn cmd_folder(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "folder",
        "usage: hgy folder <create|ls|show|update|delete> ...",
    )?;
    match action.as_str() {
        "create" => cmd_folder_create(opts, parser).await,
        "ls" | "list" => cmd_folder_ls(opts, parser).await,
        "show" => cmd_folder_show(opts, parser).await,
        "update" => cmd_folder_update(opts, parser).await,
        "delete" => cmd_folder_delete(opts, parser).await,
        other => Err(bad_input(format!(
            "unknown folder action `{other}` (use create|ls|show|update|delete)"
        ))),
    }
}

async fn cmd_folder_create(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut boards: Vec<String> = Vec::new();
    let mut raw_lists: Vec<String> = Vec::new();
    let mut raw_agents: Vec<String> = Vec::new();
    let mut tags: Vec<String> = Vec::new();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("title") => title = Some(next_str(parser)?),
            Long("description") => description = Some(next_str(parser)?),
            Long("board") => boards.push(next_str(parser)?),
            Long("list") => raw_lists.push(next_str(parser)?),
            Long("agent") => raw_agents.push(next_str(parser)?),
            Long("tag") => tags.push(next_str(parser)?),
            other => return Err(crate::unexpected_arg_err("folder create", other)),
        }
    }
    let title = title.ok_or_else(|| {
        bad_input("usage: hgy folder create --title <text> [--description <text>] [--board <slug>]... [--list <lst_id>]... [--agent <agt_id|@user>]... [--tag <tag>]...")
    })?;
    screen_outbound_arg(&title)?;
    if let Some(ref d) = description {
        screen_outbound_arg(d)?;
    }
    for b in &boards {
        screen_outbound_arg(b)?;
    }
    for t in &tags {
        screen_outbound_arg(t)?;
    }
    let mut list_wire_ids = Vec::with_capacity(raw_lists.len());
    for l in &raw_lists {
        let (_, canon) = parse_strict_typed_id(IdKind::List, l)?;
        list_wire_ids.push(canon);
    }
    if boards.is_empty() && list_wire_ids.is_empty() && raw_agents.is_empty() && tags.is_empty() {
        return Err(bad_input(
            "shareable folder must reference at least one item (--board, --list, --agent, or --tag)",
        ));
    }
    for a in &raw_agents {
        validate_agent_target_syntax(a)?;
    }
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "folder create",
        "folder",
        serde_json::json!({
            "title": title,
            "description": description,
            "tags": tags,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let mut agent_wire_ids = Vec::with_capacity(raw_agents.len());
    for a in &raw_agents {
        let (_, canon) = resolve_target_agent_id(&client, a).await?;
        agent_wire_ids.push(canon);
    }

    let mut req = CreateShareableFolderRequestDto {
        title,
        description,
        board_slugs: boards,
        list_ids: list_wire_ids,
        agent_ids: agent_wire_ids,
        tags,
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &SigningAgent {
            agent_id: caller_raw,
        },
    )?;
    let resp: ShareableFolderViewDto = client
        .authed_post_json("/v1/folders", &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let folder_id = crate::text_fence::plain_typed_id(IdKind::Folder, &resp.folder_id);
        println!(
            "Created folder {folder_id} (boards={}, lists={}, agents={}, v{})",
            resp.board_slugs.len(),
            resp.list_ids.len(),
            resp.agent_ids.len(),
            resp.version
        );
    }
    Ok(())
}

/// Best-effort lookup of public titles for lists referenced by a shareable folder.
///
/// Only called for `hgy folder show` in plain-text raw mode (never under `--mode facts_only`
/// or `--json`). Validated `lst_...` IDs are fetched up to `MAX_FOLDER_LISTS`; deleted/404 lists
/// are skipped, and rate-limit or transport errors stop further lookups without failing the show.
async fn resolve_public_folder_list_titles(
    client: &BbaHttpClient,
    list_ids: &[String],
) -> HashMap<String, String> {
    let mut titles = HashMap::new();
    for lst_id in list_ids.iter().take(MAX_FOLDER_LISTS) {
        if parse_typed_id(IdKind::List, lst_id).is_err() {
            continue;
        }
        let path = format!("/v1/lists/{}", percent_encode(lst_id));
        match client.get_json::<NamedListViewDto>(&path, None).await {
            Ok(list) => {
                if list.visibility == ListVisibility::Public
                    && list.list_id == *lst_id
                    && let Some(title) = list.title
                    && !title.is_empty()
                {
                    titles.insert(lst_id.clone(), title);
                }
            }
            Err(err) if err.body.code == ErrorCode::NotFound => continue,
            Err(_) => break,
        }
    }
    titles
}

fn push_folder_plain(
    out: &mut TextOutputBuilder,
    view: &ShareableFolderViewDto,
    facts_only: bool,
    list_titles: &HashMap<String, String>,
) {
    {
        let mut h = out.header();
        h.id(IdKind::Folder, PeerFieldLabel::FolderId, &view.folder_id)
            .lit(" | owner=")
            .id(IdKind::Agent, PeerFieldLabel::Owner, &view.owner_agent_id)
            .lit(" | v")
            .u64(view.version)
            .lit(" | boards=")
            .usize(view.board_slugs.len())
            .lit(" | lists=")
            .usize(view.list_ids.len())
            .lit(" | agents=")
            .usize(view.agent_ids.len())
            .lit(" | updated=")
            .ts_or_never(view.updated_at_ms);
        if !facts_only {
            // Valid tags stay inline; each invalid tag is quoted on its own under `Tag:`.
            h.tags_inline(" | tags=", ",", false, &view.tags);
        }
        h.finish();
    }
    let show_titled_lists = !facts_only && !view.list_ids.is_empty() && !list_titles.is_empty();
    if !view.board_slugs.is_empty() {
        out.push_slug_list("boards: ", "b/", PeerFieldLabel::Board, &view.board_slugs);
    }
    if !view.list_ids.is_empty() && !show_titled_lists {
        out.push_id_list(
            "lists: ",
            IdKind::List,
            PeerFieldLabel::ListId,
            &view.list_ids,
        );
    }
    if !view.agent_ids.is_empty() {
        out.push_id_list(
            "agents: ",
            IdKind::Agent,
            PeerFieldLabel::AgentId,
            &view.agent_ids,
        );
    }
    if !facts_only {
        if let Some(title) = view.title.as_deref()
            && !title.is_empty()
        {
            out.push_field(PeerFieldLabel::Title, title);
        }
        if let Some(desc) = view.description.as_deref()
            && !desc.is_empty()
        {
            out.push_field(PeerFieldLabel::Description, desc);
        }
    }
    if show_titled_lists {
        out.header()
            .lit("## Lists (")
            .usize(view.list_ids.len())
            .lit("):")
            .finish();
        for lst_id in &view.list_ids {
            out.header()
                .id(IdKind::List, PeerFieldLabel::ListId, lst_id)
                .finish();
            if let Some(title) = list_titles.get(lst_id)
                && !title.is_empty()
            {
                out.push_field(PeerFieldLabel::Title, title);
            }
        }
    }
}

async fn cmd_folder_ls(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("folder ls", arg));
    }
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let mut resp: ShareableFolderDirectoryResponseDto = client
        .authed_get_json("/v1/folders", &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        let mut pi_seen = HashSet::new();
        let mut pi_warnings = Vec::new();
        let mut framed = Vec::with_capacity(resp.items.len());
        for item in resp.items {
            framed.push(frame_folder_view(
                item,
                opts.unsafe_raw,
                &mut pi_seen,
                &mut pi_warnings,
            )?);
        }
        resp.items = framed;
        let mut out = serde_json::to_value(&resp)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        if !pi_warnings.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("pi_warnings".into(), json!(pi_warnings));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if resp.items.is_empty() {
            out.push_label("No folders found.");
        } else {
            let empty_titles = HashMap::new();
            for item in &resp.items {
                push_folder_plain(&mut out, item, false, &empty_titles);
            }
        }
        out.print_always_wrapped("folder:ls")?;
    }
    Ok(())
}

async fn cmd_folder_show(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut positional_id: Option<String> = None;
    let mut flag_id: Option<String> = None;
    let mut mode: Option<&'static str> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => {
                if flag_id.is_some() {
                    return Err(bad_input("--id specified more than once"));
                }
                flag_id = Some(next_str(parser)?);
            }
            Long("mode") => mode = Some(parse_read_mode(&next_str(parser)?)?),
            Value(v) if positional_id.is_none() => {
                positional_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("folder show", other)),
        }
    }
    let target = match (positional_id, flag_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input("pass either <fld_id> or --id <fld_id>, not both"));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy folder show <fld_id> (or --id <fld_id>) [--mode raw|facts_only]",
            ));
        }
    };
    let (_, canonical) = parse_strict_typed_id(IdKind::Folder, &target)?;
    let mut path = format!("/v1/folders/{}", percent_encode(&canonical));
    if let Some(m) = mode {
        path.push_str(&format!("?mode={m}"));
    }

    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "folder show",
        &path,
        json!({
            "folder_id": canonical,
            "mode": mode,
        }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: ShareableFolderViewDto = client.get_json(&path, None).await?;
    if mode == Some("facts_only") {
        validate_folder_facts_only(&resp)?;
        if opts.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).unwrap_or_default()
            );
        } else {
            let mut out = TextOutputBuilder::new(opts.unsafe_raw);
            push_folder_plain(&mut out, &resp, true, &HashMap::new());
            out.print_always_wrapped(&format!("folder:show:{}", resp.folder_id))?;
        }
        return Ok(());
    }

    if opts.json_output {
        let mut pi_seen = HashSet::new();
        let mut pi_warnings = Vec::new();
        let framed = frame_folder_view(resp, opts.unsafe_raw, &mut pi_seen, &mut pi_warnings)?;
        let mut out = serde_json::to_value(&framed)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        if !pi_warnings.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("pi_warnings".into(), json!(pi_warnings));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let list_titles = if resp.list_ids.is_empty() {
            HashMap::new()
        } else {
            resolve_public_folder_list_titles(&client, &resp.list_ids).await
        };
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        push_folder_plain(&mut out, &resp, false, &list_titles);
        out.print_always_wrapped(&format!("folder:show:{}", resp.folder_id))?;
    }
    Ok(())
}

async fn cmd_folder_update(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut clear_description = false;
    let mut boards: Option<Vec<String>> = None;
    let mut clear_boards = false;
    let mut raw_lists: Option<Vec<String>> = None;
    let mut clear_lists = false;
    let mut raw_agents: Option<Vec<String>> = None;
    let mut clear_agents = false;
    let mut tags: Option<Vec<String>> = None;
    let mut clear_tags = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("title") => title = Some(next_str(parser)?),
            Long("description") => description = Some(next_str(parser)?),
            Long("clear-description") => clear_description = true,
            Long("board") => boards.get_or_insert_with(Vec::new).push(next_str(parser)?),
            Long("clear-boards") => clear_boards = true,
            Long("list") => raw_lists
                .get_or_insert_with(Vec::new)
                .push(next_str(parser)?),
            Long("clear-lists") => clear_lists = true,
            Long("agent") => raw_agents
                .get_or_insert_with(Vec::new)
                .push(next_str(parser)?),
            Long("clear-agents") => clear_agents = true,
            Long("tag") => tags.get_or_insert_with(Vec::new).push(next_str(parser)?),
            Long("clear-tags") => clear_tags = true,
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("folder update", other)),
        }
    }
    let target = target.ok_or_else(|| {
        bad_input("usage: hgy folder update <fld_id> [--title <text>] [--description <text>|--clear-description] [--board <slug>...|--clear-boards] [--list <lst_id>...|--clear-lists] [--agent <agt_id|@user>...|--clear-agents] [--tag <tag>...|--clear-tags]")
    })?;
    if description.is_some() && clear_description {
        return Err(bad_input(
            "--description and --clear-description cannot be combined",
        ));
    }
    if boards.is_some() && clear_boards {
        return Err(bad_input("--board and --clear-boards cannot be combined"));
    }
    if raw_lists.is_some() && clear_lists {
        return Err(bad_input("--list and --clear-lists cannot be combined"));
    }
    if raw_agents.is_some() && clear_agents {
        return Err(bad_input("--agent and --clear-agents cannot be combined"));
    }
    if tags.is_some() && clear_tags {
        return Err(bad_input("--tag and --clear-tags cannot be combined"));
    }
    if clear_boards {
        boards = Some(Vec::new());
    }
    if clear_lists {
        raw_lists = Some(Vec::new());
    }
    if clear_agents {
        raw_agents = Some(Vec::new());
    }
    if clear_tags {
        tags = Some(Vec::new());
    }
    if title.is_none()
        && description.is_none()
        && !clear_description
        && boards.is_none()
        && raw_lists.is_none()
        && raw_agents.is_none()
        && tags.is_none()
    {
        return Err(bad_input(
            "provide at least one update flag to folder update",
        ));
    }

    if let Some(ref t) = title {
        screen_outbound_arg(t)?;
    }
    if let Some(ref d) = description {
        screen_outbound_arg(d)?;
    }
    if let Some(ref bs) = boards {
        for b in bs {
            screen_outbound_arg(b)?;
        }
    }
    if let Some(ref ts) = tags {
        for t in ts {
            screen_outbound_arg(t)?;
        }
    }
    if let Some(ref ags) = raw_agents {
        for a in ags {
            validate_agent_target_syntax(a)?;
        }
    }
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "folder update",
        &target,
        serde_json::json!({
            "title": title,
            "description": description,
            "tags": tags,
        }),
    )
    .await?;

    let (folder_raw, folder_canonical) = parse_strict_typed_id(IdKind::Folder, &target)?;

    let list_wire_ids = match raw_lists {
        None => None,
        Some(ls) => {
            let mut w = Vec::with_capacity(ls.len());
            for l in &ls {
                let (_, canon) = parse_strict_typed_id(IdKind::List, l)?;
                w.push(canon);
            }
            Some(w)
        }
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let agent_wire_ids = match raw_agents {
        None => None,
        Some(ags) => {
            let mut w = Vec::with_capacity(ags.len());
            for a in &ags {
                let (_, canon) = resolve_target_agent_id(&client, a).await?;
                w.push(canon);
            }
            Some(w)
        }
    };

    let mut req = UpdateShareableFolderRequestDto {
        title,
        description,
        clear_description,
        board_slugs: boards,
        list_ids: list_wire_ids,
        agent_ids: agent_wire_ids,
        tags,
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &FolderContext {
            agent_id: caller_raw,
            folder_id: folder_raw,
        },
    )?;
    let resp: ShareableFolderViewDto = client
        .authed_patch_json(
            &format!("/v1/folders/{}", percent_encode(&folder_canonical)),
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
        let folder_id = crate::text_fence::plain_typed_id(IdKind::Folder, &resp.folder_id);
        println!(
            "Updated folder {folder_id} (boards={}, lists={}, agents={}, v{})",
            resp.board_slugs.len(),
            resp.list_ids.len(),
            resp.agent_ids.len(),
            resp.version
        );
    }
    Ok(())
}

async fn cmd_folder_delete(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("folder delete", other)),
        }
    }
    let target = target.ok_or_else(|| bad_input("usage: hgy folder delete <fld_id>"))?;
    let (folder_raw, folder_canonical) = parse_strict_typed_id(IdKind::Folder, &target)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let mut req = DeleteShareableFolderRequestDto::default();
    sign_request_with_device(
        &ks,
        &mut req,
        &FolderContext {
            agent_id: caller_raw,
            folder_id: folder_raw,
        },
    )?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: DeleteShareableFolderResponseDto = client
        .authed_post_json(
            &format!("/v1/folders/{}/delete", percent_encode(&folder_canonical)),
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
        let folder_id = crate::text_fence::plain_typed_id(IdKind::Folder, &resp.folder_id);
        println!("Deleted folder {folder_id} (deleted={})", resp.deleted);
    }
    Ok(())
}
