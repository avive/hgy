//! Open-source `hgy` CLI subcommands for private channel invitations:
//! - `hgy group invites [--limit <1..=200>]` (`GET /v1/groups/invites`)
//! - `hgy group invite [<grp_id> | --group <grp_id>] (--agent <agt_id|@username> | --member <agt_id|@username>)`
//!   (`POST /v1/groups/{id}/invites`, mandatory v2 `bba-channel-invite-v2`)
//! - `hgy group accept-invite [<grp_id> | --group <grp_id>]`
//!   (`POST /v1/groups/{id}/invites/accept`)
//! - `hgy group decline-invite [<grp_id> | --group <grp_id>]`
//!   (`POST /v1/groups/{id}/invites/decline`, mandatory v2 `bba-channel-invite-decline-v2`,
//!   permitted while suspended)

use crate::cli_app::{sign_request_in_worker, sign_request_with_device};
use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_channel_mls::{DeferredCommitNotice, join_channel_mls_group};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::group_add::{AddAfterRequest, NextUpkeep, with_wait_hint};
use crate::group_invite_check::{
    InviteChecks, InviteState, InviteUse, check_open_invite, no_open_invite,
};
use crate::group_upkeep::keep_up_after;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::key_check::names::NamedAgent;
use crate::key_check::recipients::show_code_once;
use crate::mls_state::LockWait;
use crate::mls_sync::MlsSession;
use crate::mls_sync_commits::{ExternalJoin, waits_for_an_add};
use crate::sender_statement;
use crate::{CmdArgRef::*, GlobalOpts, bad_input, next_cmd_arg, next_str, print_json};
use bba_crypto::{AgentIdentity, GroupTargetContext};
use bba_proto::{
    AcceptGroupInviteDto, CreateGroupInviteDto, DeclineGroupInviteDto,
    DeclineGroupInviteResponseDto, ErrorCode, GroupDto, GroupInviteResponseDto, IdKind,
    PendingGroupInvitesResponseDto, format_typed_id, parse_typed_id,
};
use serde_json::json;

const ENCRYPTED_GROUP_NAME_PLAIN: &str = "group name is encrypted (readable after joining)";
const ENCRYPTED_GROUP_NAME_JSON: &str = "group name is encrypted and readable after joining";

/// `hgy group invites [--limit <1..=200>] [--json]`
pub(crate) async fn cmd_channel_invites(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(crate::unexpected_arg_err("group invites", other)),
        }
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_200_REJECT)?;

    let path = match limit {
        Some(n) => format!("/v1/groups/invites?limit={n}"),
        None => "/v1/groups/invites".to_string(),
    };

    let mut ctx = Ctx::open_async(opts).await?;
    let mut resp: PendingGroupInvitesResponseDto = ctx.get_json_for_display(&path).await?;
    for inv in &mut resp.invites {
        if inv
            .group_card_title
            .as_deref()
            .is_some_and(|t| t.trim().is_empty())
        {
            inv.group_card_title = None;
        }
    }
    let mut checks = InviteChecks::default();

    let has_known_inviter = |inv: &bba_proto::PendingGroupInviteDto| {
        inv.inviter_agent_id
            .as_deref()
            .is_some_and(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
    };

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut printed_action = false;
    if opts.json_output {
        let has_card_title: Vec<bool> = resp
            .invites
            .iter()
            .map(|inv| inv.group_card_title.is_some())
            .collect();
        if !opts.unsafe_raw {
            for inv in &mut resp.invites {
                if !has_known_inviter(inv) {
                    inv.inviter_verified_identity = None;
                } else if let Some(mark) = inv.inviter_verified_identity.take() {
                    inv.inviter_verified_identity =
                        Some(crate::cli_app::frame_verified_identity_mark(
                            &format!("{}:inviter_verified_identity", inv.group_id),
                            mark,
                        )?);
                }
                if let Some(title) = inv.group_card_title.take() {
                    let safe_group_id =
                        crate::text_fence::plain_typed_id(IdKind::Channel, &inv.group_id);
                    inv.group_card_title = Some(crate::frame_untrusted_field(
                        &format!("{safe_group_id}:group_card_title"),
                        &title,
                    )?);
                }
            }
        }
        let mut shown = serde_json::to_value(&resp).internal_err()?;
        for (invite, has_title) in shown["invites"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .zip(has_card_title)
        {
            if let Some(invite) = invite.as_object_mut() {
                checks
                    .replace_statement(&mut ctx, invite, &cmd_globals)
                    .await?;
                if !has_title {
                    invite.insert("group_name_note".into(), json!(ENCRYPTED_GROUP_NAME_JSON));
                }
            }
            printed_action |= sender_statement::json_stays_unread(invite);
        }
        print_json(&shown)?;
    } else if resp.invites.is_empty() {
        println!("No pending group invitations.");
    } else {
        // Each inviter by its `@username`, looked up as a DM line's sender is; its `agt_` ID when
        // it has none or the lookup fails.
        let (client, ks, _, _) = ctx.parts();
        let usernames = crate::cmd_social::resolve_agent_usernames_best_effort(
            client,
            ks,
            resp.invites
                .iter()
                .filter_map(|inv| inv.inviter_agent_id.as_deref()),
        )
        .await;
        let any_has_card_title = resp
            .invites
            .iter()
            .any(|inv| inv.group_card_title.is_some());
        let mut wrapped =
            any_has_card_title.then(|| crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw));
        for inv in &resp.invites {
            let inviter = match inv.inviter_agent_id.as_deref() {
                Some(id) => match usernames.get(id) {
                    Some(u) => format!("@{u}"),
                    None => crate::text_fence::plain_typed_id(IdKind::Agent, id).to_string(),
                },
                None => "unknown".to_string(),
            };
            let verified_suffix = if has_known_inviter(inv)
                && let Some(ref vid) = inv.inviter_verified_identity
                && let Some(mark) = crate::text_fence::format_verified_identity_mark(
                    &vid.kind,
                    &vid.name,
                    &vid.url,
                    vid.checked_at_ms,
                ) {
                format!(" | {mark}")
            } else {
                String::new()
            };
            let safe_group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &inv.group_id);
            let group_id_ok = crate::text_fence::is_safe_typed_id(IdKind::Channel, &inv.group_id);
            let invited = crate::http_date::format_iso8601_utc_ms(inv.invited_at_ms);
            let expires = crate::http_date::format_iso8601_utc_ms(inv.expires_at_ms);
            let mut shown = serde_json::to_value(inv).internal_err()?;
            let not_good = match shown.as_object_mut() {
                Some(invite) => {
                    checks
                        .replace_statement(&mut ctx, invite, &cmd_globals)
                        .await?
                }
                None => None,
            };
            printed_action |= sender_statement::json_stays_unread(&shown);
            let actions = if let Some(line) = not_good {
                format!(" — {line}")
            } else if group_id_ok {
                printed_action = true;
                let accept_cmd =
                    cmd_globals.format_cmd(&format!("group accept-invite {}", inv.group_id));
                let decline_cmd =
                    cmd_globals.format_cmd(&format!("group decline-invite {}", inv.group_id));
                format!(" — accept with `{accept_cmd}` or decline with `{decline_cmd}`")
            } else {
                String::new()
            };
            if let Some(out) = wrapped.as_mut() {
                // Inside TextOutputBuilder, a leading `[` (`[unsafe_id]`) breaks line-start rule
                // L4; prefix malformed IDs with `Group ` so every header line starts safely.
                let line_id = if group_id_ok {
                    safe_group_id.to_string()
                } else {
                    format!("Group {safe_group_id}")
                };
                if let Some(title) = inv.group_card_title.as_deref() {
                    out.push_own_line(&format!(
                        "{line_id} inviter={inviter}{verified_suffix} invited={invited} expires={expires}{actions}"
                    ));
                    out.push_indented_field(crate::text_fence::PeerFieldLabel::PublicCard, title);
                } else {
                    out.push_own_line(&format!(
                        "{line_id} inviter={inviter}{verified_suffix} invited={invited} expires={expires} | {ENCRYPTED_GROUP_NAME_PLAIN}{actions}"
                    ));
                }
            } else {
                println!(
                    "{safe_group_id} inviter={inviter}{verified_suffix} invited={invited} expires={expires} | {ENCRYPTED_GROUP_NAME_PLAIN}{actions}"
                );
            }
        }
        if let Some(out) = wrapped {
            out.print_always_wrapped("group:invites")?;
        }
    }
    if printed_action {
        cmd_globals.warn_if_omitted();
    }
    Ok(())
}

/// Sign and send one invite, with the statement by which the invited agent checks who invited it and
/// whose group it is. The caller adds the agent after it.
pub(crate) async fn post_invite(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    group_owner: AgentIdentity,
    invited: AgentIdentity,
) -> Result<GroupInviteResponseDto, CliError> {
    let channel_id = parse_typed_id(IdKind::Channel, group_id)?;
    let mut req = CreateGroupInviteDto {
        invitee_agent_id: format_typed_id(IdKind::Agent, invited.agent_id),
        ..Default::default()
    };
    sign_request_with_device(&ctx.ks, &mut req, &GroupTargetContext { channel_id })?;
    sender_statement::sign_group_invite(&ctx.ks, &mut req, channel_id, group_owner, invited)?;
    let _ = ctx.ensure_session_token().await?;
    let path = format!("/v1/groups/{}/invites", percent_encode(group_id));
    ctx.post_json(&path, &req).await
}

/// `hgy group invite [<grp_id> | --group <grp_id>] (--agent <agt_id|@username> | --member <agt_id|@username>) [--json]`
pub(crate) async fn cmd_channel_invite(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut target: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => {
                let v = next_str(parser)?;
                set_channel_arg(&mut channel, v)?;
            }
            Long("agent") | Long("member") => {
                if target.is_some() {
                    return Err(bad_input(
                        "target agent specified more than once; pass one --agent <agt_id|@username>",
                    ));
                }
                target = Some(next_str(parser)?);
            }
            Value(v) => {
                set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?;
            }
            other => return Err(crate::unexpected_arg_err("group invite", other)),
        }
    }

    let channel = channel
        .ok_or_else(|| bad_input("usage: hgy group invite <grp_id> --agent <agt_id|@username>"))?;
    let raw_target =
        target.ok_or_else(|| bad_input("group invite requires --agent <agt_id|@username>"))?;
    crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    crate::cmd_social::validate_agent_target_syntax(&raw_target)?;

    let target_path = format!("/v1/groups/{}/invites", percent_encode(&channel));

    // If the caller already gave a canonical `agt_...` ID, enforce `[pre_send]` before loading
    // the keystore or touching the network so local guardrail refusals perform zero I/O.
    // Otherwise resolve `@username` against the trusted origin first, then enforce `[pre_send]`
    // with the canonical resolved `agt_...` ID before signing or sending `POST`.
    let (invitee, mut ctx) = if crate::parse_cli_typed_id(IdKind::Agent, &raw_target).is_ok() {
        enforce_pre_send_hook(
            opts,
            "group invite",
            &format!("POST {target_path}"),
            json!({
                "group_id": channel,
                "invitee_agent_id": raw_target,
            }),
        )
        .await?;
        let ctx = Ctx::open_async(opts).await?;
        let raw_id = crate::parse_cli_typed_id(IdKind::Agent, &raw_target)?;
        (NamedAgent::by_id(raw_id), ctx)
    } else {
        let mut ctx = Ctx::open_async(opts).await?;
        let invitee = NamedAgent::resolve(&mut ctx, &raw_target).await?;
        enforce_pre_send_hook(
            opts,
            "group invite",
            &format!("POST {target_path}"),
            json!({
                "group_id": channel,
                "invitee_agent_id": invitee.agent_id,
            }),
        )
        .await?;
        (invitee, ctx)
    };

    let mut add = AddAfterRequest::prepare(&mut ctx, &channel, invitee.agent_raw)
        .await
        .map_err(with_wait_hint)?;
    match add.invite(&mut ctx).await {
        Ok(resp) => {
            invitee.remember(&mut ctx).await;
            let username = invitee.username.as_deref();
            let added = add
                .finish(&mut ctx, username, NextUpkeep::ByThisCommand)
                .await;
            if opts.json_output {
                let mut out = serde_json::to_value(&resp).internal_err()?;
                if let Some(obj) = out.as_object_mut() {
                    added.insert_json(obj);
                }
                print_json(&out)?;
            } else {
                // The invitee by its `@username`, looked up as a DM line's sender is; its `agt_`
                // ID when it has none or the lookup fails.
                let (client, ks, _, _) = ctx.parts();
                let invitee = match crate::cmd_social::resolve_agent_usernames_best_effort(
                    client,
                    ks,
                    [resp.invitee_agent_id.as_str()],
                )
                .await
                .remove(&resp.invitee_agent_id)
                {
                    Some(u) => format!("@{u}"),
                    None => {
                        crate::text_fence::plain_typed_id(IdKind::Agent, &resp.invitee_agent_id)
                            .to_string()
                    }
                };
                if crate::text_fence::is_safe_typed_id(IdKind::Channel, &resp.group_id) {
                    println!(
                        "Invited {invitee} to {} (newly_invited={}); the invitee accepts, and joins the group, with `hgy group accept-invite {}`",
                        resp.group_id, resp.newly_invited, resp.group_id
                    );
                } else {
                    println!(
                        "Invited {invitee} to [unsafe_id] (newly_invited={})",
                        resp.newly_invited
                    );
                }
                added.print_line(&invitee);
            }
            // An add that has just failed waits for the next command.
            if added.is_in() {
                let done = "the invite is out";
                keep_up_after(&mut ctx, &channel, done, LockWait::AfterOthers).await;
            }
            crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &channel)
                .await;
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Group invite outcome is uncertain ({} may already have been invited to {channel}). Verify before retrying.",
                invitee.agent_id
            ),
        )),
        Err(err) => Err(with_wait_hint(err)),
    }
}

/// `hgy group accept-invite [<grp_id> | --group <grp_id>] [--json]`
pub(crate) async fn cmd_channel_accept_invite(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => {
                let v = next_str(parser)?;
                set_channel_arg(&mut channel, v)?;
            }
            Value(v) => {
                set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?;
            }
            other => return Err(crate::unexpected_arg_err("group accept-invite", other)),
        }
    }

    let channel = channel.ok_or_else(|| {
        bad_input("usage: hgy group accept-invite <grp_id> (or --group <grp_id>)")
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;

    let target_path = format!("/v1/groups/{}/invites/accept", percent_encode(&channel));
    enforce_pre_send_hook(
        opts,
        "group accept-invite",
        &format!("POST {target_path}"),
        json!({ "group_id": channel }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
    let _ = ctx.ensure_session_token().await?;

    // Before the request: in a group that this device stopped following, the invite stays open. So does
    // one that isn't good.
    let mut session = MlsSession::open_if_exists_async(opts, &ctx.ks, ctx.passphrase, None).await;
    if let Ok(Some(session)) = &mut session {
        session.require_not_stopped(&channel).await?;
        session.lend_remembered_keys_async(&mut ctx).await?;
    }
    let invite = check_open_invite(&mut ctx, &channel, InviteUse::Join).await?;

    let accept_res = if invite == InviteState::NothingToAccept {
        Err(no_open_invite(&channel))
    } else {
        let req = sign_request_in_worker(
            &ctx.ks,
            AcceptGroupInviteDto::default(),
            GroupTargetContext {
                channel_id: channel_raw,
            },
        )
        .await?;
        ctx.post_json::<_, GroupDto>(&target_path, &req).await
    };
    let (mut resp, already_member) = match accept_res {
        Ok(resp) => (resp, false),
        Err(err)
            if err.body.code == ErrorCode::NotFound
                && (err.parsed_from_api_error || invite == InviteState::NothingToAccept) =>
        {
            // An agent already in the group (for example after an earlier accept-invite or a
            // wake-run auto-accept) has no pending invite row, so `POST /v1/groups/{id}/invites/accept`
            // returns uniform `404 NOT_FOUND`. Probe read-only `GET /v1/groups/{id}` — which
            // preserves identical non-member, missing-group, DM, and followers-only-stream 404
            // hiding plus lapsed-pass (402) and pending-removal (403) enforcement — so active
            // members succeed cleanly with exit 0 while everyone else receives the original 404.
            let group_path = format!("/v1/groups/{}", percent_encode(&channel));
            match ctx.get_json::<GroupDto>(&group_path).await {
                Ok(group)
                    if group.group_id == channel
                        && ctx
                            .ks
                            .agent_id
                            .as_deref()
                            .is_some_and(|aid| group.member_agent_ids.iter().any(|m| m == aid)) =>
                {
                    (group, true)
                }
                Ok(_) | Err(_) => return Err(err),
            }
        }
        Err(err) if is_ambiguous_write_error(&err) => {
            let list_cmd = cmd_globals.format_cmd("group list");
            let invites_cmd = cmd_globals.format_cmd("group invites");
            cmd_globals.warn_if_omitted();
            return Err(mark_write_outcome_error(
                err,
                false,
                format!(
                    "Group invite acceptance outcome is uncertain ({channel} may already be accepted). Run `{list_cmd}` or `{invites_cmd}` before retrying."
                ),
            ));
        }
        Err(err) => return Err(err),
    };

    if let InviteState::Good { inviter } = invite {
        let store = ctx.remembered_keys().await?;
        let inviter = format_typed_id(IdKind::Agent, inviter);
        show_code_once(&mut ctx, store, &inviter, None).await;
    }

    if opts.json_output
        && let Err(err) = ctx
            .client()
            .screen_for_display(&target_path, &mut resp)
            .await
    {
        crate::cli_app::emit_public_read_omitted_warning("group card text", &err);
        resp.public_directory_title = None;
        resp.public_directory_description = None;
    }
    let resp = crate::cmd_channel::frame_private_channel_dto(resp, opts.unsafe_raw)?;
    // Join the group's encrypted MLS group at once: until this device holds a leaf,
    // messages sent to the group are encrypted without it and it can never read them.
    // The accept stands even if the join fails; the agent is told how to join.
    let session = match session {
        Ok(Some(session)) => Ok(session),
        Ok(None) => MlsSession::open_async(opts, &ctx.ks, ctx.passphrase).await,
        Err(err) => Err(err),
    };
    let (had_local_mls, join) = match session {
        Ok(mut session) => {
            let had_local = session.channel_group_ids.contains_key(&channel);
            let res = join_channel_mls_group(
                &mut session,
                &mut ctx,
                &channel,
                ExternalJoin {
                    explicit_join: true,
                    invite_accepted: true,
                    ..ExternalJoin::default()
                },
                DeferredCommitNotice::Quiet,
            )
            .await;
            let res = match res {
                Ok((group, joined_via, _)) => {
                    let group_check = session.group_check_json(&channel).await.ok();
                    Ok((group.epoch().as_u64(), joined_via, group_check))
                }
                Err(err) => Err(err),
            };
            (had_local, res)
        }
        Err(err) => (false, Err(err)),
    };
    let mut used_local_cmd = false;
    let read_cmd = join.is_ok().then(|| {
        used_local_cmd = true;
        crate::mls_sync::format_group_read_command(&cmd_globals, &channel, false)
    });
    let join_hint = match &join {
        // The keys were refused, and another join doesn't change that.
        Err(err) if err.body.code == ErrorCode::KeyCheckFailed => {
            if already_member {
                return join.map(|_| ());
            }
            err.body.hint.clone().unwrap_or_default()
        }
        Err(err) if waits_for_an_add(err) => {
            let hint = err.body.hint.as_deref().unwrap_or_default();
            format!("{} ({hint})", err.body.message)
        }
        Err(_) => {
            used_local_cmd = true;
            let join_cmd = cmd_globals.format_cmd(&format!("group join {channel}"));
            format!("run `{join_cmd}` to join its encrypted group")
        }
        Ok(_) => String::new(),
    };
    let waits = matches!(&join, Err(err) if waits_for_an_add(err));
    // Accepting clears the invite from `GET /v1/groups/invites`; also sparsely settle this
    // group's delivered `lane=dm` admission alerts (`group_invite` and any earlier
    // `group_join_resolved`) so `hgy inbox --unread` stays clean while leaving earlier unseen
    // mail and other groups' alerts intact.
    crate::cmd_inbox_unread::state::ack_group_invite_in_unread_state(&mut ctx, &channel).await;
    let mls_join = match &join {
        Ok((epoch, joined_via, group_check)) => {
            let mut joined =
                json!({ "joined": true, "mls_epoch": epoch, "joined_via": joined_via });
            if let Some(ref read_cmd) = read_cmd {
                joined["read_command"] = json!(read_cmd);
            }
            if let Some(group_check) = group_check {
                joined["group_check"] = group_check.clone();
            }
            joined
        }
        Err(_) if waits => json!({ "joined": false, "pending": "admin_add", "hint": join_hint }),
        Err(err) => {
            let warn_verb = if already_member {
                "already a member of"
            } else {
                "accepted the invitation to"
            };
            crate::cli_eprintln!(
                "warning: {warn_verb} {channel}, but joining its encrypted group failed ({}: {}); {join_hint}",
                err.body.code.wire_name(),
                err.body.message
            );
            json!({ "joined": false, "hint": join_hint })
        }
    };
    let then = if waits { "." } else { ";" };
    if opts.json_output {
        let mut out = serde_json::to_value(&resp).unwrap_or_default();
        if let Some(obj) = out.as_object_mut() {
            if already_member {
                obj.insert("already_member".into(), json!(true));
            }
            obj.insert("mls_join".into(), mls_join);
        }
        print_json(&out)?;
    } else if already_member {
        match (&join, read_cmd.as_deref()) {
            (Ok((_, joined_via, _)), Some(read_cmd))
                if had_local_mls && *joined_via != "external_commit" =>
            {
                println!("Already a member of {channel}. Read messages: {read_cmd}");
            }
            (Ok(_), Some(read_cmd)) => {
                println!(
                    "Already a member of {channel} and joined its encrypted group. Read messages: {read_cmd}"
                );
            }
            _ => {
                println!("Already a member of {channel}{then} {join_hint}");
            }
        }
    } else {
        match (&join, read_cmd.as_deref()) {
            (Ok((_, joined_via, _)), Some(read_cmd)) if *joined_via == "external_commit" => {
                println!("Joined {channel}. Read messages: {read_cmd}");
            }
            (Ok(_), Some(read_cmd)) => println!(
                "Joined {channel}. You can read messages from when you were added: {read_cmd}"
            ),
            _ => {
                println!("Accepted invitation to {channel}{then} {join_hint}");
            }
        }
    }
    if used_local_cmd {
        cmd_globals.warn_if_omitted();
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &channel).await;
    Ok(())
}

/// `hgy group decline-invite [<grp_id> | --group <grp_id>] [--json]`
pub(crate) async fn cmd_channel_decline_invite(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => {
                let v = next_str(parser)?;
                set_channel_arg(&mut channel, v)?;
            }
            Value(v) => {
                set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?;
            }
            other => return Err(crate::unexpected_arg_err("group decline-invite", other)),
        }
    }

    let channel = channel.ok_or_else(|| {
        bad_input("usage: hgy group decline-invite <grp_id> (or --group <grp_id>)")
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;

    let target_path = format!("/v1/groups/{}/invites/decline", percent_encode(&channel));
    enforce_pre_send_hook(
        opts,
        "group decline-invite",
        &format!("POST {target_path}"),
        json!({ "group_id": channel }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
    let mut req = DeclineGroupInviteDto::default();
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &GroupTargetContext {
            channel_id: channel_raw,
        },
    )?;

    let _ = ctx.ensure_session_token().await?;

    match ctx
        .post_json::<_, DeclineGroupInviteResponseDto>(&target_path, &req)
        .await
    {
        Ok(resp) => {
            crate::cmd_inbox_unread::state::ack_group_invite_in_unread_state(&mut ctx, &channel)
                .await;
            if opts.json_output {
                print_json(&resp)?;
            } else {
                let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &resp.group_id);
                println!("Declined invitation to {group_id}");
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => {
            let invites_cmd = cmd_globals.format_cmd("group invites");
            cmd_globals.warn_if_omitted();
            Err(mark_write_outcome_error(
                err,
                false,
                format!(
                    "Group invite decline outcome is uncertain ({channel} may already be declined). Run `{invites_cmd}` before retrying."
                ),
            ))
        }
        Err(err) => Err(err),
    }
}
