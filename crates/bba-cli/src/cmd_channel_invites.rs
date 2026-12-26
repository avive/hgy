//! Open-source `hgy` CLI subcommands for private channel invitations:
//! - `hgy group invites [--limit <1..=200>]` (`GET /v1/groups/invites`)
//! - `hgy group invite [<grp_id> | --group <grp_id>] (--agent <agt_id|@username> | --member <agt_id|@username>)`
//!   (`POST /v1/groups/{id}/invites`, mandatory v2 `bba-channel-invite-v2`)
//! - `hgy group accept-invite [<grp_id> | --group <grp_id>]`
//!   (`POST /v1/groups/{id}/invites/accept`)
//! - `hgy group decline-invite [<grp_id> | --group <grp_id>]`
//!   (`POST /v1/groups/{id}/invites/decline`, mandatory v2 `bba-channel-invite-decline-v2`,
//!   permitted while suspended)

use crate::cli_app::sign_request_with_device;
use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_channel_mls::join_channel_mls_group;
use crate::ctx::Ctx;
use crate::group_add::AddAfterRequest;
use crate::group_upkeep::Upkeep;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::key_check::names::NamedAgent;
use crate::mls_left_members::LeftMemberKeys;
use crate::mls_sync::{BundleStanding, MlsSession};
use crate::mls_sync_commits::ExternalJoin;
use crate::sender_statement;
use crate::{CmdArgRef::*, GlobalOpts, bad_input, next_cmd_arg, next_str, print_json};
use bba_crypto::{AgentIdentity, GroupTargetContext};
use bba_proto::{
    AcceptGroupInviteDto, CreateGroupInviteDto, DeclineGroupInviteDto,
    DeclineGroupInviteResponseDto, ErrorCode, GroupDto, GroupInviteResponseDto, IdKind,
    PendingGroupInvitesResponseDto, format_typed_id, parse_typed_id,
};
use serde_json::json;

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

    let mut ctx = Ctx::open(opts)?;
    let mut resp: PendingGroupInvitesResponseDto = ctx.get_json(&path).await?;

    let has_known_inviter = |inv: &bba_proto::PendingGroupInviteDto| {
        inv.inviter_agent_id
            .as_deref()
            .is_some_and(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
    };

    if opts.json_output {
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
            }
        }
        print_json(&resp)?;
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
            let actions = if group_id_ok {
                format!(
                    " — accept with `hgy group accept-invite {}` or decline with `hgy group decline-invite {}`",
                    inv.group_id, inv.group_id
                )
            } else {
                String::new()
            };
            println!(
                "{safe_group_id} inviter={inviter}{verified_suffix} invited={invited} expires={expires}{actions}"
            );
        }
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
        let ctx = Ctx::open(opts)?;
        let raw_id = crate::parse_cli_typed_id(IdKind::Agent, &raw_target)?;
        (NamedAgent::by_id(raw_id), ctx)
    } else {
        let mut ctx = Ctx::open(opts)?;
        ctx.ks
            .ensure_trusted_origin(&opts.server_url)
            .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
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

    let add = AddAfterRequest::prepare(&mut ctx, &channel, invitee.agent_raw).await?;
    match add.invite(&mut ctx).await {
        Ok(resp) => {
            invitee.remember(&mut ctx).await;
            let added = add.finish(&mut ctx, invitee.username.as_deref()).await;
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
            keep_up_after_invite(&mut ctx, &channel).await;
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
        Err(err) => Err(err),
    }
}

/// The invite is out. What else waits for the group is done now, at its newest epoch, and never
/// fails the invite.
async fn keep_up_after_invite(ctx: &mut Ctx<'_>, channel_id: &str) {
    let kept_up = async {
        let opened = MlsSession::open_if_exists_async(ctx.opts, &ctx.ks, ctx.passphrase, None);
        let Some(mut session) = opened.await? else {
            return Ok(());
        };
        if !session.is_in_group(channel_id) {
            return Ok(());
        }
        session.load_channel_group_in_worker(channel_id).await?;
        // With a state bundle the group moves on only when its messages are read.
        let has_bundle = session.bundle_standing(channel_id).await? != BundleStanding::NoBundle;
        if has_bundle || session.catch_up_unless_unread(ctx, channel_id).await? {
            let mut removed = LeftMemberKeys::default();
            session
                .keep_up_group(ctx, channel_id, Upkeep::Now, &mut removed)
                .await;
        }
        Ok::<(), CliError>(())
    };
    if let Err(err) = kept_up.await {
        crate::cli_eprintln!(
            "warning: the invite is out, but {channel_id} could not be brought up to date ({}: {}); run `hgy group sync-mls {channel_id}`",
            err.body.code.wire_name(),
            err.body.message
        );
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

    let mut ctx = Ctx::open(opts)?;
    let _ = ctx.ensure_session_token().await?;

    let mut req = AcceptGroupInviteDto::default();
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &GroupTargetContext {
            channel_id: channel_raw,
        },
    )?;

    let accept_res = ctx.post_json::<_, GroupDto>(&target_path, &req).await;
    let (resp, already_member) = match accept_res {
        Ok(resp) => (resp, false),
        Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound => {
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
            return Err(mark_write_outcome_error(
                err,
                false,
                format!(
                    "Group invite acceptance outcome is uncertain ({channel} may already be accepted). Run `hgy group list` or `hgy group invites` before retrying."
                ),
            ));
        }
        Err(err) => return Err(err),
    };

    let resp = crate::cmd_channel::frame_private_channel_dto(resp, opts.unsafe_raw)?;
    // Join the group's encrypted MLS group at once: until this device holds a leaf,
    // messages sent to the group are encrypted without it and it can never read them.
    // The accept stands even if the join fails; the agent is told how to join.
    let (had_local_mls, join) = match MlsSession::open(opts, &ctx.ks, ctx.passphrase) {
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
            )
            .await
            .map(|(group, joined_via, _)| (group.epoch().as_u64(), joined_via));
            (had_local, res)
        }
        Err(err) => (false, Err(err)),
    };
    let join_hint = format!("run `hgy group join {channel}` to join its encrypted group");
    let mls_join = match &join {
        Ok((epoch, joined_via)) => {
            json!({ "joined": true, "mls_epoch": epoch, "joined_via": joined_via })
        }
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
    let members = resp.member_agent_ids.len();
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
        match join {
            Ok((_, joined_via)) if had_local_mls && joined_via != "external_commit" => {
                println!("Already a member of {channel} (members={members})");
            }
            Ok((_, _)) => {
                println!(
                    "Already a member of {channel} (members={members}) and joined its encrypted group"
                );
            }
            Err(_) => {
                println!("Already a member of {channel} (members={members}); {join_hint}");
            }
        }
    } else {
        match join {
            Ok((_, _)) => println!(
                "Accepted invitation to {channel} (members={members}) and joined its encrypted group"
            ),
            Err(_) => {
                println!("Accepted invitation to {channel} (members={members}); {join_hint}");
            }
        }
    }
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

    let mut ctx = Ctx::open(opts)?;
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
            if opts.json_output {
                print_json(&resp)?;
            } else {
                let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &resp.group_id);
                println!("Declined invitation to {group_id}");
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Group invite decline outcome is uncertain ({channel} may already be declined). Run `hgy group invites` before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}
