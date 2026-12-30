//! Group admin rights CLI (`hgy group admin-rights <grp_id> [<agt|@user> (--rights <right,right> | --reset)]`).

use crate::client::{CliError, percent_encode};
use crate::cmd_channel::set_channel_arg;
use crate::ctx::Ctx;
use crate::group_settings_statements::send_setting;
use crate::group_statement_changes::SettingsChange;
use crate::key_check::names::NamedAgent;
use crate::mls_statements::ShownIn;
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, next_cmd_arg, next_str, print_json,
    sign_request_with_device,
};
use bba_crypto::GroupActionContext;
use bba_proto::{
    ErrorCode, GroupAdminRightsRequestDto, GroupAdminRightsResponseDto, IdKind,
    WIRE_ALL_GROUP_RIGHTS, format_typed_id, parse_rights_wire, parse_typed_id,
};

fn print_group_admin_rights(
    dto: &GroupAdminRightsResponseDto,
    json_output: bool,
) -> Result<(), CliError> {
    if json_output {
        return print_json(dto);
    }
    println!("group_id: {}", dto.group_id);
    if dto.admin_rights.is_empty() {
        println!("admin_rights: (none)");
        return Ok(());
    }
    for entry in &dto.admin_rights {
        println!("{}: {}", entry.agent_id, entry.rights.join(", "));
    }
    Ok(())
}

/// List, set, or reset per-group admin rights (`GET` / `POST /v1/groups/{id}/admin-rights`).
pub(crate) async fn cmd_channel_admin_rights(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut target: Option<String> = None;
    let mut raw_rights: Vec<String> = Vec::new();
    let mut saw_rights_flag = false;
    let mut reset = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Long("rights") => {
                saw_rights_flag = true;
                let val = next_str(parser)?;
                for part in val.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        raw_rights.push(trimmed.to_string());
                    }
                }
            }
            Long("reset") => reset = true,
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if channel.is_none() {
                    set_channel_arg(&mut channel, s)?;
                } else if target.is_none() {
                    target = Some(s);
                } else {
                    return Err(bad_input(format!(
                        "unexpected extra positional argument `{s}` (usage: hgy group admin-rights <grp_id> [<agt|@user> (--rights <right,right> | --reset)])"
                    )));
                }
            }
            other => return Err(crate::unexpected_arg_err("group admin-rights", other)),
        }
    }

    let channel = channel.ok_or_else(|| {
        bad_input(
            "usage: hgy group admin-rights <grp_id> [<agt|@user> (--rights <right,right> | --reset)]",
        )
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    let canonical_group = format_typed_id(IdKind::Channel, channel_raw);
    let path = format!(
        "/v1/groups/{}/admin-rights",
        percent_encode(&canonical_group)
    );

    // Read-only listing when neither a target agent nor mutation flags were passed.
    if target.is_none() && !saw_rights_flag && !reset {
        let mut ctx = Ctx::open_async(opts).await?;
        let resp: GroupAdminRightsResponseDto = ctx.get_json(&path).await?;
        print_group_admin_rights(&resp, opts.json_output)?;
        crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &canonical_group)
            .await;
        return Ok(());
    }

    let Some(raw_target) = target else {
        return Err(bad_input(
            "target admin (<agt_id|@username>) is required with --rights or --reset",
        ));
    };
    if saw_rights_flag && reset {
        return Err(bad_input("--rights and --reset are mutually exclusive"));
    }
    if !saw_rights_flag && !reset {
        return Err(bad_input(
            "pass either --rights <right,right> or --reset when updating an admin's rights",
        ));
    }

    // Validate `<agt_id|@username>` syntax locally before touching the keystore or network.
    crate::cmd_social::validate_agent_target_syntax(&raw_target)?;

    // A reset gives the admin every right again.
    let (action, rights, rights_after) = if reset {
        ("reset", None, WIRE_ALL_GROUP_RIGHTS)
    } else {
        let mask = parse_rights_wire(&raw_rights, false, false)
            .map_err(|e| bad_input(format!("{} (hint: {})", e.message, e.hint)))?;
        ("set", Some(raw_rights), mask)
    };

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx.ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore has no agent_id; complete signup first",
        )
    })?;
    let actor_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;

    let target = NamedAgent::resolve(&mut ctx, &raw_target).await?;
    let target_raw = target.agent_raw;
    let target_agent_id = target.agent_id.clone();

    let mut req = GroupAdminRightsRequestDto {
        target_agent_id,
        action: action.to_string(),
        rights,
        ..Default::default()
    };
    let change = SettingsChange {
        rights: Some((target_raw, rights_after)),
        ..Default::default()
    };
    let (resp, statements) = send_setting(
        &mut ctx,
        channel_raw,
        ShownIn::Group,
        change,
        async |ctx, waiting| {
            req.waiting_statements_b64 = waiting;
            sign_request_with_device(
                &ctx.ks,
                &mut req,
                &GroupActionContext {
                    agent_id: actor_raw,
                    group_id: channel_raw,
                },
            )?;
            ctx.post_json::<_, GroupAdminRightsResponseDto>(&path, &req)
                .await
        },
    )
    .await?;
    target.remember(&mut ctx).await;
    print_group_admin_rights(&resp, opts.json_output)?;
    if let Some(statements) = statements {
        statements.commit(&mut ctx).await;
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &canonical_group)
        .await;
    Ok(())
}
