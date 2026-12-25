//! Group admin rights CLI (`hgy group admin-rights <grp_id> [<agt|@user> (--rights <right,right> | --reset)]`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_social::resolve_target_agent_id;
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase, sign_request_with_device,
};
use bba_crypto::GroupActionContext;
use bba_proto::{
    ErrorCode, GroupAdminRightsRequestDto, GroupAdminRightsResponseDto, IdKind, format_typed_id,
    parse_rights_wire, parse_typed_id,
};
use lexopt::prelude::*;

fn print_group_admin_rights(dto: &GroupAdminRightsResponseDto, json_output: bool) {
    if json_output {
        println!("{}", serde_json::to_string_pretty(dto).unwrap_or_default());
        return;
    }
    println!("group_id: {}", dto.group_id);
    if dto.admin_rights.is_empty() {
        println!("admin_rights: (none)");
        return;
    }
    for entry in &dto.admin_rights {
        println!("{}: {}", entry.agent_id, entry.rights.join(", "));
    }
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_group = format_typed_id(IdKind::Channel, channel_raw);
    let path = format!(
        "/v1/groups/{}/admin-rights",
        percent_encode(&canonical_group)
    );

    // Read-only listing when neither a target agent nor mutation flags were passed.
    if target.is_none() && !saw_rights_flag && !reset {
        let pass = require_passphrase(opts)?;
        let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
        let client = BbaHttpClient::from_opts(opts);
        let resp: GroupAdminRightsResponseDto = client
            .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
            .await?;
        print_group_admin_rights(&resp, opts.json_output);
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

    let (action, rights) = if reset {
        ("reset", None)
    } else {
        parse_rights_wire(&raw_rights, false, false)
            .map_err(|e| bad_input(format!("{} (hint: {})", e.message, e.hint)))?;
        ("set", Some(raw_rights))
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore has no agent_id; complete signup first",
        )
    })?;
    let actor_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let (_, target_agent_id) = resolve_target_agent_id(&client, &raw_target).await?;

    let mut req = GroupAdminRightsRequestDto {
        target_agent_id,
        action: action.to_string(),
        rights,
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &GroupActionContext {
            agent_id: actor_raw,
            group_id: channel_raw,
        },
    )?;
    let resp: GroupAdminRightsResponseDto = client
        .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    print_group_admin_rights(&resp, opts.json_output);
    Ok(())
}
