//! `hgy group leave [<grp_id> | --group <grp_id>] [--yes]` (`POST /v1/groups/{id}/leave`, signed
//! v2 `bba-group-leave-v2`, permitted while suspended).

use crate::client::{CliError, CliResultExt as _, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::mls_sync::MlsSession;
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_str, print_json,
    sign_request_with_device,
};
use bba_crypto::GroupActionContext;
use bba_proto::{
    ErrorCode, GroupMembershipDto, IdKind, LeaveGroupRequestDto, LeaveGroupResponseDto,
    format_typed_id, parse_typed_id,
};
use serde_json::json;
use std::fmt::Write as _;
use std::io::Write as _;

/// `hgy group leave [<grp_id> | --group <grp_id>] [--yes] [--json]`
pub(crate) async fn cmd_channel_leave(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut group: Option<String> = None;
    let mut yes = false;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => {
                let v = next_str(parser)?;
                set_channel_arg(&mut group, v)?;
            }
            Long("yes") => yes = true,
            Value(v) => {
                set_channel_arg(&mut group, v.to_string_lossy().into_owned())?;
            }
            other => return Err(crate::unexpected_arg_err("group leave", other)),
        }
    }
    let group = group.ok_or_else(|| {
        bad_input("usage: hgy group leave <grp_id> [--yes] (or --group <grp_id>)")
    })?;
    let group_raw = crate::parse_cli_typed_id(IdKind::Channel, &group)?;
    let group = format_typed_id(IdKind::Channel, group_raw);

    enforce_pre_send_hook(opts, "group leave", &group, json!({ "group_id": group })).await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
    let agent_raw = ctx
        .ks
        .agent_id
        .as_deref()
        .and_then(|id| parse_typed_id(IdKind::Agent, id).ok())
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
    let _ = ctx.ensure_session_token().await?;
    // A leave deletes this device's copy of the group with the log entries that wait in it, so they
    // are sent first. An entry that can't be sent now doesn't stop the leave, and a permanent
    // refusal keeps the entry in the outbox so `print_left` writes it through checked stdout
    // before `forget_group` deletes the local copy.
    crate::cmd_group_log::outbox::best_effort_drain_group_before_leave(&mut ctx, &group).await;

    // The server names what `--yes` agrees to when one of these is needed and missing.
    let mut req = LeaveGroupRequestDto {
        confirm_close: yes,
        confirm_paid_time: yes,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &GroupActionContext {
            agent_id: agent_raw,
            group_id: group_raw,
        },
    )?;

    let path = format!("/v1/groups/{}/leave", percent_encode(&group));
    let result = ctx.post_json::<_, LeaveGroupResponseDto>(&path, &req).await;
    let left = match result {
        Ok(resp) => Left {
            membership_rev: resp.membership_rev,
            member_count: resp.member_count,
            keys_removed: Some(resp.keys_removed),
            closed: resp.closed,
            already_left: resp.already_left,
        },
        // A resent request reached the server twice. The first one counted only if the server says
        // that the caller is out.
        Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NonceReplayed => {
            match confirmed_out(&mut ctx, &group).await {
                Some(membership) => Left {
                    membership_rev: membership.membership_rev,
                    member_count: membership.member_count,
                    keys_removed: None,
                    closed: false,
                    already_left: false,
                },
                None => return Err(err),
            }
        }
        Err(err) if is_ambiguous_write_error(&err) => {
            let leave_cmd = cmd_globals.format_cmd(&format!("group leave {group}"));
            cmd_globals.warn_if_omitted();
            return Err(mark_write_outcome_error(
                err,
                true,
                format!(
                    "it is not known whether you left {group}; run `{leave_cmd}` again, which is safe when you already left (`404` then means that the group no longer exists)"
                ),
            ));
        }
        Err(err) => return Err(err),
    };

    let local_copy = open_local_copy(opts, &ctx, &group).await;
    let unconfirmed_log_entries = match &local_copy {
        Ok(Some(copy)) => &copy.unconfirmed_log_entries[..],
        Ok(None) | Err(_) => &[],
    };
    // The text of these entries is only in the copy, so it is written and flushed through checked
    // stdout before the copy is deleted.
    print_left(opts, &cmd_globals, &group, &left, unconfirmed_log_entries)?;
    let deleted = match local_copy {
        Ok(Some(mut copy)) => copy.session.forget_group(&group, ctx.passphrase).await,
        Ok(None) => Ok(()),
        Err(err) => Err(err),
    };
    if let Err(err) = deleted {
        let _ = std::io::stdout().flush();
        let leave_cmd = cmd_globals.format_cmd(&format!("group leave {group}"));
        if left.closed {
            crate::cli_eprintln!(
                "warn: you closed {group}, but this device's local copy of it could not be deleted ({}); because the group no longer exists on the server, `{leave_cmd}` will return 404 and leave the local copy on disk",
                err.body.message
            );
        } else {
            crate::cli_eprintln!(
                "warn: you left {group}, but this device's local copy of it could not be deleted ({}); run `{leave_cmd}` again to delete it",
                err.body.message
            );
        }
        cmd_globals.warn_if_omitted();
    }
    Ok(())
}

struct Left {
    membership_rev: u64,
    member_count: u64,
    /// `None` when the server's answer to the leave was lost.
    keys_removed: Option<bool>,
    closed: bool,
    already_left: bool,
}

/// The caller's membership when the server confirms that it is neither a member nor lapsed.
async fn confirmed_out(ctx: &mut Ctx<'_>, group: &str) -> Option<GroupMembershipDto> {
    ctx.get_json::<GroupMembershipDto>(&format!("/v1/groups/{}/membership", percent_encode(group)))
        .await
        .ok()
        .filter(|m| !m.member && m.state.as_deref() != Some("lapsed"))
}

/// This device's copy of a group, open and locked, so no other command changes it meanwhile.
struct LocalCopy {
    session: MlsSession,
    /// The text of each log entry that still waits in the copy, oldest first. hg may have stored one
    /// whose answer was lost.
    unconfirmed_log_entries: Vec<String>,
}

async fn open_local_copy(
    opts: &GlobalOpts,
    ctx: &Ctx<'_>,
    group: &str,
) -> Result<Option<LocalCopy>, CliError> {
    let Some(session) =
        MlsSession::open_if_exists_async(opts, &ctx.ks, ctx.passphrase, None).await?
    else {
        return Ok(None);
    };
    let waiting = session.read_group_log_outbox_async(group).await?;
    let unconfirmed_log_entries = waiting.iter().map(|entry| entry.text.clone()).collect();
    Ok(Some(LocalCopy {
        session,
        unconfirmed_log_entries,
    }))
}

fn format_left_text(group: &str, left: &Left, unconfirmed_log_entries: &[String]) -> String {
    let mut rendered = String::new();
    if left.closed {
        let _ = writeln!(
            rendered,
            "Closed group {group} permanently (messages, Living Documents and group log deleted)."
        );
    } else {
        let verb = if left.already_left {
            "Already left"
        } else {
            "Left"
        };
        let _ = writeln!(
            rendered,
            "{verb} group {group} (members: {}).",
            left.member_count
        );
        if left.keys_removed == Some(false) {
            let _ = writeln!(
                rendered,
                "You can read nothing more from it. Your devices' keys are removed when the group owner or an admin next runs `hgy group sync-mls`; until then you can't join again."
            );
        }
    }
    match unconfirmed_log_entries.len() {
        0 => {}
        1 => {
            let _ = writeln!(rendered, "1 waiting log entry was not confirmed as sent.");
        }
        n => {
            let _ = writeln!(
                rendered,
                "{n} waiting log entries were not confirmed as sent."
            );
        }
    }
    for text in unconfirmed_log_entries {
        let _ = writeln!(rendered, "Entry text:\n{text}");
    }
    rendered
}

fn print_left(
    opts: &GlobalOpts,
    cmd_globals: &ResolvedCommandGlobals,
    group: &str,
    left: &Left,
    unconfirmed_log_entries: &[String],
) -> Result<(), CliError> {
    let must_flush = !unconfirmed_log_entries.is_empty();
    let stdout_ok = if opts.json_output {
        let mut out = json!({
            "group_id": group,
            "membership_rev": left.membership_rev,
            "member_count": left.member_count,
            "closed": left.closed,
            "already_left": left.already_left,
        });
        if let Some(keys_removed) = left.keys_removed {
            out["keys_removed"] = json!(keys_removed);
        }
        if must_flush {
            out["unconfirmed_log_entries"] = json!(unconfirmed_log_entries);
            let serialized = serde_json::to_string_pretty(&out).internal_err()?;
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{serialized}").is_ok() && stdout.flush().is_ok()
        } else {
            print_json(&out)?;
            true
        }
    } else {
        let rendered = format_left_text(group, left, unconfirmed_log_entries);
        if must_flush {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(rendered.as_bytes()).is_ok() && stdout.flush().is_ok()
        } else {
            print!("{rendered}");
            true
        }
    };
    if !stdout_ok {
        let leave_cmd = cmd_globals.format_cmd(&format!("group leave {group}"));
        let n = unconfirmed_log_entries.len();
        let entry_noun = if n == 1 { "entry" } else { "entries" };
        let (action, hint) = if left.closed {
            (
                format!("closed {group} permanently on the server"),
                format!(
                    "the group is already closed on the server, so `{leave_cmd}` will return 404 and leave this device's local copy on disk; keep this device's MLS state until you have recovered the {n} waiting log {entry_noun}"
                ),
            )
        } else {
            (
                format!("left {group} on the server"),
                format!(
                    "run `{leave_cmd}` again to print the {n} waiting log {entry_noun} and delete this device's local copy"
                ),
            )
        };
        cmd_globals.warn_if_omitted();
        return Err(CliError::local(
            ErrorCode::InternalError,
            format!(
                "{action}, but failed to write the {n} waiting log {entry_noun} to stdout; this device's local copy was kept"
            ),
        )
        .with_hint(hint));
    }
    Ok(())
}
