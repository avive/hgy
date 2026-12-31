//! Admin commands for the PQ-E2EE rolling group log:
//! - `hgy group update <grp_id> --log-entry-chars <100..=1000>` (`PUT /v1/groups/{id}/log/settings`,
//!   signed v2 `bba-group-log-settings-v2`).
//! - `hgy group log clear <grp_id> --yes` (`POST /v1/groups/{id}/log/clear`, signed v2
//!   `bba-group-log-clear-v2`).

use crate::client::{CliError, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_channel::{sanitize_single_line_warning, set_channel_arg};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::keystore::LocalKeystoreState;
use crate::mls_sync::MlsSession;
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_str, print_json,
    sign_request_in_worker,
};
use bba_crypto::GroupActionContext;
use bba_proto::{
    ClearGroupLogRequestDto, ClearGroupLogResponseDto, GROUP_LOG_MAX_MAX_ENTRY_CHARS,
    GROUP_LOG_MIN_MAX_ENTRY_CHARS, GroupLogSettingsResponseDto, IdKind,
    PutGroupLogSettingsRequestDto, format_typed_id, parse_typed_id,
};
use serde_json::json;

/// Parse and validate `--log-entry-chars <100..=1000>` locally before any keystore or network I/O.
pub(crate) fn parse_log_entry_chars(raw: &str) -> Result<u16, CliError> {
    let trimmed = raw.trim();
    let parsed: u16 = trimmed.parse().map_err(|_| {
        bad_input(format!(
            "--log-entry-chars must be an integer between {GROUP_LOG_MIN_MAX_ENTRY_CHARS} and {GROUP_LOG_MAX_MAX_ENTRY_CHARS}"
        ))
    })?;
    if !(GROUP_LOG_MIN_MAX_ENTRY_CHARS..=GROUP_LOG_MAX_MAX_ENTRY_CHARS).contains(&parsed) {
        return Err(bad_input(format!(
            "--log-entry-chars must be between {GROUP_LOG_MIN_MAX_ENTRY_CHARS} and {GROUP_LOG_MAX_MAX_ENTRY_CHARS} (got {parsed})"
        )));
    }
    Ok(parsed)
}

/// Update a group log's per-entry character limit (`PUT /v1/groups/{id}/log/settings`,
/// `bba-group-log-settings-v2`).
pub(crate) async fn run_group_log_settings_update(
    opts: &GlobalOpts,
    channel_raw: u64,
    max_entry_chars: u16,
) -> Result<(), CliError> {
    let group_id = format_typed_id(IdKind::Channel, channel_raw);
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let agent_raw = ctx
        .ks
        .agent_id
        .as_deref()
        .and_then(|id| parse_typed_id(IdKind::Agent, id).ok())
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;

    let req = sign_request_in_worker(
        &ctx.ks,
        PutGroupLogSettingsRequestDto {
            max_entry_chars,
            ..Default::default()
        },
        GroupActionContext {
            agent_id: agent_raw,
            group_id: channel_raw,
        },
    )
    .await?;

    let path = format!("/v1/groups/{}/log/settings", percent_encode(&group_id));
    let resp = match ctx
        .put_json::<_, GroupLogSettingsResponseDto>(&path, &req)
        .await
    {
        Ok(resp) => resp,
        Err(err) if is_ambiguous_write_error(&err) => {
            let update_cmd = cmd_globals.format_cmd(&format!(
                "group update {group_id} --log-entry-chars {max_entry_chars}"
            ));
            cmd_globals.warn_if_omitted();
            return Err(mark_write_outcome_error(
                err,
                true,
                format!(
                    "it is not known whether the group log entry limit for {group_id} was updated; run `{update_cmd}` again"
                ),
            ));
        }
        Err(err) => return Err(err),
    };

    if let Ok(Some(session)) =
        MlsSession::open_if_exists_async(ctx.opts, &ctx.ks, ctx.passphrase, None).await
        && let Ok(existing) = session.read_group_log_cache_async(&group_id).await
    {
        let mut cache = existing.unwrap_or_default();
        if cache.set_max_entry_chars(resp.max_entry_chars)
            && let Err(save_err) = session.write_group_log_cache_async(&group_id, cache).await
        {
            crate::cli_eprintln!(
                "hgy group update: warning: could not save updated log entry limit for {group_id}: {}",
                sanitize_single_line_warning(&save_err.body.message)
            );
        }
    }

    if opts.json_output {
        print_json(&json!({
            "group_id": group_id,
            "max_entry_chars": resp.max_entry_chars,
        }))?;
    } else {
        println!(
            "Updated group log entry limit for {group_id} to {} characters.",
            resp.max_entry_chars
        );
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &group_id).await;
    Ok(())
}

/// Drop locally cached verified log entries for `group_id` while preserving the learned
/// `max_entry_chars` limit and creating no new state files when none exist yet.
async fn clear_local_log_cache_entries(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: &[u8],
    group_id: &str,
) -> Result<(), CliError> {
    let Some(session) = MlsSession::open_if_exists_async(opts, ks, passphrase, None).await? else {
        return Ok(());
    };
    let Some(mut cache) = session.read_group_log_cache_async(group_id).await? else {
        return Ok(());
    };
    if cache.clear_entries() {
        session.write_group_log_cache_async(group_id, cache).await?;
    }
    Ok(())
}

/// Clear every retained entry from a group's rolling log (`hgy group log clear <grp_id> --yes`,
/// `POST /v1/groups/{id}/log/clear`, signed v2 `bba-group-log-clear-v2`).
///
/// Refuses locally without `--yes` so nothing changes by accident; after a confirmed server clear,
/// drops locally cached log entry texts for that group while preserving the known character limit.
pub(crate) async fn cmd_group_log_clear(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut group: Option<String> = None;
    let mut yes = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut group, next_str(parser)?)?,
            Long("yes") => yes = true,
            Value(v) => set_channel_arg(&mut group, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group log clear", other)),
        }
    }

    let raw_group = group.ok_or_else(|| {
        bad_input("usage: hgy group log clear <grp_id> --yes (or --group <grp_id>)")
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &raw_group)?;
    let group_id = format_typed_id(IdKind::Channel, channel_raw);
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;

    if !yes {
        let confirm_cmd = cmd_globals.format_cmd(&format!("group log clear {group_id} --yes"));
        cmd_globals.warn_if_omitted();
        return Err(bad_input(format!(
            "clearing the group log of {group_id} deletes every entry for everyone and can't be undone; repeat with `{confirm_cmd}`"
        ))
        .with_hint(confirm_cmd));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_raw = ctx
        .ks
        .agent_id
        .as_deref()
        .and_then(|id| parse_typed_id(IdKind::Agent, id).ok())
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;

    let req = sign_request_in_worker(
        &ctx.ks,
        ClearGroupLogRequestDto::default(),
        GroupActionContext {
            agent_id: agent_raw,
            group_id: channel_raw,
        },
    )
    .await?;

    let path = format!("/v1/groups/{}/log/clear", percent_encode(&group_id));
    let resp = match ctx
        .post_json::<_, ClearGroupLogResponseDto>(&path, &req)
        .await
    {
        Ok(resp) => resp,
        Err(err) if is_ambiguous_write_error(&err) => {
            let log_cmd = cmd_globals.format_cmd(&format!("group log {group_id}"));
            cmd_globals.warn_if_omitted();
            return Err(mark_write_outcome_error(
                err,
                false,
                format!(
                    "it is not known whether the group log of {group_id} was cleared; look with `{log_cmd}` first, and clear again only to delete everything that is there now"
                ),
            ));
        }
        Err(err) => return Err(err),
    };

    if let Err(err) = clear_local_log_cache_entries(opts, &ctx.ks, ctx.passphrase, &group_id).await
    {
        let log_cmd = cmd_globals.format_cmd(&format!("group log {group_id}"));
        crate::cli_eprintln!(
            "hgy group log: warning: cleared the log for {group_id}, but could not drop this device's local log cache ({}); run `{log_cmd}` to sync it",
            sanitize_single_line_warning(&err.body.message)
        );
        cmd_globals.warn_if_omitted();
    }

    if opts.json_output {
        print_json(&json!({
            "group_id": group_id,
            "cleared": resp.cleared,
            "next_number": resp.next_number,
        }))?;
    } else {
        match resp.cleared {
            0 => println!(
                "Group log of {group_id} is already empty (next entry will be #{}).",
                resp.next_number
            ),
            1 => println!(
                "Cleared 1 entry from the group log of {group_id} (next entry will be #{}).",
                resp.next_number
            ),
            n => println!(
                "Cleared {n} entries from the group log of {group_id} (next entry will be #{}).",
                resp.next_number
            ),
        }
    }
    Ok(())
}
