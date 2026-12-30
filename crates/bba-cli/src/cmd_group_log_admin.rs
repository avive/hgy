//! Admin commands for the PQ-E2EE rolling group log:
//! - `hgy group update <grp_id> --log-entry-chars <100..=1000>` (`PUT /v1/groups/{id}/log/settings`,
//!   signed v2 `bba-group-log-settings-v2`).

use crate::client::{CliError, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::ctx::Ctx;
use crate::{GlobalOpts, bad_input, keystore_err, print_json, sign_request_in_worker};
use bba_crypto::GroupActionContext;
use bba_proto::{
    GROUP_LOG_MAX_MAX_ENTRY_CHARS, GROUP_LOG_MIN_MAX_ENTRY_CHARS, GroupLogSettingsResponseDto,
    IdKind, PutGroupLogSettingsRequestDto, format_typed_id, parse_typed_id,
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
            return Err(mark_write_outcome_error(
                err,
                true,
                format!(
                    "it is not known whether the group log entry limit for {group_id} was updated; run `hgy group update {group_id} --log-entry-chars {max_entry_chars}` again"
                ),
            ));
        }
        Err(err) => return Err(err),
    };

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
    Ok(())
}
