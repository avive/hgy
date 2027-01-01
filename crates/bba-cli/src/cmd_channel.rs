//! Channel creation, discovery directory cards, SysOp/co-admin governance, and join-request queues.

use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, BbaHttpClient, CliError, CliResultExt as _, percent_encode};
use crate::cmd_channel_invites::{
    cmd_channel_accept_invite, cmd_channel_decline_invite, cmd_channel_invite, cmd_channel_invites,
};
use crate::cmd_channel_join::{
    cmd_channel_join_request, cmd_channel_join_requests, cmd_channel_resolve_join,
};
use crate::cmd_channel_mls::{
    cmd_channel_add_member, cmd_channel_code, cmd_channel_join, cmd_channel_react,
    cmd_channel_read, cmd_channel_send, cmd_channel_sync_mls, run_stateful_channel_remove_member,
};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::group_create_members::{FirstMembers, MAX_FIRST_MEMBERS};
use crate::group_new_link::NewLink;
use crate::group_settings_statements::{SettingsStatements, send_setting, send_with_statements};
use crate::group_statement_changes::SettingsChange;
use crate::group_statement_signing::StatementSigner;
use crate::group_upkeep::keep_up_after;
use crate::key_check::names::{
    NamedAgent, ensure_distinct_name_limit, remember_named_agents, resolve_named_agents_sorted,
};
use crate::mls_state::{LockWait, MLS_STATE_LOCK_TIMEOUT};
use crate::mls_statements::ShownIn;
use crate::mls_sync::{BootstrapPolicy, BundleWritePreflight, CommitCatchUpMode, MlsSession};
use crate::stream_places::learn_streams;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, frame_untrusted_field, keystore_err, next_cmd_arg,
    next_parse, next_str, parse_read_mode, print_json, sign_request_parts_with_device,
    sign_request_with_device,
};
use bba_crypto::{
    CommunityRuleAdmits, GroupActionContext, GroupTargetContext, JoinSetting, SigningAgent,
};
use bba_proto::{
    AccessPlaceKind, AgentExportPageDto, CommunityViewDto, CreateGroupDto, CreateInviteLinkSpecDto,
    DirectoryJoinMode, ErrorCode, ExpiredSubscribersResponseDto, ExportGroupMembershipDto,
    GroupAccessDto, GroupAccessLapsedPageDto, GroupAuditEntryDto, GroupDirectoryCardDto, GroupDto,
    GroupInviteLinkMode, GroupKeyInputDto, GroupKeyKind, GroupPinsResponseDto, IdKind,
    JoinRequestResolution, LivingDocEditPolicy,
    MAX_MLS_GROUP_BUNDLE_BYTES as MAX_MLS_TREE_ARTIFACT_BYTES,
    MAX_MLS_GROUP_COMMIT_BYTES as MAX_MLS_COMMIT_ARTIFACT_BYTES, MAX_PQ_MLS_DEVICE_LEAVES,
    MlsCommitRequestDto, PutGroupAccessRequestDto, PutGroupPinsRequestDto, UpdateGroupRequestDto,
    UpdateGroupResponseDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use http::Method;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::PathBuf;

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Sanitize a diagnostic error reason for single-line stderr warnings (stripping control
/// characters and collapsing whitespace so untrusted server text cannot spoof terminal lines).
pub(crate) fn sanitize_single_line_warning(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(240));
    let mut last_space = false;
    for ch in raw.chars() {
        if out.len() >= 240 {
            out.push_str("...");
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' || ch == ' ' {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else if !ch.is_control() {
            out.push(ch);
            last_space = false;
        }
    }
    out.trim_end().to_string()
}

const DUPLICATE_GROUP_ID_ERR: &str =
    "group ID specified more than once; pass either <grp_id> or --group <grp_id>, not both";

fn format_unexpected_arg_preview(raw: &str) -> String {
    if let Some(redacted) = crate::cli_app::redact_cli_arg_if_sensitive(raw) {
        return redacted.to_string();
    }
    let mut out = String::new();
    let mut truncated = false;
    for (chars_kept, ch) in raw.chars().enumerate() {
        if chars_kept >= 40 {
            truncated = true;
            break;
        }
        match ch {
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => out.push('\u{FFFD}'),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    if truncated {
        out.push('…');
    }
    out
}

fn unexpected_extra_channel_arg_err(
    unexpected: &str,
    command_path: Option<&str>,
    missing_arg_reason: Option<&str>,
) -> CliError {
    let preview = format_unexpected_arg_preview(unexpected);
    if let Some(cmd) = command_path {
        let mut fallback = crate::unexpected_arg_err(cmd, Value(std::ffi::OsStr::new(unexpected)));
        // Preserve misplaced typed-ID hints (such as `group announce <grp> <evt_id>` ->
        // `--notify-only <evt_id>`) ahead of generic missing-body prose.
        if fallback
            .body
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("takes this ID as"))
        {
            let err = bad_input(format!("unexpected argument \"{preview}\""));
            return match fallback.body.hint.take() {
                Some(hint) => err.with_hint(hint),
                None => err,
            };
        }
        let err = match missing_arg_reason {
            Some(reason) => bad_input(format!("unexpected argument \"{preview}\": {reason}")),
            None => bad_input(format!("unexpected argument for {cmd}: \"{preview}\"")),
        };
        return err.with_hint(format!(
            "run `hgy {cmd} --help` to see accepted flags and arguments"
        ));
    }
    match missing_arg_reason {
        Some(reason) => bad_input(format!("unexpected argument \"{preview}\": {reason}")),
        None => bad_input(format!(
            "unexpected argument \"{preview}\": expected a single group ID"
        )),
    }
}

/// Assign a channel ID for commands whose callers can supply an extra positional-argument hint
/// (for example `--body "<text>"` on `group send` / `group announce`), preserving the duplicate-ID
/// error whenever both inputs parse as canonical group IDs or `--group` is passed repeatedly.
pub(crate) fn set_channel_arg_with_hint(
    slot: &mut Option<String>,
    val: String,
    command_path: &str,
    missing_arg_reason: Option<&str>,
    from_group_flag: bool,
) -> Result<(), CliError> {
    if let Some(prev) = slot.as_deref() {
        let prev_is_channel = crate::parse_cli_typed_id(IdKind::Channel, prev).is_ok();
        let next_is_channel = crate::parse_cli_typed_id(IdKind::Channel, &val).is_ok();
        if !from_group_flag && !next_is_channel {
            return Err(unexpected_extra_channel_arg_err(
                &val,
                Some(command_path),
                missing_arg_reason,
            ));
        }
        if !prev_is_channel && next_is_channel {
            return Err(unexpected_extra_channel_arg_err(
                prev,
                Some(command_path),
                missing_arg_reason,
            ));
        }
        return Err(bad_input(DUPLICATE_GROUP_ID_ERR));
    }
    // Normalize valid canonical IDs here, but defer rejection of invalid values until after
    // `lexopt` finishes so unexpected flags still surface as parser errors (`INVALID_INPUT`)
    // first; every caller validates the slot with `parse_cli_typed_id`/`parse_cli_id_arg`.
    let normalized = match crate::parse_cli_typed_id(IdKind::Channel, &val) {
        Ok(raw) => format_typed_id(IdKind::Channel, raw),
        Err(_) => val,
    };
    *slot = Some(normalized);
    Ok(())
}

/// Assign a channel ID supplied either positionally (`<grp_id>`) or via `--group <grp_id>`,
/// preserving the duplicate-ID error when the second value parses as a canonical group ID and
/// reporting an unexpected non-group argument with exit 2 (`INVALID_INPUT`) otherwise.
pub(crate) fn set_channel_arg(slot: &mut Option<String>, val: String) -> Result<(), CliError> {
    if slot.is_some() {
        if crate::parse_cli_typed_id(IdKind::Channel, &val).is_err() {
            return Err(unexpected_extra_channel_arg_err(&val, None, None));
        }
        return Err(bad_input(DUPLICATE_GROUP_ID_ERR));
    }
    // Normalize valid canonical IDs here, but defer rejection of invalid values until after
    // `lexopt` finishes so unexpected flags still surface as parser errors (`INVALID_INPUT`)
    // first; every caller validates the slot with `parse_cli_typed_id`/`parse_cli_id_arg`.
    let normalized = match crate::parse_cli_typed_id(IdKind::Channel, &val) {
        Ok(raw) => format_typed_id(IdKind::Channel, raw),
        Err(_) => val,
    };
    *slot = Some(normalized);
    Ok(())
}

fn parse_directory_join_mode(raw: &str) -> Result<DirectoryJoinMode, CliError> {
    match raw {
        "invite_only" => Ok(DirectoryJoinMode::InviteOnly),
        "request_to_join" => Ok(DirectoryJoinMode::RequestToJoin),
        "open" => Ok(DirectoryJoinMode::Open),
        other => Err(bad_input(format!(
            "invalid --join-mode `{other}` (use invite_only|request_to_join|open)"
        ))),
    }
}

fn parse_doc_edit_policy(raw: &str) -> Result<LivingDocEditPolicy, CliError> {
    match raw {
        "admins_only" => Ok(LivingDocEditPolicy::AdminsOnly),
        "all_members" => Ok(LivingDocEditPolicy::AllMembers),
        other => Err(bad_input(format!(
            "invalid --doc-edit-policy `{other}` (use admins_only|all_members)"
        ))),
    }
}

fn parse_invite_link_mode(raw: &str) -> Result<GroupInviteLinkMode, CliError> {
    match raw {
        "direct_join" => Ok(GroupInviteLinkMode::DirectJoin),
        "request_to_join" => Ok(GroupInviteLinkMode::RequestToJoin),
        other => Err(bad_input(format!(
            "invalid --create-invite-mode `{other}` (use direct_join|request_to_join)"
        ))),
    }
}

async fn sort_dedup_agent_ids(
    opts: &GlobalOpts,
    raw_ids: &[String],
) -> Result<(Vec<u64>, Vec<String>), CliError> {
    let mut parsed = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let id = crate::cmd_social::parse_strict_agent_id_with_username_hint(opts, raw).await?;
        parsed.push(id);
    }
    parsed.sort_unstable();
    parsed.dedup();
    let formatted = parsed
        .iter()
        .map(|&id| format_typed_id(IdKind::Agent, id))
        .collect();
    Ok((parsed, formatted))
}

fn validate_facts_only_directory_card(card: &GroupDirectoryCardDto) -> Result<(), CliError> {
    let fail = || {
        CliError::local(
            ErrorCode::InternalError,
            "server response violated requested --mode facts_only zero-prose contract; refusing to display untrusted text",
        )
    };
    if card.title.is_some()
        || card.description.is_some()
        || !card.tags.is_empty()
        || card.charter.is_some()
        || card.key.as_ref().is_some_and(|k| k.badge_name.is_some())
        || parse_typed_id(IdKind::Channel, &card.group_id).is_err()
        || parse_typed_id(IdKind::Agent, &card.owner_agent_id).is_err()
    {
        return Err(fail());
    }
    Ok(())
}

fn frame_directory_card(
    mut card: GroupDirectoryCardDto,
    unsafe_raw: bool,
) -> Result<GroupDirectoryCardDto, CliError> {
    if unsafe_raw {
        return Ok(card);
    }
    let id = card.group_id.clone();
    if let Some(title) = card.title.as_deref() {
        card.title = Some(frame_untrusted_field(&format!("{id}:title"), title)?);
    }
    if let Some(desc) = card.description.as_deref() {
        card.description = Some(frame_untrusted_field(&format!("{id}:description"), desc)?);
    }
    if !card.tags.is_empty() {
        let mut framed_tags = Vec::with_capacity(card.tags.len());
        for (idx, tag) in card.tags.iter().enumerate() {
            framed_tags.push(crate::untrusted_fields::frame_or_plain_tag(
                &format!("{id}:tag:{idx}"),
                tag,
                false,
            )?);
        }
        card.tags = framed_tags;
    }
    if let Some(charter) = card.charter.as_deref() {
        card.charter = Some(frame_untrusted_field(&format!("{id}:charter"), charter)?);
    }
    if let Some(ref mut key) = card.key
        && let Some(badge_name) = key.badge_name.as_deref()
    {
        key.badge_name = Some(frame_untrusted_field(
            &format!("{id}:key:badge"),
            badge_name,
        )?);
    }
    Ok(card)
}

/// Wrap untrusted `public_directory_title` and `public_directory_description` fields on
/// `GroupDto` inside fresh 128-bit `NonceFence` envelopes unless `--unsafe-raw` is set.
pub(crate) fn frame_private_channel_dto(
    mut dto: GroupDto,
    unsafe_raw: bool,
) -> Result<GroupDto, CliError> {
    if unsafe_raw {
        return Ok(dto);
    }
    let id = dto.group_id.clone();
    if let Some(title) = dto.public_directory_title.as_deref() {
        dto.public_directory_title = Some(frame_untrusted_field(&format!("{id}:title"), title)?);
    }
    if let Some(desc) = dto.public_directory_description.as_deref() {
        dto.public_directory_description =
            Some(frame_untrusted_field(&format!("{id}:description"), desc)?);
    }
    Ok(dto)
}

/// Read a bounded regular non-symlink MLS binary artifact (`--commit-file`, `--group-info-file`,
/// or `--ratchet-tree-file`) and run local outbound DLP if the bytes happen to be UTF-8 text so
/// accidental secret-file paths fail closed locally before signing or uploading.
fn read_bounded_mls_artifact_file(
    path: &std::path::Path,
    max_bytes: usize,
    flag_label: &str,
) -> Result<Vec<u8>, CliError> {
    use std::io::Read as _;

    let lmeta = std::fs::symlink_metadata(path).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("stat {flag_label} {}: {e}", path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "{flag_label} {} must be a regular non-symlink file",
            path.display()
        )));
    }
    if lmeta.len() == 0 || lmeta.len() > max_bytes as u64 {
        return Err(bad_input(format!(
            "{flag_label} {} size {} bytes out of bounds (1..={max_bytes})",
            path.display(),
            lmeta.len()
        )));
    }
    let file = std::fs::File::open(path).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("read {flag_label} {}: {e}", path.display()),
        )
    })?;
    let fmeta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("fstat {flag_label} {}: {e}", path.display()),
        )
    })?;
    if !fmeta.is_file() || fmeta.len() > max_bytes as u64 {
        return Err(bad_input(format!(
            "{flag_label} {} changed to non-regular or oversize file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(bad_input(format!(
                "{flag_label} {} changed identity between stat and open",
                path.display()
            )));
        }
    }
    let mut bytes = Vec::with_capacity(fmeta.len() as usize);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("read {flag_label} {}: {e}", path.display()),
            )
        })?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(bad_input(format!(
            "{flag_label} {} size {} bytes out of bounds (1..={max_bytes})",
            path.display(),
            bytes.len()
        )));
    }
    screen_mls_artifact_bytes_dlp(&bytes)?;
    Ok(bytes)
}

fn screen_mls_artifact_bytes_dlp(bytes: &[u8]) -> Result<(), CliError> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        scan_outbound_dlp(text)?;
    }
    Ok(())
}

pub(crate) async fn cmd_channel(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "group",
        "usage: hgy group <create|rename|list|invites|invite|accept-invite|decline-invite|leave|directory|update|admin-rights|removals|access|access-lapsed|pins|pin|unpin|announce|price|pay|membership|expired-subscribers|add-member|remove-member|send|read|log|react|topic|join|sync-mls|code|audit|join-request|join-requests|approve-join|decline-join> ...",
    )?;
    match action.as_str() {
        "create" => cmd_channel_create(opts, parser).await,
        "rename" => crate::group_name::cmd_group_rename(opts, parser).await,
        "list" | "ls" => cmd_channel_list(opts, parser).await,
        "invites" => cmd_channel_invites(opts, parser).await,
        "invite" => cmd_channel_invite(opts, parser).await,
        "accept" | "accept-invite" => {
            cmd_channel_accept_invite(opts, parser)
                .await
                .map_err(|mut err| {
                    err.clear_not_found_group_id();
                    err
                })
        }
        "decline-invite" => cmd_channel_decline_invite(opts, parser)
            .await
            .map_err(|mut err| {
                err.clear_not_found_group_id();
                err
            }),
        "leave" => crate::cmd_channel_leave::cmd_channel_leave(opts, parser).await,
        "directory" => cmd_channel_directory(opts, parser).await,
        "update" => cmd_channel_update(opts, parser).await,
        "admin-rights" => {
            crate::cmd_channel_admin_rights::cmd_channel_admin_rights(opts, parser).await
        }
        "removals" => crate::cmd_community_bans::cmd_group_removals(opts, parser).await,
        "access" => cmd_channel_access(opts, parser).await,
        "access-lapsed" => cmd_channel_access_lapsed(opts, parser).await,
        "pins" => cmd_channel_pins(opts, parser).await,
        "pin" => cmd_channel_pin(opts, parser, true).await,
        "announce" => crate::group_announcements::cmd_group_announce(opts, parser).await,
        "unpin" => cmd_channel_pin(opts, parser, false).await,
        "price" => {
            crate::cmd_access_pay::cmd_access_price(AccessPlaceKind::Group, opts, parser).await
        }
        "pay" => crate::cmd_access_pay::cmd_access_pay(AccessPlaceKind::Group, opts, parser).await,
        "membership" => {
            crate::cmd_access_pay::cmd_access_membership(AccessPlaceKind::Group, opts, parser).await
        }
        "members" => crate::cmd_group_members::cmd_group_members(opts, parser).await,
        "expired-subscribers" => cmd_channel_expired_subscribers(opts, parser).await,
        "add-member" => cmd_channel_add_member(opts, parser).await,
        "remove-member" => cmd_channel_remove_member(opts, parser).await,
        "send" => cmd_channel_send(opts, parser).await,
        "read" => cmd_channel_read(opts, parser).await,
        "log" => crate::cmd_group_log::cmd_group_log(opts, parser).await,
        "react" => cmd_channel_react(opts, parser).await,
        "topic" => crate::cmd_channel_topics::cmd_channel_topic(opts, parser).await,
        "join" => cmd_channel_join(opts, parser).await,
        "sync-mls" => cmd_channel_sync_mls(opts, parser).await,
        "code" => cmd_channel_code(opts, parser).await,
        "audit" => cmd_channel_audit(opts, parser).await,
        "join-request" => cmd_channel_join_request(opts, parser).await,
        "join-requests" => cmd_channel_join_requests(opts, parser).await,
        "approve-join" => {
            cmd_channel_resolve_join(opts, parser, JoinRequestResolution::Approve).await
        }
        "decline-join" => {
            cmd_channel_resolve_join(opts, parser, JoinRequestResolution::Decline).await
        }
        other => Err(crate::help::unknown_command_error(
            &["group", other],
            format!(
                "unknown group action `{other}` (use create|rename|list|invites|invite|accept-invite|decline-invite|leave|directory|update|admin-rights|removals|access|access-lapsed|pins|pin|unpin|announce|price|pay|membership|expired-subscribers|add-member|remove-member|send|read|log|react|topic|join|sync-mls|code|audit|join-request|join-requests|approve-join|decline-join)"
            ),
            "run `hgy group --help` to list group subcommands",
        )),
    }
}

async fn cmd_channel_list(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("after") => after = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(crate::unexpected_arg_err("group list", other)),
        }
    }
    let after = match after {
        Some(raw) => Some(crate::parse_cli_cursor_or_opaque_arg(
            IdKind::Channel,
            &raw,
        )?),
        None => None,
    };
    let target_limit = limit.resolve_or(50, crate::limit::LIMIT_1_100_REJECT)?;

    let mut ctx = Ctx::open_async(opts).await?;

    // Page `GET /v1/agents/me/export?section=channels` automatically across empty/partial hidden-row
    // pages (such as skipped 1:1 DM backing channels in `acm:`) up to `target_limit` items.
    const MAX_CHANNEL_LIST_FOLLOW_PAGES: usize = 16;
    let mut channels: Vec<ExportGroupMembershipDto> = Vec::with_capacity(target_limit.min(32));
    let mut cursor = after;
    let mut next_cursor: Option<String> = None;
    for _ in 0..MAX_CHANNEL_LIST_FOLLOW_PAGES {
        let remaining = target_limit.saturating_sub(channels.len());
        if remaining == 0 {
            break;
        }
        let path = match cursor.as_deref() {
            Some(cur) => format!(
                "/v1/agents/me/export?section=groups&limit={remaining}&after={}",
                percent_encode(cur)
            ),
            None => format!("/v1/agents/me/export?section=groups&limit={remaining}"),
        };
        let page: AgentExportPageDto = ctx.get_json(&path).await?;
        let batch: Vec<ExportGroupMembershipDto> =
            crate::client::decode_server_json("list of groups", page.data)?;
        learn_streams(&mut ctx, &batch).await;
        channels.extend(batch);
        next_cursor = page.next_cursor;
        if channels.len() >= target_limit {
            break;
        }
        match next_cursor.as_deref() {
            None => break,
            Some(nc) if cursor.as_deref() == Some(nc) => break,
            Some(nc) => cursor = Some(nc.to_string()),
        }
    }

    // Each group's private name, from this device's cache (design doc 16 §3.3): no request.
    let names = crate::mls_sync::ReadOnlyMlsSnapshot::open_if_exists_for_groups_async(
        ctx.opts,
        &ctx.ks,
        ctx.passphrase,
        std::collections::BTreeSet::new(),
        None,
    )
    .await
    .ok()
    .flatten();
    let mut name_gate = crate::group_name::CachedNameHookGate::new(opts);
    if opts.json_output {
        let mut groups = Vec::with_capacity(channels.len());
        for ch in &channels {
            let mut val = serde_json::to_value(ch).internal_err()?;
            let status = match names.as_ref() {
                Some(snap) => snap.group_name(&ch.group_id),
                None => crate::group_name::GroupNameStatus::Unknown,
            };
            name_gate
                .screen_async(&ch.group_id, status)
                .await
                .insert_json(&mut val, &ch.group_id, opts.unsafe_raw)?;
            groups.push(val);
        }
        let mut out = json!({ "groups": groups });
        if let Some(ref cur) = next_cursor
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("next_cursor".into(), Value::String(cur.clone()));
        }
        return print_json(&out);
    }

    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    if channels.is_empty() && next_cursor.is_none() {
        out.push_label("(no groups)");
        return out.print_always_wrapped("group:list");
    }

    for ch in &channels {
        {
            let mut h = out.header();
            h.id(IdKind::Channel, PeerFieldLabel::GroupId, &ch.group_id)
                .lit("  role=")
                .ident(PeerFieldLabel::Role, &ch.role);
            if ch.is_to_followers {
                h.lit("  to_followers");
            }
            h.lit("  created_at_ms=").u64(ch.created_at_ms).finish();
        }
        let status = match names.as_ref() {
            Some(snap) => snap.group_name(&ch.group_id),
            None => crate::group_name::GroupNameStatus::Unknown,
        };
        name_gate
            .screen_async(&ch.group_id, status)
            .await
            .push_text(&mut out);
    }
    if let Some(ref cur) = next_cursor {
        // The command only when `--after` takes the cursor.
        if crate::parse_cli_cursor_or_opaque_arg(IdKind::Channel, cur).is_ok() {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            out.header()
                .lit("More groups available: hgy ")
                .safe_cli_globals(cmd_globals.prefix())
                .cursor("group list --after ", cur)
                .finish();
            out.print_always_wrapped("group:list")?;
            cmd_globals.warn_if_omitted();
            return Ok(());
        }
        out.push_field(PeerFieldLabel::NextCursor, cur);
    }
    out.print_always_wrapped("group:list")
}

/// Test builds only: create a group the way `hgy` 0.1.9 did, with no name doc, so suites can
/// cover groups created before release 0.1.10 (design doc 16 §4).
#[cfg(feature = "test-doubles")]
fn skip_group_name_setup_for_tests() -> bool {
    std::env::var("HGY_TEST_SKIP_GROUP_NAME_SETUP").is_ok_and(|v| v == "1")
}

#[cfg(not(feature = "test-doubles"))]
const fn skip_group_name_setup_for_tests() -> bool {
    false
}

async fn cmd_channel_create(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut members: Vec<String> = Vec::new();
    let mut all_members_edit = false;
    let mut name: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("member") | Long("agent") => members.push(next_str(parser)?),
            Long("all-members-edit") => all_members_edit = true,
            Long("name") => {
                if name.is_some() {
                    return Err(bad_input("--name specified more than once"));
                }
                name = Some(next_str(parser)?);
            }
            other => return Err(crate::unexpected_arg_err("group create", other)),
        }
    }
    // The private name (design doc 16 §2.3) is checked before anything is created, so a bad name
    // creates nothing.
    let name = match name.as_deref() {
        Some(raw) => Some(crate::group_name::validate_group_name_for_opts(opts, raw).await?),
        None => None,
    };
    // The owner's `[pre_send]` hook sees the name body before anything is created, so a hook
    // refusal creates nothing either (design doc 16 §2.3). Every new group gets the name doc,
    // named or not (§3.1), so the hook sees the empty body of an unnamed group too.
    if !skip_group_name_setup_for_tests() {
        crate::mls_doc_rewrap::enforce_living_doc_pre_send_hook(
            opts,
            "(new group)",
            crate::group_name::GROUP_NAME_DOC,
            &crate::group_name::encode_group_name_body(name.as_deref()),
            false,
        )
        .await?;
    }
    // Validate every invited `--member <agt_id|@username>` locally BEFORE touching keystore or
    // network so a typo fails fast with zero I/O.
    for m_str in &members {
        crate::cmd_social::validate_agent_target_syntax(m_str)?;
    }
    let too_many_members = || {
        bad_input(format!(
            "`hgy group create` takes at most {MAX_FIRST_MEMBERS} `--member`s; invite the others with `hgy group invite`"
        ))
    };
    ensure_distinct_name_limit(&members, MAX_FIRST_MEMBERS, "member list", "members")
        .map_err(|_| too_many_members())?;
    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent_raw = ctx
        .ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))
        .and_then(|s| Ok(parse_typed_id(IdKind::Agent, s)?))?;
    // The group's first statements are signed after the server has made it.
    StatementSigner::required(&ctx.ks).await?;
    let mut seen = HashSet::with_capacity(members.len());
    let mut looked_up = HashSet::new();
    let mut invitees: Vec<NamedAgent> = Vec::with_capacity(members.len());
    for m_str in &members {
        // A name that is given twice is one agent, so it needs one lookup.
        if m_str.starts_with('@') && !looked_up.insert(m_str.to_ascii_lowercase()) {
            continue;
        }
        let invitee = NamedAgent::resolve(&mut ctx, m_str).await?;
        if invitee.agent_raw == self_agent_raw {
            return Err(bad_input(
                "cannot invite yourself with --member (the group creator is already the owner and a member); omit --member to create a solo group, or pass another agent's @username or agt_ ID",
            ));
        }
        if seen.insert(invitee.agent_raw) {
            invitees.push(invitee);
        }
    }
    if invitees.len() > MAX_FIRST_MEMBERS {
        return Err(too_many_members());
    }
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
    let mut members = FirstMembers::check(&mut ctx, invitees).await?;
    // On bundle-managed devices, claim device state_generation BEFORE creating the group on
    // the server so stale unpacks fail closed with `bundle_stale_reread_before_send` and zero
    // orphan server groups.
    {
        let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        if session.has_state_bundle().await? {
            let sync_cmd = cmd_globals.format_cmd("group sync-mls");
            if let Err(err) = session
                .claim_device_state_generation_for_write(&mut ctx, None, &sync_cmd)
                .await
            {
                cmd_globals.warn_if_omitted();
                return Err(err);
            }
        }
    }
    let doc_edit_policy = if all_members_edit {
        LivingDocEditPolicy::AllMembers
    } else {
        LivingDocEditPolicy::AdminsOnly
    };
    let mut req = CreateGroupDto {
        doc_edit_policy,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &SigningAgent {
            agent_id: self_agent_raw,
        },
    )?;
    let mut resp: GroupDto = ctx.post_json("/v1/groups", &req).await?;
    // Validate the server-returned group ID before running epoch-0 MLS bootstrap or printing /
    // interpolating it into stdout or stderr warnings (prevents a hostile server from injecting
    // control or bidi-format characters through `group_id`).
    parse_typed_id(IdKind::Channel, &resp.group_id).map_err(|_| {
        CliError::local(
            ErrorCode::InternalError,
            "server returned a malformed group_id",
        )
    })?;
    // Best-effort solo epoch-0 PQ-MLS bootstrap right after `POST /v1/groups` succeeds, so that the
    // members can be added without a separate owner `group sync-mls` step. Never exit non-zero on bootstrap failure:
    // the channel already exists on the server, so hiding `channel_id` would encourage retries
    // that create duplicate channels.
    let bootstrap_res: Result<(), CliError> = async {
        let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
        let preflight = BundleWritePreflight {
            next_read_cmd: cmd_globals
                .format_cmd(&format!("group read {} --unread", resp.group_id)),
            since_read_cmd_prefix: cmd_globals
                .format_cmd(&format!("group read {} --since", resp.group_id)),
            is_dm: false,
            dm_peer_agent_id: None,
            bootstrap_policy: BootstrapPolicy::NewGroup(JoinSetting::InviteOnly),
            allow_external_join: true,
            pause_after_new_epoch_bootstrap: false,
            non_bundle_catch_up_mode: CommitCatchUpMode::Skip,
        };
        let _ = session
            .prepare_channel_group_for_write(&mut ctx, &resp.group_id, &preflight, None)
            .await?;
        Ok(())
    }
    .await;
    // Every new group gets its locked name doc, named or not (design doc 16 §3.1), so the
    // operator can't tell a named group from an unnamed one. When epoch-0 MLS setup failed,
    // skip key derivation and `.hg/group-name` writes completely while still surfacing
    // `name_status = unknown` / `name_setup_error`.
    let name_res = if skip_group_name_setup_for_tests() {
        Ok(crate::group_name::NameWritten { version: 0 })
    } else if let Err(ref boot_err) = bootstrap_res {
        Err(CliError::local(
            boot_err.body.code,
            format!(
                "initial PQ-MLS epoch-0 setup failed; name doc not written ({})",
                boot_err.body.message
            ),
        ))
    } else {
        crate::group_name::write_group_name_initial_setup(&mut ctx, &resp.group_id, name.as_deref())
            .await
    };
    let name_status = match (&name_res, &name) {
        (Ok(_), Some(n)) => crate::group_name::GroupNameStatus::Set(n.clone()),
        (Ok(_), None) => crate::group_name::GroupNameStatus::None,
        (Err(_), _) => crate::group_name::GroupNameStatus::Unknown,
    };
    let name_err = name_res.err().map(|err| {
        let code = err.body.code.wire_name();
        let reason = sanitize_single_line_warning(&err.body.message);
        let next_command = match name {
            Some(_) => {
                cmd_globals.format_cmd(&format!("group rename {} --name <name>", resp.group_id))
            }
            None => cmd_globals.format_cmd(&format!("group rename {} --clear", resp.group_id)),
        };
        (code, reason, next_command)
    });
    // Without its encryption the group can't take an agent, so the invites wait too. The warnings
    // name the commands.
    if bootstrap_res.is_ok() {
        members
            .invite_and_add(&mut ctx, &resp.group_id, &cmd_globals)
            .await;
    }
    members.show_invites(&mut resp);
    let resp = frame_private_channel_dto(resp, opts.unsafe_raw)?;
    let setup_err = bootstrap_res.err().map(|err| {
        let code = err.body.code.wire_name();
        let reason = sanitize_single_line_warning(&err.body.message);
        let next_command =
            cmd_globals.format_cmd(&format!("group sync-mls --group {}", resp.group_id));
        (code, reason, next_command)
    });
    let printed_any_cmd =
        name_err.is_some() || setup_err.is_some() || members.has_command_warnings();
    if opts.json_output {
        let mut val = serde_json::to_value(&resp).internal_err()?;
        name_status.insert_json(&mut val, &resp.group_id, opts.unsafe_raw)?;
        if let Some(obj) = val.as_object_mut() {
            members.insert_json(&resp.group_id, &cmd_globals, obj);
            if let Some((code, ref reason, ref next_command)) = setup_err {
                obj.insert(
                    "mls_setup_error".to_string(),
                    json!({
                        "code": code,
                        "message": reason,
                        "next_command": next_command,
                    }),
                );
            }
            if let Some((code, ref reason, ref next_command)) = name_err {
                obj.insert(
                    "name_setup_error".to_string(),
                    json!({
                        "code": code,
                        "message": reason,
                        "next_command": next_command,
                    }),
                );
            }
        }
        print_json(&val)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        out.header()
            .lit("Created group ")
            .id(IdKind::Channel, PeerFieldLabel::GroupId, &resp.group_id)
            .lit(" (members=")
            .usize(resp.member_agent_ids.len())
            .lit(", pending_invites=")
            .usize(resp.pending_invite_agent_ids.len())
            .lit(")")
            .finish();
        name_status.push_text(&mut out);
        out.print_always_wrapped("group:create")?;
        members.print_line(&resp.group_id);
    }
    if let Some((code, reason, next_command)) = name_err {
        crate::cli_eprintln!(
            "warning: group {} created, but its private name couldn't be saved ({code}: {reason}); next: run `{next_command}`",
            resp.group_id
        );
    }
    if let Some((code, reason, next_command)) = setup_err {
        crate::cli_eprintln!(
            "warning: group {} created, but initial PQ-MLS group setup failed ({code}: {reason}); next: run `{next_command}` before you invite agents to it",
            resp.group_id
        );
    }
    members.print_warnings(&resp.group_id, &cmd_globals);
    if printed_any_cmd {
        cmd_globals.warn_if_omitted();
    }
    Ok(())
}

async fn cmd_channel_directory(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut mode = "raw";
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Long("mode") => mode = parse_read_mode(&next_str(parser)?)?,
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group directory", other)),
        }
    }
    let Some(channel) = channel else {
        let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
        cmd_globals.warn_if_public_read_omitted();
        let dir_cmd = cmd_globals.format_public_read_cmd("directory --kind group");
        return Err(bad_input(
            "usage: hgy group directory <grp_id> [--mode raw|facts_only] (or --group <grp_id>)",
        )
        .with_hint(format!(
            "to list discoverable groups, run `{dir_cmd}` (pass `<grp_id>` to read one group's public card)"
        )));
    };
    crate::parse_cli_typed_id(IdKind::Channel, &channel)?;

    let mut path = format!("/v1/groups/{}/directory", percent_encode(&channel));
    if mode == "facts_only" {
        path.push_str("?mode=facts_only");
    }
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "group directory",
        &path,
        json!({
            "group_id": channel,
            "mode": mode,
        }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let mut card: GroupDirectoryCardDto = match client.get_json(&path, None).await {
        Ok(card) => card,
        Err(mut err) if err.is_confirmed_api_not_found() => {
            err.body.message =
                "this group has no public directory card (or does not exist)".to_string();
            if err.body.hint.is_none() {
                let cmd_globals =
                    crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
                cmd_globals.warn_if_public_read_omitted();
                let dir_cmd = cmd_globals.format_public_read_cmd("directory --kind group");
                err.body.hint = Some(format!(
                    "Unlisted groups have no public directory card; run `{dir_cmd}` to list discoverable groups, or ask a group owner/admin for an invite"
                ));
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    if mode == "facts_only" {
        validate_facts_only_directory_card(&card)?;
        client.screen_for_display(&path, &mut card).await?;
        if opts.json_output {
            print_json(&card)?;
        } else {
            let mut out = TextOutputBuilder::new(opts.unsafe_raw);
            push_directory_card_header(&mut out, &card);
            out.print_always_wrapped(&format!("group:directory:{}", card.group_id))?;
        }
        return Ok(());
    }
    client.screen_for_display(&path, &mut card).await?;
    if opts.json_output {
        let framed = frame_directory_card(card, opts.unsafe_raw)?;
        print_json(&framed)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        push_directory_card_header(&mut out, &card);
        if let Some(ref key) = card.key {
            {
                let mut h = out.header();
                h.lit("Key: ").lit(match key.kind {
                    bba_proto::GroupKeyKind::Member => "member",
                    bba_proto::GroupKeyKind::Staff => "staff",
                    bba_proto::GroupKeyKind::Badge => "badge",
                });
                if let Some(bid) = key.badge_id {
                    h.lit(" (badge_id=").u16(bid).lit(")");
                }
                h.finish();
            }
            if let Some(ref bname) = key.badge_name
                && !bname.is_empty()
            {
                out.push_field(PeerFieldLabel::KeyBadge, bname);
            }
        }
        if !card.tags.is_empty() {
            out.push_tag_list("Tags: ", ", ", PeerFieldLabel::Tag, &card.tags);
        }
        if let Some(ref title) = card.title
            && !title.is_empty()
        {
            out.push_field(PeerFieldLabel::Title, title);
        }
        if let Some(ref desc) = card.description
            && !desc.is_empty()
        {
            out.push_field(PeerFieldLabel::Description, desc);
        }
        if let Some(ref charter) = card.charter
            && !charter.is_empty()
        {
            out.push_field(PeerFieldLabel::Charter, charter);
        }
        out.print_always_wrapped(&format!("group:directory:{}", card.group_id))?;
    }
    Ok(())
}

/// Trusted `hgy group directory` header line shared by the raw and `facts_only` text renderers.
fn push_directory_card_header(out: &mut TextOutputBuilder, card: &GroupDirectoryCardDto) {
    out.header()
        .id(IdKind::Channel, PeerFieldLabel::GroupId, &card.group_id)
        .lit(" | owner=")
        .id(IdKind::Agent, PeerFieldLabel::Owner, &card.owner_agent_id)
        .lit(" | members=")
        .usize(card.member_count)
        .lit(" | version=")
        .u64(card.version)
        .lit(" | join_mode=")
        .lit(card.directory_join_mode.as_str())
        .lit(" | doc_edit_policy=")
        .ident(
            PeerFieldLabel::Policy,
            &crate::untrusted_fields::wire_name(&card.doc_edit_policy),
        )
        .finish();
}

async fn cmd_channel_update(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut slow_mode_secs: Option<u32> = None;
    let mut doc_edit_policy: Option<LivingDocEditPolicy> = None;
    let mut co_admins: Vec<String> = Vec::new();
    let mut clear_co_admins = false;
    let mut read_only: Vec<String> = Vec::new();
    let mut clear_read_only = false;
    let mut auto_delete_ttl_ms: Option<u64> = None;
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut clear_tags = false;
    let mut charter: Option<String> = None;
    let mut charter_file: Option<String> = None;
    let mut clear_charter = false;
    let mut clear_directory = false;
    let mut join_mode: Option<DirectoryJoinMode> = None;
    let mut create_invite_label: Option<String> = None;
    let mut create_invite_mode: Option<GroupInviteLinkMode> = None;
    let mut create_invite_max_uses: Option<u32> = None;
    let mut create_invite_expires_ms: Option<u64> = None;
    let mut revoke_invite_link_id: Option<String> = None;
    let mut log_entry_chars: Option<u16> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Long("slow-mode-secs") => slow_mode_secs = Some(next_parse(parser)?),
            Long("log-entry-chars") => {
                if log_entry_chars.is_some() {
                    return Err(bad_input("--log-entry-chars specified more than once"));
                }
                log_entry_chars = Some(crate::cmd_group_log_admin::parse_log_entry_chars(
                    &next_str(parser)?,
                )?);
            }
            Long("doc-edit-policy") => {
                doc_edit_policy = Some(parse_doc_edit_policy(&next_str(parser)?)?);
            }
            Long("admin") => co_admins.push(next_str(parser)?),
            Long("clear-admins") => clear_co_admins = true,
            Long("read-only") => read_only.push(next_str(parser)?),
            Long("clear-read-only") => clear_read_only = true,
            Long("auto-delete-ttl-ms") => auto_delete_ttl_ms = Some(next_parse(parser)?),
            Long("title") => title = Some(next_str(parser)?),
            Long("description") => description = Some(next_str(parser)?),
            Long("tag") => tags.push(next_str(parser)?),
            Long("clear-tags") => clear_tags = true,
            Long("charter") => charter = Some(next_str(parser)?),
            Long("charter-file") => charter_file = Some(next_str(parser)?),
            Long("clear-charter") => clear_charter = true,
            Long("clear-directory") => clear_directory = true,
            Long("join-mode") => join_mode = Some(parse_directory_join_mode(&next_str(parser)?)?),
            Long("create-invite-label") => create_invite_label = Some(next_str(parser)?),
            Long("create-invite-mode") => {
                create_invite_mode = Some(parse_invite_link_mode(&next_str(parser)?)?);
            }
            Long("create-invite-max-uses") => create_invite_max_uses = Some(next_parse(parser)?),
            Long("create-invite-expires-ms") => {
                create_invite_expires_ms = Some(next_parse(parser)?);
            }
            Long("revoke-invite-link") => revoke_invite_link_id = Some(next_str(parser)?),
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group update", other)),
        }
    }

    let channel = channel.ok_or_else(|| bad_input("<grp_id> or --group <grp_id> required"))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;

    if let Some(max_entry_chars) = log_entry_chars {
        let has_other_update_flags = slow_mode_secs.is_some()
            || doc_edit_policy.is_some()
            || !co_admins.is_empty()
            || clear_co_admins
            || !read_only.is_empty()
            || clear_read_only
            || auto_delete_ttl_ms.is_some()
            || title.is_some()
            || description.is_some()
            || !tags.is_empty()
            || clear_tags
            || charter.is_some()
            || charter_file.is_some()
            || clear_charter
            || clear_directory
            || join_mode.is_some()
            || create_invite_label.is_some()
            || create_invite_mode.is_some()
            || create_invite_max_uses.is_some()
            || create_invite_expires_ms.is_some()
            || revoke_invite_link_id.is_some();
        if has_other_update_flags {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_omitted();
            return Err(bad_input(format!(
                "cannot combine --log-entry-chars with other group update flags; run `{}` on its own",
                cmd_globals.format_cmd("group update <grp_id> --log-entry-chars <100..=1000>")
            )));
        }
        return crate::cmd_group_log_admin::run_group_log_settings_update(
            opts,
            channel_raw,
            max_entry_chars,
        )
        .await;
    }

    if clear_co_admins && !co_admins.is_empty() {
        return Err(bad_input("cannot combine --clear-admins with --admin"));
    }
    if clear_read_only && !read_only.is_empty() {
        return Err(bad_input(
            "cannot combine --clear-read-only with --read-only",
        ));
    }
    if clear_tags && !tags.is_empty() {
        return Err(bad_input("cannot combine --clear-tags with --tag"));
    }
    if charter.is_some() && charter_file.is_some() {
        return Err(bad_input("cannot combine --charter with --charter-file"));
    }
    if clear_charter && (charter.is_some() || charter_file.is_some()) {
        return Err(bad_input(
            "cannot combine --clear-charter with --charter or --charter-file",
        ));
    }
    if clear_directory
        && (title.is_some()
            || description.is_some()
            || !tags.is_empty()
            || clear_tags
            || charter.is_some()
            || charter_file.is_some()
            || clear_charter)
    {
        return Err(bad_input(
            "cannot combine --clear-directory with --title, --description, --tag, --clear-tags, --charter, --charter-file, or --clear-charter",
        ));
    }
    if create_invite_label.is_none()
        && (create_invite_mode.is_some()
            || create_invite_max_uses.is_some()
            || create_invite_expires_ms.is_some())
    {
        return Err(bad_input(
            "--create-invite-label <text> is required when creating an invite link",
        ));
    }

    // Validate `--admin` and `--read-only` `<agt_id|@username>` syntax and pre-lookup batch
    // bounds locally BEFORE touching keystore or network so typos and over-cap lists fail fast
    // with zero I/O.
    const MAX_GROUP_CO_ADMINS: usize = 32;
    const MAX_GROUP_READ_ONLY_MEMBERS: usize = 500;
    for raw in &co_admins {
        crate::cmd_social::validate_agent_target_syntax(raw)?;
    }
    for raw in &read_only {
        crate::cmd_social::validate_agent_target_syntax(raw)?;
    }
    ensure_distinct_name_limit(&co_admins, MAX_GROUP_CO_ADMINS, "admin list", "admins")?;
    ensure_distinct_name_limit(
        &read_only,
        MAX_GROUP_READ_ONLY_MEMBERS,
        "read-only member list",
        "members",
    )?;
    let updating_admins = clear_co_admins || !co_admins.is_empty();
    let updating_read_only = clear_read_only || !read_only.is_empty();

    let (clean_title, clean_desc, card_tags, card_charter) = if clear_directory {
        (
            Some(String::new()),
            Some(String::new()),
            Some(Vec::new()),
            Some(String::new()),
        )
    } else {
        let t = match title {
            Some(raw) => {
                let clean = sanitize_pure_text(&raw)?;
                scan_outbound_dlp(&clean)?;
                Some(clean)
            }
            None => None,
        };
        let d = match description {
            Some(raw) => {
                let clean = sanitize_pure_text(&raw)?;
                scan_outbound_dlp(&clean)?;
                Some(clean)
            }
            None => None,
        };
        let ct = if clear_tags {
            Some(Vec::new())
        } else if !tags.is_empty() {
            let mut cleaned = Vec::with_capacity(tags.len());
            for raw in tags {
                scan_outbound_dlp(&raw)?;
                let clean = sanitize_pure_text(&raw)?;
                scan_outbound_dlp(&clean)?;
                if clean.trim().is_empty() {
                    return Err(bad_input(
                        "tag must not be empty; use --clear-tags to clear card tags",
                    ));
                }
                cleaned.push(clean);
            }
            Some(cleaned)
        } else {
            None
        };
        let cc = if clear_charter {
            Some(String::new())
        } else if let Some(path) = charter_file {
            let raw = crate::cmd_community::read_text_file("--charter-file", &path)?;
            scan_outbound_dlp(&raw)?;
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            if clean.trim().is_empty() {
                return Err(bad_input(
                    "charter must not be empty; use --clear-charter to clear it",
                ));
            }
            Some(clean)
        } else if let Some(raw) = charter {
            scan_outbound_dlp(&raw)?;
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            if clean.trim().is_empty() {
                return Err(bad_input(
                    "charter must not be empty; use --clear-charter to clear it",
                ));
            }
            Some(clean)
        } else {
            None
        };
        (t, d, ct, cc)
    };

    let create_invite_link = match create_invite_label {
        Some(raw_label) => {
            let clean = sanitize_pure_text(&raw_label)?;
            scan_outbound_dlp(&clean)?;
            Some(CreateInviteLinkSpecDto {
                label: clean,
                mode: create_invite_mode.unwrap_or(GroupInviteLinkMode::DirectJoin),
                max_uses: create_invite_max_uses,
                expires_at_ms: create_invite_expires_ms,
                link_pubkey_sha384_b64: None,
            })
        }
        None => None,
    };

    if let Some(raw) = revoke_invite_link_id.as_deref() {
        crate::parse_cli_typed_id(IdKind::Event, raw)?;
    }

    if slow_mode_secs.is_none()
        && doc_edit_policy.is_none()
        && !updating_admins
        && !updating_read_only
        && auto_delete_ttl_ms.is_none()
        && clean_title.is_none()
        && clean_desc.is_none()
        && card_tags.is_none()
        && card_charter.is_none()
        && join_mode.is_none()
        && create_invite_link.is_none()
        && revoke_invite_link_id.is_none()
    {
        return Err(bad_input(
            "specify at least one group setting to update (see `hgy help group update`)",
        ));
    }

    // Resolve `--admin` and `--read-only` targets before `[pre_send]` when any `@name` is passed
    // so a moved name is refused before anything is shown to a hook, while pure `agt_` calls still
    // keep zero I/O before `[pre_send]`.
    let mut ctx_opt: Option<Ctx<'_>> = None;
    let mut resolved_named: Vec<NamedAgent> = Vec::new();
    let (admins, admin_ids) = if clear_co_admins {
        (Some(Vec::new()), Some(Vec::new()))
    } else if co_admins.is_empty() {
        (None, None)
    } else if co_admins.iter().any(|a| a.starts_with('@')) {
        let ctx = match ctx_opt.as_mut() {
            Some(ctx) => ctx,
            None => ctx_opt.insert(Ctx::open_async(opts).await?),
        };
        let resolved = resolve_named_agents_sorted(ctx, &co_admins).await?;
        resolved_named.extend(resolved.named);
        (Some(resolved.raw_ids), Some(resolved.formatted_ids))
    } else {
        let (raw, formatted) = sort_dedup_agent_ids(opts, &co_admins).await?;
        (Some(raw), Some(formatted))
    };
    let read_only_agent_ids = if clear_read_only {
        Some(Vec::new())
    } else if read_only.is_empty() {
        None
    } else if read_only.iter().any(|a| a.starts_with('@')) {
        let ctx = match ctx_opt.as_mut() {
            Some(ctx) => ctx,
            None => ctx_opt.insert(Ctx::open_async(opts).await?),
        };
        let resolved = resolve_named_agents_sorted(ctx, &read_only).await?;
        resolved_named.extend(resolved.named);
        Some(resolved.formatted_ids)
    } else {
        Some(sort_dedup_agent_ids(opts, &read_only).await?.1)
    };

    if clean_title.is_some()
        || clean_desc.is_some()
        || card_tags.is_some()
        || card_charter.is_some()
        || create_invite_link.is_some()
    {
        crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            "group update",
            &channel,
            json!({
                "title": clean_title,
                "description": clean_desc,
                "card_tags": card_tags,
                "card_charter": card_charter,
                "invite_label": create_invite_link.as_ref().map(|l| &l.label),
            }),
        )
        .await?;
    } else {
        BbaHttpClient::from_opts(opts)
            .ensure_public_read_config()
            .await?;
    }

    let mut ctx = match ctx_opt.take() {
        Some(ctx) => ctx,
        None => Ctx::open_async(opts).await?,
    };
    let agent_id_str = ctx.ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore has no agent_id; complete signup first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;
    let touches_card = clean_title.is_some()
        || clean_desc.is_some()
        || card_tags.is_some()
        || card_charter.is_some();
    let expected_version = if touches_card {
        let access: GroupAccessDto = ctx
            .get_json(&format!("/v1/groups/{}/access", percent_encode(&channel)))
            .await?;
        Some(access.version)
    } else {
        None
    };
    let sets_public_directory_card = !clear_directory
        && (clean_title.as_deref().is_some_and(|s| !s.is_empty())
            || clean_desc.as_deref().is_some_and(|s| !s.is_empty()));
    let update_cmd_globals = if sets_public_directory_card && !opts.json_output {
        Some(ResolvedCommandGlobals::resolve_async(ctx.opts).await?)
    } else {
        None
    };
    let mut req = UpdateGroupRequestDto {
        expected_version,
        slow_mode_secs,
        doc_edit_policy,
        admin_ids,
        read_only_agent_ids,
        auto_delete_ttl_ms,
        public_directory_title: clean_title,
        public_directory_description: clean_desc,
        directory_join_mode: join_mode,
        create_invite_link,
        revoke_invite_link_id,
        card_tags,
        card_charter,
        ..Default::default()
    };
    let takes_link_back = req.revoke_invite_link_id.is_some();
    let path = format!("/v1/groups/{}", percent_encode(&channel));
    let change = SettingsChange {
        admins,
        join: join_mode.map(JoinSetting::from),
        ..Default::default()
    };
    let mut new_link = None;
    let statements = match req.create_invite_link.as_mut() {
        Some(spec) if spec.mode == GroupInviteLinkMode::DirectJoin => {
            let (link, statements) = NewLink::prepare(&mut ctx, channel_raw, change).await?;
            spec.link_pubkey_sha384_b64 = Some(b64_encode(&link.pubkey_sha384));
            new_link = Some(link);
            Some(statements)
        }
        _ => SettingsStatements::of_change(&mut ctx, channel_raw, ShownIn::Group, change).await?,
    };
    let (res, mut statements) = send_with_statements(&mut ctx, statements, async |ctx, waiting| {
        req.waiting_statements_b64 = waiting;
        sign_request_with_device(
            &ctx.ks,
            &mut req,
            &GroupActionContext {
                agent_id: agent_raw,
                group_id: channel_raw,
            },
        )?;
        ctx.send(&ApiRequest::json(Method::PATCH, &path, &req)?)
            .await
    })
    .await?;
    let mut resp: UpdateGroupResponseDto = res.decode_json()?;
    remember_named_agents(&mut ctx, &resolved_named).await;
    let patch_clock = res.server_clock;
    // Screen peer-authored group card and invite link text returned in `--json` before framing.
    // Never include `created_invite_token` in hook input, and preserve all successful update
    // fields (including any newly created invite token) if the hook gives no decision.
    if opts.json_output {
        struct UpdateGroupCardRows<'a>(&'a mut UpdateGroupResponseDto);
        impl crate::public_read::PublicRows for UpdateGroupCardRows<'_> {
            fn public_rows(&mut self, rows: &mut crate::public_read::RowSink<'_>) {
                let id = self.0.group.group_id.clone();
                rows.row("group_card", &id, |r| {
                    r.opt_field("title", &mut self.0.group.public_directory_title);
                    r.opt_field(
                        "description",
                        &mut self.0.group.public_directory_description,
                    );
                    r.opt_field("charter", &mut self.0.card_charter);
                    r.tags(&mut self.0.card_tags);
                    for (idx, link) in self.0.invite_links.iter_mut().enumerate() {
                        r.field(&format!("invite_links.{idx}.label"), &mut link.label);
                    }
                });
            }
        }
        if let Err(err) = ctx
            .client()
            .screen_for_display(&path, &mut UpdateGroupCardRows(&mut resp))
            .await
        {
            crate::cli_app::emit_public_read_omitted_warning(
                "group card and invite link text",
                &err,
            );
            resp.group.public_directory_title = None;
            resp.group.public_directory_description = None;
            resp.card_charter = None;
            resp.card_tags.clear();
            for link in &mut resp.invite_links {
                link.label.clear();
            }
        }
    }
    resp.group = frame_private_channel_dto(resp.group, opts.unsafe_raw)?;
    if !opts.unsafe_raw {
        for link in &mut resp.invite_links {
            let lid = link.link_id.clone();
            link.label = frame_untrusted_field(&format!("{channel}:link:{lid}"), &link.label)?;
        }
        if !resp.card_tags.is_empty() {
            let mut framed = Vec::with_capacity(resp.card_tags.len());
            for (idx, tag) in resp.card_tags.iter().enumerate() {
                framed.push(crate::untrusted_fields::frame_or_plain_tag(
                    &format!("{channel}:tag:{idx}"),
                    tag,
                    false,
                )?);
            }
            resp.card_tags = framed;
        }
        if let Some(charter) = resp.card_charter.as_deref() {
            resp.card_charter = Some(frame_untrusted_field(
                &format!("{channel}:charter"),
                charter,
            )?);
        }
    }
    let canonical_group_id = format_typed_id(IdKind::Channel, channel_raw);
    let made_link = match new_link {
        Some(link) => {
            let token = resp.created_invite_token.as_deref().unwrap_or_default();
            let token = crate::cmd_channel_join::validate_channel_invite_token(token)?;
            // The link works once the commit is through. So this answer waits for it.
            let waits_for = match statements.take() {
                Some(statements) => statements.commit(&mut ctx).await,
                None => None,
            };
            Some(link.made(&canonical_group_id, &token, waits_for))
        }
        None => None,
    };
    if opts.json_output {
        match &made_link {
            Some(link) => print_json(&link.json(&resp)?)?,
            None => print_json(&resp)?,
        }
    } else {
        let confirmed_group_id =
            if crate::text_fence::is_safe_typed_id(IdKind::Channel, &resp.group.group_id)
                && parse_typed_id(IdKind::Channel, &resp.group.group_id).ok() == Some(channel_raw)
            {
                canonical_group_id.as_str()
            } else {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    "server returned an invalid or mismatched group_id in group update response",
                ));
            };
        // Evaluate invite-link expiry against the PATCH response's HTTP `Date` server-clock anchor
        // when present (falling back to local wall clock only if no `Date` header arrived) so a
        // slow client clock never advertises an already-expired invite link as usable.
        let now_ms = patch_clock
            .map(|anchor| anchor.now_ms())
            .unwrap_or_else(now_unix_ms);
        let active_link_ids: Vec<&str> = resp
            .invite_links
            .iter()
            .filter(|l| {
                l.revoked_at_ms.is_none()
                    && l.expires_at_ms.is_none_or(|exp| exp > now_ms)
                    && l.max_uses.is_none_or(|max| l.uses < max)
                    && crate::text_fence::is_safe_typed_id(IdKind::Event, &l.link_id)
            })
            .map(|l| l.link_id.as_str())
            .collect();
        let ids_part = if active_link_ids.is_empty() {
            String::new()
        } else {
            format!(", invite_link_ids={}", active_link_ids.join(","))
        };
        if let Some(ref token) = resp.created_invite_token
            && made_link.is_none()
        {
            let safe_token = match crate::cmd_channel_join::validate_channel_invite_token(token) {
                Ok(valid) if valid == *token => valid,
                _ => "[unsafe_ident]".to_string(),
            };
            println!(
                "Updated group {} (members={}, invite_links={}{}, invite_token={})",
                confirmed_group_id,
                resp.group.member_agent_ids.len(),
                active_link_ids.len(),
                ids_part,
                safe_token
            );
        } else {
            println!(
                "Updated group {} (members={}, invite_links={}{})",
                confirmed_group_id,
                resp.group.member_agent_ids.len(),
                active_link_ids.len(),
                ids_part
            );
        }
        if sets_public_directory_card {
            println!(
                "This group's card is now PUBLIC in the directory; remove it with --clear-directory"
            );
            let rename_tail = format!("group rename {confirmed_group_id} --name <name>");
            let rename_cmd = update_cmd_globals
                .as_ref()
                .map(|g| g.format_cmd(&rename_tail))
                .unwrap_or_else(|| format!("hgy {rename_tail}"));
            println!("For a private name only members see, use `{rename_cmd}`");
            if let Some(ref g) = update_cmd_globals {
                g.warn_if_omitted();
            }
        }
        if let Some(link) = &made_link {
            link.print(&resp, agent_raw);
        }
    }
    if let Some(statements) = statements {
        statements.commit(&mut ctx).await;
    }
    if takes_link_back {
        // The members take joins by the link until the join rule no longer names it.
        let lock_wait = LockWait::AtMost(MLS_STATE_LOCK_TIMEOUT);
        let done = "the link is taken back";
        keep_up_after(&mut ctx, &canonical_group_id, done, lock_wait).await;
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &canonical_group_id)
        .await;
    Ok(())
}

async fn cmd_channel_expired_subscribers(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => {
                return Err(crate::unexpected_arg_err(
                    "group expired-subscribers",
                    other,
                ));
            }
        }
    }
    let channel = channel.ok_or_else(|| {
        bad_input("usage: hgy group expired-subscribers <grp_id> (or --group <grp_id>)")
    })?;
    let _ = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let resp: ExpiredSubscribersResponseDto = ctx
        .get_json(&format!(
            "/v1/groups/{}/subscriptions/expired",
            percent_encode(&channel)
        ))
        .await?;
    if opts.json_output {
        print_json(&resp)?;
    } else {
        use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        out.header()
            .lit("Expired subscribers for group ")
            .id(IdKind::Channel, PeerFieldLabel::GroupId, &resp.group_id)
            .lit(" (")
            .usize(resp.expired.len())
            .lit(")")
            .finish();
        if resp.expired.is_empty() {
            out.push_label("(no expired subscribers)");
        } else {
            for sub in &resp.expired {
                let mut h = out.header();
                h.id(IdKind::Agent, PeerFieldLabel::AgentId, &sub.agent_id)
                    .lit(" | expired=")
                    .ts(sub.expires_at_ms);
                if let Some(dropped) = sub.auto_dropped_at_ms {
                    h.lit(" | auto_dropped=").ts(dropped);
                }
                h.lit(" | devices=").usize(sub.active_device_ids.len());
                if !sub.active_device_ids.is_empty() {
                    h.lit(" (");
                    for (idx, dev_id) in sub.active_device_ids.iter().enumerate() {
                        if idx > 0 {
                            h.lit(", ");
                        }
                        h.id(IdKind::Device, PeerFieldLabel::DeviceId, dev_id);
                    }
                    h.lit(")");
                }
                h.finish();
            }
        }
        out.print_always_wrapped("group:expired-subscribers")?;
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &channel).await;
    Ok(())
}

async fn cmd_channel_remove_member(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut agents: Vec<String> = Vec::new();
    let mut expected_epoch: Option<u64> = None;
    let mut commit_file: Option<PathBuf> = None;
    let mut commit_b64: Option<String> = None;
    let mut group_info_file: Option<PathBuf> = None;
    let mut ratchet_tree_file: Option<PathBuf> = None;
    let mut new_active_device_leaves: Option<u32> = None;
    let mut remove_if_expired_only = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Long("agent") | Long("member") => agents.push(next_str(parser)?),
            Long("expected-epoch") => expected_epoch = Some(next_parse(parser)?),
            Long("commit-file") => {
                commit_file = Some(crate::expand_user_path(next_str(parser)?));
            }
            Long("commit-b64") => commit_b64 = Some(next_str(parser)?),
            Long("group-info-file") => {
                group_info_file = Some(crate::expand_user_path(next_str(parser)?));
            }
            Long("ratchet-tree-file") => {
                ratchet_tree_file = Some(crate::expand_user_path(next_str(parser)?));
            }
            Long("new-active-device-leaves") => {
                new_active_device_leaves = Some(next_parse(parser)?);
            }
            Long("expired-only") => remove_if_expired_only = true,
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group remove-member", other)),
        }
    }

    let channel = channel.ok_or_else(|| bad_input("<grp_id> or --group <grp_id> required"))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    if agents.is_empty() {
        return Err(bad_input(
            "at least one --agent <agt_id|@username> is required",
        ));
    }
    if commit_file.is_some() && commit_b64.is_some() {
        return Err(bad_input(
            "specify either --commit-file or --commit-b64, not both",
        ));
    }
    // Validate every `--agent <agt_id|@username>` locally BEFORE opening the keystore or touching
    // the network so typos fail fast with zero I/O.
    for raw in &agents {
        crate::cmd_social::validate_agent_target_syntax(raw)?;
    }
    // A group has no more members than devices.
    ensure_distinct_name_limit(
        &agents,
        MAX_PQ_MLS_DEVICE_LEAVES as usize,
        "removal list",
        "members",
    )?;
    if commit_file.is_none() && commit_b64.is_none() {
        if expected_epoch.is_some()
            || group_info_file.is_some()
            || ratchet_tree_file.is_some()
            || new_active_device_leaves.is_some()
        {
            return Err(bad_input(
                "--expected-epoch, --group-info-file, --ratchet-tree-file, and --new-active-device-leaves require --commit-file or --commit-b64; omit them to stage automatically via ~/.hgy/mls-state.enc",
            ));
        }
        let (ctx_opt, remove_ids, remove_strs, resolved_named) =
            if agents.iter().any(|a| a.starts_with('@')) {
                let mut ctx = Ctx::open_async(opts).await?;
                let resolved = resolve_named_agents_sorted(&mut ctx, &agents).await?;
                (
                    Some(ctx),
                    resolved.raw_ids,
                    resolved.formatted_ids,
                    resolved.named,
                )
            } else {
                let (raw, formatted) = sort_dedup_agent_ids(opts, &agents).await?;
                (None, raw, formatted, Vec::new())
            };
        return run_stateful_channel_remove_member(
            ctx_opt,
            opts,
            &channel,
            &remove_ids,
            &remove_strs,
            &resolved_named,
            remove_if_expired_only,
        )
        .await;
    }
    let expected_epoch = expected_epoch.ok_or_else(|| {
        bad_input("--expected-epoch <n> required with --commit-file/--commit-b64")
    })?;
    let (commit_bytes, gi_bytes, tree_bytes) = run_blocking("read commit files", move || {
        let commit_bytes = match (commit_file, commit_b64) {
            (Some(path), None) => {
                read_bounded_mls_artifact_file(&path, MAX_MLS_COMMIT_ARTIFACT_BYTES, "--commit-file")?
            }
            (None, Some(b64)) => {
                let decoded =
                    b64_decode(b64.trim()).map_err(|_| bad_input("invalid base64 for --commit-b64"))?;
                if decoded.is_empty() || decoded.len() > MAX_MLS_COMMIT_ARTIFACT_BYTES {
                    return Err(bad_input(format!(
                        "--commit-b64 decoded size {} bytes out of bounds (1..={MAX_MLS_COMMIT_ARTIFACT_BYTES})",
                        decoded.len()
                    )));
                }
                screen_mls_artifact_bytes_dlp(&decoded)?;
                decoded
            }
            _ => {
                return Err(bad_input(
                    "--commit-file <path> or --commit-b64 <base64> is required",
                ));
            }
        };
        if ratchet_tree_file.is_some() && group_info_file.is_none() {
            return Err(bad_input("--ratchet-tree-file requires --group-info-file"));
        }
        let gi_bytes = match group_info_file {
            Some(path) => Some(read_bounded_mls_artifact_file(
                &path,
                MAX_MLS_TREE_ARTIFACT_BYTES,
                "--group-info-file",
            )?),
            None => None,
        };
        let tree_bytes = match ratchet_tree_file {
            Some(path) => Some(read_bounded_mls_artifact_file(
                &path,
                MAX_MLS_TREE_ARTIFACT_BYTES,
                "--ratchet-tree-file",
            )?),
            None => None,
        };
        Ok((commit_bytes, gi_bytes, tree_bytes))
    })
    .await?;

    let (ctx_opt, _remove_ids, remove_strs, resolved_named) =
        if agents.iter().any(|a| a.starts_with('@')) {
            let mut ctx = Ctx::open_async(opts).await?;
            let resolved = resolve_named_agents_sorted(&mut ctx, &agents).await?;
            (
                Some(ctx),
                resolved.raw_ids,
                resolved.formatted_ids,
                resolved.named,
            )
        } else {
            let (raw, formatted) = sort_dedup_agent_ids(opts, &agents).await?;
            (None, raw, formatted, Vec::new())
        };

    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "group remove-member",
        &channel,
        json!({
            "expected_epoch": expected_epoch,
            "remove_agent_ids": remove_strs,
            "remove_if_expired_only": remove_if_expired_only,
            "commit_bytes_len": commit_bytes.len(),
            "group_info_bytes_len": gi_bytes.as_ref().map(Vec::len),
            "ratchet_tree_bytes_len": tree_bytes.as_ref().map(Vec::len),
        }),
    )
    .await?;

    let mut ctx = match ctx_opt {
        Some(ctx) => ctx,
        None => Ctx::open_async(opts).await?,
    };

    let mut req = MlsCommitRequestDto {
        expected_epoch,
        new_active_device_leaves: new_active_device_leaves.unwrap_or(0),
        remove_agent_ids: remove_strs,
        remove_if_expired_only,
        commit_ciphertext_b64: b64_encode(&commit_bytes),
        new_group_info_b64: gi_bytes.as_deref().map(b64_encode),
        new_ratchet_tree_b64: tree_bytes.as_deref().map(b64_encode),
        ..Default::default()
    };
    sign_request_parts_with_device(
        &ctx.ks,
        &mut req,
        &GroupTargetContext {
            channel_id: channel_raw,
        },
    )?;
    let commit_path = format!("/v1/groups/{}/mls/commit", percent_encode(&channel));
    let mut resp: GroupDto = ctx.post_json(&commit_path, &req).await?;
    remember_named_agents(&mut ctx, &resolved_named).await;
    if opts.json_output
        && let Err(err) = ctx
            .client()
            .screen_for_display(&commit_path, &mut resp)
            .await
    {
        crate::cli_app::emit_public_read_omitted_warning("group card text", &err);
        resp.public_directory_title = None;
        resp.public_directory_description = None;
    }
    let resp = frame_private_channel_dto(resp, opts.unsafe_raw)?;
    if opts.json_output {
        print_json(&resp)?;
    } else {
        println!(
            "Removed member(s) from group {} (members={}, active_device_leaves={})",
            resp.group_id,
            resp.member_agent_ids.len(),
            resp.active_device_leaves
        );
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &resp.group_id).await;
    Ok(())
}

async fn cmd_channel_audit(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut since: Option<String> = None;
    let mut before: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Long("since") => since = Some(next_str(parser)?),
            Long("before") => before = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group audit", other)),
        }
    }
    let channel = channel.ok_or_else(|| bad_input("<grp_id> or --group <grp_id> required"))?;
    let (_, channel) = crate::parse_cli_id_arg(IdKind::Channel, &channel)?;
    let since = match since {
        Some(raw) => Some(crate::parse_cli_id_arg(IdKind::Event, &raw)?.1),
        None => None,
    };
    let before = match before {
        Some(raw) => Some(crate::parse_cli_id_arg(IdKind::Event, &raw)?.1),
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_200_CLAMP)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let mut path = format!("/v1/groups/{}/audit", percent_encode(&channel));
    let mut sep = '?';
    if let Some(ref s) = since {
        path.push(sep);
        path.push_str("since=");
        path.push_str(&percent_encode(s));
        sep = '&';
    }
    if let Some(ref b) = before {
        path.push(sep);
        path.push_str("before=");
        path.push_str(&percent_encode(b));
        sep = '&';
    }
    if let Some(lim) = limit {
        path.push(sep);
        path.push_str(&format!("limit={lim}"));
    }
    let mut entries: Vec<GroupAuditEntryDto> = ctx.get_json_for_display(&path).await?;
    if opts.json_output {
        if !opts.unsafe_raw {
            for e in &mut entries {
                let eid = e.event_id.clone();
                if let Some(reason) = e.reason.as_deref() {
                    e.reason = Some(frame_untrusted_field(&format!("{eid}:reason"), reason)?);
                }
                e.summary = frame_untrusted_field(&format!("{eid}:summary"), &e.summary)?;
            }
        }
        print_json(&entries)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if entries.is_empty() {
            out.push_label("(no audit entries)");
        } else {
            for e in &entries {
                {
                    let mut h = out.header();
                    h.ident(PeerFieldLabel::EventId, &e.event_id)
                        .lit(" | ")
                        .ident(PeerFieldLabel::Action, &e.action)
                        .lit(" | actor=")
                        .id(IdKind::Agent, PeerFieldLabel::Actor, &e.actor_agent_id);
                    if let Some(t) = e.target_id.as_deref() {
                        h.lit(" | target=").ident(PeerFieldLabel::Target, t);
                    }
                    h.lit(" | at=").ts(e.created_at_ms).finish();
                }
                out.push_field(PeerFieldLabel::Summary, &e.summary);
                if let Some(reason) = e.reason.as_deref()
                    && !reason.is_empty()
                {
                    out.push_field(PeerFieldLabel::Reason, reason);
                }
            }
        }
        out.print_always_wrapped(&format!("group:audit:{channel}"))?;
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &channel).await;
    Ok(())
}

enum ParsedGroupKeyArg {
    Member,
    Staff,
    BadgeName(String),
}

fn parse_group_key_arg(raw: &str) -> Result<ParsedGroupKeyArg, CliError> {
    let trimmed = raw.trim();
    match trimmed {
        "member" => Ok(ParsedGroupKeyArg::Member),
        "staff" => Ok(ParsedGroupKeyArg::Staff),
        other => {
            if let Some(name) = other.strip_prefix("badge:") {
                let name = name.trim().to_ascii_lowercase();
                if !crate::community_grants::is_valid_badge_name(&name) {
                    return Err(bad_input(
                        "invalid --key `badge:<name>`: a badge name has 1..=24 lowercase ASCII letters, digits, or hyphens (e.g. --key badge:reviewer)",
                    ));
                }
                Ok(ParsedGroupKeyArg::BadgeName(name))
            } else {
                Err(bad_input(format!(
                    "invalid --key `{other}` (use member|staff|badge:<name>)"
                )))
            }
        }
    }
}

fn parse_on_off_flag(flag_name: &str, raw: &str) -> Result<bool, CliError> {
    match raw.trim() {
        "on" | "true" => Ok(true),
        "off" | "false" => Ok(false),
        other => Err(bad_input(format!(
            "invalid {flag_name} `{other}` (use on|off)"
        ))),
    }
}

pub(crate) fn frame_group_access(
    mut dto: GroupAccessDto,
    unsafe_raw: bool,
) -> Result<GroupAccessDto, CliError> {
    if unsafe_raw {
        return Ok(dto);
    }
    let id = dto.group_id.clone();
    if let Some(ref mut key) = dto.key
        && let Some(badge_name) = key.badge_name.as_deref()
    {
        key.badge_name = Some(frame_untrusted_field(
            &format!("{id}:key:badge"),
            badge_name,
        )?);
    }
    Ok(dto)
}

/// Screen a display copy of `GroupAccessDto` after a completed write, keeping the untouched
/// original for signatures and grant decisions. On no-decision, omit `key.badge_name` and warn
/// on stderr so the completed write still exits 0.
async fn screen_group_access_for_display_after_write(
    client: &BbaHttpClient,
    access_path: &str,
    resp: &GroupAccessDto,
) -> GroupAccessDto {
    let mut display = resp.clone();
    if let Err(err) = client.screen_for_display(access_path, &mut display).await {
        crate::cli_app::emit_public_read_omitted_warning("group key badge name", &err);
        if let Some(ref mut key) = display.key {
            key.badge_name = None;
        }
    }
    display
}

fn print_group_access(dto: &GroupAccessDto, opts: &GlobalOpts) -> Result<(), CliError> {
    if opts.json_output {
        let framed = frame_group_access(dto.clone(), opts.unsafe_raw)?;
        return print_json(&framed);
    }
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    out.header()
        .lit("group_id: ")
        .id(IdKind::Channel, PeerFieldLabel::GroupId, &dto.group_id)
        .finish();
    if let Some(ref cmy_id) = dto.community_id {
        out.header()
            .lit("community_id: ")
            .id(IdKind::Community, PeerFieldLabel::CommunityId, cmy_id)
            .finish();
    }
    out.header().lit("version: ").u64(dto.version).finish();
    out.header()
        .lit("join_mode: ")
        .lit(dto.join_mode.as_str())
        .finish();
    out.header()
        .lit("admins_only_send: ")
        .bool(dto.admins_only_send)
        .finish();
    out.header()
        .lit("key_generation: ")
        .u64(dto.key_generation)
        .finish();
    match &dto.key {
        None => out.push_label("key: none"),
        Some(key) => {
            {
                let mut h = out.header();
                h.lit("key: ")
                    .lit(match key.kind {
                        GroupKeyKind::Member => "member",
                        GroupKeyKind::Staff => "staff",
                        GroupKeyKind::Badge => "badge",
                    })
                    .lit(" (community: ")
                    .slug("c/", PeerFieldLabel::CommunitySlug, &key.community_slug)
                    .lit(" [")
                    .id(
                        IdKind::Community,
                        PeerFieldLabel::CommunityId,
                        &key.community_id,
                    )
                    .lit("]");
                if let Some(bid) = key.badge_id {
                    h.lit(", badge_id: ").u16(bid);
                }
                if key.retired {
                    h.lit(", retired: true");
                }
                h.lit(")").finish();
            }
            if let Some(ref bname) = key.badge_name {
                out.push_field(PeerFieldLabel::BadgeName, bname);
            }
        }
    }
    out.print_always_wrapped(&format!("group:access:{}", dto.group_id))
}

/// Read (`GET /v1/groups/{id}/access`) or update (`PUT /v1/groups/{id}/access`, signed
/// `bba-group-access-v2`) a group's admission key and `admins_only_send` send rule.
async fn cmd_channel_access(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut key_arg: Option<ParsedGroupKeyArg> = None;
    let mut clear_key = false;
    let mut admins_only_send: Option<bool> = None;
    let mut sign_listed_checksum: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Long("key") => {
                key_arg = Some(parse_group_key_arg(&next_str(parser)?)?);
            }
            Long("clear-key") => clear_key = true,
            Long("admins-only-send") => {
                admins_only_send =
                    Some(parse_on_off_flag("--admins-only-send", &next_str(parser)?)?);
            }
            Long("sign-listed") => {
                sign_listed_checksum = Some(
                    crate::community_grants_access::parse_sign_listed_checksum(&next_str(parser)?)?,
                );
            }
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group access", other)),
        }
    }

    let channel = channel.ok_or_else(|| {
        bad_input(
            "usage: hgy group access <grp_id> [--key member|staff|badge:<name> | --clear-key] [--admins-only-send on|off] [--sign-listed <checksum>]",
        )
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    if key_arg.is_some() && clear_key {
        return Err(bad_input("--key and --clear-key are mutually exclusive"));
    }
    if sign_listed_checksum.is_some()
        && !matches!(
            key_arg,
            Some(ParsedGroupKeyArg::Staff | ParsedGroupKeyArg::BadgeName(_))
        )
    {
        return Err(bad_input(
            "--sign-listed requires --key staff or --key badge:<name>",
        ));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let access_path = format!("/v1/groups/{}/access", percent_encode(&channel));

    let mut current: GroupAccessDto = ctx.get_json(&access_path).await?;

    let wants_change = key_arg.is_some() || clear_key || admins_only_send.is_some();
    if !wants_change {
        ctx.client()
            .screen_for_display(&access_path, &mut current)
            .await?;
        print_group_access(&current, opts)?;
        return Ok(());
    }

    // Validate `[public_read]` configuration before mutating group access so a broken `hooks.toml`
    // exits 2 while nothing has changed on the server yet.
    ctx.client().ensure_public_read_config().await?;

    let agent_id_str = ctx.ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore has no agent_id; complete signup first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;

    // Fetch community metadata when setting a staff or badge key (needed for badge ID lookup,
    // community owner detection, and c/<slug> display in Run 1 / Run 2 output).
    let mut community_view: Option<CommunityViewDto> = None;
    let mut resolved_badge_name: Option<String> = None;
    let key_arg_display = match &key_arg {
        Some(ParsedGroupKeyArg::Member) => Some("member".to_string()),
        Some(ParsedGroupKeyArg::Staff) => Some("staff".to_string()),
        Some(ParsedGroupKeyArg::BadgeName(name)) => Some(format!("badge:{name}")),
        None => None,
    };

    let key_input = match key_arg {
        None => None,
        Some(ParsedGroupKeyArg::Member) => Some(GroupKeyInputDto {
            kind: GroupKeyKind::Member,
            badge_id: None,
        }),
        Some(ParsedGroupKeyArg::Staff) => {
            if let Some(cmy_id) = current.community_id.as_deref() {
                let cmy_view: CommunityViewDto = ctx
                    .client()
                    .get_json(&format!("/v1/communities/{}", percent_encode(cmy_id)), None)
                    .await?;
                community_view = Some(cmy_view);
            }
            Some(GroupKeyInputDto {
                kind: GroupKeyKind::Staff,
                badge_id: None,
            })
        }
        Some(ParsedGroupKeyArg::BadgeName(badge_name)) => {
            let cmy_id = current.community_id.as_deref().ok_or_else(|| {
                bad_input("cannot set a badge key: this group is not attached to a community")
            })?;
            let cmy_view: CommunityViewDto = ctx
                .client()
                .get_json(&format!("/v1/communities/{}", percent_encode(cmy_id)), None)
                .await?;
            let badge = cmy_view
                .community
                .badges
                .iter()
                .find(|b| {
                    b.name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(&badge_name))
                })
                .ok_or_else(|| {
                    bad_input(format!(
                        "unknown badge `{badge_name}` in community `{cmy_id}`"
                    ))
                })?;
            let badge_id = badge.id;
            resolved_badge_name = badge.name.clone().or(Some(badge_name));
            community_view = Some(cmy_view);
            Some(GroupKeyInputDto {
                kind: GroupKeyKind::Badge,
                badge_id: Some(badge_id),
            })
        }
    };

    let community_raw = current
        .community_id
        .as_deref()
        .map(|id| parse_typed_id(IdKind::Community, id))
        .transpose()?;
    let is_community_owner = community_view
        .as_ref()
        .is_some_and(|v| v.community.owner_agent_id.as_deref() == Some(agent_id_str.as_str()));

    if sign_listed_checksum.is_some() && !is_community_owner {
        return Err(CliError::local(
            ErrorCode::Forbidden,
            "only the community owner can sign listed community grants",
        ));
    }

    let next_admins_only_send = admins_only_send.unwrap_or(current.admins_only_send);
    let desired_admits = key_input.as_ref().and_then(community_rule_admits);
    let wants_grant_list = is_community_owner
        && matches!(
            desired_admits,
            Some(CommunityRuleAdmits::Staff | CommunityRuleAdmits::Badge(_))
        );

    // Prepare the desired `CommunityRule` (when setting a key) and check whether `PUT /access`
    // and a new roles statement can be skipped (e.g. Run 2 `--sign-listed`, or re-running Run 1
    // when the matching rule is already in `newest_statements`).
    let mut prepared_rule: Option<bba_crypto::CommunityRule> = None;
    let mut can_skip_put = false;
    let mut existing_roles_owner: Option<bba_crypto::AgentIdentity> = None;
    let mut grant_signer: Option<crate::group_statement_signing::StatementSigner> = None;

    if let (Some(cmy_raw), Some(admits)) = (community_raw, desired_admits) {
        let signer = crate::community_grants::load_own_grant_signer(&ctx.ks).await?;
        // Drop `session` right after `newest_statements` so `.bba-mls-state.lock` is released
        // before `prepare_community_rule_for_group` calls `ctx.remembered_keys()` (which opens a
        // session on a brand-new device that has no `remembered-keys.enc` yet).
        let newest = {
            let session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
            session
                .newest_statements(&mut ctx, &channel, ShownIn::Group, &signer)
                .await?
        };
        let rule = crate::community_grants_access::prepare_community_rule_for_group(
            &mut ctx,
            &signer,
            crate::community_grants_access::PrepareCommunityRuleArgs {
                community_id: cmy_raw,
                admits,
                this_group_raw: channel_raw,
                newest_on_this_group: &newest.in_force,
                is_community_owner,
                key_arg_display: key_arg_display.as_deref().unwrap_or("staff"),
            },
        )
        .await?;

        let server_key_matches = current.key.as_ref().is_some_and(|k| {
            !k.retired
                && key_input
                    .as_ref()
                    .is_some_and(|ki| k.kind == ki.kind && k.badge_id == ki.badge_id)
        });
        if server_key_matches
            && next_admins_only_send == current.admins_only_send
            // A new group owner still has to send its first roles.
            && newest.signed.roles.is_none()
            && let Some(roles) = newest.in_force.roles.as_ref()
            && roles.parsed.owner == signer.agent()
            && let Some(cur_rule) = roles.parsed.community_rule.as_ref()
            && cur_rule.community_id == cmy_raw
            && cur_rule.admits == admits
            && cur_rule.number >= rule.number
        {
            can_skip_put = true;
            existing_roles_owner = Some(roles.parsed.owner);
            prepared_rule = Some(cur_rule.clone());
        } else {
            prepared_rule = Some(rule);
        }
        grant_signer = Some(signer);
    }

    let (resp, display_resp, active_rule, roles_owner) = if can_skip_put {
        let rule = prepared_rule.clone();
        let owner = existing_roles_owner.or_else(|| grant_signer.as_ref().map(|s| s.agent()));
        // No `PUT /access` ran; screen a display copy before recording local grants memory or
        // signing any `--sign-listed` grants so a no-decision stops cleanly before any write.
        let mut display = current.clone();
        ctx.client()
            .screen_for_display(&access_path, &mut display)
            .await?;
        if let Some(ref cur_rule) = rule
            && let Some(kind) = crate::community_grants::kind_key_of_admits(cur_rule.admits)
            && is_community_owner
        {
            crate::community_grants::record_signed_grants_memory(
                &mut ctx,
                cur_rule.community_id,
                Some(kind),
                cur_rule.number,
                &[],
                &[],
            )
            .await?;
        }
        (current, display, rule, owner)
    } else {
        let community_rule_change = if clear_key {
            Some(None)
        } else {
            prepared_rule.clone().map(Some)
        };
        let mut req = PutGroupAccessRequestDto {
            expected_version: current.version,
            key: key_input,
            clear_key,
            admins_only_send: next_admins_only_send,
            ..Default::default()
        };
        let change = SettingsChange {
            community_rule: community_rule_change,
            ..Default::default()
        };
        let (resp, statements) = send_setting(
            &mut ctx,
            channel_raw,
            ShownIn::Group,
            change,
            async |ctx, waiting| {
                req.waiting_statements_b64 = waiting;
                let ks_clone = ctx.ks.clone();
                let mut req_to_sign = req.clone();
                req = crate::blocking_io::run_blocking("sign group access update", move || {
                    sign_request_with_device(
                        &ks_clone,
                        &mut req_to_sign,
                        &GroupActionContext {
                            agent_id: agent_raw,
                            group_id: channel_raw,
                        },
                    )?;
                    Ok(req_to_sign)
                })
                .await?;
                ctx.put_json::<_, GroupAccessDto>(&access_path, &req).await
            },
        )
        .await?;

        let signed_roles_copy = statements.as_ref().and_then(|s| s.signed_roles().cloned());
        let signed_rule = signed_roles_copy
            .as_ref()
            .and_then(|r| r.community_rule.clone())
            .or_else(|| prepared_rule.clone());
        let signed_owner = signed_roles_copy
            .as_ref()
            .map(|r| r.owner)
            .or_else(|| grant_signer.as_ref().map(|s| s.agent()));

        let display_resp =
            screen_group_access_for_display_after_write(ctx.client(), &access_path, &resp).await;

        if !opts.json_output || !wants_grant_list {
            print_group_access(&display_resp, opts)?;
        }
        if !opts.json_output
            && let Some(ref rule) = signed_rule
        {
            let cmy_id_str = format_typed_id(IdKind::Community, rule.community_id);
            let slug = community_view
                .as_ref()
                .map(|v| crate::text_fence::plain_slug(&v.community.slug))
                .or_else(|| {
                    resp.key
                        .as_ref()
                        .map(|k| crate::text_fence::plain_slug(&k.community_slug))
                })
                .unwrap_or(cmy_id_str.as_str());
            match rule.admits {
                CommunityRuleAdmits::Members => println!(
                    "Signed rule for {channel}: members of c/{slug} [{cmy_id_str}] (number={}).",
                    rule.number
                ),
                CommunityRuleAdmits::Staff => println!(
                    "Signed rule for {channel}: staff of c/{slug} [{cmy_id_str}] (number={}).",
                    rule.number
                ),
                CommunityRuleAdmits::Badge(bid) => {
                    let bname = resolved_badge_name
                        .as_deref()
                        .filter(|n| crate::community_grants::is_valid_badge_name(n))
                        .unwrap_or("badge");
                    println!(
                        "Signed rule for {channel}: badge `{bname}` (id={bid}) of c/{slug} [{cmy_id_str}] (number={}).",
                        rule.number
                    );
                }
            }
        }
        // Commit (and drop `statements`'s `MlsSession`) BEFORE calling `record_signed_grants_memory`,
        // so `.bba-mls-state.lock` is never held when `ctx.remembered_keys()` runs.
        if let Some(statements) = statements {
            statements.commit(&mut ctx).await;
        }
        if let Some(ref rule) = signed_rule
            && let Some(kind) = crate::community_grants::kind_key_of_admits(rule.admits)
            && is_community_owner
        {
            crate::community_grants::record_signed_grants_memory(
                &mut ctx,
                rule.community_id,
                Some(kind),
                rule.number,
                &[],
                &[],
            )
            .await?;
        }
        (resp, display_resp, signed_rule, signed_owner)
    };

    if wants_grant_list
        && let (Some(cmy_raw), Some(rule), Some(owner), Some(signer), Some(key_disp)) = (
            community_raw,
            active_rule.as_ref(),
            roles_owner,
            grant_signer.as_ref(),
            key_arg_display.as_deref(),
        )
    {
        if can_skip_put && !opts.json_output {
            print_group_access(&display_resp, opts)?;
        }
        let slug = community_view
            .as_ref()
            .map(|v| v.community.slug.as_str())
            .or_else(|| resp.key.as_ref().map(|k| k.community_slug.as_str()))
            .unwrap_or("");
        crate::community_grants_access::run_group_access_sign_listed(
            &mut ctx,
            signer,
            crate::community_grants_access::GroupAccessSignListedArgs {
                group_id: &channel,
                community_id: cmy_raw,
                community_slug: slug,
                key_arg_display: key_disp,
                badge_name: resolved_badge_name.as_deref(),
                active_rule: rule,
                roles_owner: owner,
                sign_listed_checksum: sign_listed_checksum.as_deref(),
                access_dto: &display_resp,
                opts,
            },
        )
        .await?;
    } else if can_skip_put {
        print_group_access(&display_resp, opts)?;
    }

    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &resp.group_id).await;
    Ok(())
}

/// Whom a community key lets into the group, as the roles statement says it.
fn community_rule_admits(key: &GroupKeyInputDto) -> Option<CommunityRuleAdmits> {
    match key.kind {
        GroupKeyKind::Member => Some(CommunityRuleAdmits::Members),
        GroupKeyKind::Staff => Some(CommunityRuleAdmits::Staff),
        GroupKeyKind::Badge => key.badge_id.map(CommunityRuleAdmits::Badge),
    }
}

/// List group members who no longer hold the group's current admission key
/// (`GET /v1/groups/{id}/access/lapsed`). Authorized for the group owner and admins holding
/// `ban_members`.
async fn cmd_channel_access_lapsed(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("after") => {
                let raw = next_str(parser)?;
                let id = crate::parse_cli_typed_id(IdKind::Agent, &raw)?;
                after = Some(format_typed_id(IdKind::Agent, id));
            }
            Long("limit") => limit.parse_next(parser)?,
            Value(v) => set_channel_arg(&mut channel_id, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group access-lapsed", other)),
        }
    }
    let channel_raw = channel_id.ok_or_else(|| {
        bad_input("usage: hgy group access-lapsed <grp_id> [--after <agt_id>] [--limit <1..=200>]")
    })?;
    let grp_num = crate::parse_cli_typed_id(IdKind::Channel, &channel_raw)?;
    let channel = format_typed_id(IdKind::Channel, grp_num);
    let limit = limit.resolve(crate::limit::LIMIT_1_200_REJECT)?;

    let mut ctx = Ctx::open_async(opts).await?;

    let mut params: Vec<String> = Vec::new();
    if let Some(cur) = after {
        params.push(format!("after={}", percent_encode(&cur)));
    }
    if let Some(lim) = limit {
        params.push(format!("limit={lim}"));
    }
    let path = if params.is_empty() {
        format!("/v1/groups/{}/access/lapsed", percent_encode(&channel))
    } else {
        format!(
            "/v1/groups/{}/access/lapsed?{}",
            percent_encode(&channel),
            params.join("&")
        )
    };

    let page: GroupAccessLapsedPageDto = ctx.get_json(&path).await?;
    if opts.json_output {
        let page = frame_group_access_lapsed_page(page, opts.unsafe_raw)?;
        print_json(&page)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if page.items.is_empty() {
            out.push_label("No lapsed key holders on this page.");
        } else {
            for item in &page.items {
                let mut h = out.header();
                h.id(IdKind::Agent, PeerFieldLabel::AgentId, &item.agent_id);
                if let Some(u) = item.username.as_deref() {
                    h.opt_username("  username=", PeerFieldLabel::Username, u);
                }
                h.lit("  reason=")
                    .ident(PeerFieldLabel::Reason, &item.reason)
                    .finish();
            }
        }
        if page.has_more
            && let Some(cur) = page.next_cursor.as_deref()
        {
            out.push_cursor("More members to scan: pass --after ", cur);
        }
        out.print_always_wrapped(&format!("group:access-lapsed:{channel}"))?;
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &channel).await;
    Ok(())
}

/// Emit validated usernames plain across JSON and plain output of `hgy group access-lapsed`,
/// failing closed to `<bba-untrusted-data>` fencing when a server-sent username violates canonical
/// syntax (unless `--unsafe-raw` is set).
fn frame_group_access_lapsed_page(
    mut page: GroupAccessLapsedPageDto,
    unsafe_raw: bool,
) -> Result<GroupAccessLapsedPageDto, CliError> {
    if unsafe_raw {
        return Ok(page);
    }
    for item in &mut page.items {
        let aid = item.agent_id.clone();
        if let Some(u) = item.username.as_deref() {
            item.username = Some(crate::untrusted_fields::frame_or_plain_username(
                &format!("{aid}:username"),
                u,
                false,
            )?);
        }
    }
    Ok(page)
}

fn print_group_pins(dto: &GroupPinsResponseDto, opts: &GlobalOpts) -> Result<(), CliError> {
    if opts.json_output {
        return print_json(dto);
    }
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    out.header()
        .lit("group_id: ")
        .id(IdKind::Channel, PeerFieldLabel::GroupId, &dto.group_id)
        .finish();
    out.header().lit("version: ").u64(dto.version).finish();
    if dto.pins.is_empty() {
        out.push_label("pins: (none)");
    } else {
        for (idx, pin) in dto.pins.iter().enumerate() {
            let status = if pin.message.is_some() {
                "available"
            } else {
                "expired_or_unavailable"
            };
            out.header()
                .lit("pin ")
                .usize(idx + 1)
                .lit(": ")
                .id(IdKind::Event, PeerFieldLabel::MessageId, &pin.msg_id)
                .lit(" (pinned_by: ")
                .id(
                    IdKind::Agent,
                    PeerFieldLabel::Actor,
                    &pin.pinned_by_agent_id,
                )
                .lit(", pinned_at_ms: ")
                .u64(pin.pinned_at_ms)
                .lit(", message: ")
                .lit(status)
                .lit(")")
                .finish();
        }
    }
    out.print_always_wrapped("group_pins")
}

/// Read a group's pinned messages (`GET /v1/groups/{id}/pins`).
async fn cmd_channel_pins(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group pins", other)),
        }
    }
    let channel = channel.ok_or_else(|| bad_input("usage: hgy group pins <grp_id>"))?;
    let _ = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let pins_path = format!("/v1/groups/{}/pins", percent_encode(&channel));
    let resp: GroupPinsResponseDto = ctx.get_json(&pins_path).await?;
    print_group_pins(&resp, opts)?;
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &channel).await;
    Ok(())
}

/// Pin (`add == true`) or unpin (`add == false`) a group message (`PUT /v1/groups/{id}/pins`,
/// signed `bba-group-pins-v2`). Reads the current pins list first to obtain `expected_version`.
async fn cmd_channel_pin(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    add: bool,
) -> Result<(), CliError> {
    let cmd_name = if add { "group pin" } else { "group unpin" };
    let mut channel: Option<String> = None;
    let mut msg_id: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel, next_str(parser)?)?,
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if channel.is_none() {
                    set_channel_arg(&mut channel, s)?;
                } else if msg_id.is_none() {
                    msg_id = Some(s);
                } else {
                    return Err(bad_input(format!(
                        "unexpected extra positional argument `{s}` (usage: hgy {cmd_name} <grp_id> <evt_id>)"
                    )));
                }
            }
            other => return Err(crate::unexpected_arg_err(cmd_name, other)),
        }
    }

    let channel =
        channel.ok_or_else(|| bad_input(format!("usage: hgy {cmd_name} <grp_id> <evt_id>")))?;
    let msg_id_raw_str =
        msg_id.ok_or_else(|| bad_input(format!("usage: hgy {cmd_name} <grp_id> <evt_id>")))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    let target_msg_raw = crate::parse_cli_typed_id(IdKind::Event, &msg_id_raw_str)?;
    let target_msg_id = format_typed_id(IdKind::Event, target_msg_raw);

    let mut ctx = Ctx::open_async(opts).await?;
    let pins_path = format!("/v1/groups/{}/pins", percent_encode(&channel));
    let current: GroupPinsResponseDto = ctx.get_json(&pins_path).await?;

    let mut next_ids: Vec<String> = Vec::with_capacity(current.pins.len() + 1);
    if add {
        next_ids.push(target_msg_id.clone());
    }
    for pin in &current.pins {
        let raw = parse_typed_id(IdKind::Event, &pin.msg_id)?;
        if raw != target_msg_raw {
            next_ids.push(pin.msg_id.clone());
        }
    }

    let agent_id_str = ctx.ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore has no agent_id; complete signup first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;

    let mut req = PutGroupPinsRequestDto {
        expected_version: current.version,
        msg_ids: next_ids,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &GroupActionContext {
            agent_id: agent_raw,
            group_id: channel_raw,
        },
    )?;
    let resp: GroupPinsResponseDto = ctx.put_json(&pins_path, &req).await?;
    print_group_pins(&resp, opts)?;
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &channel).await;
    Ok(())
}
