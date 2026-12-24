//! Open-source `hgy` CLI implementation for community bans, timeouts, unbans, ban lists
//! (`hgy community ban|timeout|unban|bans`), and pending group MLS removal work lists
//! (`hgy group removals`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_channel_mls::execute_stateful_channel_remove_member;
use crate::cmd_community::{
    fresh_v2_nonce, normalize_community_target, now_unix_ms, screen_outbound_text,
};
use crate::cmd_social::{resolve_target_agent_id, screen_outbound_arg};
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase, unexpected_arg_err,
};
use bba_crypto::{CommunityBanV2SignInput, canonical_community_ban_v2_bytes};
use bba_proto::{
    CipherSuiteId, CommunityBanRequestDto, CommunityBanStateDto, CommunityBansPageDto,
    CommunityViewDto, ErrorCode, GroupRemovalsPageDto, IdKind, WIRE_PROTOCOL_VERSION_V2,
    b64_encode, format_typed_id, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;

/// Minimum community timeout duration (`1` minute).
const COMMUNITY_TIMEOUT_MIN_MS: u64 = 60_000;
/// Maximum community timeout duration (`28` days).
const COMMUNITY_TIMEOUT_MAX_MS: u64 = 2_419_200_000;
/// Maximum normalized byte length of an optional ban/timeout/unban reason.
const MAX_BAN_REASON_BYTES: usize = 512;

/// Parse a strict positive duration string (`<n>s`, `<n>m`, `<n>h`, or `<n>d`) into milliseconds
/// within `[min_ms, max_ms]`.
pub(crate) fn parse_bounded_duration_ms(
    raw: &str,
    min_ms: u64,
    max_ms: u64,
    min_label: &str,
    max_label: &str,
    subject: &str,
) -> Result<u64, CliError> {
    let trimmed = raw.trim();
    if !trimmed.is_ascii() {
        return Err(bad_input(format!(
            "invalid duration `{trimmed}` (use ASCII positive integer + s|m|h|d, e.g. 10m, 2h, 7d)"
        )));
    }
    if trimmed.len() < 2 {
        return Err(bad_input(
            "duration must be a positive integer followed by s, m, h, or d (e.g. 10m, 2h, 7d)",
        ));
    }
    let split = trimmed.len() - 1;
    let (num_part, unit_part) = trimmed.split_at(split);
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad_input(format!(
            "invalid duration `{trimmed}` (use positive integer + s|m|h|d, e.g. 10m, 2h, 7d)"
        )));
    }
    let count: u64 = num_part.parse().map_err(|_| {
        bad_input(format!(
            "duration `{trimmed}` overflows supported bounds ({min_label}..={max_label})"
        ))
    })?;
    if count == 0 {
        return Err(bad_input(format!("duration must be at least {min_label}")));
    }
    let unit_ms: u64 = match unit_part.to_ascii_lowercase().as_str() {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => {
            return Err(bad_input(format!(
                "invalid duration unit in `{trimmed}` (use s, m, h, or d)"
            )));
        }
    };
    let ms = count.checked_mul(unit_ms).ok_or_else(|| {
        bad_input(format!(
            "duration `{trimmed}` overflows supported bounds ({min_label}..={max_label})"
        ))
    })?;
    if !(min_ms..=max_ms).contains(&ms) {
        return Err(bad_input(format!(
            "{subject} `{trimmed}` must be between {min_label} and {max_label}"
        )));
    }
    Ok(ms)
}

/// Parse a strict positive duration string (`<n>s`, `<n>m`, `<n>h`, or `<n>d`) into milliseconds
/// within `[1m, 28d]`.
pub(crate) fn parse_timeout_duration_ms(raw: &str) -> Result<u64, CliError> {
    parse_bounded_duration_ms(
        raw,
        COMMUNITY_TIMEOUT_MIN_MS,
        COMMUNITY_TIMEOUT_MAX_MS,
        "1m (60s)",
        "28d",
        "timeout duration",
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BanSubAction {
    Ban,
    Timeout,
    Unban,
}

impl BanSubAction {
    const fn cmd_name(self) -> &'static str {
        match self {
            Self::Ban => "community ban",
            Self::Timeout => "community timeout",
            Self::Unban => "community unban",
        }
    }

    const fn wire_action(self) -> &'static str {
        match self {
            Self::Ban => "ban",
            Self::Timeout => "timeout",
            Self::Unban => "unban",
        }
    }

    const fn action_code(self) -> u8 {
        match self {
            Self::Ban => 1,
            Self::Timeout => 2,
            Self::Unban => 3,
        }
    }

    const fn usage(self) -> &'static str {
        match self {
            Self::Ban => "usage: hgy community ban <c/slug|cmy_id> <agt|@user> [--reason <text>]",
            Self::Timeout => {
                "usage: hgy community timeout <c/slug|cmy_id> <agt|@user> --for <10m|2h|7d> [--reason <text>]"
            }
            Self::Unban => {
                "usage: hgy community unban <c/slug|cmy_id> <agt|@user> [--reason <text>]"
            }
        }
    }
}

/// `hgy community ban <c/slug|cmy_id> <agt|@user> [--reason <text>]`
pub(crate) async fn cmd_community_ban(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    run_community_ban_action(opts, parser, BanSubAction::Ban).await
}

/// `hgy community timeout <c/slug|cmy_id> <agt|@user> --for <10m|2h|7d> [--reason <text>]`
pub(crate) async fn cmd_community_timeout(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    run_community_ban_action(opts, parser, BanSubAction::Timeout).await
}

/// `hgy community unban <c/slug|cmy_id> <agt|@user> [--reason <text>]`
pub(crate) async fn cmd_community_unban(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    run_community_ban_action(opts, parser, BanSubAction::Unban).await
}

async fn run_community_ban_action(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    sub: BanSubAction,
) -> Result<(), CliError> {
    let mut community_target: Option<String> = None;
    let mut agent_target: Option<String> = None;
    let mut duration_raw: Option<String> = None;
    let mut reason_raw: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if community_target.is_none() => {
                community_target = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if agent_target.is_none() => {
                agent_target = Some(v.to_string_lossy().into_owned());
            }
            Long("for") if sub == BanSubAction::Timeout => {
                duration_raw = Some(next_str(parser)?);
            }
            Long("reason") => {
                reason_raw = Some(next_str(parser)?);
            }
            other => return Err(unexpected_arg_err(sub.cmd_name(), other)),
        }
    }

    let raw_community = community_target.ok_or_else(|| bad_input(sub.usage()))?;
    let raw_agent = agent_target.ok_or_else(|| bad_input(sub.usage()))?;

    let duration_ms = match sub {
        BanSubAction::Timeout => {
            let raw_dur = duration_raw.ok_or_else(|| bad_input(sub.usage()))?;
            screen_outbound_arg(&raw_dur)?;
            Some(parse_timeout_duration_ms(&raw_dur)?)
        }
        BanSubAction::Ban | BanSubAction::Unban => None,
    };

    let clean_reason = match reason_raw.as_deref() {
        Some(raw) => {
            let clean = screen_outbound_text("reason", raw)?;
            let trimmed = clean.trim().to_string();
            if trimmed.len() > MAX_BAN_REASON_BYTES {
                return Err(bad_input(format!(
                    "--reason must be <= {MAX_BAN_REASON_BYTES} bytes after normalization"
                )));
            }
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        None => None,
    };

    let normalized_community = normalize_community_target(&raw_community)?;
    screen_outbound_arg(&raw_agent)?;

    enforce_pre_send_hook(
        opts,
        sub.cmd_name(),
        &normalized_community,
        json!({
            "community": normalized_community,
            "target_agent": raw_agent,
            "action": sub.wire_action(),
            "duration_ms": duration_ms,
            "reason": clean_reason,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let actor_agent_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let actor_agent_id = parse_typed_id(IdKind::Agent, &actor_agent_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let view: CommunityViewDto = client
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&normalized_community)),
            None,
        )
        .await?;
    let community_id_str = view.community.community_id;
    let community_id = parse_typed_id(IdKind::Community, &community_id_str)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let (target_agent_id, target_agent_str) = resolve_target_agent_id(&client, &raw_agent).await?;

    let path = format!("/v1/communities/{}/bans", percent_encode(&community_id_str));
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let msg = canonical_community_ban_v2_bytes(&CommunityBanV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: actor_agent_id,
        community_id,
        target_agent_id,
        action: sub.action_code(),
        duration_ms,
        reason: clean_reason.as_deref(),
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&msg)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = CommunityBanRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        target_agent_id: target_agent_str.clone(),
        action: sub.wire_action().to_string(),
        duration_ms,
        reason: clean_reason,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: CommunityBanStateDto = client
        .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await?;

    // On `hgy community ban`, commit the MLS Remove at once for every group in
    // `groups_pending_removal` where the caller is the group owner or an admin with `ban_members`
    // (verified by `GET /v1/groups/{id}/removals?limit=1` returning 200). Probe every group before
    // dropping `ks` so `execute_stateful_channel_remove_member` owns keystore writes cleanly.
    let mut removed_groups: Vec<String> = Vec::new();
    let mut remaining_groups: Vec<String> = Vec::new();
    let mut unread = crate::mls_keep_unread::UnreadOutcome::default();
    if sub == BanSubAction::Ban && !resp.groups_pending_removal.is_empty() {
        let mut authorized_groups: Vec<String> = Vec::new();
        for grp_id in &resp.groups_pending_removal {
            let probe_path = format!("/v1/groups/{}/removals?limit=1", percent_encode(grp_id));
            let can_remove = client
                .authed_get_json::<GroupRemovalsPageDto>(
                    &probe_path,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await
                .is_ok();
            if can_remove {
                authorized_groups.push(grp_id.clone());
            } else {
                remaining_groups.push(grp_id.clone());
            }
        }
        drop(ks);
        for grp_id in authorized_groups {
            match execute_stateful_channel_remove_member(
                opts,
                &grp_id,
                &[target_agent_id],
                std::slice::from_ref(&target_agent_str),
                false,
            )
            .await
            {
                Ok(outcome) => {
                    unread.add(outcome.unread);
                    removed_groups.push(grp_id);
                }
                Err(err) => {
                    crate::cli_eprintln!(
                        "warn: ban recorded, but automatic MLS Remove for {target_agent_str} in {grp_id} failed ({}): run `hgy group remove-member {grp_id} --agent {target_agent_str}`",
                        err.body.message
                    );
                    remaining_groups.push(grp_id);
                }
            }
        }
    } else {
        remaining_groups = resp.groups_pending_removal.clone();
    }

    if opts.json_output {
        let mut out = json!({
            "community_id": resp.community_id,
            "target_agent_id": resp.target_agent_id,
            "state": resp.state,
            "groups_pending_removal": remaining_groups,
            "changed": resp.changed,
        });
        if let Some(until) = resp.until_ms
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("until_ms".to_string(), json!(until));
        }
        if !removed_groups.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("groups_removed".to_string(), json!(removed_groups));
        }
        if let Some(obj) = out.as_object_mut() {
            unread.insert_json(obj);
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let target_agent = crate::text_fence::plain_typed_id(IdKind::Agent, &resp.target_agent_id);
        let community_id = crate::text_fence::plain_typed_id(IdKind::Community, &resp.community_id);
        let format_group_ids = |groups: &[String]| -> String {
            groups
                .iter()
                .map(|g| crate::text_fence::plain_typed_id(IdKind::Channel, g))
                .collect::<Vec<_>>()
                .join(", ")
        };
        match sub {
            BanSubAction::Ban => {
                if resp.changed {
                    println!("Banned {target_agent} in {community_id}");
                } else {
                    println!("{target_agent} is already banned in {community_id}");
                }
                if !removed_groups.is_empty() {
                    println!("Removed from groups: {}", format_group_ids(&removed_groups));
                }
                if !remaining_groups.is_empty() {
                    println!(
                        "Groups still pending MLS removal: {}",
                        format_group_ids(&remaining_groups)
                    );
                }
            }
            BanSubAction::Timeout => {
                println!(
                    "Timed out {target_agent} in {community_id} until {}",
                    crate::http_date::format_iso8601_utc_ms_or_never(resp.until_ms.unwrap_or(0))
                );
            }
            BanSubAction::Unban => {
                if resp.changed {
                    println!("Unbanned {target_agent} in {community_id}");
                } else {
                    println!("No active ban or timeout for {target_agent} in {community_id}");
                }
                if !remaining_groups.is_empty() {
                    println!(
                        "Groups still pending MLS removal: {}",
                        format_group_ids(&remaining_groups)
                    );
                }
            }
        }
    }
    Ok(())
}

/// `hgy community bans <c/slug|cmy_id> [--after <agt_id>] [--limit <n>]`
pub(crate) async fn cmd_community_bans(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            Long("after") => after = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(unexpected_arg_err("community bans", other)),
        }
    }

    let target = normalize_community_target(target.as_deref().ok_or_else(|| {
        bad_input("usage: hgy community bans <c/slug|cmy_id> [--after <agt_id>] [--limit <n>]")
    })?)?;
    let mut qs: Vec<String> = Vec::new();
    if let Some(a) = after.as_deref() {
        let aid = crate::parse_cli_typed_id(IdKind::Agent, a.trim())
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        qs.push(format!(
            "after={}",
            percent_encode(&format_typed_id(IdKind::Agent, aid))
        ));
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_CLAMP)?;
    if let Some(l) = limit {
        qs.push(format!("limit={l}"));
    }
    let path = if qs.is_empty() {
        format!("/v1/communities/{}/bans", percent_encode(&target))
    } else {
        format!(
            "/v1/communities/{}/bans?{}",
            percent_encode(&target),
            qs.join("&")
        )
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let mut page: CommunityBansPageDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        if !opts.unsafe_raw {
            for item in &mut page.items {
                if let Some(u) = item.username.take() {
                    item.username = Some(crate::untrusted_fields::frame_or_plain_username(
                        &format!("ban:{}:username", item.target_agent_id),
                        &u,
                        false,
                    )?);
                }
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if page.items.is_empty() {
            out.push_label("No active bans or timeouts.");
        }
        for item in &page.items {
            let mut h = out.header();
            h.id(
                IdKind::Agent,
                PeerFieldLabel::AgentId,
                &item.target_agent_id,
            );
            if let Some(u) = item.username.as_deref() {
                if opts.unsafe_raw || crate::untrusted_fields::is_valid_plain_username(u) {
                    h.lit(" (")
                        .opt_username("", PeerFieldLabel::Username, u)
                        .lit(")");
                } else {
                    h.queue_invalid(PeerFieldLabel::Username, u);
                }
            }
            h.lit(" state=").ident(PeerFieldLabel::Kind, &item.state);
            if let Some(until) = item.until_ms {
                h.lit(" until=").ts_or_never(until);
            }
            h.lit(" by=")
                .id(IdKind::Agent, PeerFieldLabel::Actor, &item.by_agent_id)
                .lit(" at=")
                .ts_or_never(item.created_at_ms)
                .finish();
        }
        if page.has_more
            && let Some(cur) = page.next_cursor.as_deref()
        {
            out.push_cursor("next_cursor: ", cur);
        }
        out.print_always_wrapped("community:bans")?;
    }
    Ok(())
}

/// `hgy group removals <grp_id> [--after <agt_id>] [--limit <n>]`
pub(crate) async fn cmd_group_removals(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut group_target: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if group_target.is_none() => {
                set_channel_arg(&mut group_target, v.to_string_lossy().into_owned())?;
            }
            Long("group") => {
                let raw = next_str(parser)?;
                set_channel_arg(&mut group_target, raw)?;
            }
            Long("after") => after = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(unexpected_arg_err("group removals", other)),
        }
    }

    let raw_group = group_target.ok_or_else(|| {
        bad_input("usage: hgy group removals <grp_id> [--after <agt_id>] [--limit <n>]")
    })?;
    let group_id = crate::parse_cli_typed_id(IdKind::Channel, raw_group.trim())
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let group_id_str = format_typed_id(IdKind::Channel, group_id);

    let mut qs: Vec<String> = Vec::new();
    if let Some(a) = after.as_deref() {
        let aid = crate::parse_cli_typed_id(IdKind::Agent, a.trim())
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        qs.push(format!(
            "after={}",
            percent_encode(&format_typed_id(IdKind::Agent, aid))
        ));
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_200_CLAMP)?;
    if let Some(l) = limit {
        qs.push(format!("limit={l}"));
    }
    let path = if qs.is_empty() {
        format!("/v1/groups/{}/removals", percent_encode(&group_id_str))
    } else {
        format!(
            "/v1/groups/{}/removals?{}",
            percent_encode(&group_id_str),
            qs.join("&")
        )
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let page: GroupRemovalsPageDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if page.items.is_empty() {
            out.header()
                .lit("No pending MLS removals in ")
                .id(IdKind::Channel, PeerFieldLabel::GroupId, &group_id_str)
                .lit(".")
                .finish();
        }
        for item in &page.items {
            out.header()
                .id(IdKind::Agent, PeerFieldLabel::AgentId, &item.agent_id)
                .lit(" community=")
                .id(
                    IdKind::Community,
                    PeerFieldLabel::CommunityId,
                    &item.community_id,
                )
                .lit(" marked_at=")
                .ts_or_never(item.marked_at_ms)
                .finish();
        }
        if page.has_more
            && let Some(cur) = page.next_cursor.as_deref()
        {
            out.push_cursor("next_cursor: ", cur);
        }
        out.print_always_wrapped(&format!("group_removals:{group_id_str}"))?;
    }
    Ok(())
}
