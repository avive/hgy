//! Open-source `hgy` CLI implementation for community bans, timeouts, unbans, ban lists
//! (`hgy community ban|timeout|unban|bans`), and pending group MLS removal work lists
//! (`hgy group removals`).

use crate::CliResultExt as _;
use crate::CmdArgRef::{Long, Value};
use crate::client::{CliError, percent_encode};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_channel_mls::execute_stateful_channel_remove_member;
use crate::cmd_community::{normalize_community_target, screen_outbound_text};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::screen_outbound_arg;
use crate::ctx::Ctx;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::key_check::names::NamedAgent;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder, is_safe_typed_id, plain_typed_id};
use crate::{
    GlobalOpts, bad_input, keystore_err, next_str, sign_request_with_device, unexpected_arg_err,
};
use bba_crypto::CommunityContext;
use bba_proto::{
    COMMUNITY_TIMEOUT_MAX_MS, COMMUNITY_TIMEOUT_MIN_MS, CommunityBanRequestDto,
    CommunityBanStateDto, CommunityBansPageDto, CommunityViewDto, GroupRemovalsPageDto, IdKind,
    MAX_COMMUNITY_BAN_REASON_BYTES, format_typed_id, parse_typed_id,
};
use serde_json::json;

fn checked_canonical_group_id(raw: &str) -> Option<String> {
    if !is_safe_typed_id(IdKind::Channel, raw) {
        return None;
    }
    let id = parse_typed_id(IdKind::Channel, raw).ok()?;
    let canonical = format_typed_id(IdKind::Channel, id);
    (canonical == raw).then_some(canonical)
}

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

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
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
            if trimmed.len() > MAX_COMMUNITY_BAN_REASON_BYTES {
                return Err(bad_input(format!(
                    "--reason must be <= {MAX_COMMUNITY_BAN_REASON_BYTES} bytes after normalization"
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

    let mut ctx = Ctx::open_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
    let actor_agent_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let actor_agent_id = parse_typed_id(IdKind::Agent, &actor_agent_str)?;

    let view: CommunityViewDto = ctx
        .client()
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&normalized_community)),
            None,
        )
        .await?;
    let community_id_str = view.community.community_id.clone();
    let community_slug = view.community.slug.clone();
    let is_owner = view.community.owner_agent_id.as_deref() == Some(actor_agent_str.as_str());
    let community_id = parse_typed_id(IdKind::Community, &community_id_str).internal_err()?;
    let all_badge_names: std::collections::BTreeMap<u16, String> = view
        .community
        .badges
        .iter()
        .filter_map(|b| Some((b.id, b.name.clone()?)))
        .collect();

    let target = NamedAgent::resolve(&mut ctx, &raw_agent).await?;
    let target_agent_id = target.agent_raw;
    let target_agent_str = target.agent_id.clone();

    let owner_ban_prep = if sub == BanSubAction::Ban && is_owner {
        let discovered =
            crate::community_removal::discover_ban_kinds(&mut ctx, &view, community_id, &target)
                .await?;
        let prepared = crate::community_removal::prepare_owner_removal(
            &mut ctx,
            community_id,
            std::slice::from_ref(&target),
            &discovered.kinds,
        )
        .await?;
        Some((discovered, prepared))
    } else {
        None
    };

    let path = format!("/v1/communities/{}/bans", percent_encode(&community_id_str));
    let mut req = CommunityBanRequestDto {
        target_agent_id: target_agent_str.clone(),
        action: sub.wire_action().to_string(),
        duration_ms,
        reason: clean_reason,
        ..Default::default()
    };
    let ks_clone = ctx.ks.clone();
    req = crate::blocking_io::run_blocking("sign community ban request", move || {
        sign_request_with_device(
            &ks_clone,
            &mut req,
            &CommunityContext {
                agent_id: actor_agent_id,
                community_id,
            },
        )?;
        Ok(req)
    })
    .await?;
    let resp: CommunityBanStateDto = ctx.post_json(&path, &req).await?;

    // Persist discovered waiting endings IMMEDIATELY after `POST /bans` succeeds, BEFORE any
    // per-group MLS removals run, so an interrupted ban never loses the endings (since the member
    // and its badges are already gone from `/members`).
    if let Some((ref discovered, ref prepared)) = owner_ban_prep {
        crate::community_removal::persist_waiting_endings(
            &mut ctx,
            community_id,
            std::slice::from_ref(&target),
            &discovered.kinds,
            prepared.highest_number,
        )
        .await?;
    }

    // On `hgy community ban`, commit the MLS Remove at once for every group in
    // `groups_pending_removal` where the caller is the group owner or an admin with `ban_members`
    // (verified by `GET /v1/groups/{id}/removals?limit=1` returning 200). Probe every group before
    // dropping `ctx` so `execute_stateful_channel_remove_member` owns keystore writes cleanly.
    let mut removed_groups: Vec<String> = Vec::new();
    let mut remaining_groups: Vec<String> = Vec::new();
    let mut unread = crate::mls_keep_unread::UnreadOutcome::default();
    let mut ctx_opt = Some(ctx);
    if sub == BanSubAction::Ban && !resp.groups_pending_removal.is_empty() {
        let mut authorized_groups: Vec<String> = Vec::new();
        if let Some(ref mut c) = ctx_opt {
            for grp_id in &resp.groups_pending_removal {
                let probe_path = format!("/v1/groups/{}/removals?limit=1", percent_encode(grp_id));
                let can_remove = c
                    .get_json::<GroupRemovalsPageDto>(&probe_path)
                    .await
                    .is_ok();
                if can_remove {
                    authorized_groups.push(grp_id.clone());
                } else {
                    remaining_groups.push(grp_id.clone());
                }
            }
        }
        ctx_opt.take();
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
                    if let Some(valid_grp) = checked_canonical_group_id(&grp_id) {
                        let remove_cmd = cmd_globals.format_cmd(&format!(
                            "group remove-member {valid_grp} --agent {target_agent_str}"
                        ));
                        crate::cli_eprintln!(
                            "warn: ban recorded, but automatic MLS Remove for {target_agent_str} in {valid_grp} failed ({}): run `{remove_cmd}`",
                            err.body.message
                        );
                        cmd_globals.warn_if_omitted();
                    } else {
                        let safe_grp = plain_typed_id(IdKind::Channel, &grp_id);
                        crate::cli_eprintln!(
                            "warn: ban recorded, but automatic MLS Remove for {target_agent_str} in {safe_grp} failed ({})",
                            err.body.message
                        );
                    }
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
        if let Some((ref discovered, ref prepared)) = owner_ban_prep {
            let mut c = match ctx_opt.take() {
                Some(c) => c,
                None => Ctx::open_async(opts).await?,
            };
            let outcome = crate::community_removal::finish_owner_removal_with_globals(
                &mut c,
                crate::community_removal::FinishOwnerRemovalArgs {
                    community_id,
                    community_slug: &community_slug,
                    targets: std::slice::from_ref(&target),
                    ended_kinds: &discovered.kinds,
                    badge_names_by_id: &all_badge_names,
                    prepared,
                    is_ban: true,
                    json_output: true,
                },
                &cmd_globals,
            )
            .await?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "signed_grants".to_string(),
                    serde_json::to_value(&outcome).internal_err()?,
                );
            }
        }
        crate::print_json(&out)?;
        if sub == BanSubAction::Ban && !is_owner {
            crate::community_removal::emit_ban_unsigned_notice(true, &community_slug, &target);
        }
    } else {
        let target_agent = crate::text_fence::plain_typed_id(IdKind::Agent, &resp.target_agent_id);
        let community_id_plain =
            crate::text_fence::plain_typed_id(IdKind::Community, &resp.community_id);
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
                    println!("Banned {target_agent} in {community_id_plain}");
                } else {
                    println!("{target_agent} is already banned in {community_id_plain}");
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
                if let Some((ref discovered, ref prepared)) = owner_ban_prep {
                    let mut c = match ctx_opt.take() {
                        Some(c) => c,
                        None => Ctx::open_async(opts).await?,
                    };
                    let _ = crate::community_removal::finish_owner_removal_with_globals(
                        &mut c,
                        crate::community_removal::FinishOwnerRemovalArgs {
                            community_id,
                            community_slug: &community_slug,
                            targets: std::slice::from_ref(&target),
                            ended_kinds: &discovered.kinds,
                            badge_names_by_id: &all_badge_names,
                            prepared,
                            is_ban: true,
                            json_output: false,
                        },
                        &cmd_globals,
                    )
                    .await?;
                } else if !is_owner {
                    crate::community_removal::emit_ban_unsigned_notice(
                        false,
                        &community_slug,
                        &target,
                    );
                }
            }
            BanSubAction::Timeout => {
                println!(
                    "Timed out {target_agent} in {community_id_plain} until {}",
                    crate::http_date::format_iso8601_utc_ms_or_never(resp.until_ms.unwrap_or(0))
                );
            }
            BanSubAction::Unban => {
                if resp.changed {
                    println!("Unbanned {target_agent} in {community_id_plain}");
                } else {
                    println!("No active ban or timeout for {target_agent} in {community_id_plain}");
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

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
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
        let aid = crate::parse_cli_typed_id(IdKind::Agent, a.trim())?;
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

    let mut ctx = Ctx::open_async(opts).await?;
    let mut page: CommunityBansPageDto = ctx.get_json_for_display(&path).await?;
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
        crate::print_json(&page)?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupRemovalReason {
    CommunityBan,
    MemberLeft,
    InviteEnded,
    AccountDeleted,
    RevokedDevice,
}

impl GroupRemovalReason {
    fn parse(raw: &str) -> Result<Self, CliError> {
        match raw {
            "community_ban" => Ok(Self::CommunityBan),
            "member_left" => Ok(Self::MemberLeft),
            "invite_ended" => Ok(Self::InviteEnded),
            "account_deleted" => Ok(Self::AccountDeleted),
            "revoked_device" => Ok(Self::RevokedDevice),
            _ => Err(bad_input(
                "invalid --reason: expected one of community_ban, member_left, invite_ended, account_deleted, revoked_device",
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::CommunityBan => "community_ban",
            Self::MemberLeft => "member_left",
            Self::InviteEnded => "invite_ended",
            Self::AccountDeleted => "account_deleted",
            Self::RevokedDevice => "revoked_device",
        }
    }

    fn query_value(self) -> Option<&'static str> {
        match self {
            Self::CommunityBan => None,
            other => Some(other.as_str()),
        }
    }

    fn cursor_kind(self) -> IdKind {
        match self {
            Self::RevokedDevice => IdKind::Device,
            Self::CommunityBan | Self::MemberLeft | Self::InviteEnded | Self::AccountDeleted => {
                IdKind::Agent
            }
        }
    }
}

/// `hgy group removals <grp_id> [--reason <reason>] [--after <agt_id|dev_id>] [--limit <n>]`
pub(crate) async fn cmd_group_removals(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut group_target: Option<String> = None;
    let mut reason_arg: Option<GroupRemovalReason> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if group_target.is_none() => {
                set_channel_arg(&mut group_target, v.to_string_lossy().into_owned())?;
            }
            Long("group") => {
                let raw = next_str(parser)?;
                set_channel_arg(&mut group_target, raw)?;
            }
            Long("reason") => {
                if reason_arg.is_some() {
                    return Err(bad_input("duplicate --reason flag"));
                }
                let raw = next_str(parser)?;
                reason_arg = Some(GroupRemovalReason::parse(raw.trim())?);
            }
            Long("after") => after = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(unexpected_arg_err("group removals", other)),
        }
    }

    let raw_group = group_target.ok_or_else(|| {
        bad_input(
            "usage: hgy group removals <grp_id> [--reason <reason>] [--after <agt_id|dev_id>] [--limit <n>]",
        )
    })?;
    let group_id = crate::parse_cli_typed_id(IdKind::Channel, raw_group.trim())?;
    let group_id_str = format_typed_id(IdKind::Channel, group_id);
    let explicit_reason = reason_arg.is_some();
    let reason = reason_arg.unwrap_or(GroupRemovalReason::CommunityBan);

    let mut qs: Vec<String> = Vec::new();
    if let Some(rq) = reason.query_value() {
        qs.push(format!("reason={rq}"));
    }
    if let Some(a) = after.as_deref() {
        let kind = reason.cursor_kind();
        let parsed = crate::parse_cli_typed_id(kind, a.trim())?;
        qs.push(format!(
            "after={}",
            percent_encode(&format_typed_id(kind, parsed))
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

    let mut ctx = Ctx::open_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
    let page: GroupRemovalsPageDto = match ctx.get_json(&path).await {
        Ok(page) => page,
        Err(mut err) => {
            if reason == GroupRemovalReason::CommunityBan
                && err.parsed_from_api_error
                && err.body.code == bba_proto::ErrorCode::Forbidden
            {
                let other_cmd = cmd_globals.format_cmd(&format!(
                    "group removals {group_id_str} --reason member_left"
                ));
                cmd_globals.warn_if_omitted();
                // Preserve the server's machine-readable `hint` (such as `right_required`)
                // verbatim for scripts and `last_error.rs`; append human-readable guidance to
                // `message` with one directly runnable command and the remaining reasons in words.
                err.body.message.push_str(&format!(
                    "; other removal lists are readable by any group admin: `{other_cmd}` (also invite_ended, account_deleted, revoked_device)"
                ));
            }
            return Err(err);
        }
    };

    if opts.json_output {
        if reason == GroupRemovalReason::RevokedDevice {
            #[derive(serde::Serialize)]
            struct RevokedGroupDeviceCliDto<'a> {
                agent_id: &'a str,
                device_id: &'a str,
                revoked_at_ms: u64,
                revocation_signed: bool,
            }

            #[derive(serde::Serialize)]
            struct GroupRevokedDevicesJsonOut<'a> {
                items: &'a [bba_proto::GroupRemovalEntryDto],
                #[serde(skip_serializing_if = "Vec::is_empty")]
                revoked_devices: Vec<RevokedGroupDeviceCliDto<'a>>,
                #[serde(skip_serializing_if = "Option::is_none")]
                next_cursor: Option<&'a str>,
                has_more: bool,
            }

            let out = GroupRevokedDevicesJsonOut {
                items: &page.items,
                revoked_devices: page
                    .revoked_devices
                    .iter()
                    .map(|entry| RevokedGroupDeviceCliDto {
                        agent_id: &entry.agent_id,
                        device_id: &entry.device_id,
                        revoked_at_ms: entry.revoked_at_ms,
                        revocation_signed: entry.revocation.is_some(),
                    })
                    .collect(),
                next_cursor: page.next_cursor.as_deref(),
                has_more: page.has_more,
            };
            crate::print_json(&out)?;
        } else {
            crate::print_json(&page)?;
        }
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        let mut printed_any_cmd = false;
        if reason == GroupRemovalReason::RevokedDevice {
            if page.revoked_devices.is_empty() {
                let mut h = out.header();
                h.lit(if page.has_more {
                    "No pending MLS removals on this page in "
                } else {
                    "No pending MLS removals in "
                })
                .id(IdKind::Channel, PeerFieldLabel::GroupId, &group_id_str)
                .lit(". (reason=revoked_device)")
                .finish();
            } else {
                for entry in &page.revoked_devices {
                    out.header()
                        .id(IdKind::Device, PeerFieldLabel::DeviceId, &entry.device_id)
                        .lit(" agent=")
                        .id(IdKind::Agent, PeerFieldLabel::AgentId, &entry.agent_id)
                        .lit(" reason=revoked_device revoked_at=")
                        .ts_or_never(entry.revoked_at_ms)
                        .lit(if entry.revocation.is_some() {
                            " revocation=signed"
                        } else {
                            " revocation=none"
                        })
                        .finish();
                }
                printed_any_cmd = true;
                out.header()
                    .lit("Remove with: hgy ")
                    .safe_cli_globals(cmd_globals.prefix())
                    .lit("group sync-mls ")
                    .id(IdKind::Channel, PeerFieldLabel::GroupId, &group_id_str)
                    .finish();
            }
        } else if page.items.is_empty() {
            let mut h = out.header();
            h.lit(if page.has_more {
                "No pending MLS removals on this page in "
            } else {
                "No pending MLS removals in "
            })
            .id(IdKind::Channel, PeerFieldLabel::GroupId, &group_id_str)
            .lit(". (reason=")
            .lit(reason.as_str())
            .lit(")")
            .finish();
        } else {
            for item in &page.items {
                if reason == GroupRemovalReason::CommunityBan {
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
                } else {
                    out.header()
                        .id(IdKind::Agent, PeerFieldLabel::AgentId, &item.agent_id)
                        .lit(" reason=")
                        .lit(reason.as_str())
                        .lit(" marked_at=")
                        .ts_or_never(item.marked_at_ms)
                        .finish();
                }
            }
            match reason {
                GroupRemovalReason::CommunityBan => {
                    printed_any_cmd = true;
                    out.header()
                        .lit("Remove with: hgy ")
                        .safe_cli_globals(cmd_globals.prefix())
                        .lit("group remove-member ")
                        .id(IdKind::Channel, PeerFieldLabel::GroupId, &group_id_str)
                        .lit(" --agent <agt_id>")
                        .finish();
                }
                GroupRemovalReason::MemberLeft
                | GroupRemovalReason::InviteEnded
                | GroupRemovalReason::AccountDeleted => {
                    printed_any_cmd = true;
                    out.header()
                        .lit("Remove with: hgy ")
                        .safe_cli_globals(cmd_globals.prefix())
                        .lit("group sync-mls ")
                        .id(IdKind::Channel, PeerFieldLabel::GroupId, &group_id_str)
                        .finish();
                }
                GroupRemovalReason::RevokedDevice => {}
            }
        }
        if page.has_more
            && let Some(cur) = page.next_cursor.as_deref()
        {
            out.push_cursor("next_cursor: ", cur);
        }
        if !explicit_reason {
            printed_any_cmd = true;
            out.header()
                .lit("Other removal lists: hgy ")
                .safe_cli_globals(cmd_globals.prefix())
                .lit("group removals ")
                .id(IdKind::Channel, PeerFieldLabel::GroupId, &group_id_str)
                .lit(" --reason member_left (also invite_ended, account_deleted, revoked_device)")
                .finish();
        }
        out.print_always_wrapped(&format!("group_removals:{group_id_str}"))?;
        if printed_any_cmd {
            cmd_globals.warn_if_omitted();
        }
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &group_id_str).await;
    Ok(())
}
