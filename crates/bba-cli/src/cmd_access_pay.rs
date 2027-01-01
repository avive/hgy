//! Unified `hgy` CLI commands for paid-membership pricing, payment, and membership inspection
//! shared across Groups and Communities (`hgy group|community price|pay|membership`).
//!
//! Security invariants:
//! - Never signs an `x402` payment itself; without `--proof`, `pay` fetches the `402` challenge
//!   and saves the exact server-quoted terms into `pay-quotes.json` (`0600`).
//! - With `--proof`, `pay` fetches zero server terms, verifies the proof's payee and amount
//!   against the saved quote (exiting `2` before any network call on absence, expiry, or
//!   mismatch), enforces `[pre_pay]` guardrails, and signs `bba-access-pay-v2` from the quote.
//! - After settlement succeeds, prints the receipt first, stops immediately on `receipt_only`,
//!   and treats any subsequent membership read failure as a stderr warning only so a confirmed
//!   payment is never reported as failed.

use crate::CmdArgRef::*;
use crate::admin_must_add::{
    NON_LEAVER_PENDING_REMOVAL, WayIn, add_command, after_payment, explained, is_former_member,
    leaver_pending_removal_text, pending_removal_text, say_it_in_the_quote, sync_mls_command,
    waiting_pass, with_a_waiting_pass,
};
use crate::cli_app::{sign_request_in_worker, sign_request_with_device};
use crate::client::{
    ApiRequest, BbaHttpClient, CliError, ConfirmedPaymentLedgerErrorContext, percent_encode,
};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_community::{normalize_community_target, now_unix_ms, push_fixed_badges};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social_stream::own_stream;
use crate::community_grant_join::{JoinCheckSurface, verify_card_statements};
use crate::ctx::Ctx;
use crate::group_invite_check::{
    InviteUse, PaymentOwnerClaims, challenge_owner_agent_id, check_open_invite,
    check_payment_roles_owner,
};
use crate::group_settings_statements::send_setting;
use crate::group_statement_changes::SettingsChange;
use crate::invite_link::{InviteLinkFlags, check_before_payment};
use crate::key_check::refusal;
use crate::mls_statements::ShownIn;
use crate::pay_quotes::{
    keep_quote, load_and_verify_quote_for_proof_with_globals_async, remove_pay_quote_async,
    should_keep_pay_quote_on_error, signed_payment_on_quote,
};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, bad_input, keystore_err, next_parse, next_str, unexpected_arg_err};
use bba_crypto::{AccessPayContext, AccessPriceContext, JoinSetting};
use bba_proto::{
    AccessAdmissionKind, AccessExistingMembersPolicy, AccessPassDto, AccessPlaceKind,
    AccessPriceDto, CommunityMembershipDto, CommunityMembershipsPageDto, CommunityViewDto,
    ErrorCode, GroupMembershipDto, GroupPayMode, IdKind, PayAccessRequestDto,
    SetAccessPriceRequestDto, ToFollowersAdmissionPolicy, b64_decode, format_typed_id,
    parse_typed_id,
};
use bba_safety::sanitize_pure_text;
use http::Method;
use serde::Deserialize as _;
use serde_json::{Value, json};
use std::io::Write as _;

fn route_collection(place_kind: AccessPlaceKind) -> &'static str {
    match place_kind {
        AccessPlaceKind::Group => "groups",
        AccessPlaceKind::Community => "communities",
    }
}

fn place_usage_target(place_kind: AccessPlaceKind) -> &'static str {
    match place_kind {
        AccessPlaceKind::Group => "<grp_id>",
        AccessPlaceKind::Community => "<c/slug|cmy_id>",
    }
}

/// Resolve a group (`grp_...`) or community (`c/slug` or `cmy_...`) target to
/// `(canonical_id, raw_u64, optional_slug)` for endpoints that require the numeric target ID
/// before signing (e.g. `PUT /price` and discovery `POST /access/pay`).
async fn resolve_place_target_online(
    place_kind: AccessPlaceKind,
    raw_target: &str,
    client: &BbaHttpClient,
) -> Result<(String, u64, Option<String>), CliError> {
    match place_kind {
        AccessPlaceKind::Group => {
            let raw = crate::parse_cli_typed_id(IdKind::Channel, raw_target)?;
            Ok((format_typed_id(IdKind::Channel, raw), raw, None))
        }
        AccessPlaceKind::Community => {
            let norm = normalize_community_target(raw_target)?;
            if norm.starts_with("cmy_") {
                let raw = crate::parse_cli_typed_id(IdKind::Community, &norm)?;
                Ok((format_typed_id(IdKind::Community, raw), raw, None))
            } else {
                let view: CommunityViewDto = client
                    .get_json(&format!("/v1/communities/{}", percent_encode(&norm)), None)
                    .await?;
                let raw = parse_typed_id(IdKind::Community, &view.community.community_id)?;
                Ok((
                    format_typed_id(IdKind::Community, raw),
                    raw,
                    Some(view.community.slug),
                ))
            }
        }
    }
}

/// The policy that a followers-only stream has once it stops charging.
fn parse_free_policy(raw: &str) -> Result<ToFollowersAdmissionPolicy, CliError> {
    match raw {
        "open" => Ok(ToFollowersAdmissionPolicy::Open),
        "approval_required" => Ok(ToFollowersAdmissionPolicy::ApprovalRequired),
        other => Err(bad_input(format!(
            "invalid --policy `{other}` (use open|approval_required)"
        ))),
    }
}

/// While a stream charges, the server doesn't show its free policy. `hgy` signs who may join only
/// from a command, so the command has to say it.
async fn free_stream_needs_a_policy(opts: &GlobalOpts, group_id: &str) -> CliError {
    let free_cmd = ResolvedCommandGlobals::resolve_async(opts)
        .await
        .unwrap_or_default()
        .format_cmd(&format!("group price {group_id} --free"));
    bad_input(format!(
        "this group is your followers-only stream, so say who may join it once it is free. \
         `{free_cmd} --policy open` lets every follower join by itself. \
         `{free_cmd} --policy approval_required` makes each new follower ask, \
         and you approve it. Ask your owner which one it should be. Nothing has changed yet"
    ))
    .with_hint("stream_policy_required")
}

/// `hgy group|community price <grp_id|c/slug> (--free [--policy <open|approval_required>] | --pay-to-join <cents> | --subscription <cents> --period-days <n>) [--asset USDC|USDC-BASE] [--grandfather | --notice-days <n>] [--expected-version <n>]`
pub(crate) async fn cmd_access_price(
    place_kind: AccessPlaceKind,
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let place_word = place_kind.as_str();
    let cmd_label = format!("{place_word} price");
    let mut target: Option<String> = None;
    let mut mode_free = false;
    let mut pay_to_join_cents: Option<u64> = None;
    let mut subscription_cents: Option<u64> = None;
    let mut period_days: Option<u32> = None;
    let mut asset: Option<String> = None;
    let mut grandfather = false;
    let mut notice_days: Option<u32> = None;
    let mut expected_version_override: Option<u64> = None;
    let mut free_policy: Option<ToFollowersAdmissionPolicy> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") if place_kind == AccessPlaceKind::Group => {
                set_channel_arg(&mut target, next_str(parser)?)?;
            }
            Long("policy") if place_kind == AccessPlaceKind::Group => {
                free_policy = Some(parse_free_policy(&next_str(parser)?)?);
            }
            Long("free") => mode_free = true,
            Long("pay-to-join") => pay_to_join_cents = Some(next_parse(parser)?),
            Long("subscription") => subscription_cents = Some(next_parse(parser)?),
            Long("period-days") => period_days = Some(next_parse(parser)?),
            Long("asset") => {
                let a = sanitize_pure_text(&next_str(parser)?)?
                    .trim()
                    .to_ascii_uppercase();
                if !matches!(a.as_str(), "USDC" | "USDC-BASE") {
                    return Err(bad_input("--asset must be USDC or USDC-BASE"));
                }
                asset = Some(a);
            }
            Long("grandfather") => grandfather = true,
            Long("notice-days") => notice_days = Some(next_parse(parser)?),
            Long("expected-version") => expected_version_override = Some(next_parse(parser)?),
            Value(v) => {
                if place_kind == AccessPlaceKind::Group {
                    set_channel_arg(&mut target, v.to_string_lossy().into_owned())?;
                } else if target.is_none() {
                    target = Some(v.to_string_lossy().into_owned());
                } else {
                    return Err(bad_input("community target specified more than once"));
                }
            }
            other => return Err(unexpected_arg_err(&cmd_label, other)),
        }
    }

    let raw_target = target.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy {place_word} price {} (--free | --pay-to-join <cents> | --subscription <cents> --period-days <n>) [--asset USDC|USDC-BASE] [--grandfather | --notice-days <n>]",
            place_usage_target(place_kind)
        ))
    })?;

    let mode_count = usize::from(mode_free)
        + usize::from(pay_to_join_cents.is_some())
        + usize::from(subscription_cents.is_some());
    if mode_count != 1 {
        return Err(bad_input(
            "specify exactly one of --free, --pay-to-join <cents>, or --subscription <cents>",
        ));
    }
    if free_policy.is_some() && !mode_free {
        return Err(bad_input(
            "--policy goes only with --free: while a followers-only stream charges, a follower needs a pass",
        ));
    }
    if grandfather && notice_days.is_some() {
        return Err(bad_input("cannot combine --grandfather with --notice-days"));
    }
    let (mode, price_cents) = if mode_free {
        if period_days.is_some() {
            return Err(bad_input("--period-days must be omitted with --free"));
        }
        if grandfather || notice_days.is_some() {
            return Err(bad_input(
                "--grandfather and --notice-days must be omitted with --free",
            ));
        }
        (GroupPayMode::Free, 0)
    } else if let Some(cents) = pay_to_join_cents {
        if period_days.is_some() {
            return Err(bad_input(
                "--period-days must be omitted with --pay-to-join",
            ));
        }
        (GroupPayMode::PayToJoin, cents)
    } else {
        let cents = subscription_cents.unwrap_or(0);
        let days = period_days.ok_or_else(|| {
            bad_input(format!(
                "--period-days <{}..={}> is required with --subscription",
                bba_proto::MIN_SUBSCRIPTION_PERIOD_DAYS,
                bba_proto::MAX_SUBSCRIPTION_PERIOD_DAYS
            ))
        })?;
        if !(bba_proto::MIN_SUBSCRIPTION_PERIOD_DAYS..=bba_proto::MAX_SUBSCRIPTION_PERIOD_DAYS)
            .contains(&days)
        {
            return Err(bad_input(format!(
                "--period-days must be between {} and {}",
                bba_proto::MIN_SUBSCRIPTION_PERIOD_DAYS,
                bba_proto::MAX_SUBSCRIPTION_PERIOD_DAYS
            )));
        }
        (GroupPayMode::PaidSubscription, cents)
    };
    if let Some(days) = notice_days
        && !(bba_proto::MIN_CONVERSION_NOTICE_PERIOD_DAYS
            ..=bba_proto::MAX_CONVERSION_NOTICE_PERIOD_DAYS)
            .contains(&days)
    {
        return Err(bad_input(format!(
            "--notice-days must be between {} and {}",
            bba_proto::MIN_CONVERSION_NOTICE_PERIOD_DAYS,
            bba_proto::MAX_CONVERSION_NOTICE_PERIOD_DAYS
        )));
    }

    let existing_members = if grandfather {
        Some(AccessExistingMembersPolicy::Grandfather)
    } else if notice_days.is_some() {
        Some(AccessExistingMembersPolicy::Notice)
    } else {
        None
    };
    let effective_asset = asset.unwrap_or_else(|| "USDC".to_string());

    // Validate the target identifier BEFORE loading the keystore so invalid arguments exit `2`
    // (`INVALID_ID_PREFIX` / `INVALID_INPUT`) even without a local keystore.
    match place_kind {
        AccessPlaceKind::Group => {
            let _ = crate::parse_cli_typed_id(IdKind::Channel, &raw_target)?;
        }
        AccessPlaceKind::Community => {
            let _ = normalize_community_target(&raw_target)?;
        }
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;

    let (target_id, target_raw, _) =
        resolve_place_target_online(place_kind, &raw_target, ctx.client()).await?;
    let is_own_stream = place_kind == AccessPlaceKind::Group
        && own_stream(&mut ctx, &agent_id_str)
            .await?
            .is_some_and(|stream| {
                parse_typed_id(IdKind::Channel, &stream.group_id).ok() == Some(target_raw)
            });
    // The join rule of a stream says who may join it now, so it changes together with the price.
    let stream_policy = match (is_own_stream, mode) {
        (true, GroupPayMode::PayToJoin) => {
            return Err(bad_input(
                "a followers-only stream charges by subscription only; use --subscription <cents> --period-days <days> or --free",
            )
            .with_hint("stream_subscription_only"));
        }
        (true, GroupPayMode::PaidSubscription) => {
            Some(ToFollowersAdmissionPolicy::PaidSubscription)
        }
        (true, GroupPayMode::Free) => match free_policy {
            Some(policy) => Some(policy),
            None => return Err(free_stream_needs_a_policy(ctx.opts, &target_id).await),
        },
        (false, _) if free_policy.is_some() => {
            let join_mode_cmd = ResolvedCommandGlobals::resolve_async(ctx.opts)
                .await?
                .format_cmd(&format!("group update {target_id} --join-mode <mode>"));
            return Err(bad_input(format!(
                "--policy is only for your followers-only stream; who may join a group is `{join_mode_cmd}`"
            )));
        }
        (false, _) => None,
    };
    let path = format!(
        "/v1/{}/{}/price",
        route_collection(place_kind),
        percent_encode(&target_id)
    );

    let send_once = async |ctx: &mut Ctx<'_>, expected_version: u64, waiting: Option<String>| {
        let mut req = SetAccessPriceRequestDto {
            expected_version,
            mode,
            price_cents,
            asset: effective_asset.clone(),
            period_days,
            existing_members,
            notice_period_days: notice_days,
            waiting_statements_b64: waiting,
            ..Default::default()
        };
        sign_request_with_device(
            &ctx.ks,
            &mut req,
            &AccessPriceContext {
                agent_id: agent_raw,
                kind: place_kind.direct_pay_kind(),
                target_id: target_raw,
            },
        )?;
        ctx.put_json::<_, AccessPriceDto>(&path, &req).await
    };
    let send = async |ctx: &mut Ctx<'_>, waiting: Option<String>| {
        let first = expected_version_override.unwrap_or(0);
        match send_once(ctx, first, waiting.clone()).await {
            Err(err)
                if expected_version_override.is_none()
                    && err.parsed_from_api_error
                    && err.body.code == ErrorCode::StaleVersion
                    && err.body.details.as_ref().and_then(|d| d.object.as_deref())
                        == Some("access_price") =>
            {
                let current = err
                    .body
                    .details
                    .as_ref()
                    .and_then(|d| d.current_version.as_deref())
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or(err)?;
                send_once(ctx, current, waiting).await
            }
            answer => answer,
        }
    };
    let change = SettingsChange {
        join: stream_policy.map(JoinSetting::from),
        ..Default::default()
    };
    let (resp, statements) =
        send_setting(&mut ctx, target_raw, ShownIn::OwnStream, change, send).await?;

    if opts.json_output {
        crate::print_json(&resp)?;
    } else {
        match resp.period_days {
            Some(days) => println!(
                "Updated {} {} price (version={}, mode={}, price_cents={}, asset={}, period_days={days})",
                resp.kind.as_str(),
                resp.target_id,
                resp.version,
                resp.mode.as_str(),
                resp.price_cents,
                resp.asset
            ),
            None => println!(
                "Updated {} {} price (version={}, mode={}, price_cents={}, asset={})",
                resp.kind.as_str(),
                resp.target_id,
                resp.version,
                resp.mode.as_str(),
                resp.price_cents,
                resp.asset
            ),
        }
    }
    if let Some(statements) = statements {
        statements.commit(&mut ctx).await;
    }
    if place_kind == AccessPlaceKind::Group {
        crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &resp.target_id)
            .await;
    }
    Ok(())
}

fn frame_community_membership_dto(
    mut dto: CommunityMembershipDto,
    unsafe_raw: bool,
) -> Result<CommunityMembershipDto, CliError> {
    let cid = dto.community_id.clone();
    let badges = std::mem::take(&mut dto.badges);
    dto.badges = crate::cmd_community::frame_badge_list(badges, &cid, unsafe_raw)?;
    if !unsafe_raw {
        crate::cmd_community_staff::frame_staff_offers(dto.staff_offers.as_mut(), &cid)?;
    }
    Ok(dto)
}

async fn fetch_framed_membership_value(
    ctx: &mut Ctx<'_>,
    place_kind: AccessPlaceKind,
    path: &str,
) -> Result<Value, CliError> {
    match place_kind {
        AccessPlaceKind::Group => {
            let dto: GroupMembershipDto = ctx.get_json(path).await?;
            Ok(serde_json::to_value(&dto).unwrap_or_else(|_| json!({})))
        }
        AccessPlaceKind::Community => {
            let dto: CommunityMembershipDto = ctx.get_json_for_display(path).await?;
            let dto = frame_community_membership_dto(dto, ctx.opts.unsafe_raw)?;
            Ok(serde_json::to_value(&dto).unwrap_or_else(|_| json!({})))
        }
    }
}

fn place_id_kind(place_kind: AccessPlaceKind) -> IdKind {
    match place_kind {
        AccessPlaceKind::Group => IdKind::Channel,
        AccessPlaceKind::Community => IdKind::Community,
    }
}

fn admin_must_add(membership: &Value) -> bool {
    membership.get("admin_must_add").and_then(Value::as_bool) == Some(true)
}

fn pending_removal(membership: &Value) -> bool {
    membership.get("pending_removal").and_then(Value::as_bool) == Some(true)
}

/// `membership` when it is that of a group that the agent has a pass for and isn't in.
fn outside_with_a_pass(
    place_kind: AccessPlaceKind,
    membership: &Value,
) -> Option<GroupMembershipDto> {
    if place_kind != AccessPlaceKind::Group {
        return None;
    }
    let membership = GroupMembershipDto::deserialize(membership).ok()?;
    waiting_pass(&membership).is_some().then_some(membership)
}

fn format_membership_plain(
    place_kind: AccessPlaceKind,
    val: &Value,
    fallback_slug: Option<&str>,
) -> String {
    let target_id = match place_kind {
        AccessPlaceKind::Group => val.get("group_id"),
        AccessPlaceKind::Community => val.get("community_id"),
    }
    .and_then(Value::as_str)
    .map_or("-", |raw| {
        crate::text_fence::plain_typed_id(place_id_kind(place_kind), raw)
    });
    let target_label = if place_kind == AccessPlaceKind::Community {
        let valid_slug = |cand: &str| -> bool {
            !cand.is_empty()
                && bba_safety::normalize_slug(cand, bba_safety::SlugPrefix::Community)
                    .ok()
                    .as_deref()
                    == Some(cand)
        };
        let slug = val
            .get("community_slug")
            .and_then(Value::as_str)
            .filter(|s| valid_slug(s))
            .or_else(|| fallback_slug.filter(|s| valid_slug(s)));
        match slug {
            Some(s) => format!("c/{s} ({target_id})"),
            None => target_id.to_string(),
        }
    } else {
        target_id.to_string()
    };
    let member = val.get("member").and_then(Value::as_bool).unwrap_or(false);
    let state = match val.get("state") {
        None | Some(Value::Null) => "none",
        Some(Value::String(s)) => match s.as_str() {
            "current" => "current",
            "lapsed" => "lapsed",
            "none" => "none",
            _ => "[unsafe_ident]",
        },
        Some(_) => "[unsafe_ident]",
    };
    let count = val.get("member_count").and_then(Value::as_u64).unwrap_or(0);
    let mut line = format!(
        "Membership {} {} (member={member}, state={state}, member_count={count}",
        place_kind.as_str(),
        target_label
    );
    if let Some(pass) = val.get("pass").and_then(Value::as_object) {
        let mode = match pass.get("mode").and_then(Value::as_str) {
            None => "-",
            Some("free") => "free",
            Some("pay_to_join") => "pay_to_join",
            Some("paid_subscription") => "paid_subscription",
            Some(_) => "[unsafe_ident]",
        };
        line.push_str(&format!(", pass_mode={mode}"));
        if let Some(exp) = pass.get("expires_at_ms").and_then(Value::as_u64) {
            line.push_str(&format!(
                ", expires={}",
                crate::http_date::format_iso8601_utc_ms(exp)
            ));
        }
        if let Some(pend) = pass.get("pending_period_ms").and_then(Value::as_u64) {
            line.push_str(&format!(", pending_period_ms={pend}"));
        }
    }
    if val
        .get("grandfathered")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        line.push_str(", grandfathered=true");
    }
    if admin_must_add(val) {
        line.push_str(", admin_must_add=true");
    }
    if pending_removal(val) {
        line.push_str(", pending_removal=true");
    }
    if let Some(until) = val.get("notice_until_ms").and_then(Value::as_u64) {
        line.push_str(&format!(
            ", notice_until={}",
            crate::http_date::format_iso8601_utc_ms(until)
        ));
    }
    line.push(')');
    line
}

/// Ask for the terms of now, without paying. The server answers with a `402`, or with the pass of an
/// agent that has nothing to pay. `place` has the ID as text and as a number.
async fn ask_for_terms(
    ctx: &mut Ctx<'_>,
    (place_kind, target_id, target_raw): (AccessPlaceKind, &str, u64),
    payer_raw: u64,
    headers: &[(&str, &str)],
) -> Result<AccessPassDto, CliError> {
    let req = sign_request_in_worker(
        &ctx.ks,
        PayAccessRequestDto::default(),
        AccessPayContext {
            agent_id: payer_raw,
            kind: place_kind.direct_pay_kind(),
            target_id: target_raw,
            payment_proof: String::new(),
        },
    )
    .await?;
    let path = match place_kind {
        AccessPlaceKind::Group => format!(
            "/v1/groups/{}/access/pay?with=statements",
            percent_encode(target_id)
        ),
        AccessPlaceKind::Community => {
            format!("/v1/communities/{}/access/pay", percent_encode(target_id))
        }
    };
    let ask = ApiRequest::json(Method::POST, &path, &req)?.headers(headers);
    ctx.send(&ask).await?.decode_json()
}

fn is_quote(err: &CliError) -> bool {
    err.parsed_from_api_error && err.body.code == ErrorCode::PaymentRequired
}

/// `hgy group|community pay <grp_id|c/slug> [--proof <payload>] [--invite-token <grpinv_...> --invite-secret <grpsecn_...>] [--amount-cents <n>]`
pub(crate) async fn cmd_access_pay(
    place_kind: AccessPlaceKind,
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let place_word = place_kind.as_str();
    let cmd_label = format!("{place_word} pay");
    let mut target: Option<String> = None;
    let mut proof: Option<String> = None;
    let mut invite_token: Option<String> = None;
    let mut invite_secret: Option<zeroize::Zeroizing<String>> = None;
    let mut amount_cents_override: Option<u64> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") if place_kind == AccessPlaceKind::Group => {
                set_channel_arg(&mut target, next_str(parser)?)?;
            }
            Long("proof") => proof = Some(next_str(parser)?),
            Long("invite-token") if place_kind == AccessPlaceKind::Group => {
                invite_token = Some(next_str(parser)?);
            }
            Long("invite-secret") if place_kind == AccessPlaceKind::Group => {
                invite_secret = Some(zeroize::Zeroizing::new(next_str(parser)?));
            }
            Long("amount-cents") => amount_cents_override = Some(next_parse(parser)?),
            Long("yes-confirm-pay") => {
                return Err(bad_input(
                    "--yes-confirm-pay was removed; configure [pre_pay].command in hooks.toml or confirm interactively on a TTY",
                ));
            }
            Value(v) => {
                if place_kind == AccessPlaceKind::Group {
                    set_channel_arg(&mut target, v.to_string_lossy().into_owned())?;
                } else if target.is_none() {
                    target = Some(v.to_string_lossy().into_owned());
                } else {
                    return Err(bad_input("community target specified more than once"));
                }
            }
            other => return Err(unexpected_arg_err(&cmd_label, other)),
        }
    }

    let raw_target = target.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy {place_word} pay {} [--proof <x402-proof>]",
            place_usage_target(place_kind)
        ))
    })?;
    // Validate the target identifier BEFORE loading the keystore or running guardrails so invalid
    // arguments always exit `2` (`INVALID_ID_PREFIX` / `INVALID_INPUT`).
    let target_lookup = match place_kind {
        AccessPlaceKind::Group => {
            let raw = crate::parse_cli_typed_id(IdKind::Channel, &raw_target)?;
            format_typed_id(IdKind::Channel, raw)
        }
        AccessPlaceKind::Community => normalize_community_target(&raw_target)?,
    };
    let link_flags = InviteLinkFlags::parse(invite_token, invite_secret)?;
    let link = link_flags.link();
    let given_link = link.map(|_| JoinCheckSurface::GroupPay);
    let effective_proof = proof.as_deref().map(str::trim).unwrap_or("");
    let mut extra_headers: Vec<(&str, &str)> = Vec::new();
    if let Some(link) = link {
        extra_headers.push(("x-bba-invite-token", link.token));
    }

    // Discovery mode (no `--proof`): ask server for `402` challenge and save it as the quote.
    if effective_proof.is_empty() {
        let client = BbaHttpClient::from_opts(opts);
        let canonical_origin = client.validate_transport_policy()?;
        let mut ctx = Ctx::open_with_client_async(opts, client).await?;
        let payer_agent_id = ctx
            .ks
            .agent_id
            .clone()
            .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
        let payer_raw = parse_typed_id(IdKind::Agent, &payer_agent_id)?;
        let canon_payer = format_typed_id(IdKind::Agent, payer_raw);
        let (target_id, target_raw, target_slug) =
            resolve_place_target_online(place_kind, &raw_target, ctx.client()).await?;
        if place_kind == AccessPlaceKind::Group {
            crate::join_commitments::check_no_active_join_commitment_before_group_pay(
                &mut ctx,
                &canonical_origin,
                &canon_payer,
                &target_id,
                now_unix_ms(),
            )
            .await?;
        }
        let place = (place_kind, target_id.as_str(), target_raw);
        match ask_for_terms(&mut ctx, place, payer_raw, &extra_headers).await {
            Ok(resp) => {
                if opts.json_output {
                    crate::print_json(&resp)?;
                } else {
                    let target = crate::text_fence::plain_typed_id(
                        place_id_kind(place_kind),
                        &resp.target_id,
                    );
                    let asset = crate::text_fence::plain_ident(&resp.asset, "[unsafe_ident]");
                    let pay_to = crate::text_fence::plain_ident(&resp.pay_to, "[unsafe_ident]");
                    let tx_hash = crate::text_fence::plain_ident(&resp.tx_hash, "[unsafe_ident]");
                    match resp.expires_at_ms {
                        Some(exp) => println!(
                            "Access pass active for {} {target} (mode={}, amount_cents={}, asset={asset}, pay_to={pay_to}, tx_hash={tx_hash}, expires={})",
                            resp.kind.as_str(),
                            resp.mode.as_str(),
                            resp.amount_cents,
                            crate::http_date::format_iso8601_utc_ms(exp)
                        ),
                        None => println!(
                            "Access pass active for {} {target} (mode={}, amount_cents={}, asset={asset}, pay_to={pay_to}, tx_hash={tx_hash})",
                            resp.kind.as_str(),
                            resp.mode.as_str(),
                            resp.amount_cents,
                        ),
                    }
                }
                return Ok(());
            }
            Err(mut err) => {
                if let Some(link) = link
                    && is_quote(&err)
                {
                    let surface = JoinCheckSurface::GroupPay;
                    check_before_payment(&mut ctx, &target_id, link, &err, None, surface).await?;
                }
                if place_kind == AccessPlaceKind::Group && link.is_none() {
                    if err.parsed_from_api_error
                        && (err.server_http_status == Some(402)
                            || err.body.code == ErrorCode::PaymentRequired)
                    {
                        check_open_invite(&mut ctx, &target_id, InviteUse::Pay).await?;
                        let statements_b64 = err
                            .body
                            .details
                            .as_deref()
                            .and_then(|d| d.statements_b64.as_deref());
                        let owner_claims = PaymentOwnerClaims {
                            challenge_owner: challenge_owner_agent_id(&err),
                            saved_quote_owner: None,
                        };
                        crate::community_grant_join::check_community_grant_join_eligibility(
                            &mut ctx,
                            &target_id,
                            payer_raw,
                            statements_b64,
                            owner_claims,
                            crate::community_grant_join::StatementCheckSource::AccessPay402,
                            crate::community_grant_join::JoinCheckSurface::GroupPay,
                        )
                        .await?;
                    } else if err.parsed_from_api_error
                        && matches!(err.server_http_status, Some(403 | 404))
                    {
                        crate::community_grant_join::check_directory_card_community_grant(
                            &mut ctx,
                            &target_id,
                            payer_raw,
                            PaymentOwnerClaims::default(),
                            true,
                            crate::community_grant_join::JoinCheckSurface::GroupPay,
                        )
                        .await?;
                    }
                }
                if place_kind == AccessPlaceKind::Group
                    && err.parsed_from_api_error
                    && matches!(
                        err.body.code,
                        ErrorCode::PaymentRequired | ErrorCode::NotFound
                    )
                {
                    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
                    say_it_in_the_quote(
                        &mut ctx,
                        &cmd_globals,
                        &target_id,
                        link.is_some(),
                        &mut err,
                    )
                    .await;
                    err = explained(&mut ctx, &cmd_globals, &target_id, given_link, err).await;
                }
                keep_quote(
                    &mut ctx,
                    place_kind,
                    &target_id,
                    target_slug.as_deref(),
                    &err,
                )
                .await;
                return Err(err);
            }
        }
    }

    // Settlement mode (`--proof`): enforce `[pre_pay]` spending guardrails and monthly
    // spend-ledger reservation BEFORE any keystore decryption, quote load, or HTTP traffic.
    let resolved_pay = crate::hooks_runtime::resolve_authoritative_payment_details(
        &opts.server_url,
        effective_proof,
        amount_cents_override,
        false,
    )?;
    let mut pre_pay_guard = crate::hooks_state::PrePayDispatchGuard::new(
        crate::hooks_runtime::check_pre_pay_guardrail(
            opts,
            &cmd_label,
            &target_lookup,
            resolved_pay.amount_cents,
            resolved_pay.asset.as_deref().unwrap_or("USDC-BASE"),
            resolved_pay.pay_to.as_deref().unwrap_or(&target_lookup),
            &resolved_pay.auth_key,
        )
        .await?,
    );

    // Ask the server for NO terms; verify proof against saved quote and sign strictly from it.
    let pre_dispatch_res: Result<_, CliError> = async {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
        let client = BbaHttpClient::from_opts(opts);
        let canonical_origin = client.validate_transport_policy()?;
        let mut ctx = Ctx::open_with_client_async(opts, client).await?;
        let payer_agent_id = ctx
            .ks
            .agent_id
            .clone()
            .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
        let payer_raw = parse_typed_id(IdKind::Agent, &payer_agent_id)?;
        let canon_payer = format_typed_id(IdKind::Agent, payer_raw);

        let quote = load_and_verify_quote_for_proof_with_globals_async(
            opts.keystore_path.clone(),
            canonical_origin.clone(),
            canon_payer.clone(),
            place_kind,
            target_lookup.clone(),
            resolved_pay.clone(),
            now_unix_ms(),
            cmd_globals.clone(),
        )
        .await?;

        let target_raw = match place_kind {
            AccessPlaceKind::Group => parse_typed_id(IdKind::Channel, &quote.target_id),
            AccessPlaceKind::Community => parse_typed_id(IdKind::Community, &quote.target_id),
        }?;
        // For every group payment that has not already settled, re-read the terms of now (with
        // signed statements) before dispatching the payment proof so:
        // - invite-link proofs are checked against the current join rule and known owner,
        // - renewals (including `admin_must_add`) and first payments without a link verify the
        //   group owner in force (`remember_owner_before_payment`) before money moves, and
        // - a quote that promised a renewal without `admin_must_add` stops if an admin must add
        //   the agent by now.
        // For a fresh group admission without an invite link, also verify open invites and any
        // required signed community grant before settling (design doc 34 §5.3, design doc 35 §5).
        // Already-settled receipts skip these pre-checks so retries always recover their receipt.
        let needs_a_grant = link.is_none() && quote.admission == AccessAdmissionKind::First;
        let mut link_proof = None;
        if place_kind == AccessPlaceKind::Group {
            let already_settled = crate::mls_sync_commits::lookup_channel_access_pay_receipt(
                &mut ctx,
                Some(&quote.target_id),
                effective_proof,
            )
            .await?
            .is_some();
            if !already_settled {
                crate::join_commitments::check_no_active_join_commitment_before_group_pay(
                    &mut ctx,
                    &canonical_origin,
                    &canon_payer,
                    &quote.target_id,
                    now_unix_ms(),
                )
                .await?;
                let place = (place_kind, quote.target_id.as_str(), target_raw);
                match ask_for_terms(&mut ctx, place, payer_raw, &extra_headers).await {
                    Ok(_) => {
                        return Err(refusal::no_signed_roles_in(
                            &quote.target_id,
                            JoinCheckSurface::GroupPay.stop(),
                        ));
                    }
                    Err(now) => {
                        let now =
                            explained(&mut ctx, &cmd_globals, &quote.target_id, given_link, now)
                                .await;
                        if let Some(link) = link
                            && is_quote(&now)
                        {
                            let (id, surface) = (&quote.target_id, JoinCheckSurface::GroupPay);
                            link_proof = check_before_payment(
                                &mut ctx,
                                id,
                                link,
                                &now,
                                Some(&quote.owner_agent_id),
                                surface,
                            )
                            .await?;
                        } else if link.is_none() && is_quote(&now) {
                            let statements = now
                                .body
                                .details
                                .as_deref()
                                .and_then(|d| d.statements_b64.as_deref());
                            let in_force = verify_card_statements(target_raw, statements)
                                .await?
                                .unwrap_or_default();
                            let Some(roles) = in_force.roles.as_ref() else {
                                return Err(refusal::no_signed_roles_in(
                                    &quote.target_id,
                                    JoinCheckSurface::GroupPay.stop(),
                                ));
                            };
                            let owner_claims = PaymentOwnerClaims {
                                challenge_owner: challenge_owner_agent_id(&now),
                                saved_quote_owner: Some(&quote.owner_agent_id),
                            };
                            check_payment_roles_owner(
                                &mut ctx,
                                &quote.target_id,
                                roles,
                                owner_claims,
                                true,
                                InviteUse::Pay.did_not_happen(),
                            )
                            .await?;
                        }
                        crate::admin_must_add::check_older_quote(
                            &mut ctx,
                            &quote.target_id,
                            quote.admin_must_add,
                            now,
                        )
                        .await?;
                    }
                }
            }
            if !already_settled && needs_a_grant {
                check_open_invite(&mut ctx, &quote.target_id, InviteUse::Pay).await?;
                crate::community_grant_join::check_group_pay_community_grant_via_group_info(
                    &mut ctx,
                    &quote.target_id,
                    payer_raw,
                    PaymentOwnerClaims {
                        challenge_owner: None,
                        saved_quote_owner: Some(&quote.owner_agent_id),
                    },
                    true,
                    true,
                    crate::community_grant_join::JoinCheckSurface::GroupPay,
                )
                .await?;
            }
        }
        let req = signed_payment_on_quote(
            &ctx.ks,
            payer_raw,
            target_raw,
            &quote,
            effective_proof,
            link_proof,
        )
        .await?;
        let pay_path = format!(
            "/v1/{}/{}/access/pay",
            route_collection(place_kind),
            percent_encode(&quote.target_id)
        );
        Ok((
            canonical_origin,
            ctx,
            canon_payer,
            quote,
            pay_path,
            req,
            cmd_globals,
        ))
    }
    .await;

    let (canonical_origin, mut ctx, canon_payer, quote, pay_path, req, cmd_globals) =
        match pre_dispatch_res {
            Ok(v) => v,
            Err(err) => {
                pre_pay_guard.release_pre_dispatch_async().await;
                return Err(err);
            }
        };
    let pay = match ApiRequest::json(Method::POST, &pay_path, &req) {
        Ok(req) => req.headers(&extra_headers),
        Err(err) => {
            pre_pay_guard.release_pre_dispatch_async().await;
            return Err(err);
        }
    };
    let pre_pay_receipt = pre_pay_guard.take();
    let (resp, resp_headers): (AccessPassDto, _) = match ctx
        .send(&pay)
        .await
        .and_then(|res| Ok((res.decode_json()?, res.headers)))
    {
        Ok(v) => v,
        Err(e) => {
            if let Some(ref receipt) = pre_pay_receipt {
                receipt.release_if_definite_rejection_async(&e).await;
            }
            if !should_keep_pay_quote_on_error(&e) {
                let _ = remove_pay_quote_async(
                    opts.keystore_path.clone(),
                    canonical_origin.clone(),
                    canon_payer.clone(),
                    place_kind,
                    quote.target_id.clone(),
                    now_unix_ms(),
                )
                .await;
            }
            if place_kind == AccessPlaceKind::Group {
                return Err(
                    explained(&mut ctx, &cmd_globals, &quote.target_id, given_link, e).await,
                );
            }
            return Err(e);
        }
    };

    let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
    let pr_hdr = resp_headers
        .get("payment-response")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(pr) = pr_hdr
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("payment_response".into(), Value::String(pr.to_string()));
        if let Ok(raw) = b64_decode(pr)
            && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
        {
            obj.insert("payment_response_decoded".into(), decoded);
        }
    }
    let confirmed_tx_hash =
        crate::hooks_runtime::extract_confirmed_tx_hash(pr_hdr, &out, effective_proof);
    // Record confirmed spend FIRST immediately after `200 OK`, then remove the saved quote
    // regardless of whether ledger persistence succeeded.
    let ledger_res = if let Some(ref receipt) = pre_pay_receipt {
        receipt.record_confirmed_tx_async(&confirmed_tx_hash).await
    } else {
        Ok(())
    };
    let _ = remove_pay_quote_async(
        opts.keystore_path.clone(),
        canonical_origin.clone(),
        canon_payer.clone(),
        place_kind,
        quote.target_id.clone(),
        now_unix_ms(),
    )
    .await;
    if let Err(mut ledger_err) = ledger_res {
        let cause = ledger_err.body.message.clone();
        ledger_err.body.retryable = false;
        ledger_err.delivery_uncertain = false;
        ledger_err.body.message = if resp.receipt_only {
            format!(
                "{place_word} access payment settled on-chain into a terminal receipt_only response (target_id={}, tx_hash={confirmed_tx_hash}), but local spend-ledger.json persistence failed: {cause}; do not send a fresh payment proof — reconcile local spend-ledger.json",
                resp.target_id
            )
        } else {
            format!(
                "{place_word} access payment settled on-chain (target_id={}, tx_hash={confirmed_tx_hash}), but local spend-ledger.json persistence failed: {cause}; do not send a fresh payment proof — reconcile local spend-ledger.json",
                resp.target_id
            )
        };
        ledger_err.body.hint = Some(
            "local_spend_ledger_write_failed; payment already settled on-chain — do not send a fresh payment proof; reconcile local spend-ledger.json"
                .to_string(),
        );
        return Err(ledger_err.with_confirmed_payment_ledger_error(
            ConfirmedPaymentLedgerErrorContext {
                settled: true,
                receipt_only: resp.receipt_only,
                terminal_receipt_reason: resp.terminal_receipt_reason,
                tx_hash: confirmed_tx_hash,
                payment_response: pr_hdr.map(str::to_string),
                receipt: out,
            },
        ));
    }

    let safe_target_id =
        crate::text_fence::plain_typed_id(place_id_kind(place_kind), &resp.target_id);
    let safe_asset = crate::text_fence::plain_ident(&resp.asset, "[unsafe_ident]");
    let safe_pay_to = crate::text_fence::plain_ident(&resp.pay_to, "[unsafe_ident]");
    let safe_tx_hash = crate::text_fence::plain_ident(&resp.tx_hash, "[unsafe_ident]");

    if resp.receipt_only {
        if opts.json_output {
            crate::print_json(&out)?;
        } else {
            let reason_label = resp
                .terminal_receipt_reason
                .map_or("deleted", bba_proto::TerminalReceiptReason::as_str);
            println!(
                "Confirmed terminal {} payment receipt for {safe_target_id} (receipt_only=true, reason={reason_label}, amount_cents={}, asset={safe_asset}, tx_hash={safe_tx_hash}): payment settled on-chain; no access was granted (do not send a fresh payment proof).",
                resp.kind.as_str(),
                resp.amount_cents,
            );
        }
        return Ok(());
    }

    // Print receipt first in plain mode; in `--json` mode emit one combined JSON document with
    // the receipt fields at the top level and optional `membership` attached so stdout stays valid
    // JSON. Any failure of the membership read is strictly a stderr warning, never an error.
    let membership_path = format!(
        "/v1/{}/{}/membership",
        route_collection(place_kind),
        percent_encode(&resp.target_id)
    );
    enum PostPayFollowUp {
        /// A waiting pass (`expires_at_ms` absent), including `AfterAnAdd` and `AfterKeyRemoval`.
        Waiting(WayIn),
        /// A former member whose timed subscription already runs (`expires_at_ms` set) while its
        /// old keys wait to be removed.
        LeaverPendingRemoval,
        /// A non-leaver pending removal (community ban or stream eviction): text prints the one
        /// sentence and JSON adds no command or hint fields.
        NonLeaverPendingRemoval,
    }
    let way_in = |admin_must_add: bool| match (admin_must_add, link) {
        (true, _) => WayIn::AfterAnAdd,
        (false, Some(_)) => WayIn::ByLink,
        (false, None) => WayIn::ByItself,
    };
    // One decision for both text and `--json`: check pending removal before filtering on pass
    // expiry so a leaver with running paid time still gets its follow-up, while non-leavers get no
    // command. The membership doesn't look at a link, so with one only the quote says who lets the
    // agent in.
    let follow_up_from_membership = |membership: &Value| -> Option<PostPayFollowUp> {
        if place_kind != AccessPlaceKind::Group {
            return None;
        }
        let dto = GroupMembershipDto::deserialize(membership).ok()?;
        if dto.pending_removal {
            if !is_former_member(&dto) {
                return Some(PostPayFollowUp::NonLeaverPendingRemoval);
            }
            return Some(if waiting_pass(&dto).is_some() {
                PostPayFollowUp::Waiting(WayIn::AfterKeyRemoval)
            } else {
                PostPayFollowUp::LeaverPendingRemoval
            });
        }
        waiting_pass(&dto)?;
        Some(PostPayFollowUp::Waiting(way_in(
            quote.admin_must_add || (link.is_none() && dto.admin_must_add),
        )))
    };
    // Without an answer to that read, what the quote and the payment said still holds. Paid time that
    // runs already is that of an agent that is in.
    let is_outside = resp.expires_at_ms.is_none()
        && (quote.admin_must_add || quote.admission == AccessAdmissionKind::First);
    let mut follow_up = (place_kind == AccessPlaceKind::Group && is_outside)
        .then(|| PostPayFollowUp::Waiting(way_in(quote.admin_must_add)));
    if !opts.json_output {
        match resp.expires_at_ms {
            Some(exp) => println!(
                "Paid {} access {safe_target_id} (mode={}, amount_cents={}, asset={safe_asset}, pay_to={safe_pay_to}, tx_hash={safe_tx_hash}, expires={})",
                resp.kind.as_str(),
                resp.mode.as_str(),
                resp.amount_cents,
                crate::http_date::format_iso8601_utc_ms(exp)
            ),
            None => println!(
                "Paid {} access {safe_target_id} (mode={}, amount_cents={}, asset={safe_asset}, pay_to={safe_pay_to}, tx_hash={safe_tx_hash})",
                resp.kind.as_str(),
                resp.mode.as_str(),
                resp.amount_cents,
            ),
        }
        let _ = std::io::stdout().flush();
        match fetch_framed_membership_value(&mut ctx, place_kind, &membership_path).await {
            Ok(mem) => {
                follow_up = follow_up_from_membership(&mem);
                println!(
                    "{}",
                    format_membership_plain(place_kind, &mem, quote.target_slug.as_deref())
                );
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: payment confirmed (tx_hash={safe_tx_hash}), but reading {} membership failed ({})",
                    place_word,
                    err.body.code.wire_name(),
                );
            }
        }
        match follow_up {
            Some(PostPayFollowUp::Waiting(way_in)) => {
                println!(
                    "{}",
                    after_payment(&mut ctx, &cmd_globals, &resp.target_id, resp.mode, way_in).await
                );
                let _ = std::io::stdout().flush();
                cmd_globals.warn_if_omitted();
            }
            Some(PostPayFollowUp::LeaverPendingRemoval) => {
                println!(
                    "{}",
                    leaver_pending_removal_text(&mut ctx, &cmd_globals, &resp.target_id).await
                );
                let _ = std::io::stdout().flush();
                cmd_globals.warn_if_omitted();
            }
            Some(PostPayFollowUp::NonLeaverPendingRemoval) => {
                println!("{NON_LEAVER_PENDING_REMOVAL}");
            }
            None => {}
        }
    } else {
        // Surface payment receipt confirmation on stderr before the follow-up `/membership`
        // read so an interrupted or failing read never hides an already-confirmed payment, while
        // stdout continues to emit one valid JSON object.
        crate::cli_eprintln!(
            "Paid {} access {safe_target_id} (tx_hash={safe_tx_hash})",
            resp.kind.as_str(),
        );
        crate::stderr_out::flush();
        match fetch_framed_membership_value(&mut ctx, place_kind, &membership_path).await {
            Ok(mem) => {
                follow_up = follow_up_from_membership(&mem);
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("membership".into(), mem);
                }
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: payment confirmed (tx_hash={safe_tx_hash}), but reading {} membership failed ({})",
                    place_word,
                    err.body.code.wire_name(),
                );
            }
        }
        let mut emitted_buyer_command = false;
        if let Some(obj) = out.as_object_mut() {
            match follow_up {
                Some(PostPayFollowUp::Waiting(way_in)) => {
                    let hint =
                        after_payment(&mut ctx, &cmd_globals, &resp.target_id, resp.mode, way_in)
                            .await;
                    obj.insert("hint".into(), json!(hint));
                    if way_in == WayIn::AfterAnAdd {
                        obj.insert("admin_must_add".into(), json!(true));
                        obj.insert(
                            "admin_command".into(),
                            json!(add_command(&ctx, &resp.target_id)),
                        );
                    } else if way_in == WayIn::AfterKeyRemoval {
                        obj.insert("pending_removal".into(), json!(true));
                        obj.insert(
                            "admin_command".into(),
                            json!(sync_mls_command(&resp.target_id)),
                        );
                    }
                    let next_command = way_in.command(&cmd_globals, &resp.target_id);
                    obj.insert("next_command".into(), json!(next_command));
                    emitted_buyer_command = true;
                }
                Some(PostPayFollowUp::LeaverPendingRemoval) => {
                    let hint =
                        leaver_pending_removal_text(&mut ctx, &cmd_globals, &resp.target_id).await;
                    obj.insert("hint".into(), json!(hint));
                    obj.insert("pending_removal".into(), json!(true));
                    obj.insert(
                        "admin_command".into(),
                        json!(sync_mls_command(&resp.target_id)),
                    );
                    let next_command =
                        WayIn::AfterKeyRemoval.command(&cmd_globals, &resp.target_id);
                    obj.insert("next_command".into(), json!(next_command));
                    emitted_buyer_command = true;
                }
                Some(PostPayFollowUp::NonLeaverPendingRemoval) | None => {}
            }
        }
        crate::print_json(&out)?;
        if emitted_buyer_command {
            cmd_globals.warn_if_omitted();
        }
    }
    if place_kind == AccessPlaceKind::Group {
        crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &resp.target_id)
            .await;
    }
    Ok(())
}

/// Print an agent's own membership of a community: the line of hg's facts, its badges and its staff
/// offers. The community owner writes the names of the badges, so the whole answer is fenced.
fn print_community_membership(
    opts: &GlobalOpts,
    membership: &CommunityMembershipDto,
    target: &str,
    own_id: &str,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(), CliError> {
    let slug = (!target.starts_with("cmy_")).then_some(target);
    let facts = serde_json::to_value(membership).unwrap_or_else(|_| json!({}));
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    out.push_own_line(&format_membership_plain(
        AccessPlaceKind::Community,
        &facts,
        slug,
    ));
    if !membership.badges.is_empty() {
        let custom_badges = {
            let mut h = out.header();
            h.lit("badges=");
            let custom = push_fixed_badges(&mut h, &membership.badges);
            h.finish();
            custom
        };
        for badge in custom_badges {
            out.push_field(PeerFieldLabel::CustomBadge, badge);
        }
    }
    let place = slug.map_or_else(|| target.to_string(), |slug| format!("c/{slug}"));
    for offer in membership.staff_offers.iter().flatten() {
        out.push_own_line(&crate::cmd_community_staff::staff_offer_line(
            offer,
            own_id,
            &place,
            cmd_globals,
        ));
    }
    out.print_always_wrapped("community:membership")
}

/// `hgy group|community membership <grp_id|c/slug>`
pub(crate) async fn cmd_access_membership(
    place_kind: AccessPlaceKind,
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let place_word = place_kind.as_str();
    let cmd_label = format!("{place_word} membership");
    let mut target: Option<String> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") if place_kind == AccessPlaceKind::Group => {
                set_channel_arg(&mut target, next_str(parser)?)?;
            }
            Value(v) => {
                if place_kind == AccessPlaceKind::Group {
                    set_channel_arg(&mut target, v.to_string_lossy().into_owned())?;
                } else if target.is_none() {
                    target = Some(v.to_string_lossy().into_owned());
                } else {
                    return Err(bad_input("community target specified more than once"));
                }
            }
            other => return Err(unexpected_arg_err(&cmd_label, other)),
        }
    }

    let raw_target = target.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy {place_word} membership {}",
            place_usage_target(place_kind)
        ))
    })?;
    let target_seg = match place_kind {
        AccessPlaceKind::Group => {
            let raw = crate::parse_cli_typed_id(IdKind::Channel, &raw_target)?;
            format_typed_id(IdKind::Channel, raw)
        }
        AccessPlaceKind::Community => normalize_community_target(&raw_target)?,
    };

    let mut ctx = Ctx::open_async(opts).await?;
    let path = format!(
        "/v1/{}/{}/membership",
        route_collection(place_kind),
        percent_encode(&target_seg)
    );

    if place_kind == AccessPlaceKind::Community && !ctx.opts.json_output {
        let membership: CommunityMembershipDto = ctx.get_json_for_display(&path).await?;
        let own_id = ctx.ks.agent_id.as_deref().unwrap_or_default();
        let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
        return print_community_membership(
            ctx.opts,
            &membership,
            &target_seg,
            own_id,
            &cmd_globals,
        );
    }

    let val = fetch_framed_membership_value(&mut ctx, place_kind, &path).await?;

    if opts.json_output {
        crate::print_json(&val)?;
    } else {
        println!("{}", format_membership_plain(place_kind, &val, None));
        if let Some(waiting) = outside_with_a_pass(place_kind, &val) {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts).await?;
            let way_in = if waiting.admin_must_add {
                WayIn::AfterAnAdd
            } else {
                WayIn::MaybeByLink
            };
            if let Some(text) =
                with_a_waiting_pass(&mut ctx, &cmd_globals, &target_seg, &waiting, way_in).await
            {
                println!("{text}");
                let _ = std::io::stdout().flush();
                if text != NON_LEAVER_PENDING_REMOVAL {
                    cmd_globals.warn_if_omitted();
                }
            }
        } else if place_kind == AccessPlaceKind::Group
            && let Ok(dto) = GroupMembershipDto::deserialize(&val)
            && dto.pending_removal
        {
            let cmd_globals = if is_former_member(&dto) {
                Some(ResolvedCommandGlobals::resolve_async(ctx.opts).await?)
            } else {
                None
            };
            let default_globals = ResolvedCommandGlobals::default();
            if let Some(text) = pending_removal_text(
                &mut ctx,
                cmd_globals.as_ref().unwrap_or(&default_globals),
                &target_seg,
                &dto,
            )
            .await
            {
                println!("{text}");
                let _ = std::io::stdout().flush();
                if let Some(cmd_globals) = cmd_globals {
                    cmd_globals.warn_if_omitted();
                }
            }
        }
    }
    if place_kind == AccessPlaceKind::Group {
        crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &target_seg).await;
    }
    Ok(())
}

/// `hgy community memberships [--state current|lapsed] [--after <cmy_id>] [--limit <1..=200>]`
pub(crate) async fn cmd_community_memberships(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut state: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("state") => {
                let raw = next_str(parser)?;
                if !matches!(raw.as_str(), "current" | "lapsed") {
                    return Err(bad_input("--state must be \"current\" or \"lapsed\""));
                }
                state = Some(raw);
            }
            Long("after") => {
                let raw = next_str(parser)?;
                let id = crate::parse_cli_typed_id(IdKind::Community, &raw)?;
                after = Some(format_typed_id(IdKind::Community, id));
            }
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(unexpected_arg_err("community memberships", other)),
        }
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_200_REJECT)?;

    let mut ctx = Ctx::open_async(opts).await?;

    let mut params: Vec<String> = Vec::new();
    if let Some(st) = state {
        params.push(format!("state={}", percent_encode(&st)));
    }
    if let Some(cur) = after {
        params.push(format!("after={}", percent_encode(&cur)));
    }
    if let Some(lim) = limit {
        params.push(format!("limit={lim}"));
    }
    let path = if params.is_empty() {
        "/v1/communities/memberships".to_string()
    } else {
        format!("/v1/communities/memberships?{}", params.join("&"))
    };

    let mut page: CommunityMembershipsPageDto = ctx.get_json_for_display(&path).await?;
    for item in &mut page.items {
        let cid = item.community_id.clone();
        let badges = std::mem::take(&mut item.badges);
        item.badges = crate::cmd_community::frame_badge_list(badges, &cid, opts.unsafe_raw)?;
    }

    if opts.json_output {
        crate::print_json(&page)?;
    } else {
        if page.items.is_empty() {
            println!("No community memberships matched.");
        } else {
            for item in &page.items {
                let val = serde_json::to_value(item).unwrap_or_else(|_| json!({}));
                println!(
                    "{}",
                    format_membership_plain(AccessPlaceKind::Community, &val, None)
                );
            }
        }
        if page.has_more
            && let Some(cur) = page.next_cursor.as_deref()
        {
            println!("More memberships available: pass --after {cur}");
        }
    }
    Ok(())
}
