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

use crate::client::{BbaHttpClient, CliError, ConfirmedPaymentLedgerErrorContext, percent_encode};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_community::{fresh_v2_nonce, normalize_community_target, now_unix_ms};
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::pay_quotes::{
    extract_saved_quote_from_402, load_and_verify_quote_for_proof, remove_pay_quote,
    save_pay_quote, should_keep_pay_quote_on_error,
};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase, unexpected_arg_err,
};
use bba_crypto::{
    AccessPayV2SignInput, AccessPriceV2SignInput, canonical_access_pay_v2_bytes,
    canonical_access_price_v2_bytes,
};
use bba_proto::{
    AccessExistingMembersPolicy, AccessPassDto, AccessPlaceKind, AccessPriceDto, CipherSuiteId,
    CommunityMembershipDto, CommunityMembershipsPageDto, CommunityStaffOfferDto, CommunityViewDto,
    ErrorCode, GroupMembershipDto, GroupPayMode, IdKind, PayAccessRequestDto,
    SetAccessPriceRequestDto, ToFollowersStreamDto, WIRE_PROTOCOL_VERSION_V2, b64_decode,
    b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::sanitize_pure_text;
use lexopt::prelude::*;
use serde_json::{Value, json};
use std::io::Write as _;

fn sanitize_single_line_warning(raw: &str) -> String {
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
            let raw = crate::parse_cli_typed_id(IdKind::Channel, raw_target)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Ok((format_typed_id(IdKind::Channel, raw), raw, None))
        }
        AccessPlaceKind::Community => {
            let norm = normalize_community_target(raw_target)?;
            if norm.starts_with("cmy_") {
                let raw = crate::parse_cli_typed_id(IdKind::Community, &norm)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
                Ok((format_typed_id(IdKind::Community, raw), raw, None))
            } else {
                let view: CommunityViewDto = client
                    .get_json(&format!("/v1/communities/{}", percent_encode(&norm)), None)
                    .await?;
                let raw = parse_typed_id(IdKind::Community, &view.community.community_id)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
                Ok((
                    format_typed_id(IdKind::Community, raw),
                    raw,
                    Some(view.community.slug),
                ))
            }
        }
    }
}

/// `hgy group|community price <grp_id|c/slug> (--free | --pay-to-join <cents> | --subscription <cents> --period-days <n>) [--asset USDC|USDC-BASE] [--grandfather | --notice-days <n>] [--expected-version <n>]`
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") if place_kind == AccessPlaceKind::Group => {
                set_channel_arg(&mut target, next_str(parser)?)?;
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
            let _ = crate::parse_cli_typed_id(IdKind::Channel, &raw_target)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        }
        AccessPlaceKind::Community => {
            let _ = normalize_community_target(&raw_target)?;
        }
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let (target_id, target_raw, _) =
        resolve_place_target_online(place_kind, &raw_target, &client).await?;
    // A followers-only stream charges by subscription only (`free` or `paid_subscription`);
    // check the caller's stream BEFORE signing so `--pay-to-join` fails fast with no signature.
    if place_kind == AccessPlaceKind::Group
        && mode == GroupPayMode::PayToJoin
        && let Ok(stream) = client
            .authed_get_json::<ToFollowersStreamDto>(
                &format!("/v1/agents/{}/to-followers", percent_encode(&agent_id_str)),
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await
        && parse_typed_id(IdKind::Channel, &stream.group_id).ok() == Some(target_raw)
    {
        let mut err = CliError::local(
            ErrorCode::InvalidInput,
            "a followers-only stream charges by subscription only; use --subscription <cents> --period-days <days> or --free",
        );
        err.body.hint = Some("stream_subscription_only".to_string());
        return Err(err);
    }
    let path = format!(
        "/v1/{}/{}/price",
        route_collection(place_kind),
        percent_encode(&target_id)
    );

    let send_once = |expected_version: u64,
                     ks: &mut crate::keystore::LocalKeystoreState|
     -> Result<SetAccessPriceRequestDto, CliError> {
        let signed_at_ms = now_unix_ms();
        let client_nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_access_price_v2_bytes(&AccessPriceV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: agent_raw,
            kind: place_kind.direct_pay_kind().as_u8(),
            target_id: target_raw,
            expected_version,
            mode,
            price_cents,
            asset: &effective_asset,
            period_days,
            existing_members,
            notice_period_days: notice_days,
            signed_at_ms,
            client_nonce: &client_nonce,
        });
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        Ok(SetAccessPriceRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            expected_version,
            mode,
            price_cents,
            asset: effective_asset.clone(),
            period_days,
            existing_members,
            notice_period_days: notice_days,
            signed_at_ms,
            client_nonce_b64: b64_encode(&client_nonce),
            signature_b64: b64_encode(&sig),
        })
    };

    let initial_version = expected_version_override.unwrap_or(0);
    let req = send_once(initial_version, &mut ks)?;
    let resp: AccessPriceDto = match client
        .authed_put_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(v) => v,
        Err(err)
            if expected_version_override.is_none()
                && err.parsed_from_api_error
                && err.body.code == ErrorCode::StaleVersion
                && err.body.details.as_ref().and_then(|d| d.object.as_deref())
                    == Some("access_price") =>
        {
            let cur_ver = err
                .body
                .details
                .as_ref()
                .and_then(|d| d.current_version.as_deref())
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or(err)?;
            let retry_req = send_once(cur_ver, &mut ks)?;
            client
                .authed_put_json(&path, &retry_req, &mut ks, &opts.keystore_path, pass)
                .await?
        }
        Err(err) => return Err(err),
    };

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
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
    client: &BbaHttpClient,
    place_kind: AccessPlaceKind,
    path: &str,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
) -> Result<Value, CliError> {
    match place_kind {
        AccessPlaceKind::Group => {
            let dto: GroupMembershipDto = client
                .authed_get_json(path, ks, &opts.keystore_path, pass)
                .await?;
            Ok(serde_json::to_value(&dto).unwrap_or_else(|_| json!({})))
        }
        AccessPlaceKind::Community => {
            let dto: CommunityMembershipDto = client
                .authed_get_json(path, ks, &opts.keystore_path, pass)
                .await?;
            let dto = frame_community_membership_dto(dto, opts.unsafe_raw)?;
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
    if let Some(until) = val.get("notice_until_ms").and_then(Value::as_u64) {
        line.push_str(&format!(
            ", notice_until={}",
            crate::http_date::format_iso8601_utc_ms(until)
        ));
    }
    line.push(')');
    line
}

/// `hgy group|community pay <grp_id|c/slug> [--proof <payload>] [--invite-token <grpinv_...>] [--amount-cents <n>]`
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
    let mut amount_cents_override: Option<u64> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") if place_kind == AccessPlaceKind::Group => {
                set_channel_arg(&mut target, next_str(parser)?)?;
            }
            Long("proof") => proof = Some(next_str(parser)?),
            Long("invite-token") if place_kind == AccessPlaceKind::Group => {
                invite_token = Some(next_str(parser)?);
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
            let raw = crate::parse_cli_typed_id(IdKind::Channel, &raw_target)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            format_typed_id(IdKind::Channel, raw)
        }
        AccessPlaceKind::Community => normalize_community_target(&raw_target)?,
    };
    let effective_proof = proof.as_deref().map(str::trim).unwrap_or("");
    let mut extra_headers: Vec<(&str, &str)> = Vec::new();
    if let Some(ref tok) = invite_token {
        extra_headers.push(("x-bba-invite-token", tok.as_str()));
    }

    // Discovery mode (no `--proof`): ask server for `402` challenge and save it as the quote.
    if effective_proof.is_empty() {
        let client = BbaHttpClient::from_opts(opts);
        let canonical_origin = client.validate_transport_policy()?;
        let pass = require_passphrase(opts)?;
        let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
        let payer_agent_id = ks
            .agent_id
            .clone()
            .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
        let payer_raw = parse_typed_id(IdKind::Agent, &payer_agent_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let canon_payer = format_typed_id(IdKind::Agent, payer_raw);
        let (target_id, target_raw, target_slug) =
            resolve_place_target_online(place_kind, &raw_target, &client).await?;
        let signed_at_ms = now_unix_ms();
        let client_nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_access_pay_v2_bytes(&AccessPayV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: payer_raw,
            kind: place_kind.direct_pay_kind().as_u8(),
            target_id: target_raw,
            payment_proof: "",
            expected_pay_mode: None,
            expected_period_days: None,
            expected_owner_agent_id: None,
            expected_price_version: None,
            admission: None,
            expected_membership_rev: None,
            rules_version: 0,
            signed_at_ms,
            client_nonce: &client_nonce,
        });
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let req = PayAccessRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            payment_proof: None,
            expected_pay_mode: None,
            expected_period_days: None,
            expected_owner_agent_id: None,
            expected_price_version: None,
            admission: None,
            expected_membership_rev: None,
            rules_version: 0,
            signed_at_ms,
            client_nonce_b64: b64_encode(&client_nonce),
            signature_b64: b64_encode(&sig),
        };
        let path = format!(
            "/v1/{}/{}/access/pay",
            route_collection(place_kind),
            percent_encode(&target_id)
        );
        match client
            .authed_post_json_with_headers_and_response::<_, AccessPassDto>(
                &path,
                &req,
                &extra_headers,
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await
        {
            Ok((resp, _)) => {
                if opts.json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).unwrap_or_default()
                    );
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
            Err(err) => {
                let now_ms = now_unix_ms();
                if let Some(quote) = extract_saved_quote_from_402(
                    &canonical_origin,
                    &canon_payer,
                    place_kind,
                    &target_id,
                    target_slug.as_deref(),
                    &err,
                    now_ms,
                ) && let Err(save_err) = save_pay_quote(&opts.keystore_path, quote, now_ms)
                {
                    crate::cli_eprintln!(
                        "warning: received 402 payment quote for {target_id}, but failed saving pay-quotes.json: {}",
                        sanitize_single_line_warning(&save_err.body.message)
                    );
                }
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
    let client = BbaHttpClient::from_opts(opts);
    let canonical_origin = client.validate_transport_policy()?;
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let payer_agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
    let payer_raw = parse_typed_id(IdKind::Agent, &payer_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canon_payer = format_typed_id(IdKind::Agent, payer_raw);

    let quote = load_and_verify_quote_for_proof(
        &opts.keystore_path,
        &canonical_origin,
        &canon_payer,
        place_kind,
        &target_lookup,
        &resolved_pay,
        now_unix_ms(),
    )?;

    let target_raw = match place_kind {
        AccessPlaceKind::Group => parse_typed_id(IdKind::Channel, &quote.target_id),
        AccessPlaceKind::Community => parse_typed_id(IdKind::Community, &quote.target_id),
    }
    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let owner_raw = parse_typed_id(IdKind::Agent, &quote.owner_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let rev_u64 = quote
        .membership_rev
        .parse::<u64>()
        .map_err(|_| bad_input("saved quote carries invalid membership_rev"))?;
    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_access_pay_v2_bytes(&AccessPayV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: payer_raw,
        kind: place_kind.direct_pay_kind().as_u8(),
        target_id: target_raw,
        payment_proof: effective_proof,
        expected_pay_mode: Some(quote.mode),
        expected_period_days: quote.period_days,
        expected_owner_agent_id: Some(owner_raw),
        expected_price_version: Some(quote.price_version),
        admission: Some(quote.admission),
        expected_membership_rev: Some(rev_u64),
        rules_version: quote.rules_version,
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = PayAccessRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        payment_proof: Some(effective_proof.to_string()),
        expected_pay_mode: Some(quote.mode),
        expected_period_days: quote.period_days,
        expected_owner_agent_id: Some(quote.owner_agent_id.clone()),
        expected_price_version: Some(quote.price_version),
        admission: Some(quote.admission),
        expected_membership_rev: Some(quote.membership_rev.clone()),
        rules_version: quote.rules_version,
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        signature_b64: b64_encode(&sig),
    };
    let pre_pay_receipt = pre_pay_guard.take();

    let pay_path = format!(
        "/v1/{}/{}/access/pay",
        route_collection(place_kind),
        percent_encode(&quote.target_id)
    );
    let (resp, resp_headers): (AccessPassDto, _) = match client
        .authed_post_json_with_headers_and_response(
            &pay_path,
            &req,
            &extra_headers,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            if let Some(ref receipt) = pre_pay_receipt {
                receipt.release_if_definite_rejection(&e);
            }
            if !should_keep_pay_quote_on_error(&e) {
                let _ = remove_pay_quote(
                    &opts.keystore_path,
                    &canonical_origin,
                    &canon_payer,
                    place_kind,
                    &quote.target_id,
                    now_unix_ms(),
                );
            }
            return Err(e);
        }
    };

    // Definitive settlement received: remove the saved quote.
    let _ = remove_pay_quote(
        &opts.keystore_path,
        &canonical_origin,
        &canon_payer,
        place_kind,
        &quote.target_id,
        now_unix_ms(),
    );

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
    if let Some(ref receipt) = pre_pay_receipt
        && let Err(mut ledger_err) = receipt.record_confirmed_tx(&confirmed_tx_hash)
    {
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
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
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
        match fetch_framed_membership_value(
            &client,
            place_kind,
            &membership_path,
            &mut ks,
            opts,
            pass,
        )
        .await
        {
            Ok(mem) => println!(
                "{}",
                format_membership_plain(place_kind, &mem, quote.target_slug.as_deref())
            ),
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: payment confirmed (tx_hash={safe_tx_hash}), but reading {} membership failed ({})",
                    place_word,
                    err.body.code.wire_name(),
                );
            }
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
        match fetch_framed_membership_value(
            &client,
            place_kind,
            &membership_path,
            &mut ks,
            opts,
            pass,
        )
        .await
        {
            Ok(mem) => {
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
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    }
    Ok(())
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
            let raw = crate::parse_cli_typed_id(IdKind::Channel, &raw_target)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            format_typed_id(IdKind::Channel, raw)
        }
        AccessPlaceKind::Community => normalize_community_target(&raw_target)?,
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let path = format!(
        "/v1/{}/{}/membership",
        route_collection(place_kind),
        percent_encode(&target_seg)
    );

    let val =
        fetch_framed_membership_value(&client, place_kind, &path, &mut ks, opts, pass).await?;

    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
    } else {
        let fallback_slug =
            if place_kind == AccessPlaceKind::Community && !target_seg.starts_with("cmy_") {
                Some(target_seg.as_str())
            } else {
                None
            };
        println!(
            "{}",
            format_membership_plain(place_kind, &val, fallback_slug)
        );
        let offers: Vec<CommunityStaffOfferDto> = val
            .get("staff_offers")
            .cloned()
            .and_then(|offers| serde_json::from_value(offers).ok())
            .unwrap_or_default();
        let own_id = ks.agent_id.as_deref().unwrap_or_default();
        let place = fallback_slug.map_or_else(|| target_seg.clone(), |slug| format!("c/{slug}"));
        for offer in &offers {
            println!(
                "{}",
                crate::cmd_community_staff::staff_offer_line(offer, own_id, &place)
            );
        }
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("state") => {
                let raw = next_str(parser)?;
                if !matches!(raw.as_str(), "current" | "lapsed") {
                    return Err(bad_input("--state must be \"current\" or \"lapsed\""));
                }
                state = Some(raw);
            }
            Long("after") => {
                let raw = next_str(parser)?;
                let id = crate::parse_cli_typed_id(IdKind::Community, &raw)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
                after = Some(format_typed_id(IdKind::Community, id));
            }
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(unexpected_arg_err("community memberships", other)),
        }
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_200_REJECT)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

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

    let mut page: CommunityMembershipsPageDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;
    for item in &mut page.items {
        let cid = item.community_id.clone();
        let badges = std::mem::take(&mut item.badges);
        item.badges = crate::cmd_community::frame_badge_list(badges, &cid, opts.unsafe_raw)?;
    }

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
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
