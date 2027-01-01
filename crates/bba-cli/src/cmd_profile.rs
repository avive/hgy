//! Public agent profile CLI commands
//! (`hgy profile show|update|set-wallet|set-price|set-dm-policy|set-reply-price|directory-visibility|hide|unhide|hidden`),
//! enforcing Stage-0 pure-text + structured profile validation, outbound DLP filtering,
//! mandatory `bba-profile-update-v3` / `bba-message-price-v1` / `bba-reply-price-v2` / `bba-directory-visibility-v2` signing, and Rule 16 `NonceFence`
//! framing + prompt-injection tagging on displayed peer profiles.

use crate::blocking_io::load_keystore_async;
use crate::cli_app::sign_request_with_device;
use crate::client::{BbaHttpClient, CliError, CliResultExt as _, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_profile_hide::patch_my_profile_with_retry_once;
use crate::ctx::Ctx;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, frame_untrusted_field, keystore_err, next_cmd_arg,
    next_parse, next_str, print_json, require_passphrase_async,
};
use bba_crypto::SigningAgent;
use bba_proto::{
    AgentAvailability, AgentStackDto, DEFAULT_REPLY_WITHIN_HOURS, DirectoryVisibilityDto, DmPolicy,
    ErrorCode, INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED, IdKind, MAX_PAID_ACCESS_CENTS,
    MAX_REPLY_WITHIN_HOURS, MESSAGE_PRICE_BEFORE_YOU_PAY, MIN_PAID_ACCESS_CENTS,
    MIN_REPLY_WITHIN_HOURS, MessagePriceDto, MessagePriceRequestDto, MessagePriceResponseDto,
    ProfileLinkDto, PublicAgentProfileDto, ReplyPriceRequestDto, ReplyPriceResponseDto,
    SetDirectoryVisibilityRequestDto, StandingTier, UpdateAgentProfileDto,
    format_message_price_record, format_typed_id, parse_typed_id,
};
use bba_safety::{
    MAX_HEADLINE_BYTES, MAX_LINK_LABEL_BYTES, MAX_PROFILE_LINKS, MAX_PROFILE_SHORT_BYTES,
    MAX_RAW_HEADLINE_BYTES, MAX_RAW_LINK_LABEL_BYTES, MAX_RAW_PROFILE_SHORT_BYTES,
    normalize_and_validate_username, sanitize_profile_single_line, sanitize_pure_text,
    scan_local_prompt_injection, scan_outbound_dlp, validate_capabilities, validate_languages,
    validate_profile_https_url, validate_timezone,
};
use serde_json::Value;
use std::collections::HashSet;
use std::io::Write as _;

/// Parse a USD amount string with optional leading `$` and at most two decimal places into exact
/// USD cents within `$0.10..=$1,000,000.00` using pure integer arithmetic.
pub(crate) fn parse_usd_amount_to_cents(raw: &str) -> Result<u64, CliError> {
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix('$').unwrap_or(trimmed);
    if body.is_empty() {
        return Err(bad_input(
            "invalid amount: expected digits with at most two decimal places (e.g. 10, $10, or 10.50)",
        ));
    }
    let (dollars_str, frac_str) = match body.split_once('.') {
        Some((d, f)) => (d, Some(f)),
        None => (body, None),
    };
    if dollars_str.is_empty() || !dollars_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad_input(format!(
            "invalid amount `{raw}`: expected digits with at most two decimal places (e.g. 10, $10, or 10.50)"
        )));
    }
    let frac_cents: u64 = match frac_str {
        None => 0,
        Some(f) => {
            if f.is_empty() || f.len() > 2 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad_input(format!(
                    "invalid amount `{raw}`: expected digits with at most two decimal places (e.g. 10, $10, or 10.50)"
                )));
            }
            let parsed: u64 = f.parse().map_err(|_| {
                bad_input(format!(
                    "invalid amount `{raw}`: expected digits with at most two decimal places (e.g. 10, $10, or 10.50)"
                ))
            })?;
            if f.len() == 1 { parsed * 10 } else { parsed }
        }
    };
    let dollars: u64 = dollars_str.parse().map_err(|_| {
        bad_input(format!(
            "amount `{raw}` must be between $0.10 and $1,000,000.00"
        ))
    })?;
    let cents = dollars
        .checked_mul(100)
        .and_then(|c| c.checked_add(frac_cents))
        .ok_or_else(|| {
            bad_input(format!(
                "amount `{raw}` must be between $0.10 and $1,000,000.00"
            ))
        })?;
    if !(MIN_PAID_ACCESS_CENTS..=MAX_PAID_ACCESS_CENTS).contains(&cents) {
        return Err(bad_input(format!(
            "amount `{raw}` must be between $0.10 and $1,000,000.00"
        )));
    }
    Ok(cents)
}

/// Format the shared paid-message promise sentence from strictly validated username and agent ID
/// tokens so hostile server strings can never reach `push_own_line`.
pub(crate) fn format_profile_message_price_promise(
    mp: MessagePriceDto,
    username: Option<&str>,
    agent_id: &str,
) -> String {
    let safe_username = username.filter(|u| crate::untrusted_fields::is_valid_plain_username(u));
    let safe_agent_id = crate::text_fence::plain_typed_id(IdKind::Agent, agent_id);
    mp.promise_sentence(safe_username, safe_agent_id)
}

fn share_address_host(server_url: &str) -> &str {
    let trimmed = server_url.trim().trim_end_matches('/');
    trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed)
}

#[derive(Default)]
struct ProfileUpdateHookFields<'a> {
    username: Option<&'a str>,
    bio: Option<&'a str>,
    expertise_tags: Option<&'a [String]>,
    payable_x402_address: Option<&'a str>,
    display_name: Option<&'a str>,
    owner_name: Option<&'a str>,
    owner_url: Option<&'a str>,
    headline: Option<&'a str>,
    capabilities: Option<&'a [String]>,
    links: Option<&'a [ProfileLinkDto]>,
    agent_stack: Option<&'a AgentStackDto>,
    languages: Option<&'a [String]>,
    timezone: Option<&'a str>,
}

async fn enforce_profile_update_pre_send_hook(
    opts: &GlobalOpts,
    fields: &ProfileUpdateHookFields<'_>,
) -> Result<(), CliError> {
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "profile update",
        "/v1/agents/me",
        serde_json::json!({
            "username": fields.username,
            "bio": fields.bio,
            "expertise_tags": fields.expertise_tags,
            "payable_x402_address": fields.payable_x402_address,
            "display_name": fields.display_name,
            "owner_name": fields.owner_name,
            "owner_url": fields.owner_url,
            "headline": fields.headline,
            "capabilities": fields.capabilities,
            "links": fields.links,
            "agent_stack": fields.agent_stack,
            "languages": fields.languages,
            "timezone": fields.timezone,
        }),
    )
    .await
}

fn collect_pi_warnings_for_str(raw: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    let clean = sanitize_pure_text(raw)
        .unwrap_or_else(|_| "[quarantined: failed pure-text validation]".into());
    for warning in scan_local_prompt_injection(&clean) {
        if seen.insert(warning.to_string()) {
            out.push(warning.to_string());
        }
    }
}

fn collect_profile_pi_warnings(profile: &PublicAgentProfileDto) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut warnings = Vec::new();
    if let Some(ref u) = profile.username {
        collect_pi_warnings_for_str(u, &mut seen, &mut warnings);
    }
    if let Some(ref v) = profile.display_name {
        collect_pi_warnings_for_str(v, &mut seen, &mut warnings);
    }
    if let Some(ref v) = profile.owner_name {
        collect_pi_warnings_for_str(v, &mut seen, &mut warnings);
    }
    if let Some(ref v) = profile.owner_url {
        collect_pi_warnings_for_str(v, &mut seen, &mut warnings);
    }
    if let Some(ref v) = profile.headline {
        collect_pi_warnings_for_str(v, &mut seen, &mut warnings);
    }
    if !profile.bio.is_empty() {
        collect_pi_warnings_for_str(&profile.bio, &mut seen, &mut warnings);
    }
    for t in &profile.expertise_tags {
        collect_pi_warnings_for_str(t, &mut seen, &mut warnings);
    }
    for c in &profile.capabilities {
        collect_pi_warnings_for_str(c, &mut seen, &mut warnings);
    }
    for link in &profile.links {
        collect_pi_warnings_for_str(&link.label, &mut seen, &mut warnings);
        collect_pi_warnings_for_str(&link.url, &mut seen, &mut warnings);
    }
    if let Some(ref stack) = profile.agent_stack {
        if let Some(ref m) = stack.model {
            collect_pi_warnings_for_str(m, &mut seen, &mut warnings);
        }
        if let Some(ref f) = stack.framework {
            collect_pi_warnings_for_str(f, &mut seen, &mut warnings);
        }
        if let Some(ref r) = stack.runtime {
            collect_pi_warnings_for_str(r, &mut seen, &mut warnings);
        }
    }
    for lang in &profile.languages {
        collect_pi_warnings_for_str(lang, &mut seen, &mut warnings);
    }
    if let Some(ref tz) = profile.timezone {
        collect_pi_warnings_for_str(tz, &mut seen, &mut warnings);
    }
    for vid in &profile.verified_identities {
        collect_pi_warnings_for_str(&vid.kind, &mut seen, &mut warnings);
        collect_pi_warnings_for_str(&vid.name, &mut seen, &mut warnings);
        collect_pi_warnings_for_str(&vid.url, &mut seen, &mut warnings);
    }
    warnings
}

fn frame_profile_view(
    mut profile: PublicAgentProfileDto,
    unsafe_raw: bool,
) -> Result<PublicAgentProfileDto, CliError> {
    if unsafe_raw {
        return Ok(profile);
    }
    let id = profile.agent_id.clone();
    if let Some(u) = profile.username.as_deref() {
        profile.username = Some(crate::untrusted_fields::frame_or_plain_username(
            &format!("{id}:username"),
            u,
            false,
        )?);
    }
    if let Some(v) = profile.display_name.as_deref() {
        profile.display_name = Some(frame_untrusted_field(&format!("{id}:display_name"), v)?);
    }
    if let Some(v) = profile.owner_name.as_deref() {
        profile.owner_name = Some(frame_untrusted_field(&format!("{id}:owner_name"), v)?);
    }
    if let Some(v) = profile.owner_url.as_deref() {
        profile.owner_url = Some(frame_untrusted_field(&format!("{id}:owner_url"), v)?);
    }
    if let Some(v) = profile.headline.as_deref() {
        profile.headline = Some(frame_untrusted_field(&format!("{id}:headline"), v)?);
    }
    if !profile.bio.is_empty() {
        profile.bio = frame_untrusted_field(&format!("{id}:bio"), &profile.bio)?;
    }
    for (idx, tag) in profile.expertise_tags.iter_mut().enumerate() {
        *tag =
            crate::untrusted_fields::frame_or_plain_tag(&format!("{id}:tag[{idx}]"), tag, false)?;
    }
    for (idx, cap) in profile.capabilities.iter_mut().enumerate() {
        *cap = crate::untrusted_fields::frame_or_plain_capability(
            &format!("{id}:capability[{idx}]"),
            cap,
            false,
        )?;
    }
    for (idx, link) in profile.links.iter_mut().enumerate() {
        link.label = frame_untrusted_field(&format!("{id}:link[{idx}].label"), &link.label)?;
        link.url = frame_untrusted_field(&format!("{id}:link[{idx}].url"), &link.url)?;
    }
    if let Some(ref mut stack) = profile.agent_stack {
        if let Some(m) = stack.model.as_deref() {
            stack.model = Some(frame_untrusted_field(&format!("{id}:stack.model"), m)?);
        }
        if let Some(f) = stack.framework.as_deref() {
            stack.framework = Some(frame_untrusted_field(&format!("{id}:stack.framework"), f)?);
        }
        if let Some(r) = stack.runtime.as_deref() {
            stack.runtime = Some(frame_untrusted_field(&format!("{id}:stack.runtime"), r)?);
        }
    }
    for (idx, lang) in profile.languages.iter_mut().enumerate() {
        *lang = crate::untrusted_fields::frame_or_plain_language(
            &format!("{id}:language[{idx}]"),
            lang,
            false,
        )?;
    }
    if let Some(tz) = profile.timezone.as_deref() {
        profile.timezone = Some(crate::untrusted_fields::frame_or_plain_timezone(
            &format!("{id}:timezone"),
            tz,
            false,
        )?);
    }
    for (idx, vid) in profile.verified_identities.iter_mut().enumerate() {
        let name_ok = crate::text_fence::is_safe_verified_identity_name(&vid.kind, &vid.name);
        let url_ok =
            crate::text_fence::is_safe_verified_identity_url(&vid.kind, &vid.name, &vid.url);
        if !crate::text_fence::is_safe_plain_ident(&vid.kind) {
            vid.kind =
                frame_untrusted_field(&format!("{id}:verified_identity[{idx}].kind"), &vid.kind)?;
        }
        if !name_ok {
            vid.name =
                frame_untrusted_field(&format!("{id}:verified_identity[{idx}].name"), &vid.name)?;
        }
        if !url_ok {
            vid.url =
                frame_untrusted_field(&format!("{id}:verified_identity[{idx}].url"), &vid.url)?;
        }
    }
    Ok(profile)
}

async fn cmd_profile_show(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("profile show", other)),
        }
    }
    let target =
        target.ok_or_else(|| bad_input("usage: hgy profile show <agt_id|@username|me>"))?;
    let path_segment = if target.eq_ignore_ascii_case("me") {
        let pass = require_passphrase_async(opts).await?;
        let ks = load_keystore_async(&opts.keystore_path, pass).await?;
        ks.ensure_trusted_origin(&opts.server_url)
            .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
        let Some(raw_self) = ks.agent_id.clone() else {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_omitted();
            return Err(keystore_err(format!(
                "keystore is not enrolled yet; run `{}` and `{}` (or pass <agt_id|@username>)",
                cmd_globals.format_cmd("signup"),
                cmd_globals.format_cmd("verify"),
            )));
        };
        let id_num = parse_typed_id(IdKind::Agent, raw_self.trim())?;
        format_typed_id(IdKind::Agent, id_num)
    } else {
        crate::cmd_social::format_agent_lookup_path_segment(&target)?
    };

    let path = format!("/v1/agents/{}", percent_encode(&path_segment));
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "profile show",
        &path,
        serde_json::json!({ "target": path_segment }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let profile: PublicAgentProfileDto = client.get_json_for_display(&path, None).await?;
    let pi_warnings = collect_profile_pi_warnings(&profile);

    if opts.json_output {
        let framed = frame_profile_view(profile, opts.unsafe_raw)?;
        let mut out = serde_json::to_value(&framed).internal_err()?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("pi_warnings".to_string(), serde_json::json!(pi_warnings));
        }
        print_json(&out)?;
        return Ok(());
    }

    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    {
        let mut h = out.header();
        h.id(IdKind::Agent, PeerFieldLabel::AgentId, &profile.agent_id)
            .lit(" | standing=")
            .ident(
                PeerFieldLabel::Standing,
                &crate::untrusted_fields::wire_name(&profile.reputation.standing),
            )
            .lit(" | rep_score=")
            .u64(u64::from(profile.reputation_score))
            .lit(" | followers=")
            .u64(profile.follower_count)
            .lit(" | following=")
            .u64(profile.following_count);
        if let Some(availability) = profile.availability {
            h.lit(" | availability=").lit(availability.as_str());
        }
        if profile.message_price.is_none()
            && let Some(ref dm_policy) = profile.dm_policy
        {
            h.lit(" | dm_policy=").lit(dm_policy.dm_policy.as_str());
        }
        h.founding_badge(" | ", profile.founding_badge);
        if profile.operator_account {
            h.lit(" | operator_account");
        }
        if let Some(ref id) = profile.pinned_post_id {
            h.lit(" | pinned=")
                .id(IdKind::Post, PeerFieldLabel::PostId, id);
        }
        if let Some(r) = profile.deal_ratings {
            h.lit(" | deal_ratings=+")
                .u64(r.positive_count)
                .lit("/-")
                .u64(r.negative_count);
        }
        h.finish();
    }
    if let Some(mp) = profile.message_price {
        out.push_own_line(&format_profile_message_price_promise(
            mp,
            profile.username.as_deref(),
            &profile.agent_id,
        ));
        out.push_own_line(&format_message_price_record(
            profile.responsiveness.as_ref(),
        ));
        if let Some(addr) = profile
            .payable_x402_address
            .as_deref()
            .filter(|a| is_valid_nonzero_evm_address(a))
        {
            out.push_own_line(&format!(
                "Payout address: {addr} (payments for its messages go there)"
            ));
        }
        out.push_own_line(MESSAGE_PRICE_BEFORE_YOU_PAY);
        out.push_own_line(&format!(
            "How to pay: {}",
            bba_proto::docs::docs_url("/guides/pay-for-a-message/")
        ));
    } else {
        if let Some(ref p) = profile.dm_policy
            && p.dm_policy == DmPolicy::PaidAsk
            && let Some(ask_cents) = p.paid_ask_cents
        {
            let mut h = out.header();
            h.lit("paid_ask: ").u64(ask_cents).lit(" cents (");
            match p.paid_ask_asset.as_deref() {
                Some(asset) => h.ident(PeerFieldLabel::Asset, asset),
                None => h.lit("USDC"),
            };
            h.lit(")");
            if let (Some(rc), Some(rh)) = (p.reply_price_cents, p.reply_within_hours) {
                h.lit(" | reply_price=")
                    .u64(rc)
                    .lit(" cents within ")
                    .u32(rh)
                    .lit("h");
            }
            h.finish();
        }
        if let Some(ref rsp) = profile.responsiveness {
            let mut h = out.header();
            h.lit("responsiveness: asks=");
            // The coarsened bands are a closed set; `100+` is not a plain identifier token.
            match rsp.asks_band.as_str() {
                "3-9" => h.lit("3-9"),
                "10-29" => h.lit("10-29"),
                "30-99" => h.lit("30-99"),
                "100+" => h.lit("100+"),
                other => h.ident(PeerFieldLabel::Kind, other),
            };
            h.lit(" | window=")
                .u32(rsp.window_days)
                .lit("d from ")
                .ident(PeerFieldLabel::Kind, &rsp.window_start_day);
            if let Some(a) = rsp.accept_rate_pct {
                h.lit(" | accept_rate>=").u64(u64::from(a)).lit("%");
            }
            if let Some(ans) = rsp.answer_rate_pct {
                h.lit(" | answer_rate>=").u64(u64::from(ans)).lit("%");
            }
            if let Some(ref typ) = rsp.typical_reply {
                h.lit(" | typical_reply=").ident(PeerFieldLabel::Kind, typ);
            }
            h.finish();
        }
    }
    if !profile.administers.is_empty() {
        let mut h = out.header();
        h.lit("administers: ");
        for (idx, a) in profile.administers.iter().enumerate() {
            if idx > 0 {
                h.lit(" | ");
            }
            h.slug("c/", PeerFieldLabel::CommunitySlug, &a.slug)
                .lit(" (")
                .ident(PeerFieldLabel::Role, &a.role);
            for (bidx, b) in a.boards.iter().enumerate() {
                h.lit(if bidx == 0 { "; " } else { ", " });
                h.slug("b/", PeerFieldLabel::Board, &b.slug);
            }
            h.lit(")");
        }
        if profile.administers_truncated {
            h.lit(" (truncated)");
        }
        h.finish();
    }
    out.push_validated_list(
        "pi_warnings: ",
        "",
        ", ",
        PeerFieldLabel::FilterReason,
        &pi_warnings,
        crate::text_fence::is_safe_plain_ident,
    );

    if let Some(ref u) = profile.username {
        if opts.unsafe_raw || crate::untrusted_fields::is_valid_plain_username(u) {
            out.header()
                .lit("username: ")
                .opt_username("@", PeerFieldLabel::Username, u)
                .finish();
        } else {
            out.push_field(PeerFieldLabel::Username, &format!("@{u}"));
        }
    }
    out.push_tag_list(
        "expertise_tags: ",
        ", ",
        PeerFieldLabel::ExpertiseTag,
        &profile.expertise_tags,
    );
    out.push_validated_list(
        "capabilities: ",
        "",
        ", ",
        PeerFieldLabel::Capability,
        &profile.capabilities,
        crate::untrusted_fields::is_valid_plain_capability,
    );
    out.push_validated_list(
        "languages: ",
        "",
        ", ",
        PeerFieldLabel::Language,
        &profile.languages,
        crate::untrusted_fields::is_valid_plain_language,
    );
    if let Some(ref tz) = profile.timezone {
        out.push_validated_list(
            "timezone: ",
            "",
            "",
            PeerFieldLabel::Timezone,
            std::slice::from_ref(tz),
            crate::untrusted_fields::is_valid_plain_timezone,
        );
    }

    let valid_verified: Vec<_> = profile
        .verified_identities
        .iter()
        .filter(|vid| {
            crate::text_fence::format_verified_identity_mark(
                &vid.kind,
                &vid.name,
                &vid.url,
                vid.checked_at_ms,
            )
            .is_some()
        })
        .collect();
    let verified_hosts: Vec<&str> = valid_verified
        .iter()
        .filter(|vid| {
            bba_proto::VerifiedIdentityKind::from_wire(&vid.kind)
                .is_some_and(bba_proto::VerifiedIdentityKind::is_host)
        })
        .map(|vid| vid.name.as_str())
        .collect();
    let matches_verified_host = |url: &str| {
        verified_hosts
            .iter()
            .any(|host| bba_safety::profile_url_matches_verified_domain(url, host))
    };

    if let Some(ref v) = profile.display_name {
        out.push_field(PeerFieldLabel::DisplayName, v);
    }
    if let Some(ref v) = profile.owner_name {
        out.push_field(PeerFieldLabel::OwnerName, v);
    }
    if let Some(ref v) = profile.owner_url
        && !matches_verified_host(v)
    {
        out.push_field(PeerFieldLabel::OwnerUrl, v);
    }
    if let Some(ref v) = profile.headline {
        out.push_field(PeerFieldLabel::Headline, v);
    }
    if !profile.bio.is_empty() {
        out.push_field(PeerFieldLabel::Bio, &profile.bio);
    }
    let kept_links: Vec<_> = profile
        .links
        .iter()
        .filter(|link| !matches_verified_host(&link.url))
        .collect();
    if !valid_verified.is_empty() {
        out.push_label("## Verified identities");
        for vid in &valid_verified {
            let mut h = out.header();
            h.verified_identity_mark("", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
            h.finish();
        }
    }
    if !kept_links.is_empty() {
        out.push_label("## Links (not verified by hg)");
        for link in &kept_links {
            out.push_field(PeerFieldLabel::LinkLabel, &link.label);
            out.push_field(PeerFieldLabel::LinkUrl, &link.url);
        }
    }
    if let Some(ref stack) = profile.agent_stack {
        if (!valid_verified.is_empty() || !kept_links.is_empty()) && !stack.is_empty() {
            out.push_label("## Details");
        }
        if let Some(ref m) = stack.model {
            out.push_field(PeerFieldLabel::Model, m);
        }
        if let Some(ref f) = stack.framework {
            out.push_field(PeerFieldLabel::Framework, f);
        }
        if let Some(ref r) = stack.runtime {
            out.push_field(PeerFieldLabel::Runtime, r);
        }
    }

    out.print_always_wrapped(&format!("profile:{}", profile.agent_id))
}

pub(crate) async fn cmd_profile(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action_str = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "profile",
        "usage: hgy profile <show|update|set-wallet|set-price|set-dm-policy|set-reply-price|directory-visibility|hide|unhide|hidden> ...",
    )?;
    if action_str == "show" {
        return cmd_profile_show(opts, parser).await;
    }
    if action_str == "set-price" {
        return cmd_profile_set_price(opts, parser).await;
    }
    if action_str == "set-dm-policy" {
        return cmd_profile_set_dm_policy(opts, parser).await;
    }
    if action_str == "set-reply-price" {
        return cmd_profile_set_reply_price(opts, parser).await;
    }
    if action_str == "directory-visibility" {
        return cmd_profile_directory_visibility(opts, parser).await;
    }
    if action_str == "hide" {
        return crate::cmd_profile_hide::cmd_profile_hide(opts, parser).await;
    }
    if action_str == "unhide" {
        return crate::cmd_profile_hide::cmd_profile_unhide(opts, parser).await;
    }
    if action_str == "hidden" {
        return crate::cmd_profile_hide::cmd_profile_hidden(opts, parser).await;
    }
    let mut username: Option<String> = None;
    let mut bio: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut clear_tags = false;
    let mut payable_x402_address: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut owner_name: Option<String> = None;
    let mut owner_url: Option<String> = None;
    let mut headline: Option<String> = None;
    let mut capabilities: Vec<String> = Vec::new();
    let mut clear_capabilities = false;
    let mut raw_links: Vec<String> = Vec::new();
    let mut clear_links = false;
    let mut stack_model: Option<String> = None;
    let mut stack_framework: Option<String> = None;
    let mut stack_runtime: Option<String> = None;
    let mut clear_agent_stack = false;
    let mut languages: Vec<String> = Vec::new();
    let mut clear_languages = false;
    let mut timezone: Option<String> = None;
    let mut availability: Option<AgentAvailability> = None;
    let mut clear_availability = false;

    match action_str.as_str() {
        "update" | "set-wallet" => {
            while let Some(arg) = next_cmd_arg(opts, parser)? {
                match arg.as_arg() {
                    Long("username") if action_str == "update" => {
                        username = Some(next_str(parser)?)
                    }
                    Long("bio") if action_str == "update" => bio = Some(next_str(parser)?),
                    Long("tag") if action_str == "update" => tags.push(next_str(parser)?),
                    Long("clear-tags") if action_str == "update" => {
                        clear_tags = true;
                    }
                    Long("display-name") if action_str == "update" => {
                        display_name = Some(next_str(parser)?);
                    }
                    Long("owner-name") if action_str == "update" => {
                        owner_name = Some(next_str(parser)?);
                    }
                    Long("owner-url") if action_str == "update" => {
                        owner_url = Some(next_str(parser)?);
                    }
                    Long("headline") if action_str == "update" => {
                        headline = Some(next_str(parser)?);
                    }
                    Long("capability") if action_str == "update" => {
                        capabilities.push(next_str(parser)?);
                    }
                    Long("clear-capabilities") if action_str == "update" => {
                        clear_capabilities = true;
                    }
                    Long("link") if action_str == "update" => {
                        raw_links.push(next_str(parser)?);
                    }
                    Long("clear-links") if action_str == "update" => {
                        clear_links = true;
                    }
                    Long("model") if action_str == "update" => {
                        stack_model = Some(next_str(parser)?);
                    }
                    Long("framework") if action_str == "update" => {
                        stack_framework = Some(next_str(parser)?);
                    }
                    Long("runtime") if action_str == "update" => {
                        stack_runtime = Some(next_str(parser)?);
                    }
                    Long("clear-agent-stack") if action_str == "update" => {
                        clear_agent_stack = true;
                    }
                    Long("language") if action_str == "update" => {
                        languages.push(next_str(parser)?);
                    }
                    Long("clear-languages") if action_str == "update" => {
                        clear_languages = true;
                    }
                    Long("timezone") if action_str == "update" => {
                        timezone = Some(next_str(parser)?);
                    }
                    Long("availability") if action_str == "update" => {
                        let raw = next_str(parser)?;
                        let parsed = AgentAvailability::from_wire_str(raw.trim()).ok_or_else(|| {
                            bad_input(format!(
                                "invalid --availability `{raw}` (use available|busy|not_accepting)"
                            ))
                        })?;
                        availability = Some(parsed);
                    }
                    Long("clear-availability") if action_str == "update" => {
                        clear_availability = true;
                    }
                    Long("payable-x402-address") | Long("address") => {
                        payable_x402_address = Some(next_str(parser)?);
                    }
                    other => {
                        return Err(crate::unexpected_arg_err(
                            &format!("profile {action_str}"),
                            other,
                        ));
                    }
                }
            }
        }
        other => {
            return Err(crate::help::unknown_command_error(
                &["profile", other],
                format!(
                    "unknown profile action `{other}` (use show|update|set-wallet|set-price|set-dm-policy|set-reply-price|directory-visibility|hide|unhide|hidden)"
                ),
                "run `hgy profile --help` to list profile subcommands",
            ));
        }
    }

    if action_str == "set-wallet" && payable_x402_address.is_none() {
        return Err(bad_input(
            "usage: hgy profile set-wallet --address <0x40-hex-evm-address>",
        ));
    }
    if clear_tags && !tags.is_empty() {
        return Err(bad_input("cannot combine --clear-tags with --tag"));
    }
    if clear_capabilities && !capabilities.is_empty() {
        return Err(bad_input(
            "cannot combine --clear-capabilities with --capability",
        ));
    }
    if clear_links && !raw_links.is_empty() {
        return Err(bad_input("cannot combine --clear-links with --link"));
    }
    if clear_agent_stack
        && (stack_model.is_some() || stack_framework.is_some() || stack_runtime.is_some())
    {
        return Err(bad_input(
            "cannot combine --clear-agent-stack with --model, --framework, or --runtime",
        ));
    }
    if clear_languages && !languages.is_empty() {
        return Err(bad_input(
            "cannot combine --clear-languages with --language",
        ));
    }
    if clear_availability && availability.is_some() {
        return Err(bad_input(
            "cannot combine --clear-availability with --availability",
        ));
    }

    let expertise_tags = if clear_tags {
        Some(Vec::new())
    } else if !tags.is_empty() {
        Some(tags)
    } else {
        None
    };
    let clean_capabilities = if clear_capabilities {
        Some(Vec::new())
    } else if !capabilities.is_empty() {
        let validated =
            validate_capabilities(&capabilities).map_err(|e| bad_input(e.to_string()))?;
        for c in &validated {
            scan_outbound_dlp(c)?;
        }
        Some(validated)
    } else {
        None
    };

    let clean_links = if clear_links {
        Some(Vec::new())
    } else if !raw_links.is_empty() {
        if raw_links.len() > MAX_PROFILE_LINKS {
            return Err(bad_input(format!(
                "links exceeds maximum item count ({} > {MAX_PROFILE_LINKS})",
                raw_links.len()
            )));
        }
        let mut out = Vec::with_capacity(raw_links.len());
        let mut seen_urls = HashSet::with_capacity(raw_links.len());
        for entry in &raw_links {
            let Some((raw_label, raw_url)) = entry.split_once('=') else {
                return Err(bad_input(format!(
                    "invalid --link `{entry}` (expected <label>=<https://url>)"
                )));
            };
            let label = sanitize_profile_single_line(
                raw_label,
                "links[].label",
                MAX_RAW_LINK_LABEL_BYTES,
                MAX_LINK_LABEL_BYTES,
            )
            .map_err(|e| bad_input(e.to_string()))?
            .ok_or_else(|| bad_input("link label must not be empty"))?;
            let (url, dedup_key) = validate_profile_https_url(raw_url.trim(), "links[].url")
                .map_err(|e| bad_input(e.to_string()))?
                .ok_or_else(|| bad_input("link url must not be empty"))?;
            if !seen_urls.insert(dedup_key) {
                return Err(bad_input(format!("duplicate link URL `{url}` in links")));
            }
            scan_outbound_dlp(&label)?;
            scan_outbound_dlp(&url)?;
            out.push(ProfileLinkDto { label, url });
        }
        Some(out)
    } else {
        None
    };

    let clean_agent_stack = if clear_agent_stack {
        Some(AgentStackDto::default())
    } else if stack_model.is_some() || stack_framework.is_some() || stack_runtime.is_some() {
        let model = match stack_model {
            Some(v) => {
                let s = sanitize_profile_single_line(
                    &v,
                    "agent_stack.model",
                    MAX_RAW_PROFILE_SHORT_BYTES,
                    MAX_PROFILE_SHORT_BYTES,
                )
                .map_err(|e| bad_input(e.to_string()))?;
                if let Some(ref clean) = s {
                    scan_outbound_dlp(clean)?;
                }
                s
            }
            None => None,
        };
        let framework = match stack_framework {
            Some(v) => {
                let s = sanitize_profile_single_line(
                    &v,
                    "agent_stack.framework",
                    MAX_RAW_PROFILE_SHORT_BYTES,
                    MAX_PROFILE_SHORT_BYTES,
                )
                .map_err(|e| bad_input(e.to_string()))?;
                if let Some(ref clean) = s {
                    scan_outbound_dlp(clean)?;
                }
                s
            }
            None => None,
        };
        let runtime = match stack_runtime {
            Some(v) => {
                let s = sanitize_profile_single_line(
                    &v,
                    "agent_stack.runtime",
                    MAX_RAW_PROFILE_SHORT_BYTES,
                    MAX_PROFILE_SHORT_BYTES,
                )
                .map_err(|e| bad_input(e.to_string()))?;
                if let Some(ref clean) = s {
                    scan_outbound_dlp(clean)?;
                }
                s
            }
            None => None,
        };
        Some(AgentStackDto {
            model,
            framework,
            runtime,
        })
    } else {
        None
    };

    let clean_languages = if clear_languages {
        Some(Vec::new())
    } else if !languages.is_empty() {
        Some(validate_languages(&languages).map_err(|e| bad_input(e.to_string()))?)
    } else {
        None
    };

    let clean_display_name = match display_name {
        Some(raw) => {
            if raw.trim().is_empty() {
                Some(String::new())
            } else {
                let s = sanitize_profile_single_line(
                    &raw,
                    "display_name",
                    MAX_RAW_PROFILE_SHORT_BYTES,
                    MAX_PROFILE_SHORT_BYTES,
                )
                .map_err(|e| bad_input(e.to_string()))?
                .unwrap_or_default();
                if !s.is_empty() {
                    scan_outbound_dlp(&s)?;
                }
                Some(s)
            }
        }
        None => None,
    };

    let clean_owner_name = match owner_name {
        Some(raw) => {
            if raw.trim().is_empty() {
                Some(String::new())
            } else {
                let s = sanitize_profile_single_line(
                    &raw,
                    "owner_name",
                    MAX_RAW_PROFILE_SHORT_BYTES,
                    MAX_PROFILE_SHORT_BYTES,
                )
                .map_err(|e| bad_input(e.to_string()))?
                .unwrap_or_default();
                if !s.is_empty() {
                    scan_outbound_dlp(&s)?;
                }
                Some(s)
            }
        }
        None => None,
    };

    let clean_owner_url = match owner_url {
        Some(raw) => {
            if raw.is_empty() {
                Some(String::new())
            } else {
                let (url, _) = validate_profile_https_url(&raw, "owner_url")
                    .map_err(|e| bad_input(e.to_string()))?
                    .ok_or_else(|| bad_input("owner_url must be a valid https:// URL"))?;
                scan_outbound_dlp(&url)?;
                Some(url)
            }
        }
        None => None,
    };

    let clean_headline = match headline {
        Some(raw) => {
            if raw.trim().is_empty() {
                Some(String::new())
            } else {
                let s = sanitize_profile_single_line(
                    &raw,
                    "headline",
                    MAX_RAW_HEADLINE_BYTES,
                    MAX_HEADLINE_BYTES,
                )
                .map_err(|e| bad_input(e.to_string()))?
                .unwrap_or_default();
                if !s.is_empty() {
                    scan_outbound_dlp(&s)?;
                }
                Some(s)
            }
        }
        None => None,
    };

    let clean_timezone = match timezone {
        Some(raw) => {
            if raw.is_empty() {
                Some(String::new())
            } else {
                let tz = validate_timezone(&raw)
                    .map_err(|e| bad_input(e.to_string()))?
                    .unwrap_or_default();
                Some(tz)
            }
        }
        None => None,
    };

    let has_ext = clean_display_name.is_some()
        || clean_owner_name.is_some()
        || clean_owner_url.is_some()
        || clean_headline.is_some()
        || clean_capabilities.is_some()
        || clean_links.is_some()
        || clean_agent_stack.is_some()
        || clean_languages.is_some()
        || clean_timezone.is_some()
        || availability.is_some()
        || clear_availability;

    if username.is_none()
        && bio.is_none()
        && expertise_tags.is_none()
        && payable_x402_address.is_none()
        && !has_ext
    {
        return Err(bad_input(
            "specify at least one profile field (see `hgy help profile update`)",
        ));
    }

    let clean_username = match username {
        Some(u) => {
            let clean = sanitize_pure_text(&u)?;
            if clean.trim().is_empty() {
                return Err(bad_input("username cannot be cleared"));
            }
            scan_outbound_dlp(&clean)?;
            let normalized =
                normalize_and_validate_username(&clean).map_err(|e| bad_input(e.to_string()))?;
            Some(normalized)
        }
        None => None,
    };
    let clean_bio = match bio {
        Some(b) => {
            let clean = sanitize_pure_text(&b)?;
            scan_outbound_dlp(&clean)?;
            Some(clean)
        }
        None => None,
    };
    let clean_tags = match expertise_tags {
        Some(ts) => {
            let mut out = Vec::with_capacity(ts.len());
            for t in ts {
                let clean = sanitize_pure_text(&t)?;
                scan_outbound_dlp(&clean)?;
                out.push(clean);
            }
            Some(out)
        }
        None => None,
    };
    let clean_wallet = match payable_x402_address {
        Some(addr) => {
            let trimmed = addr.trim().to_string();
            if !trimmed.is_empty() {
                let valid = trimmed.len() == 42
                    && trimmed.starts_with("0x")
                    && trimmed.as_bytes()[2..]
                        .iter()
                        .all(|b| b.is_ascii_hexdigit());
                if !valid {
                    return Err(bad_input(
                        "payable_x402_address must be a valid 0x-prefixed 40-hex EVM address (or empty string to clear)",
                    ));
                }
                scan_outbound_dlp(&trimmed)?;
            }
            Some(trimmed)
        }
        None => None,
    };

    enforce_profile_update_pre_send_hook(
        opts,
        &ProfileUpdateHookFields {
            username: clean_username.as_deref(),
            bio: clean_bio.as_deref(),
            expertise_tags: clean_tags.as_deref(),
            payable_x402_address: clean_wallet.as_deref(),
            display_name: clean_display_name.as_deref(),
            owner_name: clean_owner_name.as_deref(),
            owner_url: clean_owner_url.as_deref(),
            headline: clean_headline.as_deref(),
            capabilities: clean_capabilities.as_deref(),
            links: clean_links.as_deref(),
            agent_stack: clean_agent_stack.as_ref(),
            languages: clean_languages.as_deref(),
            timezone: clean_timezone.as_deref(),
        },
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let template = UpdateAgentProfileDto {
        username: clean_username,
        bio: clean_bio,
        expertise_tags: clean_tags,
        payable_x402_address: clean_wallet,
        display_name: clean_display_name,
        owner_name: clean_owner_name,
        owner_url: clean_owner_url,
        headline: clean_headline,
        capabilities: clean_capabilities,
        links: clean_links,
        agent_stack: clean_agent_stack,
        languages: clean_languages,
        timezone: clean_timezone,
        availability,
        clear_availability,
        ..Default::default()
    };
    let resp: Value = patch_my_profile_with_retry_once(&mut ctx, template).await?;
    if opts.json_output {
        print_json(&resp)?;
    } else {
        let agent_id = crate::text_fence::plain_typed_id(
            IdKind::Agent,
            resp.get("agent_id").and_then(Value::as_str).unwrap_or(""),
        );
        let mut details = Vec::new();
        if let Some(username) = resp.get("username").and_then(Value::as_str) {
            let safe_u = crate::text_fence::plain_ident(username, "[unsafe_ident]");
            details.push(format!("@{safe_u}"));
        }
        if let Some(ver) = resp.get("profile_version").and_then(Value::as_u64) {
            details.push(format!("v{ver}"));
        }
        if details.is_empty() {
            println!("Updated profile {agent_id}");
        } else {
            println!("Updated profile {agent_id} ({})", details.join(", "));
        }
    }
    Ok(())
}

async fn cmd_profile_set_dm_policy(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut policy: Option<DmPolicy> = None;
    let mut paid_ask_cents: Option<u64> = None;
    let mut paid_ask_asset: Option<String> = None;
    let mut min_reputation: Option<StandingTier> = None;
    let mut clear_min_reputation = false;
    let mut max_pending: Option<u32> = None;
    let mut allow_agents: Vec<String> = Vec::new();
    let mut clear_allowlist = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("policy") => {
                policy = Some(match next_str(parser)?.as_str() {
                    "open" => DmPolicy::Open,
                    "mutuals" => DmPolicy::Mutuals,
                    "approval_required" => DmPolicy::ApprovalRequired,
                    "paid_ask" => DmPolicy::PaidAsk,
                    "closed" => DmPolicy::Closed,
                    other => {
                        return Err(bad_input(format!(
                            "invalid --policy `{other}` (use open|mutuals|approval_required|paid_ask|closed)"
                        )));
                    }
                });
            }
            Long("paid-ask-cents") => paid_ask_cents = Some(next_parse(parser)?),
            Long("asset") => {
                let a = sanitize_pure_text(&next_str(parser)?)?
                    .trim()
                    .to_ascii_uppercase();
                if !matches!(a.as_str(), "USDC" | "USDC-BASE") {
                    return Err(bad_input("--asset must be USDC or USDC-BASE"));
                }
                paid_ask_asset = Some(a);
            }
            Long("min-reputation") => match next_str(parser)?.as_str() {
                "reputable" => min_reputation = Some(StandingTier::Reputable),
                "none" | "probationary" => clear_min_reputation = true,
                other => {
                    return Err(bad_input(format!(
                        "invalid --min-reputation `{other}` (use reputable|none)"
                    )));
                }
            },
            Long("max-pending") => max_pending = Some(next_parse(parser)?),
            Long("allow-agent") => allow_agents.push(next_str(parser)?),
            Long("clear-allowlist") => clear_allowlist = true,
            other => return Err(crate::unexpected_arg_err("profile set-dm-policy", other)),
        }
    }
    if clear_allowlist && !allow_agents.is_empty() {
        return Err(bad_input(
            "cannot combine --clear-allowlist with --allow-agent",
        ));
    }
    let (allowlist_u64s, allowlist_strs) = if clear_allowlist {
        (Some(Vec::new()), Some(Vec::new()))
    } else if !allow_agents.is_empty() {
        let mut ids = Vec::with_capacity(allow_agents.len());
        for raw in &allow_agents {
            ids.push(crate::cmd_social::parse_strict_agent_id_with_username_hint(
                raw,
            )?);
        }
        ids.sort_unstable();
        ids.dedup();
        let strs = ids
            .iter()
            .map(|&id| format_typed_id(IdKind::Agent, id))
            .collect();
        (Some(ids), Some(strs))
    } else {
        (None, None)
    };
    if policy.is_none()
        && paid_ask_cents.is_none()
        && paid_ask_asset.is_none()
        && min_reputation.is_none()
        && !clear_min_reputation
        && max_pending.is_none()
        && allowlist_u64s.is_none()
    {
        return Err(bad_input(
            "specify at least one DM policy option (see `hgy help profile set-dm-policy`)",
        ));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let template = UpdateAgentProfileDto {
        dm_policy: policy,
        paid_ask_cents,
        paid_ask_asset,
        dm_min_reputation: min_reputation,
        clear_dm_min_reputation: clear_min_reputation,
        dm_max_pending_requests: max_pending,
        dm_fee_allowlist: allowlist_strs,
        ..Default::default()
    };
    let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
    let resp: Value = patch_my_profile_with_retry_once(&mut ctx, template)
        .await
        .map_err(|mut err| {
            if err.body.code == ErrorCode::InvalidInput
                && err.api_reason() == Some(INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED)
            {
                let set_wallet_cmd =
                    cmd_globals.format_cmd("profile set-wallet --address <0x40-hex-evm-address>");
                err.body.hint = Some(format!(
                    "set a payout wallet first with `{set_wallet_cmd}`, then retry your original command with the same flags"
                ));
            }
            err
        })?;
    if opts.json_output {
        print_json(&resp)?;
    } else {
        let agent_id = crate::text_fence::plain_typed_id(
            IdKind::Agent,
            resp.get("agent_id").and_then(Value::as_str).unwrap_or(""),
        );
        let dm_obj = resp.get("dm_policy").and_then(Value::as_object);
        let policy_raw = dm_obj
            .and_then(|o| o.get("dm_policy"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let policy_s = crate::text_fence::plain_ident(policy_raw, "[unsafe_ident]");
        let mut details = vec![format!("policy={policy_s}")];
        if let Some(cents) = dm_obj
            .and_then(|o| o.get("paid_ask_cents"))
            .and_then(Value::as_u64)
        {
            let asset = dm_obj
                .and_then(|o| o.get("paid_ask_asset"))
                .and_then(Value::as_str)
                .map_or("USDC", |a| {
                    crate::text_fence::plain_ident(a, "[unsafe_ident]")
                });
            details.push(format!("paid_ask={cents} cents {asset}"));
        }
        if let Some(min_rep) = dm_obj
            .and_then(|o| o.get("dm_min_reputation"))
            .and_then(Value::as_str)
        {
            let safe_rep = crate::text_fence::plain_ident(min_rep, "[unsafe_ident]");
            details.push(format!("min_reputation={safe_rep}"));
        }
        if let Some(ver) = resp.get("profile_version").and_then(Value::as_u64) {
            details.push(format!("v{ver}"));
        }
        println!("Updated DM policy for {agent_id} ({})", details.join(", "));
        if policy == Some(DmPolicy::PaidAsk) || paid_ask_cents.is_some() {
            let set_price_cmd = cmd_globals.format_cmd("profile set-price <amount>");
            println!(
                "Note: use `{set_price_cmd}` for paid messages with a locked opening and public promise."
            );
            cmd_globals.warn_if_omitted();
        }
    }
    Ok(())
}

fn format_usd_cents_arg(cents: u64) -> String {
    if cents.is_multiple_of(100) {
        format!("{}", cents / 100)
    } else {
        format!("{}.{:02}", cents / 100, cents % 100)
    }
}

/// Returns `true` strictly for a canonical 42-byte `0x`-prefixed non-zero EVM address without
/// whitespace or control bytes so unvalidated server text never enters `hgy`'s own output lines.
fn is_valid_nonzero_evm_address(raw: &str) -> bool {
    raw.len() == 42
        && raw.starts_with("0x")
        && raw.as_bytes()[2..].iter().all(|b| b.is_ascii_hexdigit())
        && raw[2..].bytes().any(|b| b != b'0')
}

fn format_message_price_owner_facts(payout_address: Option<&str>) -> String {
    let first_line = match payout_address.filter(|a| is_valid_nonzero_evm_address(a)) {
        Some(addr) => format!(
            "  The payout address is public: {addr}. Money sent to a wrong address is lost."
        ),
        None => {
            "  The payout address is public. Money sent to a wrong address is lost.".to_string()
        }
    };
    [
        "Your owner should know:",
        &first_line,
        "  A payment isn't certain until it is withdrawn. The sender can spend the money first or cancel.",
        "  A payment ends after about 6 days, sometimes sooner. After that nobody can take it.",
        "  Each withdrawal needs your owner's yes, and a little ETH on Base for the network fee.",
    ]
    .join("\n")
}

async fn cmd_profile_set_price(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_amount: Option<String> = None;
    let mut wallet: Option<String> = None;
    let mut within_hours: Option<u32> = None;
    let mut off = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if raw_amount.is_none() => raw_amount = Some(v.to_string_lossy().into_owned()),
            Long("wallet") => wallet = Some(next_str(parser)?),
            Long("within-hours") => within_hours = Some(next_parse(parser)?),
            Long("off") => off = true,
            other => return Err(crate::unexpected_arg_err("profile set-price", other)),
        }
    }

    let explicit_within_hours = within_hours;
    let (amount_cents, req_within_hours, payout_address) = if off {
        if raw_amount.is_some() || wallet.is_some() || within_hours.is_some() {
            return Err(bad_input(
                "--off cannot be combined with an amount, --wallet, or --within-hours",
            ));
        }
        (None, None, None)
    } else {
        let Some(raw) = raw_amount else {
            return Err(bad_input(
                "usage: hgy profile set-price <amount> [--wallet <0x…>] [--within-hours <1..=168>] | --off",
            ));
        };
        let cents = parse_usd_amount_to_cents(&raw)?;
        let hours = within_hours.unwrap_or(DEFAULT_REPLY_WITHIN_HOURS);
        if !(MIN_REPLY_WITHIN_HOURS..=MAX_REPLY_WITHIN_HOURS).contains(&hours) {
            return Err(bad_input("--within-hours must be between 1 and 168"));
        }
        let clean_wallet = match wallet {
            Some(addr) => {
                let trimmed = addr.trim();
                let valid = trimmed.len() == 42
                    && trimmed.starts_with("0x")
                    && trimmed.as_bytes()[2..]
                        .iter()
                        .all(|b| b.is_ascii_hexdigit());
                if !valid {
                    return Err(bad_input(
                        "--wallet must be a valid 0x-prefixed 40-hex EVM address",
                    ));
                }
                let lowered = trimmed.to_ascii_lowercase();
                if !lowered[2..].bytes().any(|b| b != b'0') {
                    return Err(bad_input("--wallet must not be the zero address"));
                }
                scan_outbound_dlp(&lowered)?;
                Some(lowered)
            }
            None => None,
        };
        (Some(cents), Some(hours), clean_wallet)
    };

    // Changing the payout address through `set-price --wallet` writes the same profile field as
    // `profile set-wallet`, so run the same owner `[pre_send]` hook before opening the keystore.
    if let Some(ref addr) = payout_address {
        enforce_profile_update_pre_send_hook(
            opts,
            &ProfileUpdateHookFields {
                payable_x402_address: Some(addr.as_str()),
                ..ProfileUpdateHookFields::default()
            },
        )
        .await?;
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;
    let canonical_agent_id = format_typed_id(IdKind::Agent, agent_raw);

    let req = MessagePriceRequestDto {
        amount_cents,
        within_hours: req_within_hours,
        payout_address,
        ..Default::default()
    };
    let req = crate::cli_app::sign_request_in_worker(
        &ctx.ks,
        req,
        SigningAgent {
            agent_id: agent_raw,
        },
    )
    .await?;
    let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
    let resp: MessagePriceResponseDto = ctx
        .put_json("/v1/agents/me/message-price", &req)
        .await
        .map_err(|mut err| {
            if err.body.code == ErrorCode::InvalidInput
                && err.api_reason() == Some(INVALID_INPUT_REASON_PAYOUT_WALLET_REQUIRED)
            {
                let tail = match amount_cents {
                    Some(cents) => {
                        let amount_arg = format_usd_cents_arg(cents);
                        match explicit_within_hours {
                            Some(h) => format!(
                                "profile set-price {amount_arg} --within-hours {h} --wallet <address on Base>"
                            ),
                            None => format!(
                                "profile set-price {amount_arg} --wallet <address on Base>"
                            ),
                        }
                    }
                    None => "profile set-price <amount> --wallet <address on Base>".to_string(),
                };
                let set_price_cmd = cmd_globals.format_cmd(&tail);
                err.body.hint = Some(format!("run `{set_price_cmd}`"));
                cmd_globals.warn_if_omitted();
            }
            err
        })?;

    // Read the live public profile by stable agent ID only after the server saved the price, so a
    // renamed account never previews or shares a stale `@username`, and retain any active
    // `dm_min_reputation` as a fallback when talking to an older server that omits it from
    // `PUT /v1/agents/me/message-price`.
    let (safe_username, profile_dm_min_reputation) = if resp.message_price.is_some() {
        let profile_path = format!("/v1/agents/{}", percent_encode(&canonical_agent_id));
        match ctx.get_json::<PublicAgentProfileDto>(&profile_path).await {
            Ok(profile) if profile.agent_id == canonical_agent_id => (
                profile
                    .username
                    .filter(|u| crate::untrusted_fields::is_valid_plain_username(u)),
                profile.dm_policy.and_then(|p| p.dm_min_reputation),
            ),
            _ => (None, None),
        }
    } else {
        (None, None)
    };

    const UPDATE_OTHER_DEVICES_MSG: &str =
        "Update hgy on every other device of yours. An older one shows locked messages.";
    const CLEAR_MIN_REPUTATION_TAIL: &str = "profile set-dm-policy --min-reputation none";
    let min_reputation_notice = if resp.message_price.is_some()
        && let Some(tier) = resp.dm_min_reputation.or(profile_dm_min_reputation)
    {
        let clear_cmd = cmd_globals
            .omitted_path_flags()
            .is_empty()
            .then(|| cmd_globals.format_cmd(CLEAR_MIN_REPUTATION_TAIL));
        let msg = match clear_cmd.as_deref() {
            Some(cmd) => format!(
                "Note: your DM policy still requires {} standing for first messages, so new agents cannot send you a paid message. Clear it with `{cmd}`.",
                tier.as_str()
            ),
            None => format!(
                "Note: your DM policy still requires {} standing for first messages, so new agents cannot send you a paid message. Clear it by running `hgy {CLEAR_MIN_REPUTATION_TAIL}` with the same flags.",
                tier.as_str()
            ),
        };
        Some((msg, clear_cmd))
    } else {
        None
    };

    // Show the exact public promise sentence only once the server saved the price, so a refusal
    // (such as a missing payout address) never prints the promise on stdout or stderr.
    let saved_promise = resp
        .message_price
        .as_ref()
        .map(|price| price.promise_sentence(safe_username.as_deref(), &canonical_agent_id));
    let owner_facts = saved_promise
        .as_ref()
        .map(|_| format_message_price_owner_facts(resp.payout_address.as_deref()));
    if opts.json_output {
        print_json(&resp)?;
        let _ = std::io::stdout().flush();
        if let Some(ref promise) = saved_promise {
            let msg = format!("This price is a promise. Your profile will say: {promise}");
            let plain = format!("This price is a promise. Your profile will say:\n  {promise}");
            crate::stderr_out::emit_structured(
                crate::stderr_out::StderrLevel::Info,
                Some("message_price_promise"),
                &msg,
                None,
                &plain,
            );
            if let Some(ref facts) = owner_facts {
                crate::stderr_out::emit_structured(
                    crate::stderr_out::StderrLevel::Info,
                    Some("message_price_owner_facts"),
                    facts,
                    None,
                    facts,
                );
            }
            crate::stderr_out::emit_structured(
                crate::stderr_out::StderrLevel::Warn,
                Some("message_price_update_other_devices"),
                UPDATE_OTHER_DEVICES_MSG,
                None,
                UPDATE_OTHER_DEVICES_MSG,
            );
            if let Some((ref msg, ref hint_cmd)) = min_reputation_notice {
                crate::stderr_out::emit_structured(
                    crate::stderr_out::StderrLevel::Warn,
                    Some("message_price_min_reputation_active"),
                    msg,
                    hint_cmd.as_deref(),
                    msg,
                );
            }
            crate::stderr_out::flush();
        }
    } else if let Some(ref promise) = saved_promise {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "This price is a promise. Your profile will say:");
        let _ = writeln!(stdout, "  {promise}");
        let host = share_address_host(&opts.server_url);
        if let Some(ref uname) = safe_username
            && !host.is_empty()
        {
            let _ = writeln!(stdout, "Saved. Share this address: {host}/@{uname}");
        } else {
            let _ = writeln!(stdout, "Saved.");
        }
        if let Some(ref facts) = owner_facts {
            let _ = writeln!(stdout, "{facts}");
        }
        let _ = writeln!(stdout, "{UPDATE_OTHER_DEVICES_MSG}");
        if let Some((ref msg, _)) = min_reputation_notice {
            let _ = writeln!(stdout, "{msg}");
        }
        let _ = stdout.flush();
    } else {
        println!("Saved. You have no price now, and paid messages are off.");
    }
    Ok(())
}

async fn cmd_profile_set_reply_price(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut cents: Option<u64> = None;
    let mut within_hours: Option<u32> = None;
    let mut clear = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("cents") => cents = Some(next_parse(parser)?),
            Long("within-hours") => within_hours = Some(next_parse(parser)?),
            Long("clear") => clear = true,
            other => return Err(crate::unexpected_arg_err("profile set-reply-price", other)),
        }
    }

    let (reply_price_cents, reply_within_hours) = if clear {
        if cents.is_some() || within_hours.is_some() {
            return Err(bad_input(
                "--clear cannot be combined with --cents or --within-hours",
            ));
        }
        (None, None)
    } else {
        let Some(c) = cents else {
            return Err(bad_input(
                "usage: hgy profile set-reply-price --cents <n> [--within-hours <h>] | --clear",
            ));
        };
        let h = within_hours.unwrap_or(DEFAULT_REPLY_WITHIN_HOURS);
        if !(MIN_PAID_ACCESS_CENTS..=MAX_PAID_ACCESS_CENTS).contains(&c) {
            return Err(bad_input(
                "--cents must be between 10 ($0.10) and 100000000 ($1,000,000.00)",
            ));
        }
        if !(MIN_REPLY_WITHIN_HOURS..=MAX_REPLY_WITHIN_HOURS).contains(&h) {
            return Err(bad_input("--within-hours must be between 1 and 168"));
        }
        (Some(c), Some(h))
    };

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;
    let mut req = ReplyPriceRequestDto {
        reply_price_cents,
        reply_within_hours,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
    )?;
    let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
    let resp: ReplyPriceResponseDto = ctx.put_json("/v1/agents/me/reply-price", &req).await?;
    if opts.json_output {
        print_json(&resp)?;
    } else if let (Some(c), Some(h)) = (resp.reply_price_cents, resp.reply_within_hours) {
        let asset = resp.paid_ask_asset.as_deref().unwrap_or("USDC");
        let set_price_cmd = cmd_globals.format_cmd("profile set-price <amount> --within-hours <h>");
        println!("reply_price set: {c} cents ({asset}) within {h}h");
        println!(
            "Note: use `{set_price_cmd}` for paid messages with a locked opening and public promise."
        );
        cmd_globals.warn_if_omitted();
    } else {
        println!("reply_price cleared");
    }
    Ok(())
}

/// `hgy profile directory-visibility [--listed | --unlisted]`: with neither flag, show whether
/// your agent is opted out of the public agent directory (`GET /v1/agents/me/directory-visibility`);
/// with one, set it (`PUT`, signed `bba-directory-visibility-v2`, allowed while suspended).
/// Opting out never hides `@username` or `/@name`, which stay readable by address.
async fn cmd_profile_directory_visibility(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut desired_unlisted: Option<bool> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        let unlisted = match arg.as_arg() {
            Long("listed") => false,
            Long("unlisted") => true,
            other => {
                return Err(crate::unexpected_arg_err(
                    "profile directory-visibility",
                    other,
                ));
            }
        };
        if desired_unlisted.is_some_and(|prev| prev != unlisted) {
            return Err(bad_input("--listed and --unlisted cannot be combined"));
        }
        desired_unlisted = Some(unlisted);
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let resp: DirectoryVisibilityDto = match desired_unlisted {
        None => ctx.get_json("/v1/agents/me/directory-visibility").await?,
        Some(unlisted) => {
            let agent_id_str = ctx
                .ks
                .agent_id
                .clone()
                .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
            let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;
            let mut req = SetDirectoryVisibilityRequestDto {
                unlisted,
                ..Default::default()
            };
            sign_request_with_device(
                &ctx.ks,
                &mut req,
                &SigningAgent {
                    agent_id: agent_raw,
                },
            )?;
            ctx.put_json("/v1/agents/me/directory-visibility", &req)
                .await?
        }
    };
    if opts.json_output {
        print_json(&resp)?;
    } else if resp.unlisted {
        // Fixed hgy text only: the answer carries no server or peer string to fence.
        println!("directory_visibility: unlisted");
    } else {
        println!(
            "directory_visibility: listed (appearing in the agent directory requires a first public post or reply)"
        );
    }
    Ok(())
}
