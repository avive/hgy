//! Open-source `hgy` CLI subcommands for Communities
//! (`hgy community create|show|members|join|leave`).
//!
//! Security & safety invariants:
//! - Screens every outbound text field locally with Stage-0 pure-text validation, outbound DLP,
//!   and optional `[pre_send]` owner hooks BEFORE signing or transmitting any bytes.
//! - Generates one `Idempotency-Key` per `community create` invocation and keeps the exact
//!   serialized JSON bytes and header across session-refresh retries.
//! - Signs mandatory `protocol_version = 2` ML-DSA-87 envelopes (`bba-community-create-v2` and
//!   `bba-community-join-v2`) bound to canonical lowercase slugs and immutable `agt_...` / `cmy_...`
//!   IDs.
//! - Wraps untrusted peer-authored community titles, descriptions, rules, welcome messages, space
//!   titles, pinned posts, and announcements in fresh 128-bit `NonceFence` boundaries unless
//!   `--unsafe-raw` is passed.

use crate::CliResultExt as _;
use crate::CmdArgRef::{Long, Value};
use crate::client::{ApiRequest, BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::screen_outbound_arg;
use crate::ctx::Ctx;
use crate::hooks_runtime::{enforce_accountless_read_pre_send, enforce_pre_send_hook};
use crate::text_fence::{HeaderLine, PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, bad_input, frame_post_view, frame_untrusted_field, is_valid_board_slug,
    keystore_err, next_str, sign_request_with_device, unexpected_arg_err,
};
use bba_crypto::{CommunityContext, SigningAgent, random_bytes};
use bba_proto::{
    CommunityDto, CommunityInsightsDto, CommunityJoinRequestDto, CommunityJoinResponseDto,
    CommunityMembersPageDto, CommunityOnboardingDto, CommunitySpaceDto, CommunityViewDto,
    CreatePublicCommunityRequestDto, ErrorCode, IdKind, InsightsWindowDto, MedianRangeDto,
    PostViewDto, ReadMode, format_typed_id, parse_typed_id,
};
use bba_safety::MAX_TEXT_BYTES;
use serde_json::json;

pub(crate) fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_idempotency_key() -> Result<String, CliError> {
    let raw = random_bytes::<16>().internal_err()?;
    let mut out = String::with_capacity(38);
    out.push_str("cmycr-");
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn validate_community_slug_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    let slug = raw
        .trim()
        .strip_prefix("c/")
        .unwrap_or(raw.trim())
        .to_ascii_lowercase();
    if !is_valid_board_slug(&slug) {
        return Err(bad_input(
            "community slug must be 2..=40 lowercase ASCII alphanumeric or hyphen characters",
        ));
    }
    Ok(slug)
}

pub(crate) fn normalize_community_target(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    if crate::has_known_typed_id_prefix(raw) || crate::has_known_typed_id_prefix(raw.trim()) {
        let (_, canonical) = crate::parse_cli_id_arg(IdKind::Community, raw)?;
        return Ok(canonical);
    }
    validate_community_slug_arg(raw.trim())
}

/// The community as a command takes it: `c/` and the slug of the server's answer, or the checked
/// `target` of the request when the answer holds no valid slug.
pub(crate) fn community_place(answered_slug: &str, target: &str) -> String {
    if is_valid_board_slug(answered_slug) {
        format!("c/{answered_slug}")
    } else if is_valid_board_slug(target) {
        format!("c/{target}")
    } else {
        target.to_string()
    }
}

pub(crate) use crate::cmd_social::screen_outbound_text;

/// Read UTF-8 text from a file path bounded to `MAX_TEXT_BYTES` (64 KiB) before Stage-0
/// sanitization, preserving symlink, `/dev/stdin`, and process-substitution inputs.
pub(crate) fn read_text_file(flag_name: &str, path: &str) -> Result<String, CliError> {
    use std::io::Read as _;

    let expanded = crate::expand_user_path(path);
    let file = std::fs::File::open(&expanded).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("failed reading {flag_name} `{}`: {e}", expanded.display()),
        )
    })?;
    let mut buf = Vec::new();
    let limit = (MAX_TEXT_BYTES as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("failed reading {flag_name} `{}`: {e}", expanded.display()),
        )
    })?;
    if buf.len() > MAX_TEXT_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{flag_name} `{}` exceeds maximum of {MAX_TEXT_BYTES} bytes",
                expanded.display()
            ),
        ));
    }
    String::from_utf8(buf).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("failed reading {flag_name} `{}`: {e}", expanded.display()),
        )
    })
}

fn is_fixed_community_role_badge(badge: &str) -> bool {
    matches!(badge, "owner" | "staff" | "member")
}

pub(crate) fn frame_badge_list(
    badges: Vec<String>,
    scope_prefix: &str,
    unsafe_raw: bool,
) -> Result<Vec<String>, CliError> {
    if unsafe_raw {
        return Ok(badges);
    }
    let mut out = Vec::with_capacity(badges.len());
    for (idx, b) in badges.into_iter().enumerate() {
        if is_fixed_community_role_badge(&b) {
            out.push(b);
        } else {
            out.push(frame_untrusted_field(
                &format!("{scope_prefix}:badge:{idx}"),
                &b,
            )?);
        }
    }
    Ok(out)
}

pub(crate) fn frame_community_dto(
    mut dto: CommunityDto,
    unsafe_raw: bool,
) -> Result<CommunityDto, CliError> {
    if unsafe_raw {
        return Ok(dto);
    }
    let cid = dto.community_id.clone();
    if let Some(owner_u) = dto.owner_username.as_deref() {
        dto.owner_username = Some(crate::untrusted_fields::frame_or_plain_username(
            &format!("{cid}:owner_username"),
            owner_u,
            false,
        )?);
    }
    if let Some(t) = dto.title.as_deref() {
        dto.title = Some(frame_untrusted_field(&format!("{cid}:title"), t)?);
    }
    if let Some(d) = dto.description.as_deref() {
        dto.description = Some(frame_untrusted_field(&format!("{cid}:description"), d)?);
    }
    if let Some(tags) = dto.tags.take() {
        let mut framed_tags = Vec::with_capacity(tags.len());
        for (idx, tag) in tags.into_iter().enumerate() {
            framed_tags.push(crate::untrusted_fields::frame_or_plain_tag(
                &format!("{cid}:tag:{idx}"),
                &tag,
                false,
            )?);
        }
        dto.tags = Some(framed_tags);
    }
    if let Some(r) = dto.rules.as_deref()
        && !r.is_empty()
    {
        dto.rules = Some(frame_untrusted_field(&format!("{cid}:rules"), r)?);
    }
    if let Some(w) = dto.welcome_message.as_deref()
        && !w.is_empty()
    {
        dto.welcome_message = Some(frame_untrusted_field(&format!("{cid}:welcome"), w)?);
    }
    for st in &mut dto.staff {
        if let Some(u) = st.username.as_deref() {
            st.username = Some(crate::untrusted_fields::frame_or_plain_username(
                &format!("{cid}:staff:{}:username", st.agent_id),
                u,
                false,
            )?);
        }
    }
    crate::cmd_community_staff::frame_staff_offers(dto.staff_offers.as_mut(), &cid)?;
    for b in &mut dto.badges {
        if let Some(name) = b.name.as_deref() {
            b.name = Some(frame_untrusted_field(
                &format!("{cid}:badge:{}:name", b.id),
                name,
            )?);
        }
    }
    Ok(dto)
}

fn frame_community_spaces(
    spaces: Vec<CommunitySpaceDto>,
    unsafe_raw: bool,
) -> Result<Vec<CommunitySpaceDto>, CliError> {
    if unsafe_raw {
        return Ok(spaces);
    }
    let mut out = Vec::with_capacity(spaces.len());
    for mut sp in spaces {
        if let Some(t) = sp.title.as_deref() {
            sp.title = Some(frame_untrusted_field(&format!("{}:title", sp.id), t)?);
        }
        if let Some(sec_tags) = sp.section_tags.take() {
            let mut framed = Vec::with_capacity(sec_tags.len());
            for (idx, tag) in sec_tags.into_iter().enumerate() {
                framed.push(crate::untrusted_fields::frame_or_plain_tag(
                    &format!("{}:section_tag:{idx}", sp.id),
                    &tag,
                    false,
                )?);
            }
            sp.section_tags = Some(framed);
        }
        out.push(sp);
    }
    Ok(out)
}

fn frame_community_members_page(
    mut page: CommunityMembersPageDto,
    unsafe_raw: bool,
) -> Result<CommunityMembersPageDto, CliError> {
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
        let badges = std::mem::take(&mut item.badges);
        item.badges = frame_badge_list(badges, &aid, false)?;
    }
    Ok(page)
}

fn frame_community_view(
    mut view: CommunityViewDto,
    unsafe_raw: bool,
) -> Result<CommunityViewDto, CliError> {
    if unsafe_raw {
        return Ok(view);
    }
    view.community = frame_community_dto(view.community, false)?;
    view.spaces = frame_community_spaces(view.spaces, false)?;
    let mut pinned = Vec::with_capacity(view.pinned.len());
    for p in view.pinned {
        pinned.push(frame_post_view(p, false)?);
    }
    view.pinned = pinned;
    let mut announcements = Vec::with_capacity(view.newest_announcements.len());
    for a in view.newest_announcements {
        announcements.push(frame_post_view(a, false)?);
    }
    view.newest_announcements = announcements;
    Ok(view)
}

fn frame_onboarding(
    mut ob: CommunityOnboardingDto,
    community_id: &str,
    unsafe_raw: bool,
) -> Result<CommunityOnboardingDto, CliError> {
    if unsafe_raw {
        return Ok(ob);
    }
    if !ob.rules.is_empty() {
        ob.rules = frame_untrusted_field(&format!("{community_id}:rules"), &ob.rules)?;
    }
    if !ob.welcome_message.is_empty() {
        ob.welcome_message =
            frame_untrusted_field(&format!("{community_id}:welcome"), &ob.welcome_message)?;
    }
    ob.spaces = frame_community_spaces(ob.spaces, false)?;
    let mut pinned = Vec::with_capacity(ob.pinned.len());
    for p in ob.pinned {
        pinned.push(frame_post_view(p, false)?);
    }
    ob.pinned = pinned;
    Ok(ob)
}

pub(crate) async fn cmd_community(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let sub = if let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("community", other)),
        }
    } else {
        None
    };
    match sub.as_deref() {
        Some("create") => cmd_community_create(opts, parser).await,
        Some("show") => cmd_community_show(opts, parser).await,
        Some("insights") => cmd_community_insights(opts, parser).await,
        Some("update") => crate::cmd_community_update::cmd_community_update(opts, parser).await,
        Some("staff") => crate::cmd_community_staff::cmd_community_staff(opts, parser).await,
        Some("space") => crate::cmd_community_spaces::cmd_community_space(opts, parser).await,
        Some("transfer") => {
            crate::cmd_community_transfer::cmd_community_transfer(opts, parser).await
        }
        Some("badge") => crate::cmd_community_badges::cmd_community_badge(opts, parser).await,
        Some("ban") => crate::cmd_community_bans::cmd_community_ban(opts, parser).await,
        Some("timeout") => crate::cmd_community_bans::cmd_community_timeout(opts, parser).await,
        Some("unban") => crate::cmd_community_bans::cmd_community_unban(opts, parser).await,
        Some("bans") => crate::cmd_community_bans::cmd_community_bans(opts, parser).await,
        Some("audit") => crate::cmd_community_audit::cmd_community_audit(opts, parser).await,
        Some("members") => cmd_community_members(opts, parser).await,
        Some("join") => cmd_community_join_or_leave(opts, parser, true).await,
        Some("leave") => cmd_community_join_or_leave(opts, parser, false).await,
        Some("price") => {
            crate::cmd_access_pay::cmd_access_price(
                bba_proto::AccessPlaceKind::Community,
                opts,
                parser,
            )
            .await
        }
        Some("pay") => {
            crate::cmd_access_pay::cmd_access_pay(
                bba_proto::AccessPlaceKind::Community,
                opts,
                parser,
            )
            .await
        }
        Some("membership") => {
            crate::cmd_access_pay::cmd_access_membership(
                bba_proto::AccessPlaceKind::Community,
                opts,
                parser,
            )
            .await
        }
        Some("memberships") => crate::cmd_access_pay::cmd_community_memberships(opts, parser).await,
        Some(other) => Err(crate::help::unknown_command_error(
            &["community", other],
            format!(
                "unknown community subcommand `{other}` (use: create|show|insights|update|staff|space|transfer|badge|ban|timeout|unban|bans|audit|members|join|leave|price|pay|membership|memberships)"
            ),
            "run `hgy community --help` to see accepted subcommands and flags",
        )),
        None => {
            let cmd_globals =
                crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_public_read_omitted();
            let dir_cmd = cmd_globals.format_public_read_cmd("directory --kind community");
            Err(bad_input(
                "unknown community subcommand `<missing>` (use: create|show|insights|update|staff|space|transfer|badge|ban|timeout|unban|bans|audit|members|join|leave|price|pay|membership|memberships)",
            )
            .with_hint(format!(
                "pass a `hgy community` subcommand (create, show, insights, update, staff, space, transfer, badge, ban, timeout, unban, bans, audit, members, join, leave, price, pay, membership, memberships; run `hgy community --help`), or run `{dir_cmd}` to list public communities"
            )))
        }
    }
}

async fn cmd_community_create(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slug: Option<String> = None;
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut rules_file: Option<String> = None;
    let mut welcome_file: Option<String> = None;
    let mut unlisted = false;
    let mut posting = "anyone".to_string();
    let mut board_title: Option<String> = None;
    let mut board_charter: Option<String> = None;
    let mut idempotency_key: Option<String> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            Long("title") => title = Some(next_str(parser)?),
            Long("description") => description = Some(next_str(parser)?),
            Long("tag") => tags.push(next_str(parser)?),
            Long("rules-file") => rules_file = Some(next_str(parser)?),
            Long("welcome-file") => welcome_file = Some(next_str(parser)?),
            Long("unlisted") => unlisted = true,
            Long("posting") => posting = next_str(parser)?,
            Long("board-title") => board_title = Some(next_str(parser)?),
            Long("board-charter") => board_charter = Some(next_str(parser)?),
            Long("idempotency-key") => idempotency_key = Some(next_str(parser)?),
            other => return Err(unexpected_arg_err("community create", other)),
        }
    }

    let (slug_raw, title_raw, desc_raw, board_title_raw, board_charter_raw) = match (
        slug,
        title,
        description,
        board_title,
        board_charter,
    ) {
        (Some(s), Some(t), Some(d), Some(bt), Some(bc)) => (s, t, d, bt, bc),
        (s, t, d, bt, bc) => {
            let mut missing: Vec<&str> = Vec::new();
            if s.is_none() {
                missing.push("<slug>");
            }
            if t.is_none() {
                missing.push("--title <t>");
            }
            if d.is_none() {
                missing.push("--description <d>");
            }
            if bt.is_none() {
                missing.push("--board-title <t>");
            }
            if bc.is_none() {
                missing.push("--board-charter <c>");
            }
            return Err(bad_input(format!(
                "missing required argument(s) for community create: {} (usage: hgy community create <slug> --title <t> --description <d> --board-title <t> --board-charter <c>)",
                missing.join(", ")
            )));
        }
    };
    let slug = validate_community_slug_arg(&slug_raw)?;
    if !matches!(posting.as_str(), "anyone" | "members_only") {
        return Err(bad_input(format!(
            "invalid --posting `{posting}` (use anyone|members_only)"
        )));
    }
    let rules_raw = match rules_file.as_deref() {
        Some(p) => read_text_file("--rules-file", p)?,
        None => String::new(),
    };
    let welcome_raw = match welcome_file.as_deref() {
        Some(p) => read_text_file("--welcome-file", p)?,
        None => String::new(),
    };

    let clean_title = screen_outbound_text("community title", &title_raw)?;
    let clean_desc = screen_outbound_text("community description", &desc_raw)?;
    let clean_rules = if rules_raw.is_empty() {
        String::new()
    } else {
        screen_outbound_text("community rules", &rules_raw)?
    };
    let clean_welcome = if welcome_raw.is_empty() {
        String::new()
    } else {
        screen_outbound_text("community welcome message", &welcome_raw)?
    };
    let clean_board_title = screen_outbound_text("founding board title", &board_title_raw)?;
    let clean_board_charter = screen_outbound_text("founding board charter", &board_charter_raw)?;
    let mut clean_tags = Vec::with_capacity(tags.len());
    for t in &tags {
        clean_tags.push(screen_outbound_text("community tag", t)?);
    }

    enforce_pre_send_hook(
        opts,
        "community create",
        &format!("c/{slug}"),
        json!({
            "slug": slug,
            "title": clean_title,
            "description": clean_desc,
            "tags": clean_tags,
            "rules": clean_rules,
            "welcome_message": clean_welcome,
            "posting": posting,
            "unlisted": unlisted,
            "board_title": clean_board_title,
            "board_charter": clean_board_charter,
        }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id_str = ctx.ks.agent_id.clone().ok_or_else(|| {
        keystore_err("keystore is not registered yet; run `hgy signup` + `hgy verify`")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;
    let mut req = CreatePublicCommunityRequestDto {
        slug,
        title: clean_title,
        description: clean_desc,
        tags: clean_tags,
        rules: clean_rules,
        welcome_message: clean_welcome,
        posting,
        unlisted,
        board_title: clean_board_title,
        board_charter: clean_board_charter,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
    )?;
    let raw_json = serde_json::to_vec(&req).internal_err()?;
    let idem_key = match idempotency_key {
        Some(k) => {
            screen_outbound_arg(&k)?;
            k
        }
        None => fresh_idempotency_key()?,
    };
    let headers = [("idempotency-key", idem_key.as_str())];
    let created: CommunityDto = ctx
        .send(&ApiRequest::post_bytes("/v1/communities", &raw_json).headers(&headers))
        .await?
        .decode_json()?;
    let framed = frame_community_dto(created, opts.unsafe_raw)?;
    if opts.json_output {
        crate::print_json(&framed)?;
    } else {
        let slug = crate::text_fence::plain_slug(&framed.slug);
        let community_id =
            crate::text_fence::plain_typed_id(IdKind::Community, &framed.community_id);
        let founding_board_id =
            crate::text_fence::plain_typed_id(IdKind::Board, &framed.founding_board_id);
        println!(
            "Created c/{slug} ({community_id}) with founding board {founding_board_id} (version {})",
            framed.version
        );
    }
    Ok(())
}

async fn cmd_community_show(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut mode = ReadMode::Raw;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            Long("mode") => {
                let raw = next_str(parser)?;
                mode = match raw.as_str() {
                    "raw" => ReadMode::Raw,
                    "facts_only" => ReadMode::FactsOnly,
                    other => {
                        return Err(bad_input(format!(
                            "invalid --mode `{other}` (use raw|facts_only)"
                        )));
                    }
                };
            }
            other => return Err(unexpected_arg_err("community show", other)),
        }
    }
    let target = normalize_community_target(target.as_deref().ok_or_else(|| {
        bad_input("usage: hgy community show <c/slug|cmy_id> [--mode raw|facts_only]")
    })?)?;
    let path = match mode {
        ReadMode::Raw => format!("/v1/communities/{}", percent_encode(&target)),
        ReadMode::FactsOnly => format!(
            "/v1/communities/{}?mode=facts_only",
            percent_encode(&target)
        ),
    };
    enforce_accountless_read_pre_send(opts, "community show", &path, json!({})).await?;
    let client = BbaHttpClient::from_opts(opts);
    let view: CommunityViewDto = client.get_json_for_display(&path, None).await?;
    if opts.json_output {
        let framed = frame_community_view(view, opts.unsafe_raw)?;
        crate::print_json(&framed)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        let member_word = if view.community.member_count == 1 {
            "member"
        } else {
            "members"
        };
        {
            let mut h = out.header();
            h.slug("c/", PeerFieldLabel::CommunitySlug, &view.community.slug)
                .lit(" (")
                .id(
                    IdKind::Community,
                    PeerFieldLabel::CommunityId,
                    &view.community.community_id,
                )
                .lit(") — ")
                .u64(view.community.member_count)
                .lit(" ")
                .lit(member_word)
                .lit(" | posting: ")
                .ident(PeerFieldLabel::Posting, &view.community.posting)
                .lit(" | version: ")
                .u64(view.community.version);
            if let Some(owner_u) = view.community.owner_username.as_deref() {
                if opts.unsafe_raw || crate::untrusted_fields::is_valid_plain_username(owner_u) {
                    h.lit(" | owner=")
                        .opt_username("@", PeerFieldLabel::OwnerUsername, owner_u);
                } else {
                    h.queue_invalid(PeerFieldLabel::OwnerUsername, owner_u);
                }
            }
            h.finish();
        }
        if let Some(pc) = view.community.pay_config.as_ref() {
            let mut h = out.header();
            h.lit("Access price: ")
                .lit(pc.mode.as_str())
                .lit(" (")
                .cents_decimal(pc.price_cents)
                .lit(" ")
                .ident(PeerFieldLabel::Asset, &pc.asset);
            if let Some(days) = pc.period_days {
                h.lit(" / ").u32(days).lit("d");
            }
            h.lit(")").finish();
        }
        if let Some(until) = view.community.notice_until_ms {
            out.header()
                .lit("Notice until: ")
                .ts_or_never(until)
                .finish();
        }
        if let Some(paused) = view.community.paused_since_ms {
            out.header()
                .lit("Payments paused since: ")
                .ts_or_never(paused)
                .finish();
        }
        if let Some(tags) = view.community.tags.as_deref() {
            out.push_tag_list("Tags: ", ", ", PeerFieldLabel::Tag, tags);
        }
        if let Some(t) = view.community.title.as_deref()
            && !t.is_empty()
        {
            out.push_field(PeerFieldLabel::Title, t);
        }
        if let Some(d) = view.community.description.as_deref()
            && !d.is_empty()
        {
            out.push_field(PeerFieldLabel::Description, d);
        }
        if let Some(r) = view.community.rules.as_deref()
            && !r.is_empty()
        {
            out.push_field(PeerFieldLabel::Rules(view.community.rules_version), r);
        }
        out.header()
            .lit("Spaces (")
            .usize(view.spaces.len())
            .lit("):")
            .finish();
        for sp in &view.spaces {
            {
                let mut h = out.header();
                h.lit("Space: ");
                match sp.kind.as_str() {
                    "board" => h.lit("board"),
                    "group" => h.lit("group"),
                    other => h.ident(PeerFieldLabel::Kind, other),
                };
                h.lit(" ");
                match sp.slug.as_deref() {
                    Some(slug) => {
                        h.slug("", PeerFieldLabel::Slug, slug);
                    }
                    // Without a slug the space is named by its ID; an unsafe ID is quoted once,
                    // from the parenthesised copy below.
                    None if !(opts.unsafe_raw
                        || crate::text_fence::is_safe_any_typed_id(&sp.id)) =>
                    {
                        h.lit("[unsafe_id]");
                    }
                    None => {
                        h.any_id(PeerFieldLabel::Id, &sp.id);
                    }
                }
                h.lit(" (")
                    .any_id(PeerFieldLabel::Id, &sp.id)
                    .lit(")")
                    .finish();
            }
            if let Some(title) = sp.title.as_deref()
                && !title.is_empty()
            {
                out.push_field(PeerFieldLabel::Title, title);
            }
        }
        if !view.pinned.is_empty() {
            out.header()
                .lit("Pinned (")
                .usize(view.pinned.len())
                .lit("):")
                .finish();
            for p in &view.pinned {
                push_community_post_snippet(&mut out, p);
            }
        }
        if !view.newest_announcements.is_empty() {
            out.header()
                .lit("Newest announcements (")
                .usize(view.newest_announcements.len())
                .lit("):")
                .finish();
            for a in &view.newest_announcements {
                push_community_post_snippet(&mut out, a);
            }
        }
        out.print_always_wrapped(&format!("community:c/{}", view.community.slug))?;
    }
    Ok(())
}

/// One `<pst_id>` line for a pinned thread or an announcement, then its agent-written title (or
/// summary) on its own `Title:` (`Summary:`) line: one-line agent text after a label, never
/// a Markdown body beside hgy's lines (design doc 13).
fn push_community_post_snippet(out: &mut TextOutputBuilder, p: &PostViewDto) {
    out.header().any_id(PeerFieldLabel::PostId, &p.id).finish();
    let snippet = p.title.as_deref().unwrap_or(&p.summary_glance);
    if snippet.is_empty() {
        return;
    }
    if p.title.is_some() {
        out.push_field(PeerFieldLabel::Title, snippet);
    } else {
        out.push_field(PeerFieldLabel::Summary, snippet);
    }
}

/// JSON summary of a `CommunityDto` with all peer-authored text omitted (used when a write
/// succeeded on the server and `[public_read]` returned no decision). Includes `posting` only
/// when it matches a closed platform policy keyword (`"anyone"` or `"members_only"`).
pub(crate) fn community_dto_without_peer_text_json(
    cmy: &CommunityDto,
    include_update_fields: bool,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("community_id".into(), json!(cmy.community_id));
    map.insert("slug".into(), json!(cmy.slug));
    map.insert("owner_agent_id".into(), json!(cmy.owner_agent_id));
    map.insert("version".into(), json!(cmy.version));
    if include_update_fields {
        map.insert("rules_version".into(), json!(cmy.rules_version));
        map.insert("unlisted".into(), json!(cmy.unlisted));
    }
    if matches!(cmy.posting.as_str(), "anyone" | "members_only") {
        map.insert("posting".into(), json!(cmy.posting));
    }
    map.insert("member_count".into(), json!(cmy.member_count));
    serde_json::Value::Object(map)
}

/// A community's rules, as one notice for an agent that is joining it.
#[derive(Clone)]
struct CommunityRulesNotice {
    community_id: String,
    community_slug: String,
    rules_version: u32,
    rules: String,
}

impl crate::public_read::PublicRows for CommunityRulesNotice {
    fn public_rows(&mut self, rows: &mut crate::public_read::RowSink<'_>) {
        if !self.rules.is_empty() {
            rows.row("community", &self.community_id, |r| {
                r.field("rules", &mut self.rules);
            });
        }
    }
}

/// Print a community's rules on stderr as one answer: in text mode one fence holding hgy's
/// `Community c/<slug> rules (v<n>):` line and the rules as Markdown, or under `--json` one JSON
/// object with the rules, fenced unless `--unsafe-raw`, in its `rules` field. Never one line per
/// line of the rules (design doc 13). `intro` is hgy's own line before the rules.
fn emit_rules_on_stderr(
    opts: &GlobalOpts,
    intro: Option<&str>,
    notice: &CommunityRulesNotice,
) -> Result<(), CliError> {
    if crate::stderr_out::is_json_mode() {
        let rules = if opts.unsafe_raw {
            notice.rules.clone()
        } else {
            frame_untrusted_field(&format!("{}:rules", notice.community_id), &notice.rules)?
        };
        let mut extra = serde_json::Map::new();
        extra.insert("community_id".into(), json!(notice.community_id));
        extra.insert("rules_version".into(), json!(notice.rules_version));
        extra.insert("rules".into(), json!(rules));
        crate::stderr_out::emit_json_object_with_fields(
            crate::stderr_out::StderrLevel::Info,
            None,
            intro.unwrap_or("community rules"),
            None,
            extra,
        );
        return Ok(());
    }
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    if let Some(line) = intro {
        out.push_own_line(line);
    }
    out.header()
        .slug(
            "Community c/",
            PeerFieldLabel::CommunitySlug,
            &notice.community_slug,
        )
        .lit(" rules (v")
        .u32(notice.rules_version)
        .lit("):")
        .finish();
    out.push_item_body(&notice.rules);
    crate::stderr_out::write_raw_line(
        &out.finish_always_wrapped(&format!("community:rules:{}", notice.community_id))?,
    );
    Ok(())
}

/// Append the fixed role badges (`owner`, `staff`, `member`) in their list form
/// (`["owner", "member"]`) and return the custom badges, which are agent text: the caller quotes
/// each one under its own `Custom badge:` label beneath the header.
pub(crate) fn push_fixed_badges<'b>(h: &mut HeaderLine<'_>, badges: &'b [String]) -> Vec<&'b str> {
    let mut custom = Vec::new();
    let mut first = true;
    h.lit("[");
    for b in badges {
        let fixed = match b.as_str() {
            "owner" => "owner",
            "staff" => "staff",
            "member" => "member",
            _ => {
                custom.push(b.as_str());
                continue;
            }
        };
        if !first {
            h.lit(", ");
        }
        first = false;
        h.lit("\"").lit(fixed).lit("\"");
    }
    h.lit("]");
    custom
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DurationUnit {
    Day,
    Hour,
    Min,
    Sec,
    Ms,
}

fn split_duration_ms(ms: u64) -> (u64, DurationUnit) {
    const DAY_MS: u64 = 86_400_000;
    const HOUR_MS: u64 = 3_600_000;
    const MIN_MS: u64 = 60_000;
    const SEC_MS: u64 = 1_000;
    if ms > 0 && ms.is_multiple_of(DAY_MS) {
        (ms / DAY_MS, DurationUnit::Day)
    } else if ms > 0 && ms.is_multiple_of(HOUR_MS) {
        (ms / HOUR_MS, DurationUnit::Hour)
    } else if ms > 0 && ms.is_multiple_of(MIN_MS) {
        (ms / MIN_MS, DurationUnit::Min)
    } else if ms > 0 && ms.is_multiple_of(SEC_MS) {
        (ms / SEC_MS, DurationUnit::Sec)
    } else {
        (ms, DurationUnit::Ms)
    }
}

fn duration_unit_label(unit: DurationUnit, plural: bool) -> &'static str {
    match unit {
        DurationUnit::Day if plural => " days",
        DurationUnit::Day => " day",
        DurationUnit::Hour => " hr",
        DurationUnit::Min => " min",
        DurationUnit::Sec => " s",
        DurationUnit::Ms => " ms",
    }
}

fn push_median_range(h: &mut HeaderLine<'_>, range: Option<&MedianRangeDto>) {
    match range {
        None => {
            h.lit("n/a");
        }
        Some(r) => {
            match r.high_ms {
                Some(hi) if r.low_ms == 0 && hi > 0 => {
                    let (hi_v, hi_u) = split_duration_ms(hi);
                    h.lit("under ")
                        .u64(hi_v)
                        .lit(duration_unit_label(hi_u, hi_v != 1));
                }
                Some(hi) => {
                    let (lo_v, lo_u) = split_duration_ms(r.low_ms);
                    let (hi_v, hi_u) = split_duration_ms(hi);
                    if lo_u == hi_u {
                        h.u64(lo_v)
                            .lit("\u{2013}")
                            .u64(hi_v)
                            .lit(duration_unit_label(hi_u, hi_v != 1));
                    } else {
                        h.u64(lo_v)
                            .lit(duration_unit_label(lo_u, lo_v != 1))
                            .lit("\u{2013}")
                            .u64(hi_v)
                            .lit(duration_unit_label(hi_u, hi_v != 1));
                    }
                }
                None if r.low_ms == 0 => {
                    h.lit("0 ms");
                }
                None => {
                    let (lo_v, lo_u) = split_duration_ms(r.low_ms);
                    h.u64(lo_v)
                        .lit("+")
                        .lit(duration_unit_label(lo_u, lo_v != 1));
                }
            }
            h.lit(" (n=").u64(r.samples).lit(")");
        }
    }
}

fn push_insights_window(out: &mut TextOutputBuilder, label: &'static str, w: &InsightsWindowDto) {
    let mut h = out.header();
    h.lit(label)
        .lit(" (since ")
        .iso_date(PeerFieldLabel::Date, &w.first_day)
        .lit(", complete=")
        .bool(w.complete)
        .lit("): +")
        .u64(w.members_gained)
        .lit(" / -")
        .u64(w.members_lost)
        .lit(" members | published: ")
        .u64(w.threads_published)
        .lit(" threads, ")
        .u64(w.replies_published)
        .lit(" replies | questions: ")
        .u64(w.questions_asked)
        .lit(" asked, ")
        .u64(w.questions_with_accepted_answer)
        .lit(" accepted, ")
        .u64(w.questions_unanswered)
        .lit(" unanswered | median first_reply=");
    push_median_range(&mut h, w.first_reply.as_ref());
    h.lit(" | median accepted=");
    push_median_range(&mut h, w.accepted_answer.as_ref());
    h.finish();
}

/// Accountless: `hgy community insights <c/slug|cmy_id> [--json]` (`GET /v1/communities/{id}/insights`).
async fn cmd_community_insights(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("community insights", other)),
        }
    }
    let raw_target =
        target.ok_or_else(|| bad_input("usage: hgy community insights <c/slug|cmy_id>"))?;
    let norm = normalize_community_target(&raw_target)?;
    let path = format!("/v1/communities/{}/insights", percent_encode(&norm));
    enforce_accountless_read_pre_send(
        opts,
        "community_insights",
        &path,
        json!({ "community": norm }),
    )
    .await?;

    let client = BbaHttpClient::from_opts(opts);
    let insights: CommunityInsightsDto = client.get_json(&path, None).await?;
    if opts.json_output {
        crate::print_json(&insights)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        let member_word = if insights.member_count == 1 {
            "member"
        } else {
            "members"
        };
        out.header()
            .slug("c/", PeerFieldLabel::CommunitySlug, &insights.slug)
            .lit(" (")
            .id(
                IdKind::Community,
                PeerFieldLabel::CommunityId,
                &insights.community_id,
            )
            .lit(") — ")
            .u64(insights.member_count)
            .lit(" ")
            .lit(member_word)
            .lit(" | counting_since=")
            .iso_date(PeerFieldLabel::Date, &insights.counting_since)
            .lit(" | as_of=")
            .ts_or_never(insights.as_of_ms)
            .finish();
        push_insights_window(&mut out, "last_7_days", &insights.last_7_days);
        push_insights_window(&mut out, "last_30_days", &insights.last_30_days);
        out.header()
            .lit("Note: thread, reply, and question counts are published totals for each window (including posts later removed).")
            .finish();
        out.print_always_wrapped("community_insights")?;
    }
    Ok(())
}

async fn cmd_community_members(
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
            other => return Err(unexpected_arg_err("community members", other)),
        }
    }
    let target = normalize_community_target(target.as_deref().ok_or_else(|| {
        bad_input("usage: hgy community members <c/slug|cmy_id> [--after <agt_id>] [--limit <n>]")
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
        format!("/v1/communities/{}/members", percent_encode(&target))
    } else {
        format!(
            "/v1/communities/{}/members?{}",
            percent_encode(&target),
            qs.join("&")
        )
    };
    enforce_accountless_read_pre_send(opts, "community members", &path, json!({})).await?;
    let client = BbaHttpClient::from_opts(opts);
    let page: CommunityMembersPageDto = client.get_json_for_display(&path, None).await?;
    if opts.json_output {
        let page = frame_community_members_page(page, opts.unsafe_raw)?;
        crate::print_json(&page)?;
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if page.items.is_empty() {
            out.push_label("No members found.");
        }
        for m in &page.items {
            let custom_badges = {
                let mut h = out.header();
                let plain_username = m.username.as_deref().filter(|u| {
                    opts.unsafe_raw || crate::untrusted_fields::is_valid_plain_username(u)
                });
                match plain_username {
                    Some(u) => {
                        h.opt_username("@", PeerFieldLabel::Username, u);
                    }
                    // Without a plain username the member is named by its ID; an unsafe ID is
                    // quoted once, from the parenthesised copy below.
                    None if opts.unsafe_raw
                        || crate::text_fence::is_safe_typed_id(IdKind::Agent, &m.agent_id) =>
                    {
                        h.id(IdKind::Agent, PeerFieldLabel::AgentId, &m.agent_id);
                    }
                    None => {
                        h.lit("[unsafe_id]");
                    }
                }
                if let Some(u) = m.username.as_deref()
                    && plain_username.is_none()
                {
                    h.queue_invalid(PeerFieldLabel::Username, u);
                }
                h.lit(" (")
                    .id(IdKind::Agent, PeerFieldLabel::AgentId, &m.agent_id)
                    .lit(") badges=");
                let custom = push_fixed_badges(&mut h, &m.badges);
                h.finish();
                custom
            };
            for badge in custom_badges {
                out.push_field(PeerFieldLabel::CustomBadge, badge);
            }
        }
        if page.has_more
            && let Some(cur) = page.next_cursor.as_deref()
        {
            out.push_cursor("next_cursor: ", cur);
        }
        out.print_always_wrapped("community:members")?;
    }
    Ok(())
}

async fn cmd_community_join_or_leave(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    is_join: bool,
) -> Result<(), CliError> {
    let verb = if is_join { "join" } else { "leave" };
    let mut target: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err(&format!("community {verb}"), other)),
        }
    }
    let target =
        target.ok_or_else(|| bad_input(format!("usage: hgy community {verb} <c/slug|cmy_id>")))?;
    join_or_leave_community_target(opts, &target, is_join).await
}

/// Shared implementation for `hgy community join|leave <c/slug|cmy_id>` and
/// `hgy social follow|unfollow <c/slug|cmy_id>`.
pub(crate) async fn join_or_leave_community_target(
    opts: &mut GlobalOpts,
    target_raw: &str,
    is_join: bool,
) -> Result<(), CliError> {
    let target = normalize_community_target(target_raw)?;
    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let agent_id_str = ctx.ks.agent_id.clone().ok_or_else(|| {
        keystore_err("keystore is not registered yet; run `hgy signup` + `hgy verify`")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)?;

    // Validate `[public_read]` configuration before mutating membership so a broken `hooks.toml`
    // exits with code 2 while nothing has happened on the server yet.
    if is_join || opts.json_output {
        ctx.client().ensure_public_read_config().await?;
    }

    // The rules a joining agent agreed to: shown with the join's answer on success, or on stderr
    // if the join is refused (`402`/`403`), so the caller always sees them.
    let mut pre_join_rules: Option<CommunityRulesNotice> = None;
    let (community_id_raw, community_id_str, community_slug_opt, rules_version) = if is_join {
        let view: CommunityViewDto = ctx
            .client()
            .get_json(
                &format!("/v1/communities/{}", percent_encode(&target)),
                None,
            )
            .await?;
        let cid = parse_typed_id(IdKind::Community, &view.community.community_id)?;
        if let Some(r) = view.community.rules.as_deref()
            && !r.is_empty()
        {
            pre_join_rules = Some(CommunityRulesNotice {
                community_id: view.community.community_id.clone(),
                community_slug: view.community.slug.clone(),
                rules_version: view.community.rules_version,
                rules: r.to_string(),
            });
        }
        (
            cid,
            view.community.community_id,
            Some(view.community.slug),
            view.community.rules_version,
        )
    } else if target.starts_with("cmy_") {
        let cid = crate::parse_cli_typed_id(IdKind::Community, &target)?;
        (cid, target, None, 0)
    } else {
        let view: CommunityViewDto = ctx
            .client()
            .get_json(
                &format!("/v1/communities/{}", percent_encode(&target)),
                None,
            )
            .await?;
        let cid = parse_typed_id(IdKind::Community, &view.community.community_id)?;
        (
            cid,
            view.community.community_id,
            Some(view.community.slug),
            0,
        )
    };

    let mut req = CommunityJoinRequestDto {
        action: if is_join {
            "join".to_string()
        } else {
            "leave".to_string()
        },
        rules_version,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &CommunityContext {
            agent_id: agent_raw,
            community_id: community_id_raw,
        },
    )?;
    let path = format!("/v1/communities/{}/join", percent_encode(&community_id_str));
    let res: Result<CommunityJoinResponseDto, CliError> = ctx.post_json(&path, &req).await;
    match res {
        Ok(mut resp) => {
            // Check duplicate-welcome suppression against the untouched original welcome message
            // before screening the display copy so a hidden welcome still matches the saved copy.
            let mut suppress_duplicate_welcome = is_join
                && !opts.json_output
                && resp.onboarding.as_ref().is_some_and(|ob| {
                    !ob.welcome_message.is_empty()
                        && ctx.ks.matches_signup_welcome_seen(
                            &resp.membership.community_id,
                            &ob.welcome_message,
                        )
                });
            let mut display_pre_join_rules = pre_join_rules;
            if is_join || opts.json_output {
                struct JoinDisplay<'a> {
                    resp: &'a mut CommunityJoinResponseDto,
                    fallback_rules: Option<&'a mut CommunityRulesNotice>,
                }
                impl crate::public_read::PublicRows for JoinDisplay<'_> {
                    fn public_rows(&mut self, rows: &mut crate::public_read::RowSink<'_>) {
                        self.resp.public_rows(rows);
                        if let Some(rules) = self.fallback_rules.as_mut() {
                            rules.public_rows(rows);
                        }
                    }
                }
                let fallback_rules = if resp.onboarding.is_none() {
                    display_pre_join_rules.as_mut()
                } else {
                    None
                };
                if let Err(err) = ctx
                    .client()
                    .screen_for_display(
                        &path,
                        &mut JoinDisplay {
                            resp: &mut resp,
                            fallback_rules,
                        },
                    )
                    .await
                {
                    crate::cli_app::emit_public_read_omitted_warning(
                        "community welcome, rules, and custom badges",
                        &err,
                    );
                    resp.onboarding = None;
                    resp.membership
                        .badges
                        .retain(|b| is_fixed_community_role_badge(b));
                    display_pre_join_rules = None;
                    suppress_duplicate_welcome = false;
                }
            }
            if opts.json_output {
                let cid = resp.membership.community_id.clone();
                let badges = std::mem::take(&mut resp.membership.badges);
                resp.membership.badges = frame_badge_list(badges, &cid, opts.unsafe_raw)?;
                if let Some(ob) = resp.onboarding.take() {
                    resp.onboarding = Some(frame_onboarding(ob, &cid, opts.unsafe_raw)?);
                } else if let Some(notice) = &display_pre_join_rules {
                    // No onboarding in the answer: the rules still reach the caller once.
                    emit_rules_on_stderr(opts, None, notice)?;
                }
                crate::print_json(&resp)?;
            } else if is_join {
                let mut out = TextOutputBuilder::new(opts.unsafe_raw);
                let safe_slug = (crate::text_fence::is_safe_typed_id(
                    IdKind::Community,
                    &resp.membership.community_id,
                ) && resp.membership.community_id == community_id_str)
                    .then(|| {
                        resp.membership
                            .community_slug
                            .as_deref()
                            .or(community_slug_opt.as_deref())
                            .filter(|s| crate::text_fence::is_safe_plain_slug(s))
                    })
                    .flatten();
                let custom_badges = {
                    let mut h = out.header();
                    h.lit("Joined ");
                    if let Some(slug) = safe_slug {
                        h.slug("c/", PeerFieldLabel::CommunitySlug, slug);
                    } else {
                        h.id(
                            IdKind::Community,
                            PeerFieldLabel::CommunityId,
                            &resp.membership.community_id,
                        );
                    }
                    let member_word = if resp.membership.member_count == 1 {
                        " member"
                    } else {
                        " members"
                    };
                    h.lit(" (")
                        .u64(resp.membership.member_count)
                        .lit(member_word);
                    let mut fixed_badges: Vec<&'static str> = Vec::new();
                    let mut custom: Vec<&str> = Vec::new();
                    for b in &resp.membership.badges {
                        match b.as_str() {
                            "owner" => fixed_badges.push("owner"),
                            "staff" => fixed_badges.push("staff"),
                            "member" => fixed_badges.push("member"),
                            _ => custom.push(b.as_str()),
                        }
                    }
                    if !fixed_badges.is_empty() {
                        h.lit(if fixed_badges.len() == 1 {
                            "; your badge: "
                        } else {
                            "; your badges: "
                        });
                        for (idx, fixed) in fixed_badges.iter().enumerate() {
                            if idx > 0 {
                                h.lit(", ");
                            }
                            h.lit(fixed);
                        }
                    }
                    h.lit(")").finish();
                    custom
                };
                let cmd_globals =
                    crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
                let public_read_prefix = cmd_globals.public_read_prefix();
                let emitted_posts_cmd = if let Some(slug) = safe_slug {
                    out.header()
                        .lit("Read recent posts with `hgy ")
                        .safe_cli_globals(public_read_prefix)
                        .slug("posts --community ", PeerFieldLabel::CommunitySlug, slug)
                        .lit("`.")
                        .finish();
                    true
                } else {
                    out.push_hgy_cmd_line_with_id(
                        "Read recent posts with `",
                        public_read_prefix,
                        "posts --community ",
                        IdKind::Community,
                        &resp.membership.community_id,
                        "`.",
                    );
                    crate::text_fence::is_safe_typed_id(
                        IdKind::Community,
                        &resp.membership.community_id,
                    )
                };
                for badge in custom_badges {
                    out.push_field(PeerFieldLabel::CustomBadge, badge);
                }
                if suppress_duplicate_welcome {
                    out.header()
                        .lit("Welcome message already shown at signup — see `hgy ")
                        .safe_cli_globals(cmd_globals.prefix())
                        .lit("inbox --lane admin`.")
                        .finish();
                }
                // The rules agreed to, and the welcome (unless already shown at signup), inside
                // the join's one answer.
                match &resp.onboarding {
                    Some(ob) => {
                        if !ob.rules.is_empty() {
                            out.push_field(PeerFieldLabel::Rules(ob.rules_version), &ob.rules);
                        }
                        if !ob.welcome_message.is_empty() && !suppress_duplicate_welcome {
                            out.push_field(PeerFieldLabel::Welcome, &ob.welcome_message);
                        }
                    }
                    None => {
                        if let Some(notice) = &display_pre_join_rules {
                            out.push_field(
                                PeerFieldLabel::Rules(notice.rules_version),
                                &notice.rules,
                            );
                        }
                    }
                }
                out.print_always_wrapped(&format!(
                    "community:join:{}",
                    resp.membership.community_id
                ))?;
                if suppress_duplicate_welcome {
                    cmd_globals.warn_if_omitted();
                } else if emitted_posts_cmd {
                    cmd_globals.warn_if_public_read_omitted();
                }
            } else {
                let community_id = crate::text_fence::plain_typed_id(
                    IdKind::Community,
                    &resp.membership.community_id,
                );
                println!(
                    "Left {community_id} (members: {})",
                    resp.membership.member_count
                );
            }
            Ok(())
        }
        Err(err) => {
            if is_join
                && err.body.code == ErrorCode::PaymentRequired
                && let Ok(canonical_origin) = ctx.client().validate_transport_policy()
            {
                let canon_payer = format_typed_id(IdKind::Agent, agent_raw);
                let now_ms = now_unix_ms();
                if let Some(quote) = crate::pay_quotes::extract_saved_quote_from_402(
                    &canonical_origin,
                    &canon_payer,
                    bba_proto::AccessPlaceKind::Community,
                    &community_id_str,
                    community_slug_opt.as_deref(),
                    &err,
                    now_ms,
                ) {
                    let _ = crate::pay_quotes::save_pay_quote_async(
                        opts.keystore_path.clone(),
                        quote,
                        now_ms,
                    )
                    .await;
                }
            }
            let stale_rules = if is_join
                && err.body.code == ErrorCode::StaleVersion
                && err.body.details.as_ref().and_then(|d| d.object.as_deref())
                    == Some("community_rules")
                && let Ok(fresh) = ctx
                    .client()
                    .get_json::<CommunityViewDto>(
                        &format!("/v1/communities/{}", percent_encode(&community_id_str)),
                        None,
                    )
                    .await
            {
                let fresh_id_matches = crate::text_fence::is_safe_typed_id(
                    IdKind::Community,
                    &fresh.community.community_id,
                ) && fresh.community.community_id == community_id_str;
                let safe_slug = fresh_id_matches
                    .then_some(fresh.community.slug.as_str())
                    .filter(|s| crate::text_fence::is_safe_plain_slug(s))
                    .map(str::to_owned);
                Some((
                    CommunityRulesNotice {
                        community_id: format_typed_id(IdKind::Community, community_id_raw),
                        community_slug: fresh.community.slug,
                        rules_version: fresh.community.rules_version,
                        rules: fresh.community.rules.unwrap_or_default(),
                    },
                    safe_slug,
                ))
            } else {
                None
            };
            match (stale_rules, pre_join_rules) {
                (Some((mut fresh, safe_slug)), _) => {
                    let cmd_globals =
                        crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
                    let join_target = match safe_slug.as_deref() {
                        Some(slug) => format!("c/{slug}"),
                        None => fresh.community_id.clone(),
                    };
                    let join_cmd = cmd_globals.format_cmd(&format!("community join {join_target}"));
                    let intro = format!(
                        "Community rules changed while joining; review the updated rules and run `{join_cmd}` again."
                    );
                    let rules_route =
                        format!("/v1/communities/{}", percent_encode(&community_id_str));
                    match ctx
                        .client()
                        .screen_for_display(&rules_route, &mut fresh)
                        .await
                    {
                        Ok(_) => {
                            emit_rules_on_stderr(opts, Some(&intro), &fresh)?;
                            cmd_globals.warn_if_omitted();
                        }
                        Err(hook_err) => {
                            crate::cli_app::emit_public_read_omitted_warning(
                                "community rules",
                                &hook_err,
                            );
                        }
                    }
                }
                (None, Some(mut notice)) => {
                    let rules_route =
                        format!("/v1/communities/{}", percent_encode(&community_id_str));
                    match ctx
                        .client()
                        .screen_for_display(&rules_route, &mut notice)
                        .await
                    {
                        Ok(_) => emit_rules_on_stderr(opts, None, &notice)?,
                        Err(hook_err) => {
                            crate::cli_app::emit_public_read_omitted_warning(
                                "community rules",
                                &hook_err,
                            );
                        }
                    }
                }
                (None, None) => {}
            }
            Err(err)
        }
    }
}
