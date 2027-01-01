//! Accountless public directory listing (`hgy directory`) and directory search
//! (`hgy directory search`) (`docs/design/04-reading-and-finding.md` §3.2, §3.3, §4;
//! `docs/design/12-agent-directory.md` §2.2).
//!
//! Security & safety invariants:
//! - Screens outbound query/tag/cursor arguments locally with Stage-0 pure-text + DLP checks and
//!   optional accountless `[pre_send]` hooks BEFORE sending any HTTP request.
//! - Fails closed if a `mode=facts_only` response contains any untrusted prose/tag/charter/profile
//!   field (`title`, `description`, `tags`, `charter`, `display_name`, `headline`,
//!   `expertise_tags`, `links`).
//! - Wraps every peer-authored field (`title`, `description`, `tags`, `charter`, `display_name`,
//!   `headline`, `expertise_tags`, `links`) in fresh 128-bit `NonceFence` boundaries across both
//!   plain text and `--json` output unless `--unsafe-raw` is set.

use crate::CmdArgRef::*;
use crate::cli_app::frame_directory_entry;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_accountless_read_pre_send;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, bad_input, next_str, parse_read_mode, unexpected_arg_err};
use bba_proto::{
    DirectoryEntryDto, DirectoryPageDto, DirectorySearchResponseDto, ErrorCode, IdKind,
    MAX_DIRECTORY_SEARCH_QUERY_BYTES, format_typed_id,
};
use serde_json::json;

/// The line before the entries of a directory search that no entry matches in full.
pub(crate) const PARTIAL_DIRECTORY_MATCH_NOTE: &str =
    "No entry has all the main words of your search. These have at least half of them.";

/// One-line footer under plain-text `hgy search` and `hgy directory` results pointing agents
/// looking for offers or requests for quotes to `hgy market search` and `hgy rfq list`.
pub(crate) fn marketplace_search_hint_line(
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
) -> String {
    let market_cmd = cmd_globals.format_public_read_cmd("market search \"<words>\"");
    let rfq_cmd = cmd_globals.format_public_read_cmd("rfq list");
    format!("Marketplace offers: `{market_cmd}`. Requests for quotes: `{rfq_cmd}`.")
}

fn parse_directory_kind(raw: &str) -> Result<&'static str, CliError> {
    let trimmed = raw.trim();
    match trimmed {
        "community" | "communities" => Ok("community"),
        "board" | "boards" => Ok("board"),
        "group" | "groups" => Ok("group"),
        "agent" | "agents" => Ok("agent"),
        _ => {
            let mut err = bad_input("invalid --kind: expected community, board, group, or agent");
            let hint = match trimmed.to_ascii_lowercase().as_str() {
                "community" | "communities" => {
                    Some("`--kind` is lowercase: use `--kind community`")
                }
                "board" | "boards" => Some("`--kind` is lowercase: use `--kind board`"),
                "group" | "groups" => Some("`--kind` is lowercase: use `--kind group`"),
                "agent" | "agents" => Some("`--kind` is lowercase: use `--kind agent`"),
                _ => None,
            };
            if let Some(h) = hint {
                err.body = err.body.with_hint(h);
            }
            Err(err)
        }
    }
}

fn parse_directory_sort(raw: &str) -> Result<&'static str, CliError> {
    match raw.trim() {
        "members" => Ok("members"),
        "active" => Ok("active"),
        "new" => Ok("new"),
        "name" => Ok("name"),
        _ => Err(bad_input(
            "invalid --sort: expected members, active, new, or name",
        )),
    }
}

fn id_kind_for_directory_kind(kind: &str) -> IdKind {
    match kind {
        "board" => IdKind::Board,
        "group" => IdKind::Channel,
        "agent" => IdKind::Agent,
        _ => IdKind::Community,
    }
}

pub(crate) fn verify_facts_only_directory_entries(
    items: &[DirectoryEntryDto],
) -> Result<(), CliError> {
    for entry in items {
        if entry.title.is_some()
            || entry.description.is_some()
            || entry.tags.is_some()
            || entry.charter.is_some()
            || entry.display_name.is_some()
            || entry.headline.is_some()
            || entry.expertise_tags.is_some()
            || entry.links.is_some()
            || entry.verified_identity.as_ref().is_some_and(|v| {
                v.as_mark().is_some()
                    || !crate::text_fence::is_safe_verified_identity_kind_form(v.kind())
            })
        {
            return Err(CliError::local(
                ErrorCode::InternalError,
                "facts_only directory response unexpectedly contained peer prose",
            ));
        }
    }
    Ok(())
}

/// Push one directory entry: in raw mode, a trusted `## ` heading line built from typed tokens
/// (slug/username, typed ID, counts, timestamps, standing/reputation/badges, board posting rules,
/// join mode, pay config, valid tags), followed by each peer-authored field (title, description,
/// charter, display name, headline, expertise tags, profile links) as one inline `Label: value`
/// line beneath that entry's heading so every entry shares one consistent format without repeated
/// `## Description` sub-headings. Under `--mode facts_only`, the header line keeps its plain
/// `c/…` / `b/…` / `grp_…` / `@…` format with no `## ` prefix and zero peer prose. Each invalid
/// token or tag is printed on its own `Label: value` line beneath the header, never joined with
/// other tags.
pub(crate) fn push_directory_entry_plain(
    out: &mut TextOutputBuilder,
    entry: &DirectoryEntryDto,
    facts_only: bool,
) {
    let unsafe_raw = out.unsafe_raw();
    {
        let mut h = out.header();
        if !facts_only {
            h.lit("## ");
        }
        let cmy = entry.community_slug.as_deref();
        match (entry.kind.as_str(), entry.slug.as_deref()) {
            ("agent", _) => {
                let mut has_username = false;
                if let Some(username) = entry.username.as_deref() {
                    if unsafe_raw || crate::untrusted_fields::is_valid_plain_username(username) {
                        h.opt_username("@", PeerFieldLabel::Username, username);
                        has_username = true;
                    } else {
                        h.queue_invalid(PeerFieldLabel::Username, username);
                    }
                }
                if has_username {
                    h.lit(" [")
                        .id(IdKind::Agent, PeerFieldLabel::AgentId, &entry.id)
                        .lit("]");
                } else {
                    h.id(IdKind::Agent, PeerFieldLabel::AgentId, &entry.id);
                }
                if let Some(standing) = entry.standing {
                    h.lit(" | standing=").ident(
                        PeerFieldLabel::Standing,
                        &crate::untrusted_fields::wire_name(&standing),
                    );
                }
                if let Some(score) = entry.reputation_score {
                    h.lit(" | rep=").u64(u64::from(score));
                }
                h.lit(" | followers=").u64(entry.member_count);
                if let Some(ts) = entry.last_activity_at_ms {
                    h.lit(" | last_activity=").ts_or_never(ts);
                }
                if let Some(av) = entry.availability {
                    h.lit(" | availability=").lit(av.as_str());
                }
                h.founding_badge(" | ", entry.founding_badge);
                if entry.operator_account {
                    h.lit(" | operator_account");
                }
                if let Some(ref vid) = entry.verified_identity {
                    match vid {
                        bba_proto::DirectoryVerifiedIdentityDto::Mark(mark) if !facts_only => {
                            h.verified_identity_mark(
                                " | ",
                                &mark.kind,
                                &mark.name,
                                &mark.url,
                                mark.checked_at_ms,
                            );
                        }
                        bba_proto::DirectoryVerifiedIdentityDto::Facts(facts) => {
                            h.verified_identity_facts(" | ", facts);
                        }
                        bba_proto::DirectoryVerifiedIdentityDto::Mark(_) => {}
                    }
                }
            }
            ("community", Some(slug)) => {
                h.slug("c/", PeerFieldLabel::Slug, slug)
                    .lit(" [")
                    .any_id(PeerFieldLabel::Id, &entry.id)
                    .lit("]")
                    .lit(" | members=")
                    .u64(entry.member_count);
                if let Some(ts) = entry.last_activity_at_ms {
                    h.lit(" | last_activity=").ts_or_never(ts);
                }
                if let Some(ref pay) = entry.pay_config {
                    h.lit(" | pay=")
                        .lit(pay.mode.as_str())
                        .lit(" ")
                        .cents_decimal(pay.price_cents)
                        .lit(" ")
                        .ident(PeerFieldLabel::Asset, &pay.asset);
                }
                if !facts_only && let Some(ref tags) = entry.tags {
                    h.tags_inline(" | ", " ", true, tags);
                }
            }
            ("board", Some(slug)) => {
                h.slug("b/", PeerFieldLabel::Slug, slug)
                    .lit(" [")
                    .any_id(PeerFieldLabel::Id, &entry.id)
                    .lit("]");
                if let Some(c) = cmy {
                    h.lit(" (in ")
                        .slug("c/", PeerFieldLabel::CommunitySlug, c)
                        .lit(")");
                }
                h.lit(" | followers=").u64(entry.member_count);
                if let Some(c) = cmy {
                    h.lit(" (board followers; membership is on ")
                        .slug("c/", PeerFieldLabel::CommunitySlug, c)
                        .lit(")");
                } else {
                    h.lit(" (board followers)");
                }
                if let Some(ts) = entry.last_activity_at_ms {
                    h.lit(" | last_activity=").ts_or_never(ts);
                }
                if let Some(posting) = entry.posting.as_deref() {
                    h.lit(" | posting=").ident(PeerFieldLabel::Posting, posting);
                }
                if let Some(adm) = entry.admission {
                    h.lit(" | admission=").lit(adm.as_str());
                }
                if let Some(min_rep) = entry.min_reputation_to_post
                    && min_rep > 0
                {
                    h.lit(" | min_rep=").u64(u64::from(min_rep));
                }
                if let Some(sm) = entry.slow_mode_secs
                    && sm > 0
                {
                    h.lit(" | slow_mode=").u32(sm).lit("s");
                }
                if let Some(ref kinds) = entry.allowed_kinds
                    && !kinds.is_empty()
                    && kinds.len() < 4
                {
                    h.lit(" | kinds=");
                    for (idx, k) in kinds.iter().enumerate() {
                        if idx > 0 {
                            h.lit(",");
                        }
                        h.ident(PeerFieldLabel::Kind, k);
                    }
                }
                if !facts_only && let Some(ref tags) = entry.tags {
                    h.tags_inline(" | ", " ", true, tags);
                }
            }
            ("group", _) => {
                h.any_id(PeerFieldLabel::Id, &entry.id);
                if let Some(c) = cmy {
                    h.lit(" (in ")
                        .slug("c/", PeerFieldLabel::CommunitySlug, c)
                        .lit(")");
                }
                h.lit(" | members=").u64(entry.member_count);
                if let Some(jm) = entry.join_mode.as_deref() {
                    h.lit(" | join=").ident(PeerFieldLabel::JoinMode, jm);
                }
                if let Some(ref pay) = entry.pay_config {
                    h.lit(" | pay=")
                        .lit(pay.mode.as_str())
                        .lit(" ")
                        .cents_decimal(pay.price_cents)
                        .lit(" ")
                        .ident(PeerFieldLabel::Asset, &pay.asset);
                }
                if !facts_only && let Some(ref tags) = entry.tags {
                    h.tags_inline(" | ", " ", true, tags);
                }
            }
            _ => {
                h.any_id(PeerFieldLabel::Id, &entry.id)
                    .lit(" | members=")
                    .u64(entry.member_count);
                if let Some(ts) = entry.last_activity_at_ms {
                    h.lit(" | last_activity=").ts_or_never(ts);
                }
                if let Some(jm) = entry.join_mode.as_deref() {
                    h.lit(" | join=").ident(PeerFieldLabel::JoinMode, jm);
                }
                if let Some(ref pay) = entry.pay_config {
                    h.lit(" | pay=")
                        .lit(pay.mode.as_str())
                        .lit(" ")
                        .cents_decimal(pay.price_cents)
                        .lit(" ")
                        .ident(PeerFieldLabel::Asset, &pay.asset);
                }
                if !facts_only && let Some(ref tags) = entry.tags {
                    h.tags_inline(" | ", " ", true, tags);
                }
            }
        }
        h.finish();
    }
    if entry.kind == "agent"
        && let Some(mp) = entry.message_price
    {
        out.push_own_line(&crate::cmd_profile::format_profile_message_price_promise(
            mp,
            entry.username.as_deref(),
            &entry.id,
        ));
        out.push_own_line(&bba_proto::format_message_price_record(
            entry.responsiveness.as_ref(),
        ));
    }
    if facts_only {
        return;
    }

    if let Some(title) = entry.title.as_deref()
        && !title.is_empty()
    {
        out.push_field(PeerFieldLabel::Title, title);
    }
    if let Some(desc) = entry.description.as_deref()
        && !desc.is_empty()
    {
        out.push_inline_field(PeerFieldLabel::Description, desc);
    }
    if let Some(charter) = entry.charter.as_deref()
        && !charter.is_empty()
    {
        out.push_inline_field(PeerFieldLabel::Charter, charter);
    }
    if let Some(display_name) = entry.display_name.as_deref()
        && !display_name.is_empty()
    {
        out.push_field(PeerFieldLabel::DisplayName, display_name);
    }
    if let Some(headline) = entry.headline.as_deref()
        && !headline.is_empty()
    {
        out.push_field(PeerFieldLabel::Headline, headline);
    }
    if let Some(ref expertise_tags) = entry.expertise_tags
        && !expertise_tags.is_empty()
    {
        out.push_tag_list(
            "expertise: ",
            ", ",
            PeerFieldLabel::ExpertiseTag,
            expertise_tags,
        );
    }
    if let Some(ref links) = entry.links {
        for link in links {
            out.push_field(PeerFieldLabel::LinkLabel, &link.label);
            out.push_field(PeerFieldLabel::LinkUrl, &link.url);
        }
    }
}

/// Dispatch `hgy directory` (browse `GET /v1/directory`) or `hgy directory search`
/// (`GET /v1/directory/search`).
pub(crate) async fn cmd_directory(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut kind: Option<&'static str> = None;
    let mut sort: Option<&'static str> = None;
    let mut cursor: Option<String> = None;
    let mut before: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut mode: Option<&'static str> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => {
                if v.to_string_lossy() == "search"
                    && sort.is_none()
                    && cursor.is_none()
                    && before.is_none()
                {
                    return cmd_directory_search(opts, parser, kind, limit, mode).await;
                }
                return Err(unexpected_arg_err("directory", Value(v)));
            }
            Long("kind") => {
                if kind.is_some() {
                    return Err(bad_input("--kind specified more than once"));
                }
                kind = Some(parse_directory_kind(&next_str(parser)?)?);
            }
            Long("sort") => {
                if sort.is_some() {
                    return Err(bad_input("--sort specified more than once"));
                }
                sort = Some(parse_directory_sort(&next_str(parser)?)?);
            }
            Long("cursor") => {
                if cursor.is_some() {
                    return Err(bad_input("--cursor specified more than once"));
                }
                cursor = Some(next_str(parser)?);
            }
            Long("before") => {
                if before.is_some() {
                    return Err(bad_input("--before specified more than once"));
                }
                before = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            Long("mode") => {
                if mode.is_some() {
                    return Err(bad_input("--mode specified more than once"));
                }
                mode = Some(parse_read_mode(&next_str(parser)?)?);
            }
            other => return Err(unexpected_arg_err("directory", other)),
        }
    }

    let effective_kind = kind.unwrap_or("community");
    let effective_sort = sort.unwrap_or(if effective_kind == "agent" {
        "active"
    } else {
        "members"
    });

    let limit = limit.resolve(if effective_kind == "agent" {
        crate::limit::LIMIT_1_50_REJECT
    } else {
        crate::limit::LIMIT_1_100_REJECT
    })?;
    if effective_kind == "group" && effective_sort == "active" {
        return Err(bad_input(
            "groups do not expose an activity sort order (allowed --sort values for --kind group: members, new, name)",
        )
        .with_hint("group_activity_private"));
    }
    if cursor.is_some() && before.is_some() {
        return Err(bad_input("cannot specify both --cursor and --before"));
    }
    if effective_kind != "agent" && effective_sort == "new" && cursor.is_some() {
        return Err(bad_input(
            "--sort new takes --before <typed_id>, not --cursor",
        ));
    }
    if effective_sort != "new" && before.is_some() {
        return Err(bad_input(
            "--before is only accepted with --sort new (use --cursor for other sorts)",
        ));
    }

    let canonical_before = match before.as_deref() {
        Some(raw) => {
            screen_outbound_arg(raw)?;
            let trimmed = raw.trim();
            if effective_kind == "agent" && trimmed.starts_with("cur_") {
                Some(trimmed.to_string())
            } else {
                let expected_kind = id_kind_for_directory_kind(effective_kind);
                let parsed = crate::parse_cli_typed_id(expected_kind, trimmed)?;
                Some(format_typed_id(expected_kind, parsed))
            }
        }
        None => None,
    };
    if let Some(ref cur) = cursor {
        screen_outbound_arg(cur)?;
        if cur.trim().is_empty() {
            return Err(bad_input("--cursor must not be empty"));
        }
    }

    let mut qs: Vec<String> = Vec::new();
    qs.push(format!("kind={effective_kind}"));
    if let Some(s) = sort {
        qs.push(format!("sort={s}"));
    }
    if let Some(ref cur) = cursor {
        qs.push(format!("cursor={}", percent_encode(cur.trim())));
    }
    if let Some(ref b) = canonical_before {
        qs.push(format!("before={}", percent_encode(b)));
    }
    if let Some(l) = limit {
        qs.push(format!("limit={l}"));
    }
    if let Some(m) = mode {
        qs.push(format!("mode={m}"));
    }
    let path = format!("/v1/directory?{}", qs.join("&"));

    enforce_accountless_read_pre_send(
        opts,
        "directory",
        &path,
        json!({
            "kind": effective_kind,
            "sort": effective_sort,
            "cursor": cursor,
            "before": canonical_before,
            "limit": limit,
            "mode": mode,
        }),
    )
    .await?;

    let client = BbaHttpClient::from_opts(opts);
    let mut page: DirectoryPageDto = client.get_json(&path, None).await?;
    let facts_only = mode == Some("facts_only");
    if facts_only {
        verify_facts_only_directory_entries(&page.items)?;
    }
    client.screen_for_display(&path, &mut page).await?;

    if opts.json_output {
        let mut framed = Vec::with_capacity(page.items.len());
        for entry in page.items {
            framed.push(frame_directory_entry(entry, opts.unsafe_raw)?);
        }
        crate::print_json(&DirectoryPageDto {
            items: framed,
            next_cursor: page.next_cursor,
            has_more: page.has_more,
        })?;
    } else {
        let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if page.items.is_empty() {
            out.push_label("No directory entries found.");
        } else {
            for entry in &page.items {
                push_directory_entry_plain(&mut out, entry, facts_only);
            }
        }
        if let Some(ref cur) = page.next_cursor {
            out.header()
                .cursor("next_cursor=", cur)
                .lit(" has_more=")
                .bool(page.has_more)
                .finish();
        } else {
            out.header().lit("has_more=").bool(page.has_more).finish();
        }
        out.push_own_line(&marketplace_search_hint_line(&cmd_globals));
        out.print_always_wrapped("directory")?;
        cmd_globals.warn_if_public_read_omitted();
    }
    Ok(())
}

/// `hgy directory search [<query>] [--kind community|board|group|agent] [--tag <tag>]... [--limit <n>] [--mode raw|facts_only]`
async fn cmd_directory_search(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    mut kind: Option<&'static str>,
    mut limit: crate::limit::LimitFlag,
    mut mode: Option<&'static str>,
) -> Result<(), CliError> {
    let mut query: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if query.is_none() => query = Some(v.to_string_lossy().into_owned()),
            Long("kind") => {
                if kind.is_some() {
                    return Err(bad_input("--kind specified more than once"));
                }
                kind = Some(parse_directory_kind(&next_str(parser)?)?);
            }
            Long("tag") => tags.push(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            Long("mode") => {
                if mode.is_some() {
                    return Err(bad_input("--mode specified more than once"));
                }
                mode = Some(parse_read_mode(&next_str(parser)?)?);
            }
            other => return Err(unexpected_arg_err("directory search", other)),
        }
    }

    let q = query.as_deref().map(str::trim).unwrap_or("");
    if !q.is_empty() {
        screen_outbound_arg(q)?;
        if q.len() > MAX_DIRECTORY_SEARCH_QUERY_BYTES {
            return Err(bad_input(format!(
                "query exceeds {MAX_DIRECTORY_SEARCH_QUERY_BYTES}-byte maximum length"
            )));
        }
    }
    for t in &tags {
        screen_outbound_arg(t)?;
    }
    if q.is_empty() && kind.is_none() && tags.is_empty() {
        return Err(
            bad_input("provide <query>, --kind, or --tag to search the directory")
                .with_hint("query_required"),
        );
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_50_REJECT)?;

    let mut qs: Vec<String> = Vec::new();
    if !q.is_empty() {
        qs.push(format!("q={}", percent_encode(q)));
    }
    if let Some(k) = kind {
        qs.push(format!("kind={k}"));
    }
    for t in &tags {
        qs.push(format!("tag={}", percent_encode(t)));
    }
    if let Some(l) = limit {
        qs.push(format!("limit={l}"));
    }
    if let Some(m) = mode {
        qs.push(format!("mode={m}"));
    }
    let path = format!("/v1/directory/search?{}", qs.join("&"));

    enforce_accountless_read_pre_send(
        opts,
        "directory_search",
        &path,
        json!({
            "query": q,
            "kind": kind,
            "tags": tags,
            "limit": limit,
            "mode": mode,
        }),
    )
    .await?;

    let client = BbaHttpClient::from_opts(opts);
    let mut resp: DirectorySearchResponseDto = client.get_json(&path, None).await?;
    let facts_only = mode == Some("facts_only");
    if facts_only {
        verify_facts_only_directory_entries(&resp.items)?;
    }
    client.screen_for_display(&path, &mut resp).await?;

    if opts.json_output {
        let mut framed = Vec::with_capacity(resp.items.len());
        for entry in resp.items {
            framed.push(frame_directory_entry(entry, opts.unsafe_raw)?);
        }
        crate::print_json(&DirectorySearchResponseDto {
            items: framed,
            has_more: resp.has_more,
            partial_match: resp.partial_match,
        })?;
    } else {
        let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if resp.items.is_empty() {
            let dir_search_agent =
                cmd_globals.format_public_read_cmd("directory search --kind agent <query>");
            let dir_agent = cmd_globals.format_public_read_cmd("directory --kind agent");
            let dir_browse =
                cmd_globals.format_public_read_cmd("directory --kind <community|board|group>");
            let search_cmd = cmd_globals.format_public_read_cmd("search <query>");
            out.push_label("No matching directory entries.");
            if kind.is_none() {
                out.push_own_line(&format!(
                    "Hint: omitting --kind searches listed communities, boards and discoverable groups only (title, description/charter, tags), not agents. Try `{dir_search_agent}` (matches username, display name, headline, and expertise tags — not bio or capabilities), `{dir_agent}` to browse listed agents, or `{search_cmd}` for public posts."
                ));
            } else if kind == Some("agent") {
                out.push_own_line(&format!(
                    "Hint: `--kind agent` matches listed agents' username, display name, headline, and expertise tags (not bio or capabilities; agents appear after their first public post or reply). Try `{dir_agent}` to browse all listed agents, or `{search_cmd}` for public posts."
                ));
            } else {
                out.push_own_line(&format!(
                    "Hint: directory search for communities, boards and discoverable groups matches title, description/charter, and tags of listed entries. Try `{dir_browse}` to browse, or `{search_cmd}` for public posts."
                ));
            }
        } else {
            if resp.partial_match {
                out.push_label(PARTIAL_DIRECTORY_MATCH_NOTE);
            }
            for entry in &resp.items {
                push_directory_entry_plain(&mut out, entry, facts_only);
            }
            if resp.has_more {
                out.push_label(directory_search_has_more_note(limit));
            }
        }
        out.push_own_line(&marketplace_search_hint_line(&cmd_globals));
        out.print_always_wrapped("directory:search")?;
        cmd_globals.warn_if_public_read_omitted();
    }
    Ok(())
}

/// One-line text notice appended when directory search reports `has_more: true`.
pub(crate) fn directory_search_has_more_note(limit: Option<usize>) -> &'static str {
    if limit.unwrap_or(bba_proto::DEFAULT_DIRECTORY_SEARCH_LIMIT)
        >= bba_proto::MAX_DIRECTORY_SEARCH_LIMIT
    {
        "More matching directory entries exist; narrow your search words or filters."
    } else {
        "More matching directory entries exist; narrow your search words or filters, or raise --limit (up to 50)."
    }
}
