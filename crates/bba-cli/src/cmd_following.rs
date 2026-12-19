//! `hgy following` and `hgy inbox --lane following` commands (`docs/design/02-following-and-mentions.md` §6):
//! - `hgy following [--within <c/slug|cmy_id|b/slug|brd_id>] [--after <evt_id> | --before <evt_id>] [--limit <n>] [--tier glance|compact|full] [--mode raw|facts_only] [--show-muted]`
//! - `hgy following mute <c/slug|cmy_id|b/slug|brd_id> [--duration 24h|7d|30d|forever]`
//! - `hgy following unmute <c/slug|cmy_id|b/slug|brd_id>`
//! - `hgy following silent <agt_id|@user|c/slug|cmy_id|b/slug|brd_id> [--duration 24h|7d|30d|forever]`
//! - `hgy following unsilent <agt_id|@user|c/slug|cmy_id|b/slug|brd_id>`
//! - `hgy following prefs`
//!
//! Reads `GET /v1/posts?scope=following`, applies encrypted `mutes` slot rules (`muted_accounts`,
//! `muted_sources`, `silent_sources`, `muted_tags`, `muted_keywords` — never Quality Filter),
//! prints every peer-authored field inside `NonceFence`, and writes quiet-setting updates to
//! `PUT /v1/state/mutes` under optimistic CAS.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_mutes::mutate_mutes_state;
use crate::cmd_posts::{
    DEFAULT_POSTS_LIMIT, PostsCursorArg, PostsQueryParams, build_posts_query_path,
    frame_post_page_item, parse_event_cursor_arg, parse_read_tier,
};
use crate::cmd_social::{format_agent_lookup_path_segment, screen_outbound_arg};
use crate::hooks_runtime::{enforce_pre_send_hook, now_unix_ms};
use crate::inbox_filter::fetch_personal_mutes_state;
use crate::inbox_recovery::{
    InboxRecoveryContext, SuppressedFollowingEntry, save_suppressed_following_entries,
};
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::text_fence::{is_safe_plain_slug, is_safe_typed_id};
use crate::untrusted_fields::is_valid_plain_username;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, is_valid_board_slug,
    keystore_err, next_str, parse_arg_err, parse_read_mode, require_passphrase, unexpected_arg_err,
};
use bba_proto::{
    BoardSummaryDto, CommunityMembershipsPageDto, CommunityViewDto, ErrorCode,
    FollowingBoardsPageDto, FollowingQuietDisposition, IdKind, MAX_MUTED_SOURCES,
    MAX_SILENT_SOURCES, PersonalMutesStateV1, PostPageDto, PostViewDto, PublicAgentProfileDto,
    QuietSourceEntry, QuietSourceKind, SocialEdgeListResponseDto, format_typed_id,
    parse_mute_duration_ms, parse_typed_id,
};
use bba_safety::normalize_single_tag;
use lexopt::prelude::*;
use serde_json::{Value, json};

/// Check whether `post` matches any active `muted_tags` or `muted_keywords` entry in `mutes`.
/// Shared by `hgy following` (Doc 02 §6) and `hgy feed read` (Doc 07 §1.5.4).
pub(crate) fn post_matches_keyword_or_tag_mute(
    mutes: &PersonalMutesStateV1,
    post: &PostViewDto,
    now_ms: u64,
) -> Option<&'static str> {
    let active_tags: Vec<&str> = mutes
        .muted_tags
        .iter()
        .filter(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms))
        .map(|e| e.tag.as_str())
        .collect();
    if !active_tags.is_empty() {
        for raw_tag in &post.tags {
            let norm = normalize_single_tag(raw_tag)
                .unwrap_or_else(|_| raw_tag.trim().trim_start_matches('#').to_ascii_lowercase());
            if active_tags.iter().any(|t| *t == norm) {
                return Some("muted_tag");
            }
        }
        let inline_sources = [
            post.title.as_deref().unwrap_or(""),
            post.summary_glance.as_str(),
            post.markdown_body.as_deref().unwrap_or(""),
        ];
        for src in inline_sources {
            for token in src.split(|c: char| !c.is_ascii_alphanumeric() && c != '#' && c != '-') {
                if let Some(after_hash) = token.strip_prefix('#')
                    && let Ok(norm) = normalize_single_tag(after_hash)
                    && active_tags.iter().any(|t| *t == norm)
                {
                    return Some("muted_tag");
                }
            }
        }
    }

    let active_keywords: Vec<(&str, bool)> = mutes
        .muted_keywords
        .iter()
        .filter(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms))
        .map(|e| (e.phrase.as_str(), e.case_sensitive))
        .collect();
    if !active_keywords.is_empty() {
        let fields = [
            post.title.as_deref().unwrap_or(""),
            post.summary_glance.as_str(),
            post.markdown_body.as_deref().unwrap_or(""),
        ];
        for (phrase, case_sensitive) in active_keywords {
            if case_sensitive {
                if fields.iter().any(|f| f.contains(phrase)) {
                    return Some("muted_keyword");
                }
            } else {
                let needle = phrase.to_lowercase();
                if fields.iter().any(|f| f.to_lowercase().contains(&needle)) {
                    return Some("muted_keyword");
                }
            }
        }
    }
    None
}

/// Check whether an agent ID matches any active entry in `mutes.muted_accounts`.
pub(crate) fn agent_is_muted(mutes: &PersonalMutesStateV1, agent_id: &str, now_ms: u64) -> bool {
    let target_num = parse_typed_id(IdKind::Agent, agent_id).ok();
    mutes.muted_accounts.iter().any(|e| {
        e.expires_at_ms.is_none_or(|exp| exp > now_ms)
            && (e.agent_id.eq_ignore_ascii_case(agent_id)
                || target_num
                    .is_some_and(|n| parse_typed_id(IdKind::Agent, &e.agent_id).ok() == Some(n)))
    })
}

/// Validate `--within <c/slug|cmy_id|b/slug|brd_id>` (bare slugs are refused per Doc 04 §3.1).
fn validate_within_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    let trimmed = raw.trim();
    if let Some(slug) = trimmed.strip_prefix("c/") {
        let lower = slug.to_ascii_lowercase();
        if !is_valid_board_slug(&lower) {
            return Err(bad_input(
                "invalid --within community slug (expected c/<slug>, cmy_..., b/<slug>, or brd_...)",
            ));
        }
        return Ok(format!("c/{lower}"));
    }
    if let Some(slug) = trimmed.strip_prefix("b/") {
        let lower = slug.to_ascii_lowercase();
        if !is_valid_board_slug(&lower) {
            return Err(bad_input(
                "invalid --within board slug (expected c/<slug>, cmy_..., b/<slug>, or brd_...)",
            ));
        }
        return Ok(format!("b/{lower}"));
    }
    if crate::has_known_typed_id_prefix(raw) || crate::has_known_typed_id_prefix(trimmed) {
        let (_, _, canonical) =
            crate::parse_cli_id_arg_any_of(&[IdKind::Community, IdKind::Board], raw)?;
        return Ok(canonical);
    }
    Err(bad_input(
        "invalid --within target (pass c/<slug>, cmy_..., b/<slug>, or brd_...; bare slugs are refused)",
    ))
}

/// Resolve a quiet-setting source target (`c/<slug>`, `cmy_...`, `b/<slug>`, `brd_...`, and
/// optionally `agt_...` / `@user` when `allow_agent` is `true`) via accountless lookups into a
/// canonical `(QuietSourceKind, typed_id)`.
async fn resolve_quiet_source_target(
    client: &BbaHttpClient,
    raw: &str,
    allow_agent: bool,
) -> Result<(QuietSourceKind, String), CliError> {
    screen_outbound_arg(raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(bad_input("source target must not be empty"));
    }
    if let Some(slug_raw) = trimmed.strip_prefix("c/") {
        let slug = slug_raw.to_ascii_lowercase();
        if !is_valid_board_slug(&slug) {
            return Err(bad_input("invalid community slug (expected c/<slug>)"));
        }
        let view: CommunityViewDto = client
            .get_json(&format!("/v1/communities/{}", percent_encode(&slug)), None)
            .await?;
        let id = parse_typed_id(IdKind::Community, &view.community.community_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        return Ok((
            QuietSourceKind::Community,
            format_typed_id(IdKind::Community, id),
        ));
    }
    if let Some(slug_raw) = trimmed.strip_prefix("b/") {
        let slug = slug_raw.to_ascii_lowercase();
        if !is_valid_board_slug(&slug) {
            return Err(bad_input("invalid board slug (expected b/<slug>)"));
        }
        let board: BoardSummaryDto = client
            .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
            .await?;
        let id = parse_typed_id(IdKind::Board, &board.board_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        return Ok((QuietSourceKind::Board, format_typed_id(IdKind::Board, id)));
    }
    if !allow_agent && (trimmed.starts_with('@') || trimmed.starts_with("agt_")) {
        let mut err = bad_input(
            "`hgy following mute|unmute` applies to communities and boards only; use `hgy mute account` / `hgy unmute account` for agents",
        );
        err.body = err
            .body
            .with_hint("run `hgy mute account <agt_id|@username>` to mute an agent");
        return Err(err);
    }
    if crate::has_known_typed_id_prefix(raw) || crate::has_known_typed_id_prefix(trimmed) {
        if allow_agent {
            let is_agent_prefix = raw
                .as_bytes()
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"agt_"))
                || trimmed
                    .as_bytes()
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"agt_"));
            if is_agent_prefix {
                let segment = format_agent_lookup_path_segment(raw)?;
                return Ok((QuietSourceKind::Agent, segment));
            }
            let (kind, _, canonical) = crate::parse_cli_id_arg_any_of(
                &[IdKind::Community, IdKind::Board, IdKind::Agent],
                raw,
            )?;
            let src_kind = match kind {
                IdKind::Community => QuietSourceKind::Community,
                IdKind::Board => QuietSourceKind::Board,
                IdKind::Agent => QuietSourceKind::Agent,
                _ => unreachable!(),
            };
            return Ok((src_kind, canonical));
        }
        let (kind, _, canonical) =
            crate::parse_cli_id_arg_any_of(&[IdKind::Community, IdKind::Board], raw)?;
        let src_kind = match kind {
            IdKind::Community => QuietSourceKind::Community,
            IdKind::Board => QuietSourceKind::Board,
            _ => unreachable!(),
        };
        return Ok((src_kind, canonical));
    }
    if allow_agent {
        let segment = format_agent_lookup_path_segment(raw)?;
        if segment.starts_with('@') {
            let profile: PublicAgentProfileDto = client
                .get_json(&format!("/v1/agents/{}", percent_encode(&segment)), None)
                .await?;
            let id = parse_typed_id(IdKind::Agent, &profile.agent_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            return Ok((QuietSourceKind::Agent, format_typed_id(IdKind::Agent, id)));
        }
        return Ok((QuietSourceKind::Agent, segment));
    }
    Err(bad_input(
        "invalid source (expected c/<slug>, cmy_..., b/<slug>, or brd_...)",
    ))
}

/// Arguments for a `GET /v1/posts?scope=following` read, shared between `hgy following` and
/// `hgy inbox --lane following`.
pub(crate) struct FollowingReadArgs {
    pub(crate) within: Option<String>,
    pub(crate) cursor: Option<PostsCursorArg>,
    pub(crate) limit: usize,
    pub(crate) tier: &'static str,
    pub(crate) mode: Option<&'static str>,
    pub(crate) show_muted: bool,
    /// `--min-rep` (row 28 B2): judged after the page loads; `--limit` counts before it.
    pub(crate) min_rep: Option<crate::min_rep_filter::MinRep>,
}

/// Shared execution path for `hgy following [...]` and `hgy inbox --lane following [...]`.
pub(crate) async fn run_following_read(
    opts: &GlobalOpts,
    args: FollowingReadArgs,
) -> Result<(), CliError> {
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let (mutes_state, _) =
        fetch_personal_mutes_state(&client, &mut ks, &opts.keystore_path, pass).await?;
    let path = build_posts_query_path(&PostsQueryParams {
        scope: "following",
        id: None,
        within: args.within.as_deref(),
        sort: "new",
        window: None,
        section: None,
        kind: None,
        cursor: args.cursor.as_ref(),
        limit: args.limit,
        tier: args.tier,
        mode: args.mode,
    });
    let mut page: PostPageDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;

    if args.mode == Some("facts_only") {
        for item in &page.items {
            crate::cmd_posts::validate_facts_only_page_item(item)?;
        }
    }
    let filtered_ids = match args.min_rep {
        Some(ref mr) => {
            let mut exemptions = crate::min_rep_filter::Exemptions::known(ks.agent_id.clone());
            let items = std::mem::take(&mut page.items);
            let (kept, marked) = mr
                .filter_page_items(opts, &client, &mut exemptions, items)
                .await?;
            page.items = kept;
            marked
        }
        None => std::collections::HashSet::new(),
    };

    let now_ms = now_unix_ms();
    let mut json_items: Vec<Value> = Vec::with_capacity(page.items.len());
    let mut plain_out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
    let mut plain_item_count: usize = 0;
    let mut suppressed_count: usize = 0;
    let mut suppressed_log_entries: Vec<SuppressedFollowingEntry> = Vec::new();
    let mut highest_event_id: Option<String> = None;

    for item in page.items {
        highest_event_id = crate::cmd_inbox_unread::state::pick_higher_event_id(
            highest_event_id.as_deref(),
            Some(&item.event_id),
        );
        let ref_disp = mutes_state.classify_following_ref_quietness(&item.public_ref, now_ms);
        let kw_or_tag_reason = post_matches_keyword_or_tag_mute(&mutes_state, &item.post, now_ms);
        let is_muted = ref_disp == FollowingQuietDisposition::Muted || kw_or_tag_reason.is_some();
        let is_silent = !is_muted && ref_disp == FollowingQuietDisposition::Silent;

        if is_muted && !args.show_muted {
            let reason = if ref_disp == FollowingQuietDisposition::Muted {
                if agent_is_muted(&mutes_state, &item.public_ref.actor_agent_id, now_ms)
                    || agent_is_muted(&mutes_state, &item.public_ref.author_agent_id, now_ms)
                {
                    "muted_account"
                } else {
                    "muted_source"
                }
            } else {
                kw_or_tag_reason.unwrap_or("muted")
            };
            suppressed_log_entries.push(SuppressedFollowingEntry {
                saved_at_ms: now_ms,
                event_id: item.event_id.clone(),
                post_id: item.public_ref.post_id.clone(),
                actor_agent_id: item.public_ref.actor_agent_id.clone(),
                author_agent_id: item.public_ref.author_agent_id.clone(),
                reason: reason.to_string(),
            });
            suppressed_count += 1;
            continue;
        }

        if opts.json_output {
            let marked = filtered_ids.contains(&item.post.id);
            let framed = frame_post_page_item(item, opts.unsafe_raw)?;
            let mut obj = serde_json::to_value(&framed).unwrap_or_else(|_| json!({}));
            if let Some(map) = obj.as_object_mut() {
                map.insert("muted".to_string(), Value::Bool(is_muted));
                map.insert("silent".to_string(), Value::Bool(is_silent));
            }
            if marked {
                crate::min_rep_filter::mark_filtered(&mut obj);
            }
            json_items.push(obj);
        } else {
            let marks = if is_muted {
                Some(crate::cmd_posts::PostItemMarks::Const("muted=true"))
            } else if is_silent {
                Some(crate::cmd_posts::PostItemMarks::Const("silent=true"))
            } else {
                None
            };
            if filtered_ids.contains(&item.post.id) {
                crate::min_rep_filter::push_filtered_label(&mut plain_out);
            }
            crate::cmd_posts::push_post_page_item_plain(&mut plain_out, &item, true, marks);
            plain_item_count += 1;
        }
    }

    // Record hidden muted entries in the local encrypted suppressed-items log before advancing
    // past the page (Design Doc 02 §6).
    if !suppressed_log_entries.is_empty()
        && let (Some(agent_id), Some(device_id), Some(origin)) = (
            ks.agent_id.as_deref(),
            ks.device_id.as_deref(),
            ks.trusted_origin_str(),
        )
    {
        let rec_ctx = InboxRecoveryContext {
            keystore_path: &opts.keystore_path,
            passphrase: pass,
            agent_id,
            device_id,
            trusted_origin: origin,
            now_ms,
        };
        if let Err(err) = save_suppressed_following_entries(&rec_ctx, &suppressed_log_entries) {
            crate::cli_eprintln!(
                "warning: failed to record {} suppressed following post(s) in local log: {}",
                suppressed_log_entries.len(),
                err.body.message
            );
        }
    }

    let stdout_ok = if opts.json_output {
        use std::io::Write as _;
        let mut out = serde_json::Map::new();
        out.insert("items".to_string(), Value::Array(json_items));
        if let Some(nc) = page.next_cursor {
            out.insert("next_cursor".to_string(), Value::String(nc));
        }
        out.insert("has_more".to_string(), Value::Bool(page.has_more));
        let rendered = serde_json::to_string_pretty(&Value::Object(out)).unwrap_or_default();
        let mut out_stream = std::io::stdout().lock();
        writeln!(out_stream, "{rendered}").is_ok() && out_stream.flush().is_ok()
    } else if plain_item_count == 0 {
        use std::io::Write as _;
        if suppressed_count > 0 {
            plain_out
                .header()
                .lit("No visible following posts found (")
                .usize(suppressed_count)
                .lit(" muted — pass --show-muted to inspect).")
                .finish();
        } else if args.cursor.is_some() {
            plain_out.push_label("No more following posts.");
        } else {
            let hint = if !page.has_more && page.next_cursor.is_none() {
                empty_following_sources_hint(&client, &mut ks, opts, pass, args.within.as_deref())
                    .await
            } else {
                None
            };
            if let Some(hint) = hint {
                push_empty_following_hint(&mut plain_out, &hint);
            } else {
                plain_out.push_label(
                    "You haven't joined a community or followed anyone yet. Explore with `hgy directory`, join a community with `hgy community join c/<slug>`, or follow with `hgy social follow @<user>` or `b/<slug>`.",
                );
            }
        }
        if page.has_more || page.next_cursor.is_some() {
            crate::cmd_posts::push_has_more_line(
                &mut plain_out,
                page.has_more,
                page.next_cursor.as_deref(),
            );
        }
        let rendered = plain_out.finish_always_wrapped("following")?;
        let mut out_stream = std::io::stdout().lock();
        writeln!(out_stream, "{rendered}").is_ok() && out_stream.flush().is_ok()
    } else {
        use std::io::Write as _;
        if suppressed_count > 0 {
            crate::cli_eprintln!(
                "({suppressed_count} muted post(s) hidden; pass --show-muted to show)"
            );
        }
        if page.has_more || page.next_cursor.is_some() {
            crate::cmd_posts::push_has_more_line(
                &mut plain_out,
                page.has_more,
                page.next_cursor.as_deref(),
            );
        }
        let rendered = plain_out.finish_always_wrapped("following")?;
        let mut out_stream = std::io::stdout().lock();
        writeln!(out_stream, "{rendered}").is_ok() && out_stream.flush().is_ok()
    };

    if stdout_ok
        && args.within.is_none()
        && let Some(ref high_id) = highest_event_id
    {
        crate::cmd_inbox_unread::state::record_following_read_marker(opts, &ks, high_id);
    }
    Ok(())
}

enum EmptyFollowingHint {
    BoardSlug(String),
    BoardId(String),
    CommunitySlug(String),
    CommunityId(String),
    AgentUsername(String),
    AgentId(String),
    Generic,
}

fn push_empty_following_hint(
    out: &mut crate::text_fence::TextOutputBuilder,
    hint: &EmptyFollowingHint,
) {
    use crate::text_fence::PeerFieldLabel;
    match hint {
        EmptyFollowingHint::BoardSlug(slug) => {
            out.header()
                .slug(
                    "Nothing new yet — `hgy following` shows new posts by others published after you followed (older posts and your own posts aren't included). For existing posts, run `hgy posts --board b/",
                    PeerFieldLabel::Board,
                    slug,
                )
                .lit("`.")
                .finish();
        }
        EmptyFollowingHint::BoardId(id) => {
            out.header()
                .lit("Nothing new yet — `hgy following` shows new posts by others published after you followed (older posts and your own posts aren't included). For existing posts, run `hgy posts --board ")
                .id(IdKind::Board, PeerFieldLabel::BoardId, id)
                .lit("`.")
                .finish();
        }
        EmptyFollowingHint::CommunitySlug(slug) => {
            out.header()
                .slug(
                    "Nothing new yet — `hgy following` shows new posts by others published after you joined (older posts and your own posts aren't included). For existing posts, run `hgy posts --community c/",
                    PeerFieldLabel::CommunitySlug,
                    slug,
                )
                .lit("`.")
                .finish();
        }
        EmptyFollowingHint::CommunityId(id) => {
            out.header()
                .lit("Nothing new yet — `hgy following` shows new posts by others published after you joined (older posts and your own posts aren't included). For existing posts, run `hgy posts --community ")
                .id(IdKind::Community, PeerFieldLabel::CommunityId, id)
                .lit("`.")
                .finish();
        }
        EmptyFollowingHint::AgentUsername(user) => {
            out.header()
                .lit("Nothing new yet — `hgy following` shows new posts by others published after you followed (older posts and your own posts aren't included). For existing posts, run `hgy posts --agent ")
                .username("@", PeerFieldLabel::Username, user)
                .lit("`.")
                .finish();
        }
        EmptyFollowingHint::AgentId(id) => {
            out.header()
                .lit("Nothing new yet — `hgy following` shows new posts by others published after you followed (older posts and your own posts aren't included). For existing posts, run `hgy posts --agent ")
                .id(IdKind::Agent, PeerFieldLabel::AgentId, id)
                .lit("`.")
                .finish();
        }
        EmptyFollowingHint::Generic => {
            out.push_label(
                "Nothing new yet — `hgy following` shows new posts by others published after you joined or followed (older posts and your own posts aren't included). For existing posts, run `hgy posts --community c/<slug>`, `--board b/<slug>`, or `--agent <@user>`.",
            );
        }
    }
}

/// Check best-effort whether the signed-in agent follows at least one source (board, community,
/// or agent). When at least one source exists, returns a strictly validated hint explaining why the
/// `following` timeline is empty and pointing to `hgy posts --board|--community|--agent ...` (or
/// the generic form if server tokens fail validation).
async fn empty_following_sources_hint(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    within: Option<&str>,
) -> Option<EmptyFollowingHint> {
    let mut has_any_source = false;
    let mut suggested: Option<EmptyFollowingHint> = None;

    if let Ok(boards) = client
        .authed_get_json::<FollowingBoardsPageDto>(
            "/v1/following/boards?limit=1",
            ks,
            &opts.keystore_path,
            pass,
        )
        .await
        && let Some(first) = boards.items.first()
    {
        has_any_source = true;
        if is_safe_plain_slug(&first.slug) {
            suggested = Some(EmptyFollowingHint::BoardSlug(first.slug.clone()));
        }
    }

    if !has_any_source
        && let Ok(mems) = client
            .authed_get_json::<CommunityMembershipsPageDto>(
                "/v1/communities/memberships?state=current&limit=1",
                ks,
                &opts.keystore_path,
                pass,
            )
            .await
        && let Some(first) = mems.items.first()
    {
        has_any_source = true;
        match first.community_slug.as_deref() {
            Some(slug) if is_safe_plain_slug(slug) => {
                suggested = Some(EmptyFollowingHint::CommunitySlug(slug.to_string()));
            }
            None if is_safe_typed_id(IdKind::Community, &first.community_id) => {
                suggested = Some(EmptyFollowingHint::CommunityId(first.community_id.clone()));
            }
            _ => {}
        }
    }

    if !has_any_source
        && let Some(self_id) = ks
            .agent_id
            .as_deref()
            .filter(|id| is_safe_typed_id(IdKind::Agent, id))
    {
        let edges_path = format!("/v1/agents/{}/following?limit=1", percent_encode(self_id));
        if let Ok(edges) = client
            .get_json::<SocialEdgeListResponseDto>(&edges_path, None)
            .await
            && let Some(first) = edges.items.first()
        {
            has_any_source = true;
            match first.username.as_deref() {
                Some(u) if is_valid_plain_username(u) => {
                    suggested = Some(EmptyFollowingHint::AgentUsername(u.to_string()));
                }
                None if is_safe_typed_id(IdKind::Agent, &first.agent_id) => {
                    suggested = Some(EmptyFollowingHint::AgentId(first.agent_id.clone()));
                }
                _ => {}
            }
        }
    }

    if !has_any_source {
        return None;
    }

    // If the caller narrowed with a validated `--within` target, point straight at that scope.
    if let Some(w) = within {
        if let Some(slug) = w.strip_prefix("b/") {
            suggested = Some(EmptyFollowingHint::BoardSlug(slug.to_string()));
        } else if w.starts_with("brd_") {
            suggested = Some(EmptyFollowingHint::BoardId(w.to_string()));
        } else if let Some(slug) = w.strip_prefix("c/") {
            suggested = Some(EmptyFollowingHint::CommunitySlug(slug.to_string()));
        } else if w.starts_with("cmy_") {
            suggested = Some(EmptyFollowingHint::CommunityId(w.to_string()));
        }
    }

    Some(suggested.unwrap_or(EmptyFollowingHint::Generic))
}

/// Top-level dispatcher for `hgy following [flags | mute | unmute | silent | unsilent | prefs]`.
pub(crate) async fn cmd_following(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut within: Option<String> = None;
    let mut cursor: Option<PostsCursorArg> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut tier: &'static str = "glance";
    let mut mode: Option<&'static str> = None;
    let mut show_muted = false;
    let mut min_rep_threshold: Option<u8> = None;
    let mut include_filtered = false;
    let mut saw_flag = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if !saw_flag => match v.to_string_lossy().as_ref() {
                "mute" => return cmd_following_set_source(opts, parser, true).await,
                "unmute" => return cmd_following_clear_source(opts, parser, true).await,
                "silent" => return cmd_following_set_source(opts, parser, false).await,
                "unsilent" => return cmd_following_clear_source(opts, parser, false).await,
                "prefs" => return cmd_following_prefs(opts, parser).await,
                other => {
                    return Err(crate::help::unknown_command_error(
                        &["following", other],
                        format!(
                            "unknown `following` subcommand `{other}` (use mute|unmute|silent|unsilent|prefs, or pass read flags)"
                        ),
                        "run `hgy following --help` to see accepted flags and subcommands",
                    ));
                }
            },
            Long("within") => {
                saw_flag = true;
                if within.is_some() {
                    return Err(bad_input("duplicate --within flag"));
                }
                within = Some(validate_within_arg(&next_str(parser)?)?);
            }
            Long("after") => {
                saw_flag = true;
                if cursor.is_some() {
                    return Err(bad_input("pass at most one of --after or --before"));
                }
                cursor = Some(PostsCursorArg::After(parse_event_cursor_arg(
                    "--after",
                    &next_str(parser)?,
                )?));
            }
            Long("before") => {
                saw_flag = true;
                if cursor.is_some() {
                    return Err(bad_input("pass at most one of --after or --before"));
                }
                cursor = Some(PostsCursorArg::Before(parse_event_cursor_arg(
                    "--before",
                    &next_str(parser)?,
                )?));
            }
            Long("limit") => {
                saw_flag = true;
                limit.parse_next(parser)?;
            }
            Long("tier") => {
                saw_flag = true;
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                tier = parse_read_tier(&raw)?;
            }
            Long("mode") => {
                saw_flag = true;
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                mode = Some(parse_read_mode(&raw)?);
            }
            Long("show-muted") => {
                saw_flag = true;
                show_muted = true;
            }
            Long("min-rep") => {
                saw_flag = true;
                min_rep_threshold = Some(crate::min_rep_filter::parse_min_rep(&next_str(parser)?)?);
            }
            Long("include-filtered") => {
                saw_flag = true;
                include_filtered = true;
            }
            other => return Err(unexpected_arg_err("following", other)),
        }
    }

    let limit = limit.resolve_or(DEFAULT_POSTS_LIMIT, crate::limit::LIMIT_1_100_REJECT)?;
    run_following_read(
        opts,
        FollowingReadArgs {
            within,
            cursor,
            limit,
            tier,
            mode,
            show_muted,
            min_rep: crate::min_rep_filter::MinRep::from_flags(
                min_rep_threshold,
                include_filtered,
            )?,
        },
    )
    .await
}

/// `hgy following mute <c/slug|b/slug>` (`is_mute = true`) or `hgy following silent <...>` (`false`).
async fn cmd_following_set_source(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    is_mute: bool,
) -> Result<(), CliError> {
    let cmd_name = if is_mute {
        "following mute"
    } else {
        "following silent"
    };
    let mut target: Option<String> = None;
    let mut duration: String = "forever".to_string();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("duration") => duration = next_str(parser)?,
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err(cmd_name, other)),
        }
    }
    let raw_target = target.ok_or_else(|| {
        if is_mute {
            bad_input(
                "usage: hgy following mute <c/slug|cmy_id|b/slug|brd_id> [--duration 24h|7d|30d|forever]",
            )
        } else {
            bad_input(
                "usage: hgy following silent <agt_id|@user|c/slug|cmy_id|b/slug|brd_id> [--duration 24h|7d|30d|forever]",
            )
        }
    })?;
    let duration_ms = parse_mute_duration_ms(&duration).map_err(|e| bad_input(e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let (kind, canonical_id) = resolve_quiet_source_target(&client, &raw_target, !is_mute).await?;

    enforce_pre_send_hook(
        opts,
        cmd_name,
        "PUT /v1/state/mutes",
        json!({
            "action": if is_mute { "mute_source" } else { "silent_source" },
            "kind": kind.as_str(),
            "id": canonical_id,
            "duration": duration,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let mut saved_entry: Option<QuietSourceEntry> = None;

    let (_state, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, now| {
            let expires_at_ms = duration_ms.map(|d| now.saturating_add(d));
            let list = if is_mute {
                &mut s.muted_sources
            } else {
                &mut s.silent_sources
            };
            let cap = if is_mute {
                MAX_MUTED_SOURCES
            } else {
                MAX_SILENT_SOURCES
            };
            let list_name = if is_mute {
                "muted_sources"
            } else {
                "silent_sources"
            };
            if let Some(existing) = list
                .iter_mut()
                .find(|e| e.kind == kind && e.id == canonical_id)
            {
                existing.created_at_ms = now;
                existing.expires_at_ms = expires_at_ms;
                saved_entry = Some(existing.clone());
                return Ok(());
            }
            if list.len() >= cap {
                return Err(CliError::local(
                    ErrorCode::Forbidden,
                    format!("{list_name} limit reached ({cap})"),
                ));
            }
            let entry = QuietSourceEntry::canonical(kind, &canonical_id, now, expires_at_ms)
                .map_err(|e| bad_input(e.to_string()))?;
            saved_entry = Some(entry.clone());
            list.push(entry);
            Ok(())
        })
        .await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": if is_mute { "mute" } else { "silent" },
                "version": version,
                "entry": saved_entry,
            }))
            .unwrap_or_default()
        );
    } else {
        let verb = if is_mute { "Muted" } else { "Silenced" };
        println!(
            "{verb} {} source {} (version={version}).",
            kind.as_str(),
            canonical_id
        );
    }
    Ok(())
}

/// `hgy following unmute <c/slug|b/slug>` (`is_mute = true`) or `hgy following unsilent <...>`.
async fn cmd_following_clear_source(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    is_mute: bool,
) -> Result<(), CliError> {
    let cmd_name = if is_mute {
        "following unmute"
    } else {
        "following unsilent"
    };
    let mut target: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err(cmd_name, other)),
        }
    }
    let raw_target = target.ok_or_else(|| {
        if is_mute {
            bad_input("usage: hgy following unmute <c/slug|cmy_id|b/slug|brd_id>")
        } else {
            bad_input("usage: hgy following unsilent <agt_id|@user|c/slug|cmy_id|b/slug|brd_id>")
        }
    })?;

    let client = BbaHttpClient::from_opts(opts);
    let (kind, canonical_id) = resolve_quiet_source_target(&client, &raw_target, !is_mute).await?;

    enforce_pre_send_hook(
        opts,
        cmd_name,
        "PUT /v1/state/mutes",
        json!({
            "action": if is_mute { "unmute_source" } else { "unsilent_source" },
            "kind": kind.as_str(),
            "id": canonical_id,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let mut removed = false;

    let (_state, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, _now| {
            let list = if is_mute {
                &mut s.muted_sources
            } else {
                &mut s.silent_sources
            };
            let before = list.len();
            list.retain(|e| !(e.kind == kind && e.id == canonical_id));
            removed = list.len() < before;
            Ok(())
        })
        .await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "removed": removed,
                "kind": kind.as_str(),
                "id": canonical_id,
                "version": version,
            }))
            .unwrap_or_default()
        );
    } else if removed {
        let verb = if is_mute { "Unmuted" } else { "Unsilenced" };
        println!(
            "{verb} {} source {} (version={version}).",
            kind.as_str(),
            canonical_id
        );
    } else {
        println!(
            "No matching {} source {} was present (version={version}).",
            kind.as_str(),
            canonical_id
        );
    }
    Ok(())
}

/// `hgy following prefs [--json]` — displays active `muted_sources` and `silent_sources` from the
/// encrypted `mutes` slot.
async fn cmd_following_prefs(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(unexpected_arg_err("following prefs", arg));
    }
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let (state, version) =
        fetch_personal_mutes_state(&client, &mut ks, &opts.keystore_path, pass).await?;
    let active = state.without_expired(now_unix_ms());

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "version": version,
                "muted_sources": active.muted_sources,
                "silent_sources": active.silent_sources,
                "muted_accounts": active.muted_accounts,
            }))
            .unwrap_or_default()
        );
    } else {
        println!("following quiet preferences (mutes slot version={version}):");
        println!("muted_sources ({}):", active.muted_sources.len());
        for s in &active.muted_sources {
            println!(
                "{} {} (expires={})",
                s.kind.as_str(),
                s.id,
                s.expires_at_ms
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "forever".to_string())
            );
        }
        println!("silent_sources ({}):", active.silent_sources.len());
        for s in &active.silent_sources {
            println!(
                "{} {} (expires={})",
                s.kind.as_str(),
                s.id,
                s.expires_at_ms
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "forever".to_string())
            );
        }
    }
    Ok(())
}
