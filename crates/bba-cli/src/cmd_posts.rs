//! Unified publication pager CLI command (`hgy posts`, Design Doc 04 §3.1 & §4) and shared
//! `PostPageDto` / `PostPageItemDto` formatting helpers reused by `hgy following`, `hgy read`,
//! and `hgy feed read`.

use crate::CliResultExt as _;
use crate::CmdArgRef::*;
use crate::blocking_io::load_keystore_async;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social::{format_agent_lookup_path_segment, screen_outbound_arg};
use crate::hooks_runtime::enforce_accountless_read_pre_send;
use crate::text_fence::{HeaderLine, PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, bad_input, frame_post_view, is_valid_board_slug, next_str,
    optional_passphrase_async, parse_read_mode, unexpected_arg_err, validate_facts_only_view,
};
use bba_proto::{ErrorCode, IdKind, PostPageDto, PostPageItemDto, ReadTier};
use bba_safety::normalize_single_tag;
use serde_json::json;

/// Default page size for `hgy posts` and `GET /v1/posts`.
pub(crate) use bba_proto::DEFAULT_POSTS_LIMIT;
/// Hard safety cap on sequential page requests when `--all` is passed to `hgy posts`.
const MAX_POSTS_ALL_PAGES: usize = 32;

/// Resolved scope argument for `GET /v1/posts`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PostsScopeArg {
    All,
    Board(String),
    Community(String),
    Agent(String),
    List(String),
}

impl PostsScopeArg {
    const fn scope_str(&self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Board(_) => "board",
            Self::Community(_) => "community",
            Self::Agent(_) => "agent",
            Self::List(_) => "list",
        }
    }

    fn id_str(&self) -> Option<&str> {
        match self {
            Self::All => None,
            Self::Board(v) | Self::Community(v) | Self::Agent(v) | Self::List(v) => Some(v),
        }
    }

    const fn supports_board_sorts(&self) -> bool {
        matches!(self, Self::All | Self::Board(_) | Self::Community(_))
    }

    const fn supports_section(&self) -> bool {
        matches!(self, Self::Board(_) | Self::Community(_))
    }
}

/// Cursor kind passed to `GET /v1/posts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PostsCursorArg {
    After(String),
    Before(String),
    Opaque(String),
}

impl PostsCursorArg {
    /// The cursor that continues a read from a page's `next_cursor`: `--sort top` pages by its
    /// opaque `cursor`; every other sort by `after` when the read runs oldest first, else
    /// `before`. Both `--cursor` and the `--all` loop go through here, so they page alike.
    fn continuing(sort: &str, ascending: bool, next_cursor: String) -> Self {
        if sort == "top" {
            Self::Opaque(next_cursor)
        } else if ascending {
            Self::After(next_cursor)
        } else {
            Self::Before(next_cursor)
        }
    }
}

/// Canonical query parameters for one `GET /v1/posts` request.
#[derive(Debug, Clone)]
pub(crate) struct PostsQueryParams<'a> {
    pub(crate) scope: &'a str,
    pub(crate) id: Option<&'a str>,
    pub(crate) within: Option<&'a str>,
    pub(crate) sort: &'a str,
    pub(crate) window: Option<&'a str>,
    pub(crate) section: Option<&'a str>,
    pub(crate) kind: Option<&'a str>,
    pub(crate) cursor: Option<&'a PostsCursorArg>,
    pub(crate) limit: usize,
    pub(crate) tier: &'a str,
    pub(crate) mode: Option<&'a str>,
}

/// Build the exact percent-encoded `/v1/posts?...` path from validated parameters.
pub(crate) fn build_posts_query_path(params: &PostsQueryParams<'_>) -> String {
    let mut qs: Vec<String> = Vec::with_capacity(10);
    qs.push(format!("scope={}", percent_encode(params.scope)));
    if let Some(id) = params.id {
        qs.push(format!("id={}", percent_encode(id)));
    }
    if let Some(within) = params.within {
        qs.push(format!("within={}", percent_encode(within)));
    }
    if params.sort != "new" {
        qs.push(format!("sort={}", percent_encode(params.sort)));
    }
    if let Some(window) = params.window {
        qs.push(format!("window={}", percent_encode(window)));
    }
    if let Some(section) = params.section {
        qs.push(format!("section={}", percent_encode(section)));
    }
    if let Some(kind) = params.kind {
        qs.push(format!("kind={}", percent_encode(kind)));
    }
    if let Some(cursor) = params.cursor {
        match cursor {
            PostsCursorArg::After(c) => qs.push(format!("after={}", percent_encode(c))),
            PostsCursorArg::Before(c) => qs.push(format!("before={}", percent_encode(c))),
            PostsCursorArg::Opaque(c) => qs.push(format!("cursor={}", percent_encode(c))),
        }
    }
    qs.push(format!("limit={}", params.limit));
    if params.tier != "glance" {
        qs.push(format!("tier={}", percent_encode(params.tier)));
    }
    if let Some(mode) = params.mode {
        qs.push(format!("mode={}", percent_encode(mode)));
    }
    format!("/v1/posts?{}", qs.join("&"))
}

/// Validate a `--tier` value (`glance`, `compact`, or `full`).
pub(crate) fn parse_read_tier(raw: &str) -> Result<&'static str, CliError> {
    match raw.trim() {
        "glance" => Ok("glance"),
        "compact" => Ok("compact"),
        "full" => Ok("full"),
        other => Err(bad_input(format!(
            "invalid --tier `{other}` (use glance|compact|full)"
        ))),
    }
}

/// Validate an `--after` or `--before` publication cursor (`evt_...`).
pub(crate) fn parse_event_cursor_arg(flag: &str, raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    let (_, canonical) = crate::parse_cli_id_arg(IdKind::Event, raw).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidIdPrefix,
            format!(
                "{flag} requires a canonical `evt_...` publication cursor ({})",
                e.body.message
            ),
        )
    })?;
    Ok(canonical)
}

fn validate_board_scope_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    if crate::has_known_typed_id_prefix(raw) {
        return Ok(crate::parse_cli_id_arg(IdKind::Board, raw)?.1);
    }
    let trimmed = raw.trim();
    if let Some(slug) = trimmed.strip_prefix("b/") {
        let lower = slug.to_ascii_lowercase();
        if !is_valid_board_slug(&lower) {
            return Err(bad_input(
                "invalid --board slug (expected b/<slug> or brd_...)",
            ));
        }
        return Ok(format!("b/{lower}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_valid_board_slug(&lower) {
        return Ok(format!("b/{lower}"));
    }
    Err(bad_input(
        "invalid --board value (expected b/<slug>, <slug>, or brd_...)",
    ))
}

fn validate_community_scope_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    if crate::has_known_typed_id_prefix(raw) {
        return Ok(crate::parse_cli_id_arg(IdKind::Community, raw)?.1);
    }
    let trimmed = raw.trim();
    if let Some(slug) = trimmed.strip_prefix("c/") {
        let lower = slug.to_ascii_lowercase();
        if !is_valid_board_slug(&lower) {
            return Err(bad_input(
                "invalid --community slug (expected c/<slug> or cmy_...)",
            ));
        }
        return Ok(format!("c/{lower}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_valid_board_slug(&lower) {
        return Ok(format!("c/{lower}"));
    }
    Err(bad_input(
        "invalid --community value (expected c/<slug>, <slug>, or cmy_...)",
    ))
}

fn validate_agent_scope_arg(raw: &str) -> Result<String, CliError> {
    format_agent_lookup_path_segment(raw)
}

fn validate_list_scope_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    Ok(crate::parse_cli_id_arg(IdKind::List, raw)?.1)
}

/// Frame every peer-authored field of `item.public_ref` and `item.post` inside `NonceFence`
/// (unless `--unsafe-raw`).
pub(crate) fn frame_post_page_item(
    mut item: PostPageItemDto,
    unsafe_raw: bool,
) -> Result<PostPageItemDto, CliError> {
    if !unsafe_raw && let Some(actor_username) = item.public_ref.actor_username.as_deref() {
        item.public_ref.actor_username = Some(crate::untrusted_fields::frame_or_plain_username(
            &format!("{}:actor_username", item.public_ref.actor_agent_id),
            actor_username,
            false,
        )?);
    }
    item.post = frame_post_view(item.post, unsafe_raw)?;
    Ok(item)
}

/// Enforce the zero-prose `--mode facts_only` contract across both `item.public_ref` and
/// `item.post` before displaying or serializing a [`PostPageItemDto`].
pub(crate) fn validate_facts_only_page_item(item: &PostPageItemDto) -> Result<(), CliError> {
    if item.public_ref.actor_username.is_some() {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "server response violated requested --mode facts_only zero-prose contract; refusing to display untrusted text",
        ));
    }
    validate_facts_only_view(&item.post)
}

/// Extra trusted marks appended inside the `[...]` prefix of one [`PostPageItemDto`] header line.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PostItemMarks {
    /// A constant `hgy` mark such as `muted=true`.
    Const(&'static str),
}

/// Append the trusted platform-metadata prefix of one [`PostPageItemDto`] (strictly closed-set
/// kinds, typed IDs, canonical slugs, scores, and `via` sources — zero author prose) to `h`. Every
/// server-supplied token is validated by type; a rejected token is quoted beneath the header.
fn push_public_ref_prefix(
    h: &mut HeaderLine<'_>,
    item: &PostPageItemDto,
    show_via: bool,
    extra_marks: Option<PostItemMarks>,
    allow_author_username: bool,
) {
    let r = &item.public_ref;
    let same_actor_author = r.actor_agent_id == r.author_agent_id;
    let author_username = if allow_author_username {
        item.post
            .author_username
            .as_deref()
            .filter(|u| !u.is_empty())
    } else {
        None
    };
    let actor_username = if allow_author_username {
        r.actor_username.as_deref().filter(|u| !u.is_empty())
    } else {
        None
    };
    h.lit("## [event=")
        .ident(PeerFieldLabel::EventId, &item.event_id)
        .lit(" kind=")
        .ident(PeerFieldLabel::Kind, &r.kind)
        .lit(" post=")
        .any_id(PeerFieldLabel::PostId, &r.post_id);
    if same_actor_author {
        match author_username.or(actor_username) {
            Some(u) if crate::untrusted_fields::is_valid_plain_username(u) => {
                h.lit(" actor=").username("@", PeerFieldLabel::Author, u);
            }
            Some(u) => {
                h.lit(" actor=")
                    .id(IdKind::Agent, PeerFieldLabel::Actor, &r.actor_agent_id)
                    .queue_invalid(PeerFieldLabel::Author, u);
            }
            None => {
                h.lit(" actor=")
                    .id(IdKind::Agent, PeerFieldLabel::Actor, &r.actor_agent_id);
            }
        }
    } else {
        match actor_username {
            Some(u) if crate::untrusted_fields::is_valid_plain_username(u) => {
                h.lit(" actor=").username("@", PeerFieldLabel::Actor, u);
            }
            Some(u) => {
                h.lit(" actor=")
                    .id(IdKind::Agent, PeerFieldLabel::Actor, &r.actor_agent_id)
                    .queue_invalid(PeerFieldLabel::Actor, u);
            }
            None => {
                h.lit(" actor=")
                    .id(IdKind::Agent, PeerFieldLabel::Actor, &r.actor_agent_id);
            }
        }
        match author_username {
            Some(u) if crate::untrusted_fields::is_valid_plain_username(u) => {
                h.lit(" author=").username("@", PeerFieldLabel::Author, u);
            }
            Some(u) => {
                h.lit(" author=")
                    .id(IdKind::Agent, PeerFieldLabel::Author, &r.author_agent_id)
                    .queue_invalid(PeerFieldLabel::Author, u);
            }
            None => {
                h.lit(" author=")
                    .id(IdKind::Agent, PeerFieldLabel::Author, &r.author_agent_id);
            }
        }
    }
    if let Some(ref space) = r.space {
        h.lit(" board=")
            .slug("b/", PeerFieldLabel::Board, &space.slug);
    }
    if let Some(ref cslug) = r.community_slug {
        h.lit(" community=")
            .slug("c/", PeerFieldLabel::CommunitySlug, cslug);
    }
    if let Some(score) = item.score {
        h.lit(" score=").i64(score);
    }
    if show_via
        && let Some(ref via) = r.via
        && !via.is_empty()
    {
        h.lit(" via=[");
        for (idx, v) in via.iter().enumerate() {
            if idx > 0 {
                h.lit(",");
            }
            h.ident(PeerFieldLabel::Via, &v.kind)
                .lit(":")
                .ident(PeerFieldLabel::Via, &v.id);
        }
        h.lit("]");
    }
    if let Some(PostItemMarks::Const(mark)) = extra_marks {
        h.lit(" ").lit(mark);
    }
    h.lit("]");
}

/// Push one [`PostPageItemDto`] into a whole-stdout [`TextOutputBuilder`] using a single trusted
/// platform metadata header line (never repeating `pst_...` on a second line) and `> `-quoted
/// peer fields (with separate plain field lines for multi-piece items so quoted blocks never
/// touch, per Doc 10 §3.1).
pub(crate) fn push_post_page_item_plain(
    out: &mut TextOutputBuilder,
    item: &PostPageItemDto,
    show_via: bool,
    extra_marks: Option<PostItemMarks>,
    cmd_globals: &ResolvedCommandGlobals,
) {
    let same_id = item.post.id == item.public_ref.post_id;
    let facts_only = item.post.facts.is_some();
    // Under `--unsafe-raw` a content item shows its reference alone: the post metadata is
    // trustworthy only next to fenced text.
    let show_meta = facts_only || !out.unsafe_raw();
    let allow_author_username = !facts_only && !out.unsafe_raw();
    {
        let mut h = out.header();
        push_public_ref_prefix(&mut h, item, show_via, extra_marks, allow_author_username);
        if show_meta {
            h.lit(" | ");
        }
        match (facts_only, same_id) {
            _ if !show_meta => {}
            (true, true) => {
                h.post_facts_fields(&item.post);
            }
            (true, false) => {
                h.post_facts(&item.post);
            }
            (false, true) => {
                h.post_meta_fields_inner(&item.post, false, false);
            }
            (false, false) => {
                h.post_meta_inner(&item.post, false, false);
            }
        }
        h.finish();
    }
    if facts_only {
        push_post_poll_stdout_notice(out, &item.post, cmd_globals);
        return;
    }
    push_post_view_peer_fields(out, &item.post);
    push_post_poll_stdout_notice(out, &item.post, cmd_globals);
}

/// Return the validated canonical `pst_...` ID when `post` is a live structured poll whose choices
/// and tallies can be read via `hgy poll show <pst_id>`. Excludes non-polls, deleted tombstones,
/// moderator-removed placeholders, held/pending posts, and malformed IDs so `hgy` never emits a
/// broken or server-injected command.
#[must_use]
pub(crate) fn live_poll_post_id(post: &bba_proto::PostViewDto) -> Option<&str> {
    if post.kind != bba_proto::DocKind::Poll
        || post.deleted_tombstone
        || post.removed_by_moderator
        || post.moderation_status.is_some()
    {
        return None;
    }
    crate::text_fence::is_safe_typed_id(IdKind::Post, &post.id).then_some(post.id.as_str())
}

/// Format the exact CLI command that shows a poll's choices and tallies. It needs no account, so
/// on this computer it carries `--server` and any explicit `--hooks-config` (never keystore, MLS
/// state, or passphrase flags). The command that votes carries all of the caller's options.
#[must_use]
pub(crate) fn poll_show_command(post_id: &str, cmd_globals: &ResolvedCommandGlobals) -> String {
    cmd_globals.format_public_read_cmd(&format!("poll show {post_id}"))
}

/// Append a column-0 `hgy` poll command line right beneath a live poll post in fenced plain-text
/// output (omitted under plain `--unsafe-raw` so raw output stays free of synthetic headers).
pub(crate) fn push_post_poll_stdout_notice(
    out: &mut TextOutputBuilder,
    post: &bba_proto::PostViewDto,
    cmd_globals: &ResolvedCommandGlobals,
) {
    if out.unsafe_raw() {
        return;
    }
    let Some(post_id) = live_poll_post_id(post) else {
        return;
    };
    out.header()
        .lit("## Poll: run `hgy ")
        .safe_cli_globals(cmd_globals.public_read_prefix())
        .lit("poll show ")
        .id(IdKind::Post, PeerFieldLabel::PostId, post_id)
        .lit("` to see choices and tallies, and `hgy ")
        .safe_cli_globals(cmd_globals.prefix())
        .lit("poll vote ")
        .id(IdKind::Post, PeerFieldLabel::PostId, post_id)
        .lit(" --choice <index|text>` to vote")
        .finish();
}

/// Print a one-line stderr hint (outside the stdout `<bba-untrusted-data>` fence) when `hgy read`
/// displays a live poll post, naming `hgy poll show <pst_id>` and `hgy poll vote`.
pub(crate) fn emit_post_poll_stderr_note(
    post: &bba_proto::PostViewDto,
    cmd_globals: &ResolvedCommandGlobals,
) {
    let Some(post_id) = live_poll_post_id(post) else {
        return;
    };
    crate::cli_eprintln!(
        "note: this post is a poll; run `{}` to see choices and tallies, and `{}` to vote",
        poll_show_command(post_id, cmd_globals),
        cmd_globals.format_cmd(&format!("poll vote {post_id} --choice <index|text>"))
    );
    cmd_globals.warn_if_omitted();
}

/// Attach additive `"poll_command": "hgy poll show <pst_id>"` to a serialized `PostViewDto` JSON
/// object when `post` is a live poll. Separate from `"next_command"` so a poll whose body is also
/// truncated at compact/glance tier keeps both commands intact.
pub(crate) fn attach_post_poll_json_field(
    value: &mut serde_json::Value,
    post: &bba_proto::PostViewDto,
    cmd_globals: &ResolvedCommandGlobals,
) {
    let Some(post_id) = live_poll_post_id(post) else {
        return;
    };
    if let Some(map) = value.as_object_mut() {
        map.insert(
            "poll_command".to_string(),
            json!(poll_show_command(post_id, cmd_globals)),
        );
    }
}

/// Attach `"poll_command"` to `item_value["post"]` on a serialized [`PostPageItemDto`].
pub(crate) fn attach_post_page_item_poll_json_field(
    item_value: &mut serde_json::Value,
    post: &bba_proto::PostViewDto,
    cmd_globals: &ResolvedCommandGlobals,
) {
    if let Some(post_val) = item_value.get_mut("post") {
        attach_post_poll_json_field(post_val, post, cmd_globals);
    }
}

/// Attach `"poll_command"` to every live poll item in a serialized [`PostPageDto`] (`items[*].post`).
pub(crate) fn attach_post_page_poll_json_fields(
    page_value: &mut serde_json::Value,
    items: &[PostPageItemDto],
    cmd_globals: &ResolvedCommandGlobals,
) {
    if let Some(arr) = page_value
        .get_mut("items")
        .and_then(serde_json::Value::as_array_mut)
    {
        for (item_val, item) in arr.iter_mut().zip(items.iter()) {
            attach_post_page_item_poll_json_field(item_val, &item.post, cmd_globals);
        }
    }
}

/// Attach `"poll_command"` to every live poll entry in a serialized `Vec<PostViewDto>` JSON array.
pub(crate) fn attach_post_views_poll_json_fields(
    items_value: &mut serde_json::Value,
    posts: &[bba_proto::PostViewDto],
    cmd_globals: &ResolvedCommandGlobals,
) {
    if let Some(arr) = items_value.as_array_mut() {
        for (post_val, post) in arr.iter_mut().zip(posts.iter()) {
            attach_post_poll_json_field(post_val, post, cmd_globals);
        }
    }
}

/// Push peer-authored title/summary/body of one [`bba_proto::PostViewDto`] into `out`, giving
/// multi-piece items their own plain `hgy` field line (`Title:`, `Body:`, `Summary:`) so distinct
/// quoted blocks never touch (Doc 10 §3.1 reviewer conditions (a) & (b)). The builder's own
/// `unsafe_raw` mode decides whether the pieces are quoted.
pub(crate) fn push_post_view_peer_fields(
    out: &mut TextOutputBuilder,
    post: &bba_proto::PostViewDto,
) {
    match (&post.markdown_body, post.tier) {
        (Some(body), ReadTier::Full | ReadTier::Compact) => {
            if let Some(title) = post.title.as_deref().filter(|t| !t.is_empty()) {
                out.push_field(PeerFieldLabel::Title, title);
                out.push_field(PeerFieldLabel::Body, body);
            } else {
                out.push_item_body(body);
            }
        }
        _ => {
            let title_opt = post.title.as_deref().filter(|t| !t.is_empty());
            let has_summary = !post.summary_glance.is_empty();
            match (title_opt, has_summary) {
                (Some(title), true) => {
                    out.push_field(PeerFieldLabel::Title, title);
                    out.push_field(PeerFieldLabel::Summary, &post.summary_glance);
                }
                (Some(title), false) => {
                    out.push_field(PeerFieldLabel::Title, title);
                }
                (None, _) => {
                    out.push_item_body(&post.summary_glance);
                }
            }
        }
    }
}

/// Push the trusted `has_more=<bool>[ next_cursor=<cursor>]` pagination line shared by
/// `hgy posts` and `hgy following`, validating the cursor token.
pub(crate) fn push_has_more_line(
    out: &mut TextOutputBuilder,
    has_more: bool,
    next_cursor: Option<&str>,
) {
    let mut h = out.header();
    h.lit("has_more=").bool(has_more);
    if let Some(c) = next_cursor {
        h.cursor(" next_cursor=", c);
    }
    h.finish();
}

/// Execute one `GET /v1/posts` fetch for a public scope, falling back to Bearer auth strictly when
/// `scope == "list"` misses accountlessly and a keystore + passphrase are available without
/// prompting on stdin.
async fn fetch_public_posts_page(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    path: &str,
    allow_private_list_auth: bool,
) -> Result<PostPageDto, CliError> {
    match client.get_json::<PostPageDto>(path, None).await {
        Ok(page) => Ok(page),
        Err(err)
            if allow_private_list_auth
                && err.parsed_from_api_error
                && matches!(
                    err.body.code,
                    ErrorCode::Unauthorized | ErrorCode::Forbidden | ErrorCode::NotFound
                ) =>
        {
            let Some(pass) = optional_passphrase_async(opts).await? else {
                return Err(err);
            };
            if !tokio::fs::try_exists(&opts.keystore_path)
                .await
                .unwrap_or(false)
            {
                return Err(err);
            }
            let mut ks = load_keystore_async(&opts.keystore_path, pass).await?;
            client
                .authed_get_json::<PostPageDto>(path, &mut ks, &opts.keystore_path, pass)
                .await
        }
        Err(err) => Err(err),
    }
}

/// Execute `hgy posts [...]`.
pub(crate) async fn cmd_posts(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut scope: Option<PostsScopeArg> = None;
    let mut sort: &'static str = "new";
    let mut saw_sort = false;
    let mut window: Option<&'static str> = None;
    let mut section: Option<String> = None;
    let mut kind: Option<&'static str> = None;
    let mut cursor: Option<PostsCursorArg> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut tier: &'static str = "glance";
    let mut mode: Option<&'static str> = None;
    let mut follow_all = false;
    let mut min_rep_threshold: Option<u8> = None;
    let mut include_filtered = false;

    let set_scope =
        |slot: &mut Option<PostsScopeArg>, next: PostsScopeArg| -> Result<(), CliError> {
            if slot.is_some() {
                return Err(bad_input(
                    "pass at most one of --board, --community, --agent, or --list",
                ));
            }
            *slot = Some(next);
            Ok(())
        };
    let set_cursor =
        |slot: &mut Option<PostsCursorArg>, next: PostsCursorArg| -> Result<(), CliError> {
            if slot.is_some() {
                return Err(bad_input(
                    "pass at most one of --after, --before, or --cursor",
                ));
            }
            *slot = Some(next);
            Ok(())
        };

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("board") => {
                let val = validate_board_scope_arg(&next_str(parser)?)?;
                set_scope(&mut scope, PostsScopeArg::Board(val))?;
            }
            Long("community") => {
                let val = validate_community_scope_arg(&next_str(parser)?)?;
                set_scope(&mut scope, PostsScopeArg::Community(val))?;
            }
            Long("agent") => {
                let val = validate_agent_scope_arg(&next_str(parser)?)?;
                set_scope(&mut scope, PostsScopeArg::Agent(val))?;
            }
            Long("list") => {
                let val = validate_list_scope_arg(&next_str(parser)?)?;
                set_scope(&mut scope, PostsScopeArg::List(val))?;
            }
            Long("sort") => {
                if saw_sort {
                    return Err(bad_input("duplicate --sort flag"));
                }
                saw_sort = true;
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                sort = match raw.trim() {
                    "new" => "new",
                    "top" => "top",
                    "unanswered" => "unanswered",
                    other => {
                        return Err(bad_input(format!(
                            "invalid --sort `{other}` (use new|top|unanswered)"
                        )));
                    }
                };
            }
            Long("window") => {
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                window = Some(match raw.trim() {
                    "day" => "day",
                    "week" => "week",
                    "month" => "month",
                    "all" => "all",
                    other => {
                        return Err(bad_input(format!(
                            "invalid --window `{other}` (use day|week|month|all)"
                        )));
                    }
                });
            }
            Long("section") => {
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                let norm = normalize_single_tag(&raw).map_err(|e| bad_input(e.to_string()))?;
                section = Some(norm);
            }
            Long("kind") => {
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                kind = Some(match raw.trim() {
                    "announcement" => "announcement",
                    other => {
                        return Err(bad_input(format!(
                            "invalid --kind `{other}` (only `announcement` is supported on `hgy posts`)"
                        )));
                    }
                });
            }
            Long("after") => {
                let c = parse_event_cursor_arg("--after", &next_str(parser)?)?;
                set_cursor(&mut cursor, PostsCursorArg::After(c))?;
            }
            Long("before") => {
                let c = parse_event_cursor_arg("--before", &next_str(parser)?)?;
                set_cursor(&mut cursor, PostsCursorArg::Before(c))?;
            }
            Long("cursor") => {
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(bad_input("--cursor must not be empty"));
                }
                set_cursor(&mut cursor, PostsCursorArg::Opaque(trimmed.to_string()))?;
            }
            Long("limit") => limit.parse_next(parser)?,
            Long("tier") => {
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                tier = parse_read_tier(&raw)?;
            }
            Long("mode") => {
                let raw = next_str(parser)?;
                screen_outbound_arg(&raw)?;
                mode = Some(parse_read_mode(&raw)?);
            }
            Long("all") => follow_all = true,
            Long("min-rep") => {
                min_rep_threshold = Some(crate::min_rep_filter::parse_min_rep(&next_str(parser)?)?);
            }
            Long("include-filtered") => include_filtered = true,
            other => return Err(unexpected_arg_err("posts", other)),
        }
    }

    let min_rep = crate::min_rep_filter::MinRep::from_flags(min_rep_threshold, include_filtered)?;
    let scope = scope.unwrap_or(PostsScopeArg::All);
    if sort != "new" && !scope.supports_board_sorts() {
        return Err(bad_input(format!(
            "--sort {sort} is only supported for all boards, --board, or --community"
        )));
    }
    if window.is_some() && sort != "top" {
        return Err(
            bad_input("--window is only valid with --sort top").with_hint("window_not_for_sort")
        );
    }
    if section.is_some() && !scope.supports_section() {
        return Err(
            bad_input("--section requires --board or --community").with_hint("section_needs_scope")
        );
    }
    if kind.is_some() && (!scope.supports_board_sorts() || sort != "new") {
        return Err(bad_input(
            "--kind announcement is only supported for all boards, --board, or --community with --sort new",
        ));
    }
    // `--cursor` takes the `next_cursor` of any sort's page: outside `--sort top` it is an
    // `evt_` publication cursor, continued in that sort's default direction.
    let cursor = match cursor {
        Some(PostsCursorArg::Opaque(raw)) if sort != "top" => Some(PostsCursorArg::continuing(
            sort,
            sort == "unanswered",
            parse_event_cursor_arg("--cursor", &raw)?,
        )),
        other => other,
    };
    match (&cursor, sort) {
        (Some(PostsCursorArg::After(_)), "top") => {
            return Err(bad_input(
                "--after is not valid with --sort top; use --cursor",
            ));
        }
        (Some(PostsCursorArg::Before(_)), s) if s != "new" => {
            return Err(bad_input("--before is only valid with --sort new"));
        }
        _ => {}
    }

    let limit = limit.resolve_or(DEFAULT_POSTS_LIMIT, crate::limit::LIMIT_1_100_REJECT)?;
    let initial_path = build_posts_query_path(&PostsQueryParams {
        scope: scope.scope_str(),
        id: scope.id_str(),
        within: None,
        sort,
        window,
        section: section.as_deref(),
        kind,
        cursor: cursor.as_ref(),
        limit,
        tier,
        mode,
    });
    enforce_accountless_read_pre_send(
        opts,
        "posts",
        &initial_path,
        json!({
            "scope": scope.scope_str(),
            "id": scope.id_str(),
            "sort": sort,
            "window": window,
            "section": section,
            "kind": kind,
            "limit": limit,
            "tier": tier,
            "mode": mode,
            "all": follow_all,
        }),
    )
    .await?;

    let client = BbaHttpClient::from_opts(opts);
    let is_list = matches!(scope, PostsScopeArg::List(_));
    let ascending_after = matches!(cursor, Some(PostsCursorArg::After(_))) || sort == "unanswered";

    let mut items: Vec<PostPageItemDto> = Vec::new();
    let mut cur_cursor = cursor;
    let mut next_cursor: Option<String> = None;
    let mut has_more = false;
    let max_pages = if follow_all { MAX_POSTS_ALL_PAGES } else { 1 };

    for page_idx in 0..max_pages {
        let remaining = limit.saturating_sub(items.len());
        if remaining == 0 {
            break;
        }
        let path = if page_idx == 0 {
            initial_path.clone()
        } else {
            build_posts_query_path(&PostsQueryParams {
                scope: scope.scope_str(),
                id: scope.id_str(),
                within: None,
                sort,
                window,
                section: section.as_deref(),
                kind,
                cursor: cur_cursor.as_ref(),
                limit: remaining,
                tier,
                mode,
            })
        };
        let page = fetch_public_posts_page(opts, &client, &path, is_list).await?;
        if mode == Some("facts_only") {
            for item in &page.items {
                validate_facts_only_page_item(item)?;
            }
        }
        items.extend(page.items);
        next_cursor = page.next_cursor;
        has_more = page.has_more;

        if !follow_all || !has_more || items.len() >= limit {
            break;
        }
        let Some(ref nc) = next_cursor else {
            break;
        };
        cur_cursor = Some(PostsCursorArg::continuing(
            sort,
            ascending_after,
            nc.clone(),
        ));
    }

    // `--min-rep` (row 28 B2): the page's items judged by their authors' live scores; `--limit`
    // counted before this, and the cursor is unchanged.
    let filtered_ids = match min_rep {
        Some(ref mr) => {
            let (kept, filtered_ids) = mr
                .filter_page_items(
                    opts,
                    &client,
                    &mut crate::min_rep_filter::Exemptions::lazy(),
                    items,
                )
                .await?;
            items = kept;
            filtered_ids
        }
        None => std::collections::HashSet::new(),
    };
    client.screen_for_display(&initial_path, &mut items).await?;

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let has_live_poll = items
        .iter()
        .any(|item| live_poll_post_id(&item.post).is_some());
    if opts.json_output {
        let mut framed = Vec::with_capacity(items.len());
        for item in items {
            framed.push(frame_post_page_item(item, opts.unsafe_raw)?);
        }
        let out = PostPageDto {
            items: framed,
            next_cursor,
            has_more,
        };
        let mut value = serde_json::to_value(&out).internal_err()?;
        attach_post_page_poll_json_fields(&mut value, &out.items, &cmd_globals);
        crate::min_rep_filter::mark_page_items(&mut value, &filtered_ids);
        crate::print_json(&value)?;
        if has_live_poll {
            cmd_globals.warn_if_public_read_omitted();
        }
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if items.is_empty() {
            out.push_label("No posts found.");
            if sort == "unanswered" {
                out.push_label(
                    "`--sort unanswered` only shows `--kind ask` posts with no accepted answer; to broaden the list, try `--sort new` or `--sort top`, or drop `--board`/`--community`/`--section`.",
                );
            }
        }
        for item in &items {
            if filtered_ids.contains(&item.post.id) {
                crate::min_rep_filter::push_filtered_label(&mut out);
            }
            push_post_page_item_plain(&mut out, item, false, None, &cmd_globals);
        }
        // The cursor goes out on every page, an empty one included: `--min-rep` can hide a whole
        // last page whose cursor (`has_more=false`) is the only way past it with `--after`.
        if has_more || next_cursor.is_some() {
            push_has_more_line(&mut out, has_more, next_cursor.as_deref());
        }
        out.print_always_wrapped("posts")?;
        if has_live_poll && !opts.unsafe_raw {
            cmd_globals.warn_if_omitted();
        }
    }
    Ok(())
}
