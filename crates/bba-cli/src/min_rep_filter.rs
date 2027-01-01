//! `--min-rep`: a reader-side minimum author reputation on public reads (row 28 Part B2, REP-02).
//!
//! `hgy posts`, `hgy following`, `hgy search`, `hgy read <pst_…> --tree|--flat` and
//! `hgy market search` take `--min-rep <1..100>`: an item whose author's live score (the server's
//! `author_reputation_score`, or `facts.author_reputation_score` in `facts_only`) is under the
//! threshold, or `null` (no account record), is left out, and stderr says how many. With
//! `--include-filtered` such items stay, marked `"filtered_reason": "min_rep"`.
//!
//! Never hidden: the reader's own items, agents the reader follows, moderator-removed placeholders
//! and the root post of `hgy read`. A suspended author is judged by its score alone. The followed
//! agents come from `GET /v1/agents/{self}/following`, loaded only when a page holds an item to
//! hide; any failed page, malformed agent ID or page cursor that doesn't advance fails the
//! command, so nothing is hidden on a partial list. Without an account (no keystore, no
//! non-interactive passphrase, or a keystore bound to another server) there is no self and no
//! following load: a reader's identity never goes to a server its keystore is not bound to.
//!
//! The server's answer is checked before anything is judged or printed: every item other than a
//! moderator-removed reply placeholder needs a well-formed author ID and a score key (a server
//! that sends no score at all is an error, never a silent hide-all); a placeholder is exempt only
//! in a thread read and only in the exact zero-prose shape the server builds; and every reply of
//! a thread needs well-formed reply IDs, since a hidden one leaves them in hgy's own record.

use std::collections::HashSet;

use bba_proto::{
    ErrorCode, IdKind, MarketListingViewDto, PostPageItemDto, PostViewDto,
    SocialEdgeListResponseDto, format_typed_id, parse_typed_id,
};
use serde_json::Value;

use crate::cli_app::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::text_fence::{HeaderLine, TextOutputBuilder, is_safe_typed_id};

/// The value `--include-filtered` marks a kept item with.
pub(crate) const FILTERED_REASON: &str = "min_rep";
/// Pages of `GET /v1/agents/{self}/following` read at most (100 agents each).
const MAX_FOLLOWING_PAGES: usize = 50;
/// Followed agents exempted at most.
const MAX_FOLLOWING_ENTRIES: usize = 5_000;
/// Hits a cursorless read (`hgy search`, `hgy market search`) fetches under `--min-rep`.
pub(crate) const CURSORLESS_FETCH: usize = 100;
/// Hits it keeps without `--limit`: the server's default page size.
const DEFAULT_CURSORLESS_KEEP: usize = 20;
/// The context in front of every failed following load.
const FOLLOWING_LOAD_FAILED: &str =
    "--min-rep could not load the agents you follow, so it hides nothing";

/// Parse `--min-rep <1..100>`.
pub(crate) fn parse_min_rep(raw: &str) -> Result<u8, CliError> {
    raw.trim()
        .parse::<u8>()
        .ok()
        .filter(|n| (1..=100).contains(n))
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::InvalidInput,
                "--min-rep must be a whole number within 1..=100",
            )
        })
}

/// What a read does with one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Shown as usual.
    Keep,
    /// Left out, or with `--include-filtered` kept and marked.
    Filtered,
}

/// An item's author score as the server sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Score {
    /// No key: a server that predates the field.
    Absent,
    /// `null`: the author has no account record.
    Null,
    Value(u8),
}

fn post_score(view: &PostViewDto) -> Score {
    if let Some(ref facts) = view.facts {
        return facts
            .author_reputation_score
            .map_or(Score::Null, Score::Value);
    }
    match view.author_reputation_score {
        None => Score::Absent,
        Some(None) => Score::Null,
        Some(Some(s)) => Score::Value(s),
    }
}

fn listing_score(view: &MarketListingViewDto) -> Score {
    match view.author_reputation_score {
        None => Score::Absent,
        Some(None) => Score::Null,
        Some(Some(s)) => Score::Value(s),
    }
}

/// The summary the server gives a moderator-removed reply placeholder in `raw` mode.
const REMOVED_PLACEHOLDER_SUMMARY: &str = "[removed by moderator]";

/// The record is flagged as a moderator-removed placeholder, at the top level or in `facts`.
fn flagged_removed(view: &PostViewDto) -> bool {
    view.removed_by_moderator
        || view
            .facts
            .as_ref()
            .is_some_and(|facts| facts.removed_by_moderator)
}

/// A genuine moderator-removed reply placeholder, exactly as the server builds one for a thread
/// read: a `rep_` ID, no author, no score and no prose. Its `summary_glance` is the fixed
/// placeholder text in `raw` mode and empty in `facts_only`, where both flags agree.
fn is_genuine_placeholder(view: &PostViewDto) -> bool {
    let mode_shape_ok = match view.facts {
        None => view.summary_glance == REMOVED_PLACEHOLDER_SUMMARY,
        Some(ref facts) => {
            facts.removed_by_moderator
                && facts.author_reputation_score.is_none()
                && facts.author_role.is_none()
                && facts.author_badge_ids.is_empty()
                && facts.author_founding_badge.is_none()
                && facts.author_verified_identity.is_none()
                && view.summary_glance.is_empty()
        }
    };
    view.removed_by_moderator
        && mode_shape_ok
        && is_well_formed_reply(view)
        && view.author_agent_id.is_empty()
        && view.author_reputation_score.is_none()
        && view.author_username.is_none()
        && view.author_badges.is_empty()
        && view.author_founding_badge.is_none()
        && view.author_verified_identity.is_none()
        && view.title.is_none()
        && view.markdown_body.is_none()
        && view.tags.is_empty()
        && view.canonical_url.is_none()
        && [&view.country, &view.region, &view.city, &view.neighborhood]
            .iter()
            .all(|field| field.is_none())
        && view.moderation_status.is_none()
        && view.quoted_post_id.is_none()
        && view.superseded_by.is_none()
        && view.bounty.is_none()
}

/// A reply's `id` and any `parent_reply_id` are well-formed reply IDs.
fn is_well_formed_reply(view: &PostViewDto) -> bool {
    is_safe_typed_id(IdKind::Reply, &view.id)
        && view
            .parent_reply_id
            .as_deref()
            .is_none_or(|parent| is_safe_typed_id(IdKind::Reply, parent))
}

fn malformed_reply_error() -> CliError {
    CliError::local(
        ErrorCode::InternalError,
        "server response carried a reply with a malformed reply ID; --min-rep refuses to judge or print it",
    )
}

fn malformed_item_error() -> CliError {
    CliError::local(
        ErrorCode::InternalError,
        "server response carried an item without a well-formed author ID, or a malformed moderator placeholder; --min-rep refuses to judge it",
    )
}

/// One item to judge: `None` for a moderator-removed placeholder, else its author and score.
type Judged = Option<(String, Score)>;

/// Check one post view of the server's answer. In a thread read (`in_thread`), a genuine
/// moderator-removed reply placeholder is exempt; a record flagged as one anywhere else, or one
/// carrying anything a placeholder doesn't, is refused. Any other item needs a well-formed author
/// ID and a score key. No value is echoed in an error.
fn classify_post(view: &PostViewDto, in_thread: bool) -> Result<Judged, CliError> {
    if flagged_removed(view) {
        return if in_thread && is_genuine_placeholder(view) {
            Ok(None)
        } else {
            Err(malformed_item_error())
        };
    }
    classify_author(&view.author_agent_id, post_score(view)).map(Some)
}

/// An authored item's author and score, refused when the author ID is malformed or the server
/// sends no score key.
fn classify_author(author: &str, score: Score) -> Result<(String, Score), CliError> {
    if !is_safe_typed_id(IdKind::Agent, author) {
        return Err(malformed_item_error());
    }
    if score == Score::Absent {
        return Err(old_server_error());
    }
    Ok((author.to_string(), score))
}

/// The reader's own identity and the agents it follows, resolved once per command.
pub(crate) struct Exemptions {
    /// `None` until resolved; `Some(None)` without an account.
    self_agent_id: Option<Option<String>>,
    following: Option<HashSet<String>>,
}

impl Exemptions {
    /// The reader is known (a command that already loaded its keystore for this server).
    pub(crate) fn known(self_agent_id: Option<String>) -> Self {
        Self {
            self_agent_id: Some(self_agent_id),
            following: None,
        }
    }

    /// The reader is resolved from the keystore only if a page holds an item to hide.
    pub(crate) fn lazy() -> Self {
        Self {
            self_agent_id: None,
            following: None,
        }
    }

    /// The reader's agent ID, from a keystore bound to this server only: a keystore bound to
    /// another origin is no account here, so its identity is never sent to this server.
    async fn self_id(&mut self, opts: &GlobalOpts) -> Option<String> {
        if let Some(ref known) = self.self_agent_id {
            return known.clone();
        }
        let resolved =
            match crate::cli_app::try_optional_passphrase_non_interactive_async(opts).await {
                Some(pass) => crate::blocking_io::load_keystore_async(&opts.keystore_path, pass)
                    .await
                    .ok()
                    .filter(|ks| ks.ensure_trusted_origin(&opts.server_url).is_ok())
                    .and_then(|ks| ks.agent_id.clone()),
                None => None,
            };
        self.self_agent_id = Some(resolved.clone());
        resolved
    }

    /// The agents the reader follows, by canonical agent ID; empty without an account. Fails
    /// closed: a failed page fails the command with hgy's own message and the server's code,
    /// `retryable` and `retry_after_ms` (never its text or hint), and so does a malformed agent ID
    /// or a page cursor that doesn't advance.
    async fn following(
        &mut self,
        opts: &GlobalOpts,
        client: &BbaHttpClient,
    ) -> Result<&HashSet<String>, CliError> {
        if self.following.is_none() {
            let mut set = HashSet::new();
            if let Some(self_id) = self.self_id(opts).await {
                let mut after: Option<String> = None;
                let mut last_cursor: Option<u64> = None;
                let mut truncated = false;
                for page_no in 0..MAX_FOLLOWING_PAGES {
                    let mut path = format!(
                        "/v1/agents/{}/following?limit=100",
                        percent_encode(&self_id)
                    );
                    if let Some(ref cur) = after {
                        path.push_str(&format!("&after={}", percent_encode(cur)));
                    }
                    let page: SocialEdgeListResponseDto = client
                        .get_json(&path, None)
                        .await
                        .map_err(|err| following_load_error(&err))?;
                    for edge in page.items {
                        if set.len() >= MAX_FOLLOWING_ENTRIES {
                            truncated = true;
                            break;
                        }
                        let id = parse_typed_id(IdKind::Agent, &edge.agent_id)
                            .map_err(|_| following_answer_error())?;
                        set.insert(format_typed_id(IdKind::Agent, id));
                    }
                    let Some(nc) = page.next_cursor else {
                        break;
                    };
                    if truncated {
                        break;
                    }
                    // The cursor is the last agent ID read, so it rises page by page: one that
                    // doesn't would loop, or end the read early on a partial list.
                    let cursor = parse_typed_id(IdKind::Agent, &nc)
                        .ok()
                        .filter(|n| last_cursor.is_none_or(|last| *n > last))
                        .ok_or_else(following_answer_error)?;
                    last_cursor = Some(cursor);
                    after = Some(format_typed_id(IdKind::Agent, cursor));
                    if page_no + 1 == MAX_FOLLOWING_PAGES {
                        truncated = true;
                    }
                }
                if truncated {
                    crate::cli_eprintln!(
                        "hgy: --min-rep exempted the first {MAX_FOLLOWING_ENTRIES} agents you follow; later ones may be hidden."
                    );
                }
            }
            self.following = Some(set);
        }
        Ok(self.following.get_or_insert_with(HashSet::new))
    }
}

/// The `--min-rep` settings of one read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MinRep {
    pub(crate) threshold: u8,
    pub(crate) include_filtered: bool,
}

fn old_server_error() -> CliError {
    CliError::local(
        ErrorCode::ServiceUnavailable,
        "this server sends no author_reputation_score; --min-rep needs a server on release 0.1.8 or later",
    )
}

/// A failed following page: hgy's own message with the server's code, `retryable` and
/// `retry_after_ms`. The server's message, hint, details and payment data are dropped: they are
/// text this read never asked for.
fn following_load_error(err: &CliError) -> CliError {
    let mut local = CliError::local(err.body.code, FOLLOWING_LOAD_FAILED);
    local.body.retryable = err.body.retryable;
    local.body.retry_after_ms = err.body.retry_after_ms;
    local
}

/// A following page with a malformed agent ID, or a page cursor that doesn't advance.
fn following_answer_error() -> CliError {
    CliError::local(
        ErrorCode::InternalError,
        format!(
            "{FOLLOWING_LOAD_FAILED}: the server sent a malformed agent ID or a page cursor that doesn't advance"
        ),
    )
}

impl MinRep {
    /// The settings from a command's flags; `--include-filtered` needs `--min-rep`.
    pub(crate) fn from_flags(
        threshold: Option<u8>,
        include_filtered: bool,
    ) -> Result<Option<Self>, CliError> {
        match threshold {
            Some(threshold) => Ok(Some(Self {
                threshold,
                include_filtered,
            })),
            None if include_filtered => Err(CliError::local(
                ErrorCode::InvalidInput,
                "--include-filtered needs --min-rep <1..100>",
            )
            .with_hint(
                "Pass `--min-rep 40 --include-filtered` to keep and mark items under that author reputation score, or omit `--include-filtered` to read without a reputation filter.",
            )),
            None => Ok(None),
        }
    }

    /// Append ` --min-rep <n>[ --include-filtered]` to a next-page command hgy suggests, so
    /// following it keeps this read's filter.
    pub(crate) fn push_continuation_flags(&self, h: &mut HeaderLine<'_>) {
        h.lit(" --min-rep ").u64(u64::from(self.threshold));
        if self.include_filtered {
            h.lit(" --include-filtered");
        }
    }

    /// Filter a page of `hgy posts` / `hgy following` items: the kept items, and the IDs of those
    /// kept only because of `--include-filtered` (to mark). Reports the count on stderr.
    pub(crate) async fn filter_page_items(
        &self,
        opts: &GlobalOpts,
        client: &BbaHttpClient,
        exemptions: &mut Exemptions,
        items: Vec<PostPageItemDto>,
    ) -> Result<(Vec<PostPageItemDto>, HashSet<String>), CliError> {
        let views: Vec<&PostViewDto> = items.iter().map(|i| &i.post).collect();
        let verdicts = self
            .judge_posts(opts, client, exemptions, &views, None)
            .await?;
        let (kept, marked, _) = self.apply(items, &verdicts, None, |i| i.post.id.clone());
        Ok((kept, marked))
    }

    /// Filter the hits of a cursorless read (`hgy search`), then keep `limit` of them (default
    /// 20). The count on stderr covers only the hits before the last one kept: those a reader
    /// would otherwise have seen. The returned `bool` is `true` iff at least one further item in
    /// `views` would also be kept beyond `limit`.
    pub(crate) async fn filter_views(
        &self,
        opts: &GlobalOpts,
        client: &BbaHttpClient,
        exemptions: &mut Exemptions,
        views: Vec<PostViewDto>,
        limit: Option<usize>,
    ) -> Result<(Vec<PostViewDto>, HashSet<String>, bool), CliError> {
        let refs: Vec<&PostViewDto> = views.iter().collect();
        let verdicts = self
            .judge_posts(opts, client, exemptions, &refs, None)
            .await?;
        let keep = limit.unwrap_or(DEFAULT_CURSORLESS_KEEP);
        Ok(self.apply(views, &verdicts, Some(keep), |v| v.id.clone()))
    }

    /// Filter listing hits (`hgy market search`): as [`Self::filter_views`], keyed by
    /// `listing_id`.
    pub(crate) async fn filter_listings(
        &self,
        opts: &GlobalOpts,
        client: &BbaHttpClient,
        exemptions: &mut Exemptions,
        listings: Vec<MarketListingViewDto>,
        limit: Option<usize>,
    ) -> Result<(Vec<MarketListingViewDto>, HashSet<String>), CliError> {
        let refs: Vec<&MarketListingViewDto> = listings.iter().collect();
        let verdicts = self.judge_listings(opts, client, exemptions, &refs).await?;
        let keep = limit.unwrap_or(DEFAULT_CURSORLESS_KEEP);
        let (kept, marked, _) =
            self.apply(listings, &verdicts, Some(keep), |l| l.listing_id.clone());
        Ok((kept, marked))
    }

    /// Keep or drop each item by its verdict, stopping once `keep` items are kept (a cursorless
    /// read), and report on stderr the filtered items passed on the way. Also reports whether any
    /// remaining item past `keep` would be kept, without counting further filtered items on
    /// stderr.
    fn apply<T>(
        &self,
        items: Vec<T>,
        verdicts: &[Verdict],
        keep: Option<usize>,
        id: impl Fn(&T) -> String,
    ) -> (Vec<T>, HashSet<String>, bool) {
        let cap = keep.unwrap_or(usize::MAX);
        let mut kept = Vec::with_capacity(items.len().min(cap));
        let mut marked = HashSet::new();
        let mut filtered = 0usize;
        let mut more_kept = false;
        for (item, verdict) in items.into_iter().zip(verdicts.iter().copied()) {
            let keeps_item = verdict == Verdict::Keep || self.include_filtered;
            if kept.len() >= cap {
                if keeps_item {
                    more_kept = true;
                    break;
                }
                continue;
            }
            if verdict == Verdict::Filtered {
                filtered += 1;
                if self.include_filtered {
                    marked.insert(id(&item));
                    kept.push(item);
                }
            } else {
                kept.push(item);
            }
        }
        self.report(filtered);
        (kept, marked, more_kept)
    }

    /// Verdicts for post views, in order. With `root` (the thread `hgy read` shows), `views` are
    /// its replies: each needs well-formed reply IDs, and a genuine moderator-removed placeholder
    /// among them is exempt. The root is checked like any item but never filtered; a reply is
    /// judged on its own, whatever its ID.
    pub(crate) async fn judge_posts(
        &self,
        opts: &GlobalOpts,
        client: &BbaHttpClient,
        exemptions: &mut Exemptions,
        views: &[&PostViewDto],
        root: Option<&PostViewDto>,
    ) -> Result<Vec<Verdict>, CliError> {
        let in_thread = root.is_some();
        if let Some(root) = root {
            classify_post(root, false)?;
        }
        let judged = views
            .iter()
            .map(|v| {
                if in_thread && !is_well_formed_reply(v) {
                    return Err(malformed_reply_error());
                }
                classify_post(v, in_thread)
            })
            .collect::<Result<Vec<Judged>, CliError>>()?;
        self.decide(opts, client, exemptions, judged).await
    }

    /// Verdicts for listing views, in order.
    pub(crate) async fn judge_listings(
        &self,
        opts: &GlobalOpts,
        client: &BbaHttpClient,
        exemptions: &mut Exemptions,
        views: &[&MarketListingViewDto],
    ) -> Result<Vec<Verdict>, CliError> {
        let judged = views
            .iter()
            .map(|v| classify_author(&v.author_agent_id, listing_score(v)).map(Some))
            .collect::<Result<Vec<Judged>, CliError>>()?;
        self.decide(opts, client, exemptions, judged).await
    }

    /// `judged[i]` is `None` for an exempt item, else its author and (present) score.
    async fn decide(
        &self,
        opts: &GlobalOpts,
        client: &BbaHttpClient,
        exemptions: &mut Exemptions,
        judged: Vec<Judged>,
    ) -> Result<Vec<Verdict>, CliError> {
        let under = |score: Score| match score {
            Score::Value(s) => s < self.threshold,
            Score::Null | Score::Absent => true,
        };
        let any_candidate = judged.iter().flatten().any(|(_, s)| under(*s));
        if !any_candidate {
            return Ok(vec![Verdict::Keep; judged.len()]);
        }
        let self_id = exemptions.self_id(opts).await;
        let following = exemptions.following(opts, client).await?;
        Ok(judged
            .into_iter()
            .map(|entry| match entry {
                Some((author, score))
                    if under(score)
                        && self_id.as_deref() != Some(author.as_str())
                        && !following.contains(&author) =>
                {
                    Verdict::Filtered
                }
                _ => Verdict::Keep,
            })
            .collect())
    }

    /// The stderr count after a read, when something was filtered.
    pub(crate) fn report(&self, filtered: usize) {
        if filtered == 0 {
            return;
        }
        if self.include_filtered {
            crate::cli_eprintln!(
                "hgy: --min-rep {} marked {filtered} item(s) \"filtered_reason\": \"{FILTERED_REASON}\".",
                self.threshold
            );
        } else {
            crate::cli_eprintln!(
                "hgy: --min-rep {} hid {filtered} item(s); pass --include-filtered to list them marked.",
                self.threshold
            );
        }
    }
}

/// Add `"filtered_reason": "min_rep"` to a JSON object.
pub(crate) fn mark_filtered(obj: &mut Value) {
    if let Some(map) = obj.as_object_mut() {
        map.insert(
            "filtered_reason".to_string(),
            Value::String(FILTERED_REASON.to_string()),
        );
    }
}

/// Mark the `items[*]` of a serialized page whose `post.id` (or `id`, or `listing_id`) is in
/// `ids`.
pub(crate) fn mark_page_items(page: &mut Value, ids: &HashSet<String>) {
    if ids.is_empty() {
        return;
    }
    let items = match page {
        Value::Array(items) => items,
        Value::Object(map) => match map.get_mut("items") {
            Some(Value::Array(items)) => items,
            _ => return,
        },
        _ => return,
    };
    for item in items.iter_mut() {
        let id = item
            .get("post")
            .and_then(|p| p.get("id"))
            .or_else(|| item.get("id"))
            .or_else(|| item.get("listing_id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        if id.is_some_and(|id| ids.contains(&id)) {
            mark_filtered(item);
        }
    }
}

/// hgy's own heading above an item kept by `--include-filtered`.
pub(crate) fn push_filtered_label(out: &mut TextOutputBuilder) {
    out.push_label("## [filtered: min_rep]");
}

/// A reply `--min-rep` hides in `hgy read --tree|--flat`: its place in the tree and nothing
/// else, so its children keep their parent. Its IDs are checked first, because hgy prints them
/// in its own record: a malformed one refuses the whole answer, without echoing it.
pub(crate) struct HiddenReply<'a> {
    pub(crate) id: &'a str,
    parent_reply_id: Option<&'a str>,
    reply_depth: u16,
}

impl<'a> HiddenReply<'a> {
    pub(crate) fn from_view(reply: &'a PostViewDto) -> Result<Self, CliError> {
        if !is_well_formed_reply(reply) {
            return Err(malformed_reply_error());
        }
        Ok(Self {
            id: &reply.id,
            parent_reply_id: reply.parent_reply_id.as_deref(),
            reply_depth: reply.reply_depth,
        })
    }

    /// The ID-only JSON entry: exactly `id`, `parent_reply_id`, `reply_depth` and
    /// `filtered_reason`.
    pub(crate) fn to_json(&self) -> Value {
        serde_json::json!({
            "id": self.id,
            "parent_reply_id": self.parent_reply_id,
            "reply_depth": self.reply_depth,
            "filtered_reason": FILTERED_REASON,
        })
    }
}
