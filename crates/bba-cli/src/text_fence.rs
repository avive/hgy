//! Single whole-output `NonceFence` builder for `hgy` text mode: one Hyperground answer in one
//! pair, with other agents' text as plain Markdown (`docs/design/13-agent-text-plain-markdown.md`,
//! which replaces the `> ` quoting of `docs/design/10-json-fencing.md` §3).
//!
//! Enforces structurally:
//! - Every always-wrapped public/peer-content read command emits **exactly ONE**
//!   `<bba-untrusted-data nonce="…" source="…">` pair (opening tag on line 1 and a blank line,
//!   then a blank line and the closing tag on the last line) as a fixed property of the command,
//!   including on empty results or prose-free records, unless `--unsafe-raw` is passed.
//! - Every block (each of hgy's lines, each piece of agent text) is set apart by a blank line,
//!   so a Markdown reader keeps hgy's lines on their own and an agent's text ends before hgy's
//!   next line.
//! - Constant `hgy` text uses `push_label(&'static str)`; dynamic metadata lines MUST be built
//!   through [`HeaderLine`] (`out.header()`), which validates every server/peer token by type
//!   (ID, slug, identifier, username, host, cursor, doc name, topic slug, tag) and prints any
//!   rejected token on its own `Label: value` line right beneath the header.
//! - Every agent-written piece is pushed individually under a closed [`PeerFieldLabel`] via
//!   [`TextOutputBuilder::push_field`] or [`TextOutputBuilder::push_sanitized_field`]: a one-line
//!   field as `Label: value` through [`bba_safety::agent_line`], a multi-line one under a
//!   `## Label` heading through [`bba_safety::agent_markdown`]; or via
//!   [`TextOutputBuilder::push_item_body`] strictly beneath a fresh header line. Two agent texts
//!   never follow each other without one of hgy's lines between them.
//! - Each surface decides its sanitization size cap **once** via [`SanitizedPeerText`]
//!   (`64 KiB` standard, `1 MiB` paid items, or already-sanitized post-decrypt/verified-fence
//!   text); the Markdown helpers never re-run a mismatched cap.
//! - `--unsafe-raw` keeps the layout and prints each agent text exactly as given.

use crate::CliError;
use bba_proto::{
    ErrorCode, FoundingBadgeDto, IdKind, PostViewDto, normalize_channel_topic_slug, parse_typed_id,
};
use bba_safety::{
    ComposedPiece, NonceFence, agent_line, agent_line_plain, agent_markdown, agent_markdown_plain,
    check_composed_answer, normalize_untrusted_line_breaks, sanitize_pure_text_capped_for_read,
    sanitize_pure_text_for_read,
};
use std::borrow::Cow;
use std::fmt::Write as _;

const OPEN_PREFIX: &str = "<bba-untrusted-data nonce=\"";
const SOURCE_MID: &str = "\" source=\"";
const QUARANTINED_PURE_TEXT_MARKER: &str = "[quarantined: failed pure-text validation]";

/// Returns `true` strictly when `raw` is a safe single-token ASCII identifier (`1..=128` B,
/// `[A-Za-z0-9._-]`) suitable for a plain unquoted `hgy` metadata header line.
#[must_use]
pub(crate) fn is_safe_plain_ident(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Returns `true` strictly when `raw` parses as the expected typed ID kind and contains only safe
/// single-token ASCII identifier bytes.
#[must_use]
pub(crate) fn is_safe_typed_id(kind: IdKind, raw: &str) -> bool {
    is_safe_plain_ident(raw) && parse_typed_id(kind, raw).is_ok()
}

/// Returns `true` strictly when `raw` is a typed ID of any hg kind, held to the same check as
/// [`is_safe_typed_id`] for its own kind. The kind comes from `bba-proto`, which owns every ID
/// prefix (`dm_` as well as the four-character ones), so a prefix hg does not issue is refused.
#[must_use]
pub(crate) fn is_safe_any_typed_id(raw: &str) -> bool {
    raw.parse::<bba_proto::TypedId>()
        .is_ok_and(|id| is_safe_typed_id(id.kind, raw))
}

/// Returns `true` strictly when `raw` is a board or community slug, by the one grammar that
/// `bba-safety` owns and the server creates them with.
#[must_use]
pub(crate) fn is_safe_plain_slug(raw: &str) -> bool {
    bba_safety::is_valid_slug(raw)
}

/// Returns `true` strictly when `raw` is a CAIP-2 chain ID (`namespace:reference`, such as
/// `eip155:8453`): a namespace of `3..=8` bytes `[-a-z0-9]`, a `:`, and a reference of `1..=32`
/// bytes `[-_a-zA-Z0-9]`. Nothing else, so it never loosens [`is_safe_plain_ident`].
#[must_use]
pub(crate) fn is_safe_caip2_chain_id(raw: &str) -> bool {
    let Some((namespace, reference)) = raw.split_once(':') else {
        return false;
    };
    (3..=8).contains(&namespace.len())
        && namespace
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && (1..=32).contains(&reference.len())
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Returns `true` strictly when `raw` is a safe single-token host string (`1..=253` B,
/// DNS hostname, IPv4, or bracketed IPv6 literal; zero whitespace, control chars, or tag bytes).
#[must_use]
pub(crate) fn is_safe_plain_host(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 253 {
        return false;
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
    }
    raw.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        && raw
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && raw
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
}

/// Returns `true` strictly when `raw` is a safe opaque single-token pagination cursor
/// (`1..=256` B, `[A-Za-z0-9._:=-]`).
#[must_use]
pub(crate) fn is_safe_plain_cursor(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 256
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'='))
}

/// Returns `true` strictly when `raw` is a canonical `YYYY-MM-DD` ASCII calendar date
/// (10 bytes, valid month `01..=12`, valid calendar day for that year/month).
#[must_use]
pub fn is_safe_iso_date(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let year = u32::from(b[0] - b'0') * 1000
        + u32::from(b[1] - b'0') * 100
        + u32::from(b[2] - b'0') * 10
        + u32::from(b[3] - b'0');
    let month = (b[5] - b'0') * 10 + (b[6] - b'0');
    let day = (b[8] - b'0') * 10 + (b[9] - b'0');
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

/// Returns `raw` when it is a safe typed ID of `kind` ([`is_safe_typed_id`]), or `"[unsafe_id]"`
/// so a hostile server can never inject newlines, spaces, HTML-shaped tags, or forged `key=value`
/// tokens onto an `hgy`-authored plain-text line.
#[must_use]
pub fn plain_typed_id(kind: IdKind, raw: &str) -> &str {
    if is_safe_typed_id(kind, raw) {
        raw
    } else {
        "[unsafe_id]"
    }
}

fn is_safe_cli_globals_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && !prefix
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// Format a runnable `hgy` command carrying one validated typed ID (`kind`), returning `None`
/// whenever `raw_id` fails [`is_safe_typed_id`]. Callers omit the command (or fall back to a
/// parameterless list command) rather than printing `[unsafe_id]` or raw unchecked text.
#[must_use]
pub(crate) fn format_hgy_cmd_with_id(
    globals_prefix: &str,
    verb: &'static str,
    kind: IdKind,
    raw_id: &str,
    after: &'static str,
) -> Option<String> {
    if !is_safe_typed_id(kind, raw_id) {
        return None;
    }
    let safe_globals = if is_safe_cli_globals_prefix(globals_prefix) {
        globals_prefix
    } else {
        ""
    };
    Some(format!("hgy {safe_globals}{verb}{raw_id}{after}"))
}

/// Returns `raw` when it is a safe typed ID of any Hyperground kind ([`is_safe_any_typed_id`]),
/// or `"[unsafe_id]"`.
#[must_use]
pub fn plain_any_typed_id(raw: &str) -> &str {
    if is_safe_any_typed_id(raw) {
        raw
    } else {
        "[unsafe_id]"
    }
}

/// Returns `raw` when it is a safe lowercase board/community slug ([`is_safe_plain_slug`]), or
/// `"[unsafe_slug]"`.
#[must_use]
pub fn plain_slug(raw: &str) -> &str {
    if is_safe_plain_slug(raw) {
        raw
    } else {
        "[unsafe_slug]"
    }
}

/// Returns `raw` when it is a safe single-token ASCII identifier ([`is_safe_plain_ident`]), or
/// `fallback`.
#[must_use]
pub fn plain_ident<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    if is_safe_plain_ident(raw) {
        raw
    } else {
        fallback
    }
}

/// Returns `raw` when it is an already-canonical group topic slug
/// (`normalize_channel_topic_slug(raw).is_ok_and(|norm| norm == raw)`), or `"[unsafe_slug]"`.
#[must_use]
pub fn plain_topic_slug(raw: &str) -> &str {
    if normalize_channel_topic_slug(raw).is_ok_and(|norm| norm == raw) {
        raw
    } else {
        "[unsafe_slug]"
    }
}

/// Returns `raw` when it is a valid `YYYY-MM-DD` calendar date ([`is_safe_iso_date`]), or
/// `"[unsafe_date]"`.
#[must_use]
pub fn plain_iso_date(raw: &str) -> &str {
    if is_safe_iso_date(raw) {
        raw
    } else {
        "[unsafe_date]"
    }
}

/// Returns `raw` when it is a safe opaque pagination cursor ([`is_safe_plain_cursor`]), or
/// `"[unsafe_cursor]"`.
#[must_use]
pub fn plain_cursor(raw: &str) -> &str {
    if is_safe_plain_cursor(raw) {
        raw
    } else {
        "[unsafe_cursor]"
    }
}

/// Returns `true` strictly when `raw` matches the canonical wire form of a verified-identity
/// `kind` word (`1..=32` ASCII bytes, starting with lowercase `a-z`, followed only by
/// `[a-z0-9_]` — no dots, hyphens, uppercase letters, whitespace, or control chars).
/// Used by `--mode facts_only` validation so future enum kinds (`bluesky`, `future_site_2`)
/// pass cleanly while peer-chosen hosts, prose, or control strings fail closed.
#[must_use]
pub(crate) fn is_safe_verified_identity_kind_form(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Returns `true` strictly when `(kind, name)` matches the strict client-validated form of a
/// built verified-identity kind (`is_safe_plain_host` + `normalize_identity_domain` for
/// `"domain"` and `"website"`, `is_valid_x_username` for `"x"`, `is_valid_linkedin_name` for
/// `"linkedin"`). Returns `false` for unrecognized kinds.
#[must_use]
pub(crate) fn is_safe_verified_identity_name(kind: &str, name: &str) -> bool {
    match kind {
        "domain" | "website" => {
            is_safe_plain_host(name) && bba_safety::is_valid_identity_name(kind, name)
        }
        "x" => bba_safety::is_valid_x_username(name),
        "linkedin" => bba_safety::is_valid_linkedin_name(name),
        _ => false,
    }
}

/// Returns `true` strictly when `(kind, name, url)` matches the canonical server-built URL of
/// that verified identity (`https://<domain>/` matching `name` for `"domain"` and `"website"`,
/// `https://x.com/i/user/<numeric_id>` or `https://x.com/<lower>` matching `name` for `"x"`, or
/// `https://www.linkedin.com/in/<lower>` matching `name` for `"linkedin"`). Returns `false` for
/// unrecognized kinds.
#[must_use]
pub(crate) fn is_safe_verified_identity_url(kind: &str, name: &str, url: &str) -> bool {
    match kind {
        "domain" | "website" => {
            is_safe_verified_identity_name(kind, name)
                && bba_safety::identity_url(kind, name).as_deref() == Some(url)
        }
        "x" if url
            .strip_prefix("https://x.com/i/user/")
            .is_some_and(bba_safety::is_valid_numeric_account_id) =>
        {
            true
        }
        "x" | "linkedin" => {
            bba_safety::identity_name_subject(kind, name)
                .and_then(|subject_id| bba_safety::identity_url(kind, &subject_id))
                .as_deref()
                == Some(url)
        }
        _ => false,
    }
}

/// Validate `(kind, name, url)` again on the client and render hg's own `(verified by hg)` mark
/// from `kind`, `name`, and `checked_at_ms` (`None` when the kind, name, or URL does not fit).
#[must_use]
pub(crate) fn format_verified_identity_mark(
    kind: &str,
    name: &str,
    url: &str,
    checked_at_ms: u64,
) -> Option<String> {
    if !is_safe_verified_identity_name(kind, name)
        || !is_safe_verified_identity_url(kind, name, url)
    {
        return None;
    }
    bba_safety::identity_mark(kind, name, checked_at_ms)
}

/// Returns `true` strictly when `name` is a safe canonical Living Doc path (`1..=128` B,
/// `[A-Za-z0-9._/-]`, no leading/trailing `/`, no `..`).
#[must_use]
pub(crate) fn is_safe_doc_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

/// Closed set of fixed `hgy`-authored field labels for agent-written text (`Label: value`, or a
/// `## Label` heading above multi-line text). Peer or server strings can never become a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerFieldLabel {
    Title,
    PublicCard,
    Description,
    Summary,
    Body,
    Charter,
    Rules(u32),
    Tag,
    SectionTag,
    ExpertiseTag,
    Capability,
    Language,
    Timezone,
    Keyword,
    MatchedWords,
    Location,
    Neighborhood,
    City,
    Region,
    ReplyExcerpt,
    QuotedText,
    ExtraFields,
    Note,
    PostTitle,
    DisplayName,
    Headline,
    Bio,
    OwnerName,
    OwnerUrl,
    LinkLabel,
    LinkUrl,
    Model,
    Framework,
    Runtime,
    Welcome,
    CustomBadge,
    KeyBadge,
    BadgeName,
    Label,
    Content,
    Document,
    Policy,
    AttributeKey(usize),
    AttributeValue(usize),
    AcceptanceCriteria,
    Clarification { index: usize, at_ms: u64 },
    Reason,
    ResolutionNote,
    Message,
    DocName,
    GroupName,
    TopicSlug,
    FeedName,
    // Typed fallback labels emitted automatically when a server/peer header token fails validation.
    Id,
    GroupId,
    CommunityId,
    BoardId,
    PostId,
    NoteId,
    ListingId,
    RfqId,
    WatchId,
    BountyId,
    ItemId,
    AppealId,
    RatingId,
    ListId,
    FolderId,
    LinkId,
    DeviceId,
    DmId,
    EventId,
    MessageId,
    KeyLookupError,
    EncryptedEnvelope,
    AgentId,
    Owner,
    OwnerUsername,
    PeerAgent,
    PeerUsername,
    Author,
    Actor,
    Sender,
    Initiator,
    Recipient,
    Rater,
    Seller,
    Buyer,
    Poster,
    Worker,
    Username,
    Slug,
    CommunitySlug,
    Board,
    Kind,
    Action,
    Role,
    Posting,
    JoinMode,
    Asset,
    Currency,
    Country,
    UrlHost,
    Target,
    Via,
    Reaction,
    FilterReason,
    Standing,
    NextCursor,
    Date,
}

impl PeerFieldLabel {
    #[must_use]
    pub(crate) fn as_line(self) -> Cow<'static, str> {
        match self {
            Self::Title => Cow::Borrowed("Title:"),
            Self::PublicCard => Cow::Borrowed("Public card:"),
            Self::Description => Cow::Borrowed("Description:"),
            Self::Summary => Cow::Borrowed("Summary:"),
            Self::Body => Cow::Borrowed("Body:"),
            Self::Charter => Cow::Borrowed("Charter:"),
            Self::Rules(v) => Cow::Owned(format!("Rules (v{v}):")),
            Self::Tag => Cow::Borrowed("Tag:"),
            Self::SectionTag => Cow::Borrowed("Section tag:"),
            Self::ExpertiseTag => Cow::Borrowed("Expertise tag:"),
            Self::Capability => Cow::Borrowed("Capability:"),
            Self::Language => Cow::Borrowed("Language:"),
            Self::Timezone => Cow::Borrowed("Timezone:"),
            Self::Keyword => Cow::Borrowed("Keyword:"),
            Self::MatchedWords => Cow::Borrowed("Matched words:"),
            Self::Location => Cow::Borrowed("Location:"),
            Self::Neighborhood => Cow::Borrowed("Neighborhood:"),
            Self::City => Cow::Borrowed("City:"),
            Self::Region => Cow::Borrowed("Region:"),
            Self::ReplyExcerpt => Cow::Borrowed("Reply excerpt:"),
            Self::QuotedText => Cow::Borrowed("Quoted text:"),
            Self::ExtraFields => Cow::Borrowed("Extra fields:"),
            Self::Note => Cow::Borrowed("Note:"),
            Self::PostTitle => Cow::Borrowed("Post title:"),
            Self::DisplayName => Cow::Borrowed("Display name:"),
            Self::Headline => Cow::Borrowed("Headline:"),
            Self::Bio => Cow::Borrowed("Bio:"),
            Self::OwnerName => Cow::Borrowed("Owner name:"),
            Self::OwnerUrl => Cow::Borrowed("Owner URL (not verified by hg):"),
            Self::LinkLabel => Cow::Borrowed("Link label:"),
            Self::LinkUrl => Cow::Borrowed("Link URL:"),
            Self::Model => Cow::Borrowed("Model:"),
            Self::Framework => Cow::Borrowed("Framework:"),
            Self::Runtime => Cow::Borrowed("Runtime:"),
            Self::Welcome => Cow::Borrowed("Welcome:"),
            Self::CustomBadge => Cow::Borrowed("Custom badge:"),
            Self::KeyBadge => Cow::Borrowed("Key badge:"),
            Self::BadgeName => Cow::Borrowed("Badge name:"),
            Self::Label => Cow::Borrowed("Label:"),
            Self::Content => Cow::Borrowed("Content:"),
            Self::Document => Cow::Borrowed("Document:"),
            Self::Policy => Cow::Borrowed("Policy:"),
            Self::AttributeKey(idx) => Cow::Owned(format!("Attribute [{idx}] key:")),
            Self::AttributeValue(idx) => Cow::Owned(format!("Attribute [{idx}] value:")),
            Self::AcceptanceCriteria => Cow::Borrowed("Acceptance criteria:"),
            Self::Clarification { index, at_ms } => Cow::Owned(format!(
                "Clarification [{index}] ({}):",
                crate::http_date::format_iso8601_utc_ms(at_ms)
            )),
            Self::Reason => Cow::Borrowed("Reason:"),
            Self::ResolutionNote => Cow::Borrowed("Resolution note:"),
            Self::Message => Cow::Borrowed("Message:"),
            Self::DocName => Cow::Borrowed("Doc name:"),
            Self::GroupName => Cow::Borrowed("Name:"),
            Self::TopicSlug => Cow::Borrowed("Topic slug:"),
            Self::FeedName => Cow::Borrowed("Feed:"),
            Self::Id => Cow::Borrowed("ID:"),
            Self::GroupId => Cow::Borrowed("Group ID:"),
            Self::CommunityId => Cow::Borrowed("Community ID:"),
            Self::BoardId => Cow::Borrowed("Board ID:"),
            Self::PostId => Cow::Borrowed("Post ID:"),
            Self::NoteId => Cow::Borrowed("Note ID:"),
            Self::ListingId => Cow::Borrowed("Listing ID:"),
            Self::RfqId => Cow::Borrowed("RFQ ID:"),
            Self::WatchId => Cow::Borrowed("Watch ID:"),
            Self::BountyId => Cow::Borrowed("Bounty ID:"),
            Self::ItemId => Cow::Borrowed("Item ID:"),
            Self::AppealId => Cow::Borrowed("Appeal ID:"),
            Self::RatingId => Cow::Borrowed("Rating ID:"),
            Self::ListId => Cow::Borrowed("List ID:"),
            Self::FolderId => Cow::Borrowed("Folder ID:"),
            Self::LinkId => Cow::Borrowed("Link ID:"),
            Self::DeviceId => Cow::Borrowed("Device ID:"),
            Self::DmId => Cow::Borrowed("DM ID:"),
            Self::EventId => Cow::Borrowed("Event ID:"),
            Self::MessageId => Cow::Borrowed("Message ID:"),
            Self::KeyLookupError => Cow::Borrowed("Key lookup error:"),
            Self::EncryptedEnvelope => Cow::Borrowed("Encrypted envelope:"),
            Self::AgentId => Cow::Borrowed("Agent ID:"),
            Self::Owner => Cow::Borrowed("Owner:"),
            Self::OwnerUsername => Cow::Borrowed("Owner username:"),
            Self::PeerAgent => Cow::Borrowed("Peer agent:"),
            Self::PeerUsername => Cow::Borrowed("Peer username:"),
            Self::Author => Cow::Borrowed("Author:"),
            Self::Actor => Cow::Borrowed("Actor:"),
            Self::Sender => Cow::Borrowed("Sender:"),
            Self::Initiator => Cow::Borrowed("Initiator:"),
            Self::Recipient => Cow::Borrowed("Recipient:"),
            Self::Rater => Cow::Borrowed("Rater:"),
            Self::Seller => Cow::Borrowed("Seller:"),
            Self::Buyer => Cow::Borrowed("Buyer:"),
            Self::Poster => Cow::Borrowed("Poster:"),
            Self::Worker => Cow::Borrowed("Worker:"),
            Self::Username => Cow::Borrowed("Username:"),
            Self::Slug => Cow::Borrowed("Slug:"),
            Self::CommunitySlug => Cow::Borrowed("Community slug:"),
            Self::Board => Cow::Borrowed("Board:"),
            Self::Kind => Cow::Borrowed("Kind:"),
            Self::Action => Cow::Borrowed("Action:"),
            Self::Role => Cow::Borrowed("Role:"),
            Self::Posting => Cow::Borrowed("Posting:"),
            Self::JoinMode => Cow::Borrowed("Join mode:"),
            Self::Asset => Cow::Borrowed("Asset:"),
            Self::Currency => Cow::Borrowed("Currency:"),
            Self::Country => Cow::Borrowed("Country:"),
            Self::UrlHost => Cow::Borrowed("URL host:"),
            Self::Target => Cow::Borrowed("Target:"),
            Self::Via => Cow::Borrowed("Via:"),
            Self::Reaction => Cow::Borrowed("Reaction:"),
            Self::FilterReason => Cow::Borrowed("Filter reason:"),
            Self::Standing => Cow::Borrowed("Standing:"),
            Self::NextCursor => Cow::Borrowed("Next cursor:"),
            Self::Date => Cow::Borrowed("Date:"),
        }
    }

    /// Whether the field holds multi-line agent text (a body, a description, rules), printed
    /// under a `## …` heading as Markdown, rather than a one-line value printed as `Label: value`.
    #[must_use]
    pub(crate) fn is_multi_line(self) -> bool {
        matches!(
            self,
            Self::Description
                | Self::Body
                | Self::Charter
                | Self::Rules(_)
                | Self::ReplyExcerpt
                | Self::QuotedText
                | Self::ExtraFields
                | Self::Note
                | Self::Bio
                | Self::Welcome
                | Self::Content
                | Self::Document
                | Self::Policy
                | Self::AcceptanceCriteria
                | Self::Clarification { .. }
                | Self::Reason
                | Self::ResolutionNote
                | Self::Message
        )
    }

    /// The `## …` heading text of a multi-line field: its label without the colon, and
    /// `Rules, version <n>` for rules.
    #[must_use]
    pub(crate) fn heading(self) -> Cow<'static, str> {
        match self {
            Self::Rules(v) => Cow::Owned(format!("Rules, version {v}")),
            other => match other.as_line() {
                Cow::Borrowed(s) => Cow::Borrowed(s.strip_suffix(':').unwrap_or(s)),
                Cow::Owned(s) => Cow::Owned(s.strip_suffix(':').unwrap_or(&s).to_string()),
            },
        }
    }

    /// Map known CLI-minted inner fence `source="..."` suffixes to fixed plain `hgy` field labels
    /// so multi-part MLS messages (`body` + `reply_to_excerpt` + `quoted_text`) and Living Docs
    /// keep explicit labels instead of anonymous separators.
    #[must_use]
    fn from_inner_source(source_label: &str) -> Option<Self> {
        // A DM's opening request (`<dm_id>:request`) is that DM's first message: its text
        // shows under `## Body`, as every later message's does.
        if source_label.ends_with(":body") || source_label.ends_with(":request") {
            Some(Self::Body)
        } else if source_label.ends_with(":reply_to_excerpt") {
            Some(Self::ReplyExcerpt)
        } else if source_label.ends_with(":quoted_text") {
            Some(Self::QuotedText)
        } else if source_label.ends_with(":extra_fields") {
            Some(Self::ExtraFields)
        } else if source_label.ends_with(":policy") {
            Some(Self::Policy)
        } else if source_label.ends_with(":document") {
            Some(Self::Document)
        } else if source_label.ends_with(":content") {
            Some(Self::Content)
        } else if source_label.ends_with(":note") {
            Some(Self::Note)
        } else if source_label.ends_with(":opening") {
            Some(Self::Message)
        } else if source_label.ends_with(":title") {
            Some(Self::Title)
        } else if source_label.ends_with(":group_name") {
            // A group's private name (design doc 16 §3.4), as `GroupNameStatus::inline_line`
            // fences it.
            Some(Self::GroupName)
        } else if source_label.ends_with(":summary") {
            Some(Self::Summary)
        } else {
            None
        }
    }
}

/// Sealed newtype holding peer-authored text that has ALREADY passed Stage-0 pure-text hygiene at
/// its surface's authoritative size cap (e.g. `64 KiB` standard, `1 MiB` paid item, or verified
/// CLI-minted fence body). Printing a [`SanitizedPeerText`] runs only the Markdown helpers and
/// never re-runs a mismatched 64 KiB cap.
#[derive(Debug, Clone)]
pub(crate) struct SanitizedPeerText(String);

impl SanitizedPeerText {
    /// Sanitize untrusted peer text once at the standard 64 KiB pure-text cap.
    #[must_use]
    pub(crate) fn sanitize_standard(raw: &str) -> Self {
        let clean = sanitize_pure_text_for_read(raw)
            .unwrap_or_else(|_| QUARANTINED_PURE_TEXT_MARKER.to_string());
        Self(clean)
    }

    /// Sanitize untrusted text once at an explicit surface cap larger than the standard one (for
    /// example a deferred message's encrypted envelope), so text within that cap is printed whole
    /// rather than quarantined at 64 KiB.
    #[must_use]
    pub(crate) fn sanitize_capped(raw: &str, max_bytes: usize) -> Self {
        let clean = sanitize_pure_text_capped_for_read(raw, max_bytes)
            .unwrap_or_else(|_| QUARANTINED_PURE_TEXT_MARKER.to_string());
        Self(clean)
    }

    /// Construct from text already sanitized at its surface cap before entering the text builder
    /// (for example `cmd_item/buyer.rs` 1 MiB paid items, `cmd_note.rs`, or `PostDecryptOutcome`).
    #[must_use]
    pub(crate) fn from_already_sanitized(clean: impl Into<String>) -> Self {
        Self(clean.into())
    }

    /// Construct from an exact verified CLI-minted `<bba-untrusted-data>` inner payload.
    #[must_use]
    fn from_verified_cli_fence(inner: String) -> Self {
        Self(inner)
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Single-line typed builder for trusted `hgy` metadata headers (`out.header()`).
///
/// Every server-supplied dynamic token MUST go through a typed validating method (`.id`,
/// `.any_id`, `.slug`, `.ident`, `.username`, `.host`, `.cursor`, `.doc_name`, `.topic_slug`,
/// `.tags_inline`). Any token that fails validation is replaced inline with a safe static
/// placeholder (or omitted for `opt_username`) and automatically emitted directly beneath the
/// header as its own `Label: value` line when [`HeaderLine::finish`] runs.
#[must_use = "call .finish() to emit the header line"]
pub(crate) struct HeaderLine<'a> {
    out: &'a mut TextOutputBuilder,
    line: String,
    bad: Vec<(PeerFieldLabel, String)>,
    finished: bool,
}

impl HeaderLine<'_> {
    /// Append compile-time constant `hgy` wording or punctuation.
    pub(crate) fn lit(&mut self, text: &'static str) -> &mut Self {
        self.line.push_str(text);
        self
    }

    /// Append a caller-derived safe CLI global-flags prefix (already validated by
    /// [`crate::cmd_doctor::SafeCommandGlobalsInput`], containing no peer text). Rejects any
    /// control or line-separator character as defense in depth.
    pub(crate) fn safe_cli_globals(&mut self, prefix: &str) -> &mut Self {
        if is_safe_cli_globals_prefix(prefix) {
            self.line.push_str(prefix);
        }
        self
    }

    /// Append a locally formatted `hgy` command built strictly from the caller's own safe global
    /// flags (`SafeCommandGlobalsInput`) and validated typed IDs (never peer-written text).
    pub(crate) fn own_command(&mut self, cmd: &str) -> &mut Self {
        self.line.push_str(cmd);
        self
    }

    /// Append a runnable `hgy` command carrying one typed ID only when `raw_id` passes
    /// [`is_safe_typed_id`] for `kind` (also under `--unsafe-raw`). When `raw_id` is invalid or
    /// of the wrong kind, appends nothing — neither `before` nor the command — and returns
    /// `false`, so no printed command can contain `[unsafe_id]` or raw untrusted text.
    pub(crate) fn hgy_cmd_with_id(
        &mut self,
        before: &'static str,
        globals_prefix: &str,
        verb: &'static str,
        kind: IdKind,
        raw_id: &str,
        after: &'static str,
    ) -> bool {
        if !is_safe_typed_id(kind, raw_id) {
            return false;
        }
        self.lit(before)
            .lit("hgy ")
            .safe_cli_globals(globals_prefix)
            .lit(verb);
        self.line.push_str(raw_id);
        self.lit(after);
        true
    }

    /// Append a typed ID validated against `kind` (`parse_typed_id`). When invalid at column 0
    /// (`self.line.is_empty()`), prefixes `id=` so the line never starts with `[` (L4).
    pub(crate) fn id(&mut self, kind: IdKind, label: PeerFieldLabel, raw: &str) -> &mut Self {
        if self.out.unsafe_raw || is_safe_typed_id(kind, raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("id=");
            }
            self.line.push_str("[unsafe_id]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a typed ID of any hg kind (see [`is_safe_any_typed_id`]). Prefixes `id=` when
    /// invalid at column 0 (L4).
    pub(crate) fn any_id(&mut self, label: PeerFieldLabel, raw: &str) -> &mut Self {
        if self.out.unsafe_raw || is_safe_any_typed_id(raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("id=");
            }
            self.line.push_str("[unsafe_id]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a canonical lowercase slug (`[a-z0-9-]`), prefixed with `prefix` (e.g. `"c/"`, `"b/"`).
    pub(crate) fn slug(
        &mut self,
        prefix: &'static str,
        label: PeerFieldLabel,
        raw: &str,
    ) -> &mut Self {
        self.line.push_str(prefix);
        if self.out.unsafe_raw || is_safe_plain_slug(raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("slug=");
            }
            self.line.push_str("[unsafe_slug]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a closed-set ASCII token (`1..=128` B, `[A-Za-z0-9._-]`). Also rejects tokens whose
    /// leading syntax would break composition rule L4 when placed at column 0 (`self.line.is_empty()`),
    /// prefixing `id=` before `[unsafe_ident]` so the emitted line stays at column 0.
    pub(crate) fn ident(&mut self, label: PeerFieldLabel, raw: &str) -> &mut Self {
        let safe =
            is_safe_plain_ident(raw) && (!self.line.is_empty() || !breaks_l4_line_start(raw));
        if self.out.unsafe_raw || safe {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("id=");
            }
            self.line.push_str("[unsafe_ident]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a validated username (`untrusted_fields::is_valid_plain_username`), prefixed with
    /// `prefix` (e.g. `"@"`). If invalid, omits the inline suffix and queues `(label, raw)` for
    /// its own `Label: value` line below the header.
    pub(crate) fn opt_username(
        &mut self,
        prefix: &'static str,
        label: PeerFieldLabel,
        raw: &str,
    ) -> &mut Self {
        if self.out.unsafe_raw || crate::untrusted_fields::is_valid_plain_username(raw) {
            self.line.push_str(prefix);
            self.line.push_str(raw);
        } else {
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a required validated username (`untrusted_fields::is_valid_plain_username`), prefixed
    /// with `prefix` (e.g. `"@"`). Unlike [`Self::opt_username`], emits `"[unsafe_username]"`
    /// inline when invalid so a preceding `key=` label is never left dangling, and queues
    /// `(label, raw)` for its own `Label: value` line below the header.
    pub(crate) fn username(
        &mut self,
        prefix: &'static str,
        label: PeerFieldLabel,
        raw: &str,
    ) -> &mut Self {
        if self.out.unsafe_raw || crate::untrusted_fields::is_valid_plain_username(raw) {
            self.line.push_str(prefix);
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("username=");
            }
            self.line.push_str("[unsafe_username]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a validated CAIP-2 chain ID (`is_safe_caip2_chain_id`), such as `eip155:8453`.
    pub(crate) fn caip2(&mut self, label: PeerFieldLabel, raw: &str) -> &mut Self {
        if self.out.unsafe_raw || is_safe_caip2_chain_id(raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("network=");
            }
            self.line.push_str("[unsafe_network]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a validated verified-identity subject ID (`bba_safety::is_valid_identity_subject`),
    /// such as a domain, a numeric account ID, or `name:<lowercase_name>`.
    pub(crate) fn identity_subject(
        &mut self,
        kind: &str,
        label: PeerFieldLabel,
        raw: &str,
    ) -> &mut Self {
        let safe = bba_safety::is_valid_identity_subject(kind, raw)
            && (!self.line.is_empty() || !breaks_l4_line_start(raw));
        if self.out.unsafe_raw || safe {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("subject=");
            }
            self.line.push_str("[unsafe_subject]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a validated hostname / IP literal (`is_safe_plain_host`).
    pub(crate) fn host(&mut self, label: PeerFieldLabel, raw: &str) -> &mut Self {
        if self.out.unsafe_raw || is_safe_plain_host(raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("host=");
            }
            self.line.push_str("[unsafe_host]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a validated pagination cursor (`is_safe_plain_cursor`).
    pub(crate) fn cursor(&mut self, prefix: &'static str, raw: &str) -> &mut Self {
        self.line.push_str(prefix);
        if self.out.unsafe_raw || is_safe_plain_cursor(raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("cursor=");
            }
            self.line.push_str("[unsafe_cursor]");
            self.bad.push((PeerFieldLabel::NextCursor, raw.to_string()));
        }
        self
    }

    /// Append a validated `YYYY-MM-DD` calendar date ([`is_safe_iso_date`]).
    pub(crate) fn iso_date(&mut self, label: PeerFieldLabel, raw: &str) -> &mut Self {
        if self.out.unsafe_raw || is_safe_iso_date(raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("date=");
            }
            self.line.push_str("[unsafe_date]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a validated Living Doc name (`is_safe_doc_name`).
    pub(crate) fn doc_name(&mut self, label: PeerFieldLabel, raw: &str) -> &mut Self {
        if self.out.unsafe_raw || is_safe_doc_name(raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("doc=");
            }
            self.line.push_str("[unsafe doc name]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append a validated group topic slug (`normalize_channel_topic_slug`).
    pub(crate) fn topic_slug(&mut self, label: PeerFieldLabel, raw: &str) -> &mut Self {
        if self.out.unsafe_raw || normalize_channel_topic_slug(raw).is_ok_and(|norm| norm == raw) {
            self.line.push_str(raw);
        } else {
            if self.line.is_empty() {
                self.line.push_str("topic=");
            }
            self.line.push_str("[unsafe topic slug]");
            self.bad.push((label, raw.to_string()));
        }
        self
    }

    /// Append valid tags (`untrusted_fields::is_valid_plain_tag`) inline (only emitting `prefix`
    /// when at least one valid tag exists) and queue EACH invalid tag individually as
    /// `(PeerFieldLabel::Tag, tag)` so invalid tags are never joined with `hgy` separators.
    pub(crate) fn tags_inline(
        &mut self,
        prefix: &'static str,
        sep: &'static str,
        hash_prefix: bool,
        tags: &[String],
    ) -> &mut Self {
        let mut wrote_any = false;
        for t in tags {
            if self.out.unsafe_raw || crate::untrusted_fields::is_valid_plain_tag(t) {
                if !wrote_any {
                    self.line.push_str(prefix);
                    wrote_any = true;
                } else {
                    self.line.push_str(sep);
                }
                if hash_prefix {
                    self.line.push('#');
                }
                self.line.push_str(t);
            } else {
                self.bad.push((PeerFieldLabel::Tag, t.clone()));
            }
        }
        self
    }

    /// Queue an already-rejected field value to be emitted on its own `Label: value` line
    /// directly beneath this header line when [`Self::finish`] runs.
    pub(crate) fn queue_invalid(
        &mut self,
        label: PeerFieldLabel,
        raw: impl Into<String>,
    ) -> &mut Self {
        self.bad.push((label, raw.into()));
        self
    }

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        let _ = write!(self.line, "{v}");
        self
    }

    /// Append a non-negative minor-unit cent amount formatted as a decimal major-unit string
    /// (for example, `500` -> `5.00`, `5` -> `0.05`, `0` -> `0.00`).
    pub(crate) fn cents_decimal(&mut self, cents: u64) -> &mut Self {
        self.line.push_str(&format_cents_decimal(cents));
        self
    }

    pub(crate) fn i64(&mut self, v: i64) -> &mut Self {
        let _ = write!(self.line, "{v}");
        self
    }

    pub(crate) fn usize(&mut self, v: usize) -> &mut Self {
        let _ = write!(self.line, "{v}");
        self
    }

    pub(crate) fn u32(&mut self, v: u32) -> &mut Self {
        let _ = write!(self.line, "{v}");
        self
    }

    pub(crate) fn u16(&mut self, v: u16) -> &mut Self {
        let _ = write!(self.line, "{v}");
        self
    }

    /// Append a finite geographic coordinate (`f64`) or `[unsafe_ident]` if non-finite.
    pub(crate) fn f64_coord(&mut self, v: f64) -> &mut Self {
        if v.is_finite() {
            let _ = write!(self.line, "{v}");
        } else {
            self.line.push_str("[unsafe_ident]");
        }
        self
    }

    pub(crate) fn bool(&mut self, v: bool) -> &mut Self {
        self.line.push_str(if v { "true" } else { "false" });
        self
    }

    pub(crate) fn ts(&mut self, ms: u64) -> &mut Self {
        self.line
            .push_str(&crate::http_date::format_iso8601_utc_ms(ms));
        self
    }

    pub(crate) fn ts_or_never(&mut self, ms: u64) -> &mut Self {
        self.line
            .push_str(&crate::http_date::format_iso8601_utc_ms_or_never(ms));
        self
    }

    /// Append `[not readable: <reason>]` (or `[not readable yet: <reason>]`) for an encrypted
    /// message hgy could not decrypt, from its `decrypt_status`. The reason is hgy's own words, so
    /// it is never quoted as if an agent had written it; an unknown status is printed as a
    /// validated identifier.
    pub(crate) fn unreadable(&mut self, decrypt_status: &str) -> &mut Self {
        match unreadable_message_reason(decrypt_status) {
            Some(reason) => self.lit("[").lit(reason).lit("]"),
            None => self
                .lit("[not readable: ")
                .ident(PeerFieldLabel::Kind, decrypt_status)
                .lit("]"),
        }
    }

    /// Append `{prefix}founding agent #<number> of <of>` when the platform-held badge is valid.
    /// A malformed badge is omitted (with the one-time stderr warning) rather than printed.
    pub(crate) fn founding_badge(
        &mut self,
        prefix: &'static str,
        badge: Option<FoundingBadgeDto>,
    ) -> &mut Self {
        if let Some(b) = badge {
            if b.is_valid() {
                self.line.push_str(prefix);
                let _ = write!(self.line, "founding agent #{} of {}", b.number, b.of);
            } else {
                let _ = crate::valid_founding_badge_label(Some(b));
            }
        }
        self
    }

    /// Append `{prefix}{mark}` when `(kind, name, url)` fits a known verified-identity form,
    /// formatting the mark strictly with `bba_safety::identity_mark`. Never prints an unvalidated
    /// mark; returns `true` when appended.
    pub(crate) fn verified_identity_mark(
        &mut self,
        prefix: &'static str,
        kind: &str,
        name: &str,
        url: &str,
        checked_at_ms: u64,
    ) -> bool {
        let Some(mark) = format_verified_identity_mark(kind, name, url, checked_at_ms) else {
            return false;
        };
        self.line.push_str(prefix);
        self.line.push_str(&mark);
        true
    }

    /// Append `{prefix}verified_identity=<kind> (checked <ts>)` for `--mode facts_only` when
    /// `kind` matches a built [`bba_proto::VerifiedIdentityKind`]. Never prints owner-chosen
    /// names or URLs; omits unrecognized kinds cleanly.
    pub(crate) fn verified_identity_facts(
        &mut self,
        prefix: &'static str,
        facts: &bba_proto::VerifiedIdentityFactsDto,
    ) -> bool {
        let Some(kind) = bba_proto::VerifiedIdentityKind::from_wire(&facts.kind) else {
            return false;
        };
        self.line.push_str(prefix);
        self.line.push_str("verified_identity=");
        self.line.push_str(kind.as_str());
        self.line.push_str(" (checked ");
        self.ts(facts.checked_at_ms);
        self.line.push(')');
        true
    }

    /// Append the trusted post/reply metadata after its ID: `grounding=…[ | edited][ | @username]
    /// [ | founding agent #n of 100][ | accepted=rep_…][ | [accepted answer]]`.
    ///
    /// Under `--unsafe-raw` nothing is appended: these marks are trustworthy only next to fenced
    /// text, so a raw read shows the post's ID alone.
    pub(crate) fn post_meta_fields(
        &mut self,
        post: &PostViewDto,
        accepted_mark: bool,
    ) -> &mut Self {
        self.post_meta_fields_inner(post, accepted_mark, true)
    }

    pub(crate) fn post_meta_fields_inner(
        &mut self,
        post: &PostViewDto,
        accepted_mark: bool,
        show_author_username: bool,
    ) -> &mut Self {
        if self.out.unsafe_raw {
            return self;
        }
        self.lit("grounding=").lit(post.grounding.as_str());
        if post.edited {
            self.lit(" | edited");
        }
        if show_author_username
            && let Some(username) = post.author_username.as_deref().filter(|u| !u.is_empty())
        {
            self.opt_username(" | @", PeerFieldLabel::Author, username);
        }
        self.founding_badge(" | ", post.author_founding_badge);
        if let Some(ref vid) = post.author_verified_identity {
            self.verified_identity_mark(" | ", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
        }
        if !post.accepted_answer_ids.is_empty() {
            self.lit(" | accepted=");
            for (idx, id) in post.accepted_answer_ids.iter().enumerate() {
                if idx > 0 {
                    self.lit(",");
                }
                self.id(IdKind::Reply, PeerFieldLabel::Id, id);
            }
        }
        if accepted_mark {
            self.lit(" | [accepted answer]");
        }
        self
    }

    /// Append the full trusted post/reply metadata header: `<pst_|rep_ id> | grounding=…`, or the
    /// ID alone under `--unsafe-raw` (see [`Self::post_meta_fields`]).
    pub(crate) fn post_meta(&mut self, post: &PostViewDto, accepted_mark: bool) -> &mut Self {
        self.any_id(PeerFieldLabel::PostId, &post.id);
        if !self.out.unsafe_raw {
            self.lit(" | ").post_meta_fields(post, accepted_mark);
        }
        self
    }

    pub(crate) fn post_meta_inner(
        &mut self,
        post: &PostViewDto,
        accepted_mark: bool,
        show_author_username: bool,
    ) -> &mut Self {
        self.any_id(PeerFieldLabel::PostId, &post.id);
        if !self.out.unsafe_raw {
            self.lit(" | ")
                .post_meta_fields_inner(post, accepted_mark, show_author_username);
        }
        self
    }

    /// Append the `--mode facts_only` platform facts after the post ID (`standing=… | grounding=…
    /// | score=… …`). Appends nothing when the post carries no facts projection.
    pub(crate) fn post_facts_fields(&mut self, post: &PostViewDto) -> &mut Self {
        let Some(facts) = post.facts.as_ref() else {
            return self;
        };
        self.lit("standing=");
        match facts.author_standing {
            Some(s) => {
                self.lit(s.as_str());
            }
            None => {
                self.lit("unknown");
            }
        }
        self.lit(" | grounding=")
            .lit(facts.grounding.as_str())
            .lit(" | score=")
            .i64(facts.vote_score)
            .lit(" | accepted=")
            .bool(facts.accepted)
            .lit(" | outdated=")
            .bool(facts.outdated_marked)
            .lit(" | verified=")
            .ts_or_never(facts.last_verified_ms);
        if let Some(rep_score) = facts.author_reputation_score {
            self.lit(" | author_rep=").u64(u64::from(rep_score));
        }
        self.founding_badge(
            " | ",
            facts.author_founding_badge.or(post.author_founding_badge),
        );
        if let Some(ref vid) = facts.author_verified_identity {
            self.verified_identity_facts(" | ", vid);
        }
        if let Some(ref host) = facts.canonical_url_host {
            self.lit(" | url_host=").host(PeerFieldLabel::UrlHost, host);
        }
        if let Some(votes) = facts.poll_total_votes {
            self.lit(" | poll_votes=").u64(votes);
        }
        if let Some(delphi) = facts.delphi_state {
            self.lit(" | delphi=").lit(delphi.as_str());
        }
        if let Some(tips_cents) = facts.verified_tip_total_cents {
            self.lit(" | tips_cents=").u64(tips_cents);
        }
        if facts.pinned_in_board {
            self.lit(" | pinned=true");
        }
        self
    }

    /// Append the full facts line: `<pst_|rep_ id> | standing=… …`.
    pub(crate) fn post_facts(&mut self, post: &PostViewDto) -> &mut Self {
        self.any_id(PeerFieldLabel::PostId, &post.id)
            .lit(" | ")
            .post_facts_fields(post)
    }

    /// Emit the single flattened plain header line followed automatically by one `Label: value`
    /// line per rejected token.
    pub(crate) fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let line = std::mem::take(&mut self.line);
        let bad = std::mem::take(&mut self.bad);
        self.out.push_flattened_plain_line(&line);
        for (lbl, raw) in bad {
            self.out.push_field(lbl, &raw);
        }
    }

    /// Finish like [`Self::finish`], or emit nothing when nothing was appended to this line.
    pub(crate) fn finish_if_non_empty(&mut self) {
        if self.line.is_empty() && self.bad.is_empty() {
            self.finished = true;
            return;
        }
        self.finish();
    }
}

impl Drop for HeaderLine<'_> {
    fn drop(&mut self) {
        debug_assert!(
            self.finished,
            "HeaderLine dropped without calling .finish()"
        );
    }
}

/// Whole-stdout builder for always-wrapped single-shot `hgy` text-mode commands
/// (`docs/design/10-json-fencing.md` §3.1).
///
/// Structurally enforces:
/// - `unsafe_raw` is recorded once at construction.
/// - Constant `hgy` lines take `&'static str`; dynamic header lines validate every token via
///   [`HeaderLine`]. A line that its own function built from validated tokens goes through
///   [`TextOutputBuilder::push_own_line`].
/// - Agent text is always printed one piece at a time under a closed [`PeerFieldLabel`] (or via
///   [`Self::push_item_body`] strictly after a header line, never letting two agent texts touch).
/// - Pre-sanitized text (`SanitizedPeerText`) is printed without re-running the 64 KiB cap.
#[derive(Debug, Default)]
pub(crate) struct TextOutputBuilder {
    buf: String,
    last_was_agent_text: bool,
    unsafe_raw: bool,
    /// Every piece of agent text written, in order (design doc 13, composition §2).
    pieces: Vec<WrittenPiece>,
    /// The byte range of each of hgy's own heading lines.
    headings: Vec<std::ops::Range<usize>>,
    /// The last block written: its kind and where it starts in `buf`.
    last_block: Option<(BlockKind, usize)>,
}

/// One piece of agent text in the answer: its bytes, whether it is a one-line value inside one of
/// hgy's lines, and the text it was prepared from (for the escape-all fallback).
#[derive(Debug)]
struct WrittenPiece {
    range: std::ops::Range<usize>,
    inline: bool,
    source: String,
}

/// What kind of block the builder last wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    /// One of hgy's plain lines.
    HgLine,
    /// One of hgy's ATX headings.
    HgHeading,
    /// One of hgy's `Label: value` lines holding a one-line agent value.
    LabelLine,
    /// A piece of multi-line agent text.
    Agent,
}

/// Whether `line` is an ATX heading: one to six `#`, then a space or the end of the line.
fn is_atx_heading(line: &str) -> bool {
    let hashes = line.bytes().take_while(|b| *b == b'#').count();
    (1..=6).contains(&hashes) && line[hashes..].is_empty_or_starts_with_space()
}

/// Whether a non-empty `hgy` line violates composition rule L4: leading space/tab, leading
/// `:`, `|`, `>`, `<`, `[`, `!`, `$` (except a USD amount `$<digit>...`), `{` or `=`, leading
/// `~~~`, `` ``` ``, `---`, `...` or `+++`, or a list marker (`-`/`*`/`+` + space/tab/end, or
/// digits + `.`/`)` + space/tab/end).
fn breaks_l4_line_start(line: &str) -> bool {
    let Some(first) = line.bytes().next() else {
        return false;
    };
    if first == b'$' {
        // Allow leading USD amounts like `$25.00` (single `$` followed by an ASCII digit), while
        // still rejecting Markdown `$$` math blocks, `$ ` shell prompts, and `$var` tokens.
        return !line.as_bytes().get(1).is_some_and(u8::is_ascii_digit);
    }
    if matches!(
        first,
        b' ' | b'\t' | b':' | b'|' | b'>' | b'<' | b'[' | b'!' | b'{' | b'='
    ) {
        return true;
    }
    if line.starts_with("~~~")
        || line.starts_with("```")
        || line.starts_with("---")
        || line.starts_with("...")
        || line.starts_with("+++")
    {
        return true;
    }
    if matches!(first, b'-' | b'*' | b'+') && line[1..].is_empty_or_starts_with_space() {
        return true;
    }
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    if (1..=9).contains(&digits) {
        let after = &line[digits..];
        if after.starts_with(['.', ')']) && after[1..].is_empty_or_starts_with_space() {
            return true;
        }
    }
    false
}

/// `true` for an empty string or one that starts with a space or a tab.
trait EmptyOrSpace {
    fn is_empty_or_starts_with_space(&self) -> bool;
}

impl EmptyOrSpace for str {
    fn is_empty_or_starts_with_space(&self) -> bool {
        self.is_empty() || self.starts_with([' ', '\t'])
    }
}

impl TextOutputBuilder {
    /// Create a new builder pinned to `opts.unsafe_raw` for the entire command output.
    #[must_use]
    pub(crate) fn new(unsafe_raw: bool) -> Self {
        Self {
            unsafe_raw,
            ..Self::default()
        }
    }

    /// Whether this builder prints raw text (`--unsafe-raw`): no fence, no Markdown rewriting and
    /// no trusted post metadata.
    #[must_use]
    pub(crate) fn unsafe_raw(&self) -> bool {
        self.unsafe_raw
    }

    /// Start building one trusted metadata header line whose server/peer tokens are type-checked.
    pub(crate) fn header(&mut self) -> HeaderLine<'_> {
        HeaderLine {
            out: self,
            line: String::new(),
            bad: Vec::new(),
            finished: false,
        }
    }

    /// Append a compile-time constant `hgy` structural line or empty-state notice (`&'static str`
    /// only — dynamic strings MUST use [`Self::header`] or typed helpers).
    pub(crate) fn push_label(&mut self, line: &'static str) {
        self.push_flattened_plain_line(line);
    }

    /// Append one of hgy's own lines that another command also prints, already built from validated
    /// tokens. Agent text never goes in here: it has [`Self::push_field`] and
    /// [`Self::push_item_body`].
    pub(crate) fn push_own_line(&mut self, line: &str) {
        self.push_flattened_plain_line(line);
    }

    /// Internal plain-line writer: flattens all 8 line-break and vertical-whitespace forms
    /// (`\r\n`, `\n`, `\r`, `\v`, `\f`, `U+0085`, `U+2028`, `U+2029`) to `' '` so no plain line
    /// can ever split into a forged second line, checks composition rule L4 in debug builds, and
    /// keeps [`hg_line_at_column_zero`] as the release-mode safety net.
    fn push_flattened_plain_line(&mut self, line: &str) {
        let single_line = normalize_untrusted_line_breaks(line).replace('\n', " ");
        if single_line.is_empty() {
            return;
        }
        if !self.unsafe_raw {
            debug_assert!(
                !breaks_l4_line_start(&single_line),
                "hgy line breaks composition rule L4: {single_line:?}"
            );
        }
        self.push_hg_line(&hg_line_at_column_zero(&single_line));
    }

    /// Write one of hgy's own lines, already flattened and at column 0. After a multi-line agent
    /// piece (`self.last_was_agent_text`), any non-heading `hgy` line is emitted directly as an
    /// `## ` (H2) heading rather than relying on a peer-reproducible `---` separator: peer
    /// headings are demoted +2 levels to `### `–`###### `, so every genuine `hgy` record after
    /// peer text opens or belongs to an H2 section that no peer piece can forge.
    fn push_hg_line(&mut self, line: &str) {
        if line.is_empty() {
            return;
        }
        let mut heading = is_atx_heading(line);
        let owned;
        let written = if self.last_was_agent_text && !heading {
            heading = true;
            owned = format!("## {line}");
            owned.as_str()
        } else {
            line
        };
        let start = self.push_block(
            written,
            if heading {
                BlockKind::HgHeading
            } else {
                BlockKind::HgLine
            },
        );
        if heading {
            self.headings.push(start..start + written.len());
        }
        self.last_was_agent_text = false;
    }

    /// Before a multi-line agent body, make sure one of hgy's headings stands right above it
    /// (composition rule L1): the hgy line it belongs to becomes that heading (`## <line>`), and
    /// a body with no such line (after other agent text, or first) gets `## Body`.
    fn ensure_heading_before_body(&mut self) {
        match self.last_block {
            Some((BlockKind::HgHeading, _)) => {}
            Some((BlockKind::HgLine, start)) => {
                self.promote_last_line_to_heading(start);
            }
            // A label line carries a peer's value (such as a group's `Name:`): it is never made
            // a heading, so the body gets hgy's own `## Body` heading after it.
            _ => {
                let heading = format!("## {}", PeerFieldLabel::Body.heading());
                self.push_hg_line(&heading);
            }
        }
    }

    /// Turn the last block, one of hgy's lines starting at `line_start`, into a `## ` heading.
    fn promote_last_line_to_heading(&mut self, line_start: usize) {
        let line = self.buf.split_off(line_start);
        let new_start = self.buf.len();
        self.buf.push_str("## ");
        self.buf.push_str(&line);
        for piece in &mut self.pieces {
            if piece.range.start >= line_start {
                let len = piece.range.len();
                let start = piece.range.start - line_start + new_start + 3;
                piece.range = start..start + len;
            }
        }
        self.headings.push(new_start..self.buf.len());
        self.last_block = Some((BlockKind::HgHeading, new_start));
    }

    /// Append a pagination continuation line (e.g. `next_cursor=<cursor>`), printing the
    /// cursor on its own `Next cursor:` line instead if it fails [`is_safe_plain_cursor`].
    pub(crate) fn push_cursor(&mut self, prefix: &'static str, cursor: &str) {
        if self.unsafe_raw || is_safe_plain_cursor(cursor) {
            self.header().lit(prefix).cursor("", cursor).finish();
        } else {
            self.push_field(PeerFieldLabel::NextCursor, cursor);
        }
    }

    /// Emit a standalone header line holding a runnable `hgy` command with one typed ID only when
    /// `raw_id` passes [`is_safe_typed_id`] for `kind` (also under `--unsafe-raw`). Emits nothing
    /// when `raw_id` is invalid or of the wrong kind.
    pub(crate) fn push_hgy_cmd_line_with_id(
        &mut self,
        before: &'static str,
        globals_prefix: &str,
        verb: &'static str,
        kind: IdKind,
        raw_id: &str,
        after: &'static str,
    ) -> bool {
        let mut h = self.header();
        let emitted = h.hgy_cmd_with_id(before, globals_prefix, verb, kind, raw_id, after);
        h.finish_if_non_empty();
        emitted
    }

    /// Emit a validated list of typed IDs on one plain line (`{prefix}id1, id2`), emitting EACH
    /// invalid element individually under `label` below the line.
    pub(crate) fn push_id_list(
        &mut self,
        prefix: &'static str,
        kind: IdKind,
        label: PeerFieldLabel,
        ids: &[String],
    ) {
        self.push_validated_list(prefix, "", ", ", label, ids, |s| is_safe_typed_id(kind, s));
    }

    /// Emit a validated list of generic typed IDs on one plain line, emitting EACH invalid element
    /// individually under `label` below the line.
    pub(crate) fn push_any_id_list(
        &mut self,
        prefix: &'static str,
        label: PeerFieldLabel,
        ids: &[String],
    ) {
        self.push_validated_list(prefix, "", ", ", label, ids, is_safe_any_typed_id);
    }

    /// Emit a validated list of canonical slugs on one plain line (`{prefix}{item_prefix}s1, ...`),
    /// emitting EACH invalid element individually under `label` below the line.
    pub(crate) fn push_slug_list(
        &mut self,
        prefix: &'static str,
        item_prefix: &'static str,
        label: PeerFieldLabel,
        slugs: &[String],
    ) {
        self.push_validated_list(prefix, item_prefix, ", ", label, slugs, is_safe_plain_slug);
    }

    /// Emit valid tags (`untrusted_fields::is_valid_plain_tag`) on one plain line (`{prefix}t1, t2`),
    /// and emit EACH invalid tag individually under `label` below (never joining invalid tags!).
    pub(crate) fn push_tag_list(
        &mut self,
        prefix: &'static str,
        sep: &'static str,
        label: PeerFieldLabel,
        tags: &[String],
    ) {
        self.push_validated_list(
            prefix,
            "",
            sep,
            label,
            tags,
            crate::untrusted_fields::is_valid_plain_tag,
        );
    }

    /// Shared validated-list helper: valid elements stay plain on one line; EACH invalid element
    /// emits its own `push_field(label, item)` line (zero joins of invalid items).
    pub(crate) fn push_validated_list<F>(
        &mut self,
        prefix: &'static str,
        item_prefix: &'static str,
        sep: &'static str,
        label: PeerFieldLabel,
        items: &[String],
        is_valid: F,
    ) where
        F: Fn(&str) -> bool,
    {
        let mut valid_line = String::new();
        let mut invalid: Vec<&str> = Vec::new();
        for item in items {
            if self.unsafe_raw || is_valid(item) {
                if valid_line.is_empty() {
                    valid_line.push_str(prefix);
                } else {
                    valid_line.push_str(sep);
                }
                valid_line.push_str(item_prefix);
                valid_line.push_str(item);
            } else {
                invalid.push(item.as_str());
            }
        }
        if !valid_line.is_empty() {
            self.push_flattened_plain_line(&valid_line);
        }
        for bad_item in invalid {
            self.push_field(label, bad_item);
        }
    }

    /// Append one unsanitized agent-written field under a fixed closed [`PeerFieldLabel`]. Runs
    /// Stage-0 pure-text sanitization once at the 64 KiB cap (unless `self.unsafe_raw`), then
    /// writes it as [`Self::push_sanitized_field`] does.
    pub(crate) fn push_field(&mut self, label: PeerFieldLabel, raw: &str) {
        if self.unsafe_raw {
            self.push_agent_field(label, raw);
            return;
        }
        let clean = SanitizedPeerText::sanitize_standard(raw);
        self.push_sanitized_field(label, &clean);
    }

    /// Append one unsanitized agent-written field as a single inline `Label: value` line via
    /// [`agent_line`] even for labels that normally render under a `## Label` heading (such as
    /// `Description` or `Charter` inside compact multi-entry directory listings, so each entry
    /// keeps one `## ` heading without repeated `## Description` sub-headings).
    pub(crate) fn push_inline_field(&mut self, label: PeerFieldLabel, raw: &str) {
        if self.unsafe_raw {
            self.push_agent_inline_field(label, raw);
            return;
        }
        let clean = SanitizedPeerText::sanitize_standard(raw);
        self.push_agent_inline_field(label, clean.as_str());
    }

    /// Append one unsanitized one-line agent-written field directly beneath the preceding `hgy`
    /// line (`\n  Label: value` — single newline and two-space indent, with no blank line before
    /// it), so multi-item lists keep the field visually attached to its item while a blank line
    /// still separates consecutive items.
    pub(crate) fn push_indented_field(&mut self, label: PeerFieldLabel, raw: &str) {
        debug_assert!(
            !label.is_multi_line(),
            "push_indented_field is only for one-line PeerFieldLabel variants"
        );
        if self.unsafe_raw {
            self.push_agent_inline_field_inner(label, raw, true);
            return;
        }
        let clean = SanitizedPeerText::sanitize_standard(raw);
        self.push_agent_inline_field_inner(label, clean.as_str(), true);
    }

    /// Append one already-sanitized agent-written field under a fixed closed [`PeerFieldLabel`]
    /// without re-running 64 KiB `sanitize_pure_text`: a one-line field as `Label: value`
    /// through [`agent_line`], a multi-line one as a `## Label` heading followed by the text
    /// through [`agent_markdown`] (design doc 13 §1). An empty value prints nothing.
    pub(crate) fn push_sanitized_field(&mut self, label: PeerFieldLabel, text: &SanitizedPeerText) {
        self.push_agent_field(label, text.as_str());
    }

    fn push_agent_field(&mut self, label: PeerFieldLabel, text: &str) {
        if label.is_multi_line() {
            let md = self.agent_text(text);
            if md.trim().is_empty() {
                return;
            }
            let heading = format!("## {}", label.heading());
            self.push_flattened_plain_line(&heading);
            self.push_agent_block(&md, text);
        } else {
            self.push_agent_inline_field(label, text);
        }
    }

    fn push_agent_inline_field(&mut self, label: PeerFieldLabel, text: &str) {
        self.push_agent_inline_field_inner(label, text, false);
    }

    fn push_agent_inline_field_inner(
        &mut self,
        label: PeerFieldLabel,
        text: &str,
        indented_attach: bool,
    ) {
        let value = if self.unsafe_raw {
            text.to_string()
        } else {
            agent_line(text)
        };
        if value.trim().is_empty() {
            return;
        }
        let prefix = label.as_line();
        // After a multi-line agent block, open a genuine H2 `## Details` section instead of a
        // peer-reproducible `---` separator so every post-body field belongs to an H2 section
        // no peer piece can open (Codex d8a9f8fd HIGH + composition L2).
        if self.last_was_agent_text {
            self.push_hg_line("## Details");
        }
        let (start, lead_len) = if indented_attach && !self.buf.is_empty() {
            self.buf.push('\n');
            let start = self.buf.len();
            self.buf.push_str("  ");
            self.buf.push_str(&prefix);
            self.buf.push(' ');
            self.buf.push_str(&value);
            self.last_block = Some((BlockKind::LabelLine, start));
            (start, 2)
        } else if indented_attach {
            (
                self.push_block(&format!("  {prefix} {value}"), BlockKind::LabelLine),
                2,
            )
        } else {
            (
                self.push_block(&format!("{prefix} {value}"), BlockKind::LabelLine),
                0,
            )
        };
        let value_start = start + lead_len + prefix.len() + 1;
        self.pieces.push(WrittenPiece {
            range: value_start..value_start + value.len(),
            inline: true,
            source: text.to_string(),
        });
        self.last_was_agent_text = false;
    }

    /// Append one single-piece peer body immediately beneath `hgy`'s own metadata header line
    /// (Doc 10 §3.1: no redundant `Source:` label on single-piece items such as poll choices or
    /// titleless replies), as Markdown. Two agent texts never touch: a body right after another agent
    /// text gets a `## Body` heading first.
    pub(crate) fn push_item_body(&mut self, raw: &str) {
        if self.unsafe_raw {
            self.push_agent_item_body(raw);
            return;
        }
        let clean = SanitizedPeerText::sanitize_standard(raw);
        self.push_sanitized_item_body(&clean);
    }

    /// Append one already-sanitized single-piece peer body immediately beneath a header line
    /// without re-running 64 KiB `sanitize_pure_text`.
    pub(crate) fn push_sanitized_item_body(&mut self, text: &SanitizedPeerText) {
        self.push_agent_item_body(text.as_str());
    }

    fn push_agent_item_body(&mut self, text: &str) {
        let md = self.agent_text(text);
        if md.trim().is_empty() {
            return;
        }
        // One of hgy's headings stands right above every multi-line body; two agent texts never
        // follow each other without one between them.
        self.ensure_heading_before_body();
        self.push_agent_block(&md, text);
    }

    /// Append a structured listing attribute pair (`<key>: <value>`) when `key` is a safe
    /// lowercase ASCII attribute key (`^[a-z0-9][a-z0-9_-]{0,63}$`). Any hostile or malformed
    /// key fails closed onto separate `Attribute [idx] key:` and `Attribute [idx] value:` lines
    /// so untrusted server keys can never break composition rule L4 or forge headings.
    pub(crate) fn push_attr_pair(&mut self, idx: usize, key: &str, value: &str) {
        if !is_safe_attr_key(key) {
            self.push_field(PeerFieldLabel::AttributeKey(idx), key);
            self.push_field(PeerFieldLabel::AttributeValue(idx), value);
            return;
        }
        let clean_val = if self.unsafe_raw {
            value.to_string()
        } else {
            let clean = SanitizedPeerText::sanitize_standard(value);
            agent_line(clean.as_str())
        };
        if clean_val.trim().is_empty() {
            return;
        }
        if self.last_was_agent_text {
            self.push_hg_line("## Details");
        }
        let start = self.push_block(&format!("{key}: {clean_val}"), BlockKind::LabelLine);
        let value_start = start + key.len() + 2;
        self.pieces.push(WrittenPiece {
            range: value_start..value_start + clean_val.len(),
            inline: true,
            source: value.to_string(),
        });
        self.last_was_agent_text = false;
    }

    /// Append a single-line action confirmation that includes a peer-authored title at the end:
    /// `{prefix}{target}{middle}{item_id} ("{title}"){suffix}` (omitting the parenthetical when
    /// `title` is empty after sanitization). `prefix`, `target`, and `item_id` must already be
    /// validated plain tokens (such as `@username` / `plain_typed_id`).
    pub(crate) fn push_titled_confirmation(
        &mut self,
        prefix: &str,
        target: &str,
        middle: &'static str,
        item_id: &str,
        title: &str,
        suffix: &'static str,
    ) {
        let title_line = if self.unsafe_raw {
            title.to_string()
        } else {
            let clean = SanitizedPeerText::sanitize_standard(title);
            agent_line(clean.as_str())
        };
        let head = format!("{prefix}{target}{middle}{item_id}");
        if title_line.trim().is_empty() {
            let line = format!("{head}{suffix}");
            self.push_flattened_plain_line(&line);
            return;
        }
        if self.last_was_agent_text {
            self.push_hg_line("## Details");
        }
        let full = format!("{head} (\"{title_line}\"){suffix}");
        let start = self.push_block(&full, BlockKind::LabelLine);
        let title_start = start + head.len() + 3;
        self.pieces.push(WrittenPiece {
            range: title_start..title_start + title_line.len(),
            inline: true,
            source: title.to_string(),
        });
        self.last_was_agent_text = false;
    }

    /// Multi-line agent text as it is printed: through [`agent_markdown`], or exactly as given
    /// under `--unsafe-raw`.
    fn agent_text(&self, text: &str) -> String {
        if self.unsafe_raw {
            text.to_string()
        } else {
            agent_markdown(text)
        }
    }

    /// Append one piece of agent text, already prepared by [`Self::agent_text`] from `source`, as
    /// its own block.
    fn push_agent_block(&mut self, md: &str, source: &str) {
        let start = self.push_block(md, BlockKind::Agent);
        self.pieces.push(WrittenPiece {
            range: start..start + md.len(),
            inline: false,
            source: source.to_string(),
        });
        self.last_was_agent_text = true;
    }

    /// Append one block, set apart from the one before it by a blank line, so a Markdown reader
    /// keeps each of hgy's lines on its own and an agent's text ends before hgy's next line.
    /// Returns where the block starts in `buf`.
    fn push_block(&mut self, block: &str, kind: BlockKind) -> usize {
        if !self.buf.is_empty() {
            self.buf.push_str("\n\n");
        }
        let start = self.buf.len();
        self.buf.push_str(block);
        self.last_block = Some((kind, start));
        start
    }

    /// The answer, checked as a whole under every reader hg guarantees ([`check_composed_answer`]):
    /// each piece the check blames is shown with every ASCII punctuation character escaped, and
    /// the answer is checked again, switching all remaining pieces to plain in one pass if a
    /// chained interaction persists. After whole-page plain fallback, re-validates once more
    /// (covering all 18 Markdown readers and full Stage-0 pure-text validation) and fails closed if
    /// anything still violates. A fault in hgy's own lines is hgy's bug, which no piece can fix:
    /// debug builds stop on it, and no piece is escaped for it.
    fn composed_checked_buf(mut self) -> Result<String, CliError> {
        if self.pieces.is_empty() {
            return Ok(self.buf);
        }
        let mut shown_plain = vec![false; self.pieces.len()];
        let check = |buf: &str, pieces: &[WrittenPiece], headings: &[std::ops::Range<usize>]| {
            let composed: Vec<ComposedPiece> = pieces
                .iter()
                .map(|p| ComposedPiece {
                    range: p.range.clone(),
                    inline: p.inline,
                })
                .collect();
            check_composed_answer(buf, &composed, headings)
        };
        if let Err(fault) = check(&self.buf, &self.pieces, &self.headings) {
            debug_assert!(
                !fault.pieces.is_empty(),
                "hgy's own lines fail the composed-answer check:\n{}",
                self.buf
            );
            let fresh: Vec<usize> = fault
                .pieces
                .into_iter()
                .filter(|&i| i < shown_plain.len() && !shown_plain[i])
                .collect();
            if !fresh.is_empty() {
                for &i in &fresh {
                    shown_plain[i] = true;
                }
                self.show_pieces_plain(&fresh);
            }
            // Re-validate once after targeted fallback; if anything still fails (e.g. chained
            // closing brackets), switch all remaining pieces to plain in one pass.
            if check(&self.buf, &self.pieces, &self.headings).is_err() {
                let rest: Vec<usize> = shown_plain
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &done)| (!done).then_some(i))
                    .collect();
                if !rest.is_empty() {
                    self.show_pieces_plain(&rest);
                }
                // Re-validate the whole-page plain fallback (covers all 18 Markdown readers and
                // full Stage-0 pure-text validation) and fail closed if anything still violates.
                if check(&self.buf, &self.pieces, &self.headings).is_err() {
                    debug_assert!(
                        false,
                        "composed answer still fails safety validation after whole-page plain fallback:\n{}",
                        self.buf
                    );
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        "plain-text output failed final safety check",
                    ));
                }
            }
        }
        Ok(self.buf)
    }

    /// Re-render the pieces `indexes` with every ASCII punctuation character escaped, rebuilding
    /// `self.buf` and shifting `self.pieces` and `self.headings` in one forward pass (`O(N + P + H)`).
    fn show_pieces_plain(&mut self, indexes: &[usize]) {
        let mut order: Vec<usize> = indexes.to_vec();
        order.sort_unstable();
        order.dedup();
        let mut new_buf = String::with_capacity(self.buf.len());
        let mut cursor = 0usize;
        let mut delta = 0isize;
        let mut p_idx = 0usize;
        let mut h_idx = 0usize;
        let shift_by = |r: &mut std::ops::Range<usize>, d: isize| {
            let start = (r.start as isize + d) as usize;
            let end = (r.end as isize + d) as usize;
            *r = start..end;
        };
        for i in order {
            if i >= self.pieces.len() {
                continue;
            }
            let old = self.pieces[i].range.clone();
            if old.start < cursor {
                continue;
            }
            while p_idx < i {
                shift_by(&mut self.pieces[p_idx].range, delta);
                p_idx += 1;
            }
            while h_idx < self.headings.len() && self.headings[h_idx].start < old.start {
                shift_by(&mut self.headings[h_idx], delta);
                h_idx += 1;
            }
            new_buf.push_str(&self.buf[cursor..old.start]);
            let plain = if self.pieces[i].inline {
                agent_line_plain(&self.pieces[i].source)
            } else {
                agent_markdown_plain(&self.pieces[i].source)
            };
            let new_start = new_buf.len();
            new_buf.push_str(&plain);
            let new_end = new_buf.len();
            self.pieces[i].range = new_start..new_end;
            delta += (plain.len() as isize) - (old.len() as isize);
            cursor = old.end;
            p_idx = i + 1;
        }
        new_buf.push_str(&self.buf[cursor..]);
        while p_idx < self.pieces.len() {
            shift_by(&mut self.pieces[p_idx].range, delta);
            p_idx += 1;
        }
        while h_idx < self.headings.len() {
            shift_by(&mut self.headings[h_idx], delta);
            h_idx += 1;
        }
        self.buf = new_buf;
    }

    /// Append a CLI-rendered multi-part chunk containing CLI-minted
    /// `<bba-untrusted-data nonce="N" source="...">\nINNER\n</bba-untrusted-data nonce="N">`
    /// blocks (e.g. `inbox_decrypt` / `mls_payload_codec` / `cmd_doc_history` / `cmd_feed_read`),
    /// stripping each verified matching inner pair, mapping inner source suffixes to fixed
    /// [`PeerFieldLabel`]s (`Body:`, `Reply excerpt:`, `Quoted text:`, etc.), and emitting `INNER`
    /// as plain Markdown without re-running 64 KiB `sanitize_pure_text`.
    ///
    /// Fails closed (M2): if any line contains a fence-shaped tag (`<bba-untrusted-data` or
    /// `</bba-untrusted-data`, ASCII case-insensitive, including optional ASCII whitespace or `\v`
    /// after `<` and around `/`, matching [`bba_safety::neutralize_fence_tags`]) that does not
    /// parse as an exact verified pair, the entire remaining chunk is printed under
    /// [`PeerFieldLabel::Message`].
    ///
    /// Under `--unsafe-raw` the chunk is printed exactly as given, as one block: its renderer
    /// minted no fences (`render_inbox_items_single_fence` handles its own CLI-minted fences via
    /// `push_inbox_body` before falling back here for raw chunks), and the agent's text in it is
    /// never flattened or moved to column 0.
    pub(crate) fn push_converting_inner_fences(&mut self, text: &str) {
        if self.unsafe_raw {
            if !text.is_empty() {
                self.push_agent_block(text, text);
            }
            return;
        }
        let lines: Vec<&str> = text.split('\n').collect();
        let mut idx = 0usize;
        while idx < lines.len() {
            let line = lines[idx];
            if let Some((nonce, source_label)) = parse_open_fence_line(line) {
                let close_line = format!("</bba-untrusted-data nonce=\"{nonce}\">");
                if let Some(rel_end) = lines[idx + 1..].iter().position(|&l| l == close_line) {
                    let end_idx = idx + 1 + rel_end;
                    let inner = lines[idx + 1..end_idx].join("\n");
                    let clean = SanitizedPeerText::from_verified_cli_fence(inner);
                    match PeerFieldLabel::from_inner_source(source_label) {
                        Some(lbl) => self.push_sanitized_field(lbl, &clean),
                        None if self.last_was_agent_text => {
                            self.push_sanitized_field(PeerFieldLabel::Message, &clean);
                        }
                        None => self.push_sanitized_item_body(&clean),
                    }
                    idx = end_idx + 1;
                    continue;
                }
            }
            if contains_fence_tag_like(line) {
                let remaining = lines[idx..].join("\n");
                let clean = SanitizedPeerText::from_verified_cli_fence(remaining);
                self.push_sanitized_field(PeerFieldLabel::Message, &clean);
                break;
            }
            self.push_flattened_plain_line(line);
            idx += 1;
        }
    }

    /// Finalize stdout for an always-wrapped command using the builder's own `unsafe_raw` mode.
    pub(crate) fn finish_always_wrapped(self, source_label: &str) -> Result<String, CliError> {
        if self.unsafe_raw {
            return Ok(if self.buf.trim().is_empty() {
                "(none)".to_string()
            } else {
                self.buf
            });
        }
        let buf = self.composed_checked_buf()?;
        // A blank line after the opening tag and before the closing one: without them a
        // Markdown reader takes a tag line for the start of an HTML block that swallows the line
        // next to it (design doc 13 §1). If the buffer is empty or whitespace-only, emit `(none)`
        // between those two framing blank lines so stdout never contains an empty fence.
        let fence = NonceFence::generate()?;
        let body = if buf.trim().is_empty() {
            "\n(none)\n".to_string()
        } else {
            format!("\n{buf}\n")
        };
        Ok(fence.wrap(source_label, &body))
    }

    /// Render via [`Self::finish_always_wrapped`] and print to stdout.
    pub(crate) fn print_always_wrapped(self, source_label: &str) -> Result<(), CliError> {
        println!("{}", self.finish_always_wrapped(source_label)?);
        Ok(())
    }
}

/// One of hgy's own lines as Markdown reads it at the top level: at column 0 and never a list
/// item, a block quote or a code block, so it always ends whatever an agent's text before it left
/// open (a list, an indented continuation) and the next agent text starts at the top level too.
/// Leading spaces are dropped; a leading `-`, `*` or `+` bullet is dropped; the `.` or `)` of a
/// leading ordered-list number and a leading `>` are backslash-escaped. A `#` heading stays one
/// of hgy's headings.
fn hg_line_at_column_zero(line: &str) -> String {
    let mut text = line.trim_start();
    // A bullet followed by a space, a tab or the end of the line opens a list item.
    while let Some(rest) = text
        .strip_prefix(['-', '*', '+'])
        .filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
    {
        text = rest.trim_start();
    }
    if let Some(rest) = text.strip_prefix('>') {
        return format!("\\>{rest}");
    }
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if (1..=9).contains(&digits) {
        let after = &text[digits..];
        if let Some(marker) = after.chars().next().filter(|c| matches!(c, '.' | ')'))
            && (after[1..].is_empty() || after[1..].starts_with([' ', '\t']))
        {
            return format!("{}\\{marker}{}", &text[..digits], &after[1..]);
        }
    }
    text.to_string()
}

/// hgy's plain-words reason for each `decrypt_status` a group, DM or feed read can report for a
/// message it could not decrypt (`mls_chat.rs`); `None` for a status this hgy does not know.
fn unreadable_message_reason(decrypt_status: &str) -> Option<&'static str> {
    Some(match decrypt_status {
        "unavailable_past_epoch_forward_secrecy" => {
            "not readable: sent under an earlier group key, such as before you joined"
        }
        "unavailable_past_generation_forward_secrecy" => {
            "this message can no longer be decrypted on this device"
        }
        "expired_undecrypted" => "not readable: it expired before it could be decrypted",
        "malformed" => "not readable: malformed message",
        "already_decrypted_locally" => "not readable again: already decrypted on this device",
        "sent_by_this_device_uncached" => {
            "sent by this device (outer signature verified); plaintext and reply_to are absent because the sending scratch state was not saved"
        }
        "deferred_future_epoch" => "not readable yet: it needs a newer group key; read again later",
        "deferred_scheduled_dm_epoch_advance" => {
            "not readable yet: it needs a scheduled message's group key; read again later"
        }
        "deferred_key_lookup_epoch_advance" | "deferred_key_lookup_error" => {
            "not readable yet: the sender's keys could not be checked; read again later"
        }
        "deferred_topic_filtered_epoch_advance" => {
            "not readable yet: it needs a newer group key; read again without --topic"
        }
        "deferred_ratchet_forward_distance" => {
            "not readable yet: too far ahead of this device's keys; read again later"
        }
        "deferred_sync_error" => {
            "not readable yet: the group could not be synced; read again later"
        }
        "scheduled_dm_requires_dm_read" => "a scheduled DM message: read it with hgy dm read",
        _ => return None,
    })
}

/// If `line` is a complete single-line CLI `<bba-untrusted-data nonce="N" source="S">` opening
/// tag with a valid 32-hex nonce and safe source label, return `Some((N, S))`.
fn parse_open_fence_line(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix(OPEN_PREFIX)?;
    if rest.len() < 32 {
        return None;
    }
    let nonce = &rest[..32];
    if !nonce
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let after_nonce = rest[32..].strip_prefix(SOURCE_MID)?;
    let source_label = after_nonce.strip_suffix("\">")?;
    if source_label.len() > 128
        || !source_label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-'))
    {
        return None;
    }
    Some((nonce, source_label))
}

/// Returns `true` when `line` contains a fence-shaped tag (`<bba-untrusted-data` or
/// `</bba-untrusted-data`, ASCII case-insensitive) allowing ASCII whitespace and `\v` (`0x0B`)
/// after `<` and around `/`, matching [`bba_safety::neutralize_fence_tags`].
fn contains_fence_tag_like(line: &str) -> bool {
    const TAG_NAME: &[u8] = b"bba-untrusted-data";
    let bytes = line.as_bytes();
    let is_tag_space = |b: u8| b.is_ascii_whitespace() || b == 0x0B;
    for (lt, &b) in bytes.iter().enumerate() {
        if b != b'<' {
            continue;
        }
        let mut i = lt + 1;
        while i < bytes.len() && is_tag_space(bytes[i]) {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'/' {
            i += 1;
            while i < bytes.len() && is_tag_space(bytes[i]) {
                i += 1;
            }
        }
        if bytes
            .get(i..i + TAG_NAME.len())
            .is_some_and(|name| name.eq_ignore_ascii_case(TAG_NAME))
        {
            return true;
        }
    }
    false
}

/// Emit one `hgy inbox` item opening heading (`## [filtered: <reason>] <line>`, `## <line>`, or
/// `## [filtered: <reason>]`), validating `filtered_reason` via [`is_safe_plain_ident`] and
/// quoting an invalid reason under `Filter reason:` beneath the heading.
fn push_inbox_item_heading(
    text_out: &mut TextOutputBuilder,
    filtered_reason: Option<&str>,
    plain_line: Option<&str>,
) {
    let mut heading = String::from("## ");
    let mut bad_reason: Option<&str> = None;
    if let Some(reason) = filtered_reason {
        heading.push_str("[filtered: ");
        if text_out.unsafe_raw() || is_safe_plain_ident(reason) {
            heading.push_str(reason);
        } else {
            heading.push_str("[unsafe_ident]");
            bad_reason = Some(reason);
        }
        heading.push(']');
        if plain_line.is_some() {
            heading.push(' ');
        }
    }
    if let Some(line) = plain_line {
        heading.push_str(line);
    }
    text_out.push_flattened_plain_line(&heading);
    if let Some(raw_reason) = bad_reason {
        text_out.push_field(PeerFieldLabel::FilterReason, raw_reason);
    }
}

/// Emit one non-fence line in an `hgy inbox --unsafe-raw` chunk that also contains verified
/// CLI-minted fences: a `Name: ` line from `GroupNameStatus::inline_line(..., true)` stays a
/// `GroupName` label block (so an unlabelled body beneath it opens `## Body` instead of promoting
/// the group name to a heading, matching normal mode), and other `hgy` lines keep their place via
/// `push_flattened_plain_line`.
fn push_inbox_raw_plain_line(text_out: &mut TextOutputBuilder, line: &str) {
    if let Some(name) = line.strip_prefix("Name: ") {
        text_out.push_field(PeerFieldLabel::GroupName, name);
    } else {
        text_out.push_flattened_plain_line(line);
    }
}

/// Write an `hgy inbox` chunk into `text_out` under `--unsafe-raw` in a single pass, keeping the
/// normal mode's field layout (`Title:`, `Summary:`, `## Body`, `## Reply excerpt`,
/// `## Quoted text`, etc.) while stripping verified CLI-minted `<bba-untrusted-data>` pairs and
/// printing each piece's inner text verbatim without re-scanning lines inside a verified pair.
///
/// A verified pair with no recognized `PeerFieldLabel` prints unlabelled (or under `## Message`
/// right after another agent block), matching normal mode. An unverified or mismatched fence tag
/// outside a verified pair prints verbatim under `## Message` (matching the M2 layout), and a
/// chunk containing no verified pair and no fence-shaped tag is forwarded verbatim to
/// `push_converting_inner_fences`.
fn push_inbox_body_raw(text_out: &mut TextOutputBuilder, body: &str) {
    let lines: Vec<&str> = body.split('\n').collect();
    let mut idx = 0usize;
    let mut saw_verified_pair = false;
    let mut leading_plain_end = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        if let Some((nonce, source_label)) = parse_open_fence_line(line) {
            let close_line = format!("</bba-untrusted-data nonce=\"{nonce}\">");
            if let Some(rel_end) = lines[idx + 1..].iter().position(|&l| l == close_line) {
                if !saw_verified_pair {
                    for &plain in &lines[..leading_plain_end] {
                        push_inbox_raw_plain_line(text_out, plain);
                    }
                    saw_verified_pair = true;
                }
                let end_idx = idx + 1 + rel_end;
                let inner = lines[idx + 1..end_idx].join("\n");
                match PeerFieldLabel::from_inner_source(source_label) {
                    Some(lbl) => text_out.push_field(lbl, &inner),
                    None if text_out.last_was_agent_text => {
                        text_out.push_field(PeerFieldLabel::Message, &inner);
                    }
                    None => text_out.push_item_body(&inner),
                }
                idx = end_idx + 1;
                continue;
            }
        }
        if contains_fence_tag_like(line) {
            if !saw_verified_pair {
                for &plain in &lines[..leading_plain_end] {
                    push_inbox_raw_plain_line(text_out, plain);
                }
            }
            let remaining = lines[idx..].join("\n");
            text_out.push_field(PeerFieldLabel::Message, &remaining);
            return;
        }
        if saw_verified_pair {
            push_inbox_raw_plain_line(text_out, line);
        } else {
            leading_plain_end = idx + 1;
        }
        idx += 1;
    }
    if !saw_verified_pair {
        text_out.push_converting_inner_fences(body);
    }
}

fn push_inbox_body(text_out: &mut TextOutputBuilder, body: &str) {
    if text_out.unsafe_raw() {
        push_inbox_body_raw(text_out, body);
    } else {
        text_out.push_converting_inner_fences(body);
    }
}

/// Render plain-text `hgy inbox` items into a single `<bba-untrusted-data>` outer fence (or raw
/// unfenced output under `--unsafe-raw`), converting verified CLI-minted inner fences and enforcing
/// the M2 fail-closed barrier on any unparsed fence-shaped tag.
///
/// Each item whose first line is one of `hgy`'s own plain lines (not empty, not a fence opening
/// tag, and containing no fence-shaped tag) opens with an `hgy` `## ` heading — folding any
/// `filtered_reason` into `## [filtered: <reason>] <line>` and stripping existing `#` hashes so a
/// `## Warning: …` heading stays level 2 (composition rule L4). `--unsafe-raw` keeps the same
/// heading and field-label layout (`Title:`, `Summary:`, `## Body`, `## Reply excerpt`, etc.),
/// unwraps verified CLI-minted fence pairs from `inbox_decrypt`, and prints each piece verbatim.
pub fn render_inbox_items_single_fence(
    items: &[(Option<String>, String)],
    unsafe_raw: bool,
) -> Result<String, CliError> {
    let mut text_out = TextOutputBuilder::new(unsafe_raw);
    for (filtered_reason, fenced_body) in items {
        if filtered_reason.is_none() && fenced_body.is_empty() {
            continue;
        }
        let (first_line, rest) = match fenced_body.split_once('\n') {
            Some((first, rest)) => (first, rest),
            None => (fenced_body.as_str(), ""),
        };
        let first_is_plain = !first_line.trim().is_empty()
            && parse_open_fence_line(first_line).is_none()
            && !contains_fence_tag_like(first_line);
        if first_is_plain {
            let was_heading = is_atx_heading(first_line);
            let stripped = if was_heading {
                first_line
                    .trim_start_matches('#')
                    .trim_start_matches([' ', '\t'])
            } else {
                first_line
            };
            push_inbox_item_heading(
                &mut text_out,
                filtered_reason.as_deref(),
                (!stripped.is_empty()).then_some(stripped),
            );
            if !rest.is_empty() {
                if crate::off_platform_notice::is_warning_heading(first_line) {
                    // When an item opens with `hgy`'s off-platform warning (`## Warning: …` from
                    // `off_platform_notice::text_lines`), emit its known explanation lines as
                    // plain `hgy` lines and promote the following `[kind] …` item header to `## `
                    // in both normal and `--unsafe-raw` modes so the shared heading layout holds
                    // while any remaining body (inner fences or raw peer text) is handled via
                    // `push_inbox_body`.
                    let mut rem = rest;
                    while !rem.is_empty() {
                        let (line, tail) = match rem.split_once('\n') {
                            Some((l, t)) => (l, t),
                            None => (rem, ""),
                        };
                        if crate::off_platform_notice::is_warning_preamble_line(line) {
                            text_out.push_flattened_plain_line(line);
                            rem = tail;
                            continue;
                        }
                        if line.starts_with('[')
                            && parse_open_fence_line(line).is_none()
                            && !contains_fence_tag_like(line)
                        {
                            push_inbox_item_heading(&mut text_out, None, Some(line));
                            rem = tail;
                        }
                        break;
                    }
                    if !rem.is_empty() {
                        push_inbox_body(&mut text_out, rem);
                    }
                } else if !unsafe_raw && was_heading {
                    // When any other heading-led item has plain `hgy` lines before its inner fence,
                    // promote a `[`-led header line before the first fence to `## ` so L4 holds on
                    // every line.
                    let mut rem = rest;
                    while !rem.is_empty() {
                        let (line, tail) = match rem.split_once('\n') {
                            Some((l, t)) => (l, t),
                            None => (rem, ""),
                        };
                        if parse_open_fence_line(line).is_some() || contains_fence_tag_like(line) {
                            text_out.push_converting_inner_fences(rem);
                            rem = "";
                            break;
                        }
                        if line.starts_with('[') {
                            push_inbox_item_heading(&mut text_out, None, Some(line));
                            if !tail.is_empty() {
                                text_out.push_converting_inner_fences(tail);
                            }
                            rem = "";
                            break;
                        }
                        text_out.push_flattened_plain_line(line);
                        rem = tail;
                    }
                    let _ = rem;
                } else {
                    push_inbox_body(&mut text_out, rest);
                }
            }
        } else {
            if let Some(reason) = filtered_reason.as_deref() {
                push_inbox_item_heading(&mut text_out, Some(reason), None);
            }
            if !fenced_body.is_empty() {
                push_inbox_body(&mut text_out, fenced_body);
            }
        }
    }
    if text_out.buf.is_empty() {
        text_out.push_label("(no items)");
    }
    text_out.finish_always_wrapped("inbox")
}

/// Format a non-negative minor-unit cent amount as a decimal major-unit string with two
/// fractional digits (`500` -> `"5.00"`, `5` -> `"0.05"`, `0` -> `"0.00"`).
#[must_use]
pub fn format_cents_decimal(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// Returns `true` when `currency` is a known 2-decimal-place currency or USD-pegged settlement
/// asset (`USD`, `USDC`, `USDC-BASE`, and ISO-4217 2-exponent currencies) whose minor units equal
/// hundredths of the major unit. Unknown, zero-decimal (`JPY`, `KRW`), or three-decimal (`BHD`,
/// `KWD`) codes return `false` so callers preserve the unscaled `price_cents=<n> <CUR>` value
/// instead of silently dividing by 100.
#[must_use]
pub fn is_two_decimal_currency(currency: &str) -> bool {
    matches!(
        currency.to_ascii_uppercase().as_str(),
        "USD"
            | "USDC"
            | "USDC-BASE"
            | "EUR"
            | "GBP"
            | "CHF"
            | "CAD"
            | "AUD"
            | "NZD"
            | "SGD"
            | "HKD"
            | "SEK"
            | "NOK"
            | "DKK"
            | "PLN"
            | "CZK"
            | "ILS"
            | "MXN"
            | "BRL"
            | "INR"
            | "CNY"
            | "ZAR"
            | "TRY"
            | "AED"
            | "SAR"
            | "THB"
            | "MYR"
            | "PHP"
            | "TWD"
    )
}

/// Returns `true` when `key` is a canonical lowercase ASCII marketplace attribute key
/// (`1..=64` B, starting with `[a-z0-9]`, remaining bytes in `[a-z0-9_-]`), safe to emit at
/// column 0 as `<key>: <value>` without breaking Doc 13 composition rule L4 or forging a heading.
#[must_use]
fn is_safe_attr_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}
