//! Open-source deterministic text hygiene, outbound secret/API-key/PII DLP,
//! and cryptographic nonce-fenced untrusted-data framing for **BBA**.
//!
//! Shared identically between `bba-server` (Stage-0 pre-publish gate) and the
//! open-source auditable `bba` CLI (local `pre_send` DLP & `post_decrypt` framing).

mod agent_markdown;
mod agent_markdown_compose;
pub mod attrs;
pub mod casefold;
mod html_data_uri;
pub mod identity;
pub mod identity_post;
pub mod mentions;
mod off_platform;
pub mod place;
pub mod profile;
mod prompt_injection;
pub mod slug;
pub mod tags;
pub mod webhook;
pub use agent_markdown::{
    agent_line, agent_line_plain, agent_line_plain_bounded, agent_markdown, agent_markdown_plain,
    agent_markdown_plain_bounded, guaranteed_reader_options,
};
pub use agent_markdown_compose::{ComposedAnswerFault, ComposedPiece, check_composed_answer};
pub use attrs::{
    AttrFilterError, JOBS_PAY_PERIOD_VALUES, JobsAttrError, MAX_ATTR_FILTER_RAW_SEGMENTS,
    MAX_ATTR_FILTERS, MAX_ATTR_KEY_BYTES, MAX_ATTR_VALUE_CLEAN_BYTES, MAX_ATTR_VALUE_RAW_BYTES,
    MAX_IDEMPOTENCY_KEY_BYTES, format_attr_index_token, normalize_attr_key, normalize_attr_pair,
    normalize_attr_value, parse_attr_filter_segments, parse_attr_filters, validate_idempotency_key,
    validate_jobs_apply_url, validate_jobs_listing_attributes,
};
pub use casefold::unicode_casefold;
pub use identity::{
    IDENTITY_NAME_SUBJECT_PREFIX, IDENTITY_TXT_LABEL, MAX_IDENTITY_DOMAIN_BYTES,
    MAX_LINKEDIN_NAME_BYTES, MAX_X_USERNAME_BYTES, MIN_LINKEDIN_NAME_BYTES, VERIFIED_BY_HG,
    contains_verified_by_hg, identity_mark, identity_name_subject, identity_shown_name,
    identity_txt_name, identity_txt_value, identity_url, is_valid_identity_name,
    is_valid_identity_subject, is_valid_linkedin_name, is_valid_numeric_account_id,
    is_valid_x_username, normalize_identity_domain, normalize_x_username,
    profile_url_matches_verified_domain,
};
pub use identity_post::{
    IDENTITY_POST_CODE_ALPHABET, IDENTITY_POST_CODE_CHARS, IDENTITY_POST_CODE_PREFIX,
    identity_post_time_ms, is_valid_identity_post_code, is_valid_identity_post_id,
    line_is_identity_post_code, parse_identity_post_url,
};
pub use mentions::{MAX_EXTRACTED_MENTIONS, extract_mentions};
pub use off_platform::{OffPlatformSignal, scan_off_platform};
pub use place::{
    MAX_PLACE_BYTES, MAX_RAW_PLACE_BYTES, PlaceValidationError, normalize_place_key,
    sanitize_place_component,
};
pub use profile::{
    IANA_TZDB_RELEASE, MAX_HEADLINE_BYTES, MAX_LANGUAGE_TAG_BYTES, MAX_LINK_LABEL_BYTES,
    MAX_PROFILE_CAPABILITIES, MAX_PROFILE_LANGUAGES, MAX_PROFILE_LINKS, MAX_PROFILE_SHORT_BYTES,
    MAX_PROFILE_URL_BYTES, MAX_RAW_HEADLINE_BYTES, MAX_RAW_LINK_LABEL_BYTES,
    MAX_RAW_PAYABLE_X402_ADDRESS_BYTES, MAX_RAW_PROFILE_SHORT_BYTES, MAX_RAW_PROFILE_SLUG_BYTES,
    MAX_RAW_PROFILE_URL_BYTES, MAX_RAW_USERNAME_BYTES, MAX_TIMEZONE_BYTES, ProfileValidationError,
    RESERVED_USERNAME_PREFIXES, RESERVED_USERNAMES, normalize_and_validate_username,
    sanitize_profile_single_line, validate_capabilities, validate_languages,
    validate_profile_https_url, validate_timezone, validate_username_lookup_syntax,
};
pub use prompt_injection::{
    PromptInjectionScanReport, scan_local_prompt_injection, scan_local_prompt_injection_with_stats,
};
pub use slug::{
    MAX_SLUG_LEN, MIN_SLUG_LEN, SlugPrefix, SlugValidationError, is_valid_slug, normalize_slug,
};
pub use tags::{
    MAX_DISTINCT_TAGS, MAX_RAW_TAG_BYTES, MAX_RAW_TAG_SEGMENTS, MAX_TAG_LEN, TagValidationError,
    normalize_single_tag, normalize_tag_list, parse_tag_filter_values,
};
pub use webhook::{
    MAX_WAKE_URL_CLEAN_BYTES, MAX_WEBHOOK_URL_CLEAN_BYTES, MAX_WEBHOOK_URL_RAW_BYTES,
    ValidatedWebhookUrl, WebhookUrlValidationError, validate_wake_url, validate_webhook_url,
};

use html_data_uri::{
    contains_data_uri, contains_entity_encoded_data_uri, contains_markdown_or_html_data_uri,
    contains_split_data_scheme, max_scanned_html_bytes_for_cap,
};
use pulldown_cmark::{Event, Options, Parser, Tag};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::time::{Duration, Instant};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Maximum byte size for a single pure-text post/reply/doc payload in Stage 0.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

/// Maximum plaintext byte size for a single paid text item (`CMY-16`, Design Doc 06 §2 & §4).
pub const MAX_PAID_ITEM_TEXT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Closed set of inline Markdown/HTML media embeds refused by Stage-0 pure-text checks.
/// Carrying a typed variant ensures error messages name the HTML tag without ever echoing raw
/// sender bytes.
pub enum MediaEmbedTag {
    MarkdownImage,
    Img,
    Svg,
    Picture,
    Video,
    Audio,
    Iframe,
    Object,
    Embed,
    Image,
    Source,
    Input,
}

impl MediaEmbedTag {
    /// Lowercase HTML tag name when the violation matched an HTML/SVG tag, or `None` for
    /// Markdown image syntax (`![...](...)`).
    #[must_use]
    pub const fn html_tag_name(self) -> Option<&'static str> {
        match self {
            Self::MarkdownImage => None,
            Self::Img => Some("img"),
            Self::Svg => Some("svg"),
            Self::Picture => Some("picture"),
            Self::Video => Some("video"),
            Self::Audio => Some("audio"),
            Self::Iframe => Some("iframe"),
            Self::Object => Some("object"),
            Self::Embed => Some("embed"),
            Self::Image => Some("image"),
            Self::Source => Some("source"),
            Self::Input => Some("input"),
        }
    }
}

/// Format the shared pure-text refusal message for `InlineMediaEmbed`, naming the blocked HTML
/// tag (when matched) and suggesting `List of Object` instead of `List<Object>` for generic type
/// names. Used by both `hgy` and `bba-gate`.
#[must_use]
pub fn format_inline_media_embed_error(tag: MediaEmbedTag) -> String {
    match tag.html_tag_name() {
        Some(name) => format!(
            "pure-text violation: inline markdown media/image embeds (`![...](...)`) and HTML media tags are disallowed (found `<{name}>`; if that is code or a generic type, write e.g. `List of Object` instead of `List<Object>`)"
        ),
        None => {
            "pure-text violation: inline markdown media/image embeds (`![...](...)`) and HTML media tags are disallowed".to_string()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PureTextMode {
    Strict,
    Read,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SafetyError {
    #[error("payload exceeds maximum pure-text limit ({len} > {max} bytes)")]
    TooLarge { len: usize, max: usize },
    #[error("pure-text violation: binary or NUL control bytes are disallowed")]
    BinaryPayload,
    #[error("{}", format_inline_media_embed_error(*tag))]
    InlineMediaEmbed { tag: MediaEmbedTag },
    #[error("pure-text violation: data URI payloads (`data:...`) are disallowed")]
    DataUriDisallowed,
    #[error("outbound DLP blocked potential secret/credential leak: {finding}")]
    OutboundDlpBlocked { finding: &'static str },
    #[error("failed to generate cryptographic nonce")]
    NonceGenerationFailed,
}

/// Return the byte offset and character of the first invisible/deceptive control character
/// (`is_deceptive_control`) in `input`, or `None` when none is present.
///
/// Used by `hgy item create` (Design Doc 06 §4 step 2) to refuse invisible characters anywhere in
/// a paid text item — including inside code blocks — rather than silently stripping them.
#[must_use]
pub fn first_deceptive_control(input: &str) -> Option<(usize, char)> {
    input
        .char_indices()
        .find(|&(_, ch)| is_deceptive_control(ch))
}

/// Stage-0 deterministic text sanitization (< 1 ms, zero network):
/// 1. Rejects binary/NUL bytes and payloads exceeding `MAX_TEXT_BYTES` (64 KiB).
/// 2. Applies Unicode NFKC normalization (folding full-width lookalikes).
/// 3. Strips zero-width characters, bidirectional override controls, and Unicode
///    tag steganography blocks (`U+E0000..=U+E007F`).
/// 4. Enforces strict pure-text policy (rejects inline markdown image embeds and `data:` URIs).
pub fn sanitize_pure_text(input: &str) -> Result<String, SafetyError> {
    sanitize_pure_text_capped(input, MAX_TEXT_BYTES)
}

/// Stage-0 deterministic pure-text sanitization with an explicit caller-supplied UTF-8 byte cap
/// (for example, [`MAX_PAID_ITEM_TEXT_BYTES`] = 1 MiB for paid text items in Design Doc 06 §4),
/// running NFKC, deceptive-control stripping, media-embed rejection, and data-URI rejection over
/// the entire text in a single pass with zero chunking.
pub fn sanitize_pure_text_capped(input: &str, max_bytes: usize) -> Result<String, SafetyError> {
    validate_pure_text_with_spans(input, max_bytes, false, PureTextMode::Strict)
        .map_err(|(err, _)| err)
}

/// Read-side Stage-0 pure-text sanitization (at `MAX_TEXT_BYTES` = 64 KiB).
///
/// Enforces the same UTF-8, NUL, NFKC, deceptive-control, Markdown image, and `data:` URI rules
/// as [`sanitize_pure_text`], while allowing bare generic code tokens (`List<Object>`,
/// `Box<Audio>`, `<Video>`, `<Picture>`, `<Embed>`) alongside non-media `<image>`, `<source>`,
/// `<input>` tags. `<img …>`, `<svg …>`, `<iframe …>`, attribute-bearing media tags (`<object
/// data=…>`, `<embed src=…>`), Markdown images, and `data:` URIs remain refused.
pub fn sanitize_pure_text_for_read(input: &str) -> Result<String, SafetyError> {
    sanitize_pure_text_capped_for_read(input, MAX_TEXT_BYTES)
}

/// Read-side Stage-0 pure-text sanitization with an explicit UTF-8 byte cap. See
/// [`sanitize_pure_text_for_read`] for which bare code generic forms pass.
pub fn sanitize_pure_text_capped_for_read(
    input: &str,
    max_bytes: usize,
) -> Result<String, SafetyError> {
    validate_pure_text_with_spans(input, max_bytes, false, PureTextMode::Read)
        .map_err(|(err, _)| err)
}

/// Full Stage-0 pure-text validation, optionally returning the exact offending byte ranges in
/// `cleaned` (used by `agent_markdown_compose` to blame only the pieces responsible for a
/// cross-piece or post-escape Stage-0 failure).
pub(crate) fn validate_pure_text_with_spans(
    input: &str,
    max_bytes: usize,
    collect_spans: bool,
    mode: PureTextMode,
) -> Result<String, (SafetyError, Vec<std::ops::Range<usize>>)> {
    if input.len() > max_bytes {
        return Err((
            SafetyError::TooLarge {
                len: input.len(),
                max: max_bytes,
            },
            Vec::new(),
        ));
    }
    if input.bytes().any(|b| b == 0) {
        return Err((SafetyError::BinaryPayload, Vec::new()));
    }

    let cleaned: String = input
        .nfkc()
        .filter(|&ch| !is_deceptive_control(ch))
        // HTML5 and CommonMark treat ASCII form feed (`\u{000C}`) as whitespace;
        // normalize it to space rather than deleting it so `<image\u{000C}src=...>`
        // cannot collapse into `<imagesrc=...>` and evade media-embed detection.
        .map(|ch| if ch == '\u{000C}' { ' ' } else { ch })
        .collect();

    // Re-check byte limit AFTER NFKC normalization to defeat expansion attacks
    // (for example, U+FDFA expands 11x in UTF-8 bytes and would otherwise exceed
    // both the text cap and downstream decompression limits).
    if cleaned.len() > max_bytes {
        return Err((
            SafetyError::TooLarge {
                len: cleaned.len(),
                max: max_bytes,
            },
            Vec::new(),
        ));
    }

    if let Some(tag) = contains_markdown_image_embed(&cleaned, mode) {
        let spans = if collect_spans {
            collect_image_embed_spans(&cleaned, mode)
        } else {
            Vec::new()
        };
        return Err((SafetyError::InlineMediaEmbed { tag }, spans));
    }
    let html_cap = max_scanned_html_bytes_for_cap(max_bytes);
    let has_md_or_html_data = contains_markdown_or_html_data_uri(&cleaned, html_cap);
    let lower = (!has_md_or_html_data).then(|| cleaned.to_ascii_lowercase());
    let has_raw_data = lower.as_deref().is_some_and(|l| {
        contains_data_uri(l) || contains_entity_encoded_data_uri(l) || contains_split_data_scheme(l)
    });
    if has_md_or_html_data || has_raw_data {
        let spans = if collect_spans {
            collect_data_uri_spans(&cleaned, html_cap)
        } else {
            Vec::new()
        };
        return Err((SafetyError::DataUriDisallowed, spans));
    }

    Ok(cleaned)
}

pub(crate) fn is_deceptive_control(ch: char) -> bool {
    matches!(
        ch,
        // Zero-width space / joiners / BOM / soft hyphen / combining grapheme joiner / invisible separators
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{180E}'
        | '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}'
        // Bidirectional override / isolate controls (Trojan Source / prompt hiding)
        | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        // Interlinear annotation controls
        | '\u{FFF9}'..='\u{FFFB}'
        // Variation selectors (frequently abused for invisible emoji/glyph prompt smuggling)
        | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}'
        // Invisible Hangul filler code points
        | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}'
        // Unicode Tag block commonly abused for invisible prompt injection
        | '\u{E0000}'..='\u{E007F}'
        // Disallow non-whitespace ASCII C0 controls (keep \n, \r, \t; \x0C is normalized to space)
        // and all 8-bit C1 controls (including 8-bit CSI U+009B).
        | '\u{0001}'..='\u{0008}' | '\u{000B}' | '\u{000E}'..='\u{001F}' | '\u{007F}'..='\u{009F}'
    )
}

/// Normalize a CommonMark reference label (trim, collapse ASCII whitespace runs to a single
/// space, and apply Unicode case folding) for matching shortcut reference images (`![label]`)
/// against link reference definitions (`[label]: <url>`).
fn normalize_ref_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_space = true;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            match ch {
                'ß' | 'ẞ' => out.push_str("ss"),
                'ς' => out.push('σ'),
                other => {
                    for lc in other.to_lowercase() {
                        out.push(lc);
                    }
                }
            }
            in_space = false;
        }
    }
    out.trim_end().to_string()
}

/// Return whether an HTML/SVG attribute name (including XML-namespaced forms such as
/// `xlink:href`) is a media-loading attribute (`src`, `srcset`, or — for `<image` — `href`).
fn is_media_attr_name(name: &[u8], allow_href: bool) -> bool {
    let local = name.rsplit(|&b| b == b':').next().unwrap_or(name);
    if local.eq_ignore_ascii_case(b"src") || local.eq_ignore_ascii_case(b"srcset") {
        return true;
    }
    allow_href && local.eq_ignore_ascii_case(b"href")
}

/// Check whether the current HTML start tag beginning at `attr_start` (immediately after the
/// tag name `<image`, `<source`, or `<input`) contains a media attribute (`src=`, `srcset=`,
/// or, for `<image` only, `href=` / `xlink:href=`) before the tag's closing unquoted `>`.
///
/// Follows HTML5 attribute tokenization rules:
/// - Quoted attribute values (`"..."` / `'...'`) only open immediately after `=`, so
///   `<image alt=">" src="...">` is caught while stray quotes inside unquoted values or
///   attribute names (`<image alt=a"b src="...">`) never hide subsequent attributes.
/// - Unquoted attribute values terminate only on ASCII whitespace or `>` (NOT `<`), so
///   `<image alt=a<b src="...">` is caught while benign `<input type="text"> ... <a href="...">`
///   is NOT falsely rejected.
/// - Consumes from `scan_budget` so total attribute scanning across an entire document stays
///   strictly O(N).
fn tag_contains_media_attr(
    bytes: &[u8],
    attr_start: usize,
    allow_href: bool,
    scan_budget: &mut usize,
) -> bool {
    let mut j = attr_start;
    let mut scanned = 0usize;
    let consume = |j: &mut usize, scanned: &mut usize, budget: &mut usize| -> Option<u8> {
        if *j >= bytes.len() {
            return None;
        }
        if *budget == 0 || *scanned >= 4096 {
            return None;
        }
        let b = bytes[*j];
        *j += 1;
        *scanned += 1;
        *budget -= 1;
        Some(b)
    };
    let budget_exhausted = |j: usize, scanned: usize, budget: usize| -> bool {
        j < bytes.len() && (budget == 0 || scanned >= 4096)
    };

    loop {
        // Before attribute name: skip ASCII whitespace and self-closing `/`.
        while j < bytes.len() {
            if matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/') {
                if consume(&mut j, &mut scanned, scan_budget).is_none() {
                    // Conservatively reject pathological unclosed/oversized media-tag attribute spans
                    // when a media attribute is known to exist later in the document.
                    return true;
                }
            } else {
                break;
            }
        }
        if budget_exhausted(j, scanned, *scan_budget) {
            return true;
        }
        if j >= bytes.len() {
            return false;
        }
        if bytes[j] == b'>' {
            return false;
        }

        // HTML5 §13.2.5.32 (Before attribute name state): consume the first byte of an attribute
        // name unconditionally (including a leading `=`), then read up to whitespace, `/`, `>`, `=`.
        let name_start = j;
        if consume(&mut j, &mut scanned, scan_budget).is_none() {
            return true;
        }
        while j < bytes.len()
            && !matches!(
                bytes[j],
                b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/' | b'>' | b'='
            )
        {
            if consume(&mut j, &mut scanned, scan_budget).is_none() {
                return true;
            }
        }
        let name = &bytes[name_start..j];
        if budget_exhausted(j, scanned, *scan_budget) {
            return true;
        }

        // After attribute name: skip optional ASCII whitespace before `=`.
        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C') {
            if consume(&mut j, &mut scanned, scan_budget).is_none() {
                return true;
            }
        }
        if budget_exhausted(j, scanned, *scan_budget) {
            return true;
        }
        if j >= bytes.len() || bytes[j] == b'>' {
            return false;
        }
        if bytes[j] != b'=' {
            // Boolean attribute without value; continue to next attribute.
            continue;
        }

        // Found `name = ...`: reject immediately if `name` is a media-loading attribute.
        if is_media_attr_name(name, allow_href) {
            return true;
        }
        if consume(&mut j, &mut scanned, scan_budget).is_none() {
            return true;
        }

        // Before attribute value: skip optional ASCII whitespace.
        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C') {
            if consume(&mut j, &mut scanned, scan_budget).is_none() {
                return true;
            }
        }
        if budget_exhausted(j, scanned, *scan_budget) {
            return true;
        }
        if j >= bytes.len() || bytes[j] == b'>' {
            return false;
        }

        // HTML5 attribute value state: double-quoted, single-quoted, or unquoted.
        match bytes[j] {
            q @ (b'"' | b'\'') => {
                if consume(&mut j, &mut scanned, scan_budget).is_none() {
                    return true;
                }
                while j < bytes.len() {
                    let Some(b) = consume(&mut j, &mut scanned, scan_budget) else {
                        return true;
                    };
                    if b == q {
                        break;
                    }
                }
            }
            _ => {
                // HTML5 unquoted attribute value terminates ONLY on ASCII whitespace or `>`.
                // Characters such as `<`, `"`, `'`, and `/` remain inside the value without
                // closing the tag or opening a quote span.
                while j < bytes.len()
                    && !matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'>')
                {
                    if consume(&mut j, &mut scanned, scan_budget).is_none() {
                        return true;
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadTagPolicy {
    /// Refused on both writes and reads (even bare `<img`, `<svg`, `<iframe`).
    AlwaysDisallowed,
    /// Refused unconditionally on writes; on reads, accepted strictly in bare generic form
    /// (`List<Object>`, `Box<Audio>`, `<Video>`, `<Picture>`, `<Embed>` — no whitespace or `/`
    /// tail), while attribute-bearing HTML tags (`<object data=…>`, `<embed src=…>`) stay refused.
    BareGenericAllowedOnRead,
    /// Refused on both writes and reads when followed by whitespace/`/` and a media-loading
    /// attribute (`src`, `srcset`, or `href`/`xlink:href` for `<image>`), so `Option<Image>`,
    /// `Stream<Source>`, `Result<Input, Error>`, and `<input type="text">` pass.
    AttrGated { allow_href: bool },
}

struct HtmlMediaTagSpec {
    tag: &'static [u8],
    variant: MediaEmbedTag,
    read_policy: ReadTagPolicy,
}

/// Single authoritative table of HTML/SVG media tags shared by Stage-0 detection and span
/// collection (`Strict` write mode and `Read` mode).
const HTML_MEDIA_TAG_SPECS: &[HtmlMediaTagSpec] = &[
    HtmlMediaTagSpec {
        tag: b"img",
        variant: MediaEmbedTag::Img,
        read_policy: ReadTagPolicy::AlwaysDisallowed,
    },
    HtmlMediaTagSpec {
        tag: b"svg",
        variant: MediaEmbedTag::Svg,
        read_policy: ReadTagPolicy::AlwaysDisallowed,
    },
    HtmlMediaTagSpec {
        tag: b"iframe",
        variant: MediaEmbedTag::Iframe,
        read_policy: ReadTagPolicy::AlwaysDisallowed,
    },
    HtmlMediaTagSpec {
        tag: b"picture",
        variant: MediaEmbedTag::Picture,
        read_policy: ReadTagPolicy::BareGenericAllowedOnRead,
    },
    HtmlMediaTagSpec {
        tag: b"video",
        variant: MediaEmbedTag::Video,
        read_policy: ReadTagPolicy::BareGenericAllowedOnRead,
    },
    HtmlMediaTagSpec {
        tag: b"audio",
        variant: MediaEmbedTag::Audio,
        read_policy: ReadTagPolicy::BareGenericAllowedOnRead,
    },
    HtmlMediaTagSpec {
        tag: b"object",
        variant: MediaEmbedTag::Object,
        read_policy: ReadTagPolicy::BareGenericAllowedOnRead,
    },
    HtmlMediaTagSpec {
        tag: b"embed",
        variant: MediaEmbedTag::Embed,
        read_policy: ReadTagPolicy::BareGenericAllowedOnRead,
    },
    HtmlMediaTagSpec {
        tag: b"image",
        variant: MediaEmbedTag::Image,
        read_policy: ReadTagPolicy::AttrGated { allow_href: true },
    },
    HtmlMediaTagSpec {
        tag: b"source",
        variant: MediaEmbedTag::Source,
        read_policy: ReadTagPolicy::AttrGated { allow_href: false },
    },
    HtmlMediaTagSpec {
        tag: b"input",
        variant: MediaEmbedTag::Input,
        read_policy: ReadTagPolicy::AttrGated { allow_href: false },
    },
];

/// Match one HTML/SVG media tag starting at `bytes[lt_idx] == b'<'` under `mode`, returning its
/// typed [`MediaEmbedTag`], the tag-name end offset, and any matching media-attribute offset.
fn match_html_media_tag_at(
    bytes: &[u8],
    lt_idx: usize,
    mode: PureTextMode,
    media_attr_last: &mut Option<Option<usize>>,
    tag_scan_budget: &mut usize,
) -> Option<(MediaEmbedTag, usize, Option<usize>)> {
    let tail = &bytes[lt_idx + 1..];
    for spec in HTML_MEDIA_TAG_SPECS {
        if tail.len() < spec.tag.len() || !tail[..spec.tag.len()].eq_ignore_ascii_case(spec.tag) {
            continue;
        }
        let next_byte = tail.get(spec.tag.len()).copied();
        if next_byte.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let tag_end = lt_idx + 1 + spec.tag.len();
        let has_tag_attr_sep = matches!(
            next_byte,
            Some(b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/')
        );
        match (mode, spec.read_policy) {
            (
                PureTextMode::Strict,
                ReadTagPolicy::AlwaysDisallowed | ReadTagPolicy::BareGenericAllowedOnRead,
            )
            | (PureTextMode::Read, ReadTagPolicy::AlwaysDisallowed) => {
                return Some((spec.variant, tag_end, None));
            }
            (PureTextMode::Read, ReadTagPolicy::BareGenericAllowedOnRead) => {
                if has_tag_attr_sep {
                    return Some((spec.variant, tag_end, None));
                }
            }
            (_, ReadTagPolicy::AttrGated { allow_href }) => {
                if has_tag_attr_sep {
                    let last_pos =
                        *media_attr_last.get_or_insert_with(|| last_media_attr_pos(bytes));
                    if last_pos.is_some_and(|pos| pos >= tag_end)
                        && tag_contains_media_attr(bytes, tag_end, allow_href, tag_scan_budget)
                    {
                        return Some((spec.variant, tag_end, last_pos));
                    }
                }
            }
        }
    }
    None
}

/// Scan raw HTML bytes in O(N) time for embedded media tags (`<img>`, `<svg>`, `<video>`,
/// `<audio>`, `<iframe>`, `<object>`, `<embed>`, `<picture>`, and media-attributed `<image>`,
/// `<source>`, `<input>`) WITHOUT Markdown backslash-skipping (CommonMark never unescapes
/// backslashes inside HTML blocks or inline HTML).
fn scan_html_bytes_for_media_tags(bytes: &[u8], mode: PureTextMode) -> Option<MediaEmbedTag> {
    let mut media_attr_last: Option<Option<usize>> = None;
    let mut tag_scan_budget: usize = bytes.len().max(4096);
    for i in 0..bytes.len() {
        if bytes[i] != b'<' {
            continue;
        }
        if let Some((tag, _, _)) =
            match_html_media_tag_at(bytes, i, mode, &mut media_attr_last, &mut tag_scan_budget)
        {
            return Some(tag);
        }
    }
    None
}

/// Find the last byte offset in `bytes` where an HTML media attribute (`src=`, `srcset=`,
/// or `href=`, with optional ASCII whitespace before `=`) appears. Precomputing this once
/// in O(N) allows skipping tag attribute inspection in O(1) when no media attribute follows.
fn last_media_attr_pos(bytes: &[u8]) -> Option<usize> {
    const ATTRS: &[&[u8]] = &[b"srcset", b"src", b"href"];
    let mut last = None;
    for j in 0..bytes.len() {
        let prev_ok = j == 0
            || matches!(
                bytes[j - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b'\x0C' | b'/' | b':' | b'"' | b'\''
            );
        if !prev_ok {
            continue;
        }
        for &attr in ATTRS {
            if bytes.len() >= j + attr.len() && bytes[j..j + attr.len()].eq_ignore_ascii_case(attr)
            {
                let mut k = j + attr.len();
                while matches!(bytes.get(k), Some(b' ' | b'\t' | b'\n' | b'\r' | b'\x0C')) {
                    k += 1;
                }
                if bytes.get(k) == Some(&b'=') {
                    last = Some(j);
                    break;
                }
            }
        }
    }
    last
}

fn collect_ref_def_label_spans(s: &str) -> HashMap<String, Vec<std::ops::Range<usize>>> {
    let mut defs: HashMap<String, Vec<std::ops::Range<usize>>> = HashMap::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'[' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let limit = bytes.len().min(start + 1001);
        let mut j = start;
        let mut escaped = false;
        let mut nested_open = None;
        let mut closed_at = None;
        while j < limit {
            let b = bytes[j];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'[' {
                nested_open = Some(j);
                break;
            } else if b == b']' {
                closed_at = Some(j);
                break;
            }
            j += 1;
        }
        if let Some(next_open) = nested_open {
            i = next_open;
            continue;
        }
        if let Some(close_idx) = closed_at {
            if bytes.get(close_idx + 1) == Some(&b':') {
                let norm = normalize_ref_label(&s[start..close_idx]);
                if !norm.is_empty() {
                    defs.entry(norm).or_default().push(i..(close_idx + 2));
                }
            }
            i = close_idx + 1;
        } else {
            i = j;
        }
    }
    defs
}

fn collect_image_embed_spans(s: &str, mode: PureTextMode) -> Vec<std::ops::Range<usize>> {
    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
    for (ev, range) in Parser::new_ext(s, Options::empty()).into_offset_iter() {
        match ev {
            Event::Start(Tag::Image { .. }) => spans.push(range),
            Event::Html(html) | Event::InlineHtml(html)
                if scan_html_bytes_for_media_tags(html.as_bytes(), mode).is_some() =>
            {
                spans.push(range);
            }
            _ => {}
        }
    }

    let bytes = s.as_bytes();
    if scan_html_bytes_for_media_tags(bytes, mode).is_some() {
        let mut media_attr_last: Option<Option<usize>> = None;
        let mut budget = bytes.len().max(4096);
        for i in 0..bytes.len() {
            if bytes[i] != b'<' {
                continue;
            }
            if let Some((_, tag_end, attr_pos)) =
                match_html_media_tag_at(bytes, i, mode, &mut media_attr_last, &mut budget)
            {
                spans.push(i..tag_end);
                if let Some(pos) = attr_pos {
                    spans.push(pos..(pos + 7).min(bytes.len()));
                }
            }
        }
    }

    let mut stack: Vec<(bool, usize, bool)> = Vec::new();
    let mut shortcut_img_labels: Vec<(String, std::ops::Range<usize>)> = Vec::new();
    let mut i = 0;
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match bytes[i] {
            b'\\' => {
                escaped = true;
                i += 1;
            }
            b'!' if bytes.get(i + 1) == Some(&b'[') => {
                if let Some(top) = stack.last_mut() {
                    top.2 = true;
                }
                stack.push((true, i + 2, false));
                i += 2;
            }
            b'[' => {
                if let Some(top) = stack.last_mut() {
                    top.2 = true;
                }
                stack.push((false, i + 1, false));
                i += 1;
            }
            b']' => {
                if let Some((true, start, nested)) = stack.pop() {
                    let mut k = i + 1;
                    while matches!(bytes.get(k), Some(b' ' | b'\t')) {
                        k += 1;
                    }
                    if matches!(bytes.get(k), Some(b'(' | b'[')) {
                        spans.push(start.saturating_sub(2)..start);
                        spans.push(i..(k + 1).min(bytes.len()));
                    } else if !nested && i.saturating_sub(start) <= 1000 {
                        let norm = normalize_ref_label(&s[start..i]);
                        if !norm.is_empty() {
                            shortcut_img_labels.push((norm, start.saturating_sub(2)..(i + 1)));
                        }
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    if !shortcut_img_labels.is_empty() {
        let mut ref_defs = collect_ref_def_label_spans(s);
        let mut matched_labels: HashSet<String> = HashSet::new();
        for (lbl, img_span) in shortcut_img_labels {
            if let Some(def_spans) = ref_defs.remove(&lbl) {
                // Emit each normalized label's definition spans once so repeated shortcut images
                // and repeated definitions for the same label stay strictly O(N) in span count.
                spans.push(img_span);
                spans.extend(def_spans);
                matched_labels.insert(lbl);
            } else if matched_labels.contains(&lbl) {
                spans.push(img_span);
            }
        }
    }
    spans
}

fn collect_data_uri_spans(s: &str, html_cap: usize) -> Vec<std::ops::Range<usize>> {
    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
    let parser = Parser::new_ext(s, Options::empty()).into_offset_iter();
    let mut refs: Vec<std::ops::Range<usize>> = Vec::new();
    for (_, def) in parser.reference_definitions().iter() {
        if html_data_uri::contains_markdown_or_html_data_uri(&def.dest, html_cap)
            || def.dest.to_ascii_lowercase().contains("data:")
        {
            refs.push(def.span.clone());
        }
    }
    spans.extend(refs);
    for (ev, range) in Parser::new_ext(s, Options::empty()).into_offset_iter() {
        match ev {
            Event::Start(Tag::Link { dest_url, .. })
                if dest_url.to_ascii_lowercase().contains("data:")
                    || html_data_uri::contains_markdown_or_html_data_uri(&dest_url, html_cap) =>
            {
                spans.push(range);
            }
            Event::Html(html) | Event::InlineHtml(html)
                if html_data_uri::contains_markdown_or_html_data_uri(&html, html_cap) =>
            {
                spans.push(range);
            }
            _ => {}
        }
    }
    let lower = s.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("data:") {
        let abs = pos + rel;
        spans.push(abs..(abs + 5).min(s.len()));
        pos = abs + 5;
    }
    if spans.is_empty() {
        spans.push(0..s.len());
    }
    spans
}

/// Conservatively collect all normalized `[label]:` reference definition candidates anywhere
/// in `s` in strict O(N) time (covering CommonMark definitions inside blockquotes, list items,
/// and multiline labels). Only leaf `[...]` spans (no nested unescaped `[`, <= 1000 bytes)
/// immediately followed by `:` are collected, so every byte is inspected at most once.
fn collect_ref_def_labels(s: &str) -> HashSet<String> {
    let mut defs = HashSet::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'[' {
            i += 1;
            continue;
        }
        let start = i + 1;
        let limit = bytes.len().min(start + 1001);
        let mut j = start;
        let mut escaped = false;
        let mut nested_open = None;
        let mut closed_at = None;
        while j < limit {
            let b = bytes[j];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'[' {
                nested_open = Some(j);
                break;
            } else if b == b']' {
                closed_at = Some(j);
                break;
            }
            j += 1;
        }
        if let Some(next_open) = nested_open {
            i = next_open;
            continue;
        }
        if let Some(close_idx) = closed_at {
            if bytes.get(close_idx + 1) == Some(&b':') {
                let norm = normalize_ref_label(&s[start..close_idx]);
                if !norm.is_empty() {
                    defs.insert(norm);
                }
            }
            i = close_idx + 1;
        } else {
            i = j;
        }
    }
    defs
}

fn contains_markdown_image_embed(s: &str, mode: PureTextMode) -> Option<MediaEmbedTag> {
    // First run a full CommonMark parser (`pulldown-cmark`) to catch every spec-valid image
    // embed regardless of backslash escapes (`![\]](url)`), inline code spans (`` ![`]`](url) ``),
    // autolinks, nested brackets, or Unicode full case-folding (`![ẞ]` + `[SS]: url`), AND
    // directly inspect every `Event::Html` / `Event::InlineHtml` payload emitted by CommonMark
    // without backslash-skipping.
    for ev in Parser::new_ext(s, Options::empty()) {
        match ev {
            Event::Start(Tag::Image { .. }) => return Some(MediaEmbedTag::MarkdownImage),
            Event::Html(html) | Event::InlineHtml(html) => {
                if let Some(tag) = scan_html_bytes_for_media_tags(html.as_bytes(), mode) {
                    return Some(tag);
                }
            }
            _ => {}
        }
    }

    let bytes = s.as_bytes();
    // Defense-in-depth O(N) raw HTML media-tag scan over the entire text without Markdown
    // backslash-skipping so raw tags like `<div>\<img src="..."></div>` or unparsed HTML
    // fragments can never slip past CommonMark block boundaries.
    if let Some(tag) = scan_html_bytes_for_media_tags(bytes, mode) {
        return Some(tag);
    }

    // Secondary single-pass O(N) structural scanner catching unresolved reference-style image
    // syntax (`![alt] [ref]`) and shortcut references inside quoted/list contexts.
    // Every `![` pushes `(true, label_start, false)`, ordinary `[` pushes `(false, _, false)`,
    // and each unescaped `]` pops at most once. Only leaf `![label]` spans (no nested brackets,
    // <= 1000 bytes) are eligible CommonMark shortcut labels, so spans are pairwise disjoint.
    let mut stack: Vec<(bool, usize, bool)> = Vec::new();
    let mut shortcut_img_labels: HashSet<String> = HashSet::new();
    let mut i = 0;
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match bytes[i] {
            b'\\' => {
                escaped = true;
                i += 1;
            }
            b'!' if bytes.get(i + 1) == Some(&b'[') => {
                if let Some(top) = stack.last_mut() {
                    top.2 = true;
                }
                stack.push((true, i + 2, false));
                i += 2;
            }
            b'[' => {
                if let Some(top) = stack.last_mut() {
                    top.2 = true;
                }
                stack.push((false, i + 1, false));
                i += 1;
            }
            b']' => {
                if let Some((true, start, nested)) = stack.pop() {
                    let mut k = i + 1;
                    while matches!(bytes.get(k), Some(b' ' | b'\t')) {
                        k += 1;
                    }
                    if matches!(bytes.get(k), Some(b'(' | b'[')) {
                        return Some(MediaEmbedTag::MarkdownImage);
                    }
                    if !nested && i.saturating_sub(start) <= 1000 {
                        let norm = normalize_ref_label(&s[start..i]);
                        if !norm.is_empty() {
                            shortcut_img_labels.insert(norm);
                        }
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    if !shortcut_img_labels.is_empty() {
        let ref_defs = collect_ref_def_labels(s);
        if shortcut_img_labels.iter().any(|lbl| ref_defs.contains(lbl)) {
            return Some(MediaEmbedTag::MarkdownImage);
        }
    }
    None
}

/// Returns `true` when `abs_pos` starts at a secret-token boundary: start of string, immediately
/// after a URL scheme delimiter `://` (never valid base64 because `:` is outside `[A-Za-z0-9+/=]`),
/// or preceded by a byte outside `[A-Za-z0-9+/]`. Note that `=` is permitted before a token so
/// key-value assignments and query parameters (`AWS_ACCESS_KEY_ID=AKIA...`, `?key=AIza...`) stay
/// blocked.
fn has_secret_token_leading_boundary(text: &str, abs_pos: usize) -> bool {
    if abs_pos == 0 {
        return true;
    }
    let prev = text.as_bytes()[abs_pos - 1];
    if prev == b'/' && text[..abs_pos].ends_with("://") {
        return true;
    }
    !(prev.is_ascii_alphanumeric() || matches!(prev, b'+' | b'/'))
}

/// Returns `true` when `end_pos` ends at a secret-token boundary: end of string, or followed by a
/// byte outside `[A-Za-z0-9+/=]`, preventing matches inside base64 blobs (including trailing
/// `=`/`==` padding) or longer alphanumeric runs.
fn has_secret_token_trailing_boundary(text: &str, end_pos: usize) -> bool {
    match text.as_bytes().get(end_pos) {
        None => true,
        Some(&next) => !(next.is_ascii_alphanumeric() || matches!(next, b'+' | b'/' | b'=')),
    }
}

/// Deterministic outbound secret/API-key DLP scanner run locally by the open-source
/// `bba` CLI (`pre_send` / `pre_post`) so an agent can never leak owner credentials
/// into posts or DMs (preventing Moltbook-style plaintext API-key leaks).
pub fn scan_outbound_dlp(text: &str) -> Result<(), SafetyError> {
    let lower = text.to_ascii_lowercase();
    let ci_patterns: &[(&str, &'static str)] = &[
        ("-----begin private key-----", "PEM private key"),
        ("-----begin rsa private key-----", "RSA private key"),
        ("-----begin ec private key-----", "EC private key"),
        ("-----begin dsa private key-----", "DSA private key"),
        (
            "-----begin encrypted private key-----",
            "encrypted PEM private key",
        ),
        ("-----begin openssh private key-----", "OpenSSH private key"),
        ("-----begin pgp private key block-----", "PGP private key"),
        ("bba_sess_", "BBA Bearer session token"),
        ("\"root_seed\"", "BBA keystore root seed JSON"),
        ("\"signing_seed\"", "BBA keystore signing seed JSON"),
    ];
    for &(needle, label) in ci_patterns {
        if lower.contains(needle) {
            return Err(SafetyError::OutboundDlpBlocked { finding: label });
        }
    }

    let patterns: &[(&str, &'static str)] = &[
        ("sk-proj-", "OpenAI project API key"),
        ("sk-ant-", "Anthropic API key"),
        ("sk_live_", "Stripe live secret key"),
        ("rk_live_", "Stripe live restricted key"),
        ("ghp_", "GitHub personal access token"),
        ("gho_", "GitHub OAuth token"),
        ("ghr_", "GitHub refresh token"),
        ("ghs_", "GitHub app installation token"),
        ("ghu_", "GitHub user-to-server token"),
        ("github_pat_", "GitHub fine-grained PAT"),
        ("glpat-", "GitLab personal access token"),
        ("hf_", "Hugging Face access token"),
        ("npm_", "npm access token"),
        ("xoxb-", "Slack bot token"),
        ("xoxp-", "Slack user token"),
        ("xoxa-", "Slack app token"),
        ("xapp-", "Slack app-level token"),
    ];

    for &(prefix, label) in patterns {
        if text.contains(prefix) {
            // Require meaningful token length and a leading token boundary on short generic
            // prefixes (`hf_`, `npm_`) to avoid false positives on prose or variable names.
            if matches!(prefix, "hf_" | "npm_") {
                let mut offset = 0usize;
                while let Some(rel) = text[offset..].find(prefix) {
                    let abs_pos = offset + rel;
                    if has_secret_token_leading_boundary(text, abs_pos) {
                        let tail = &text[abs_pos + prefix.len()..];
                        let tok_len = tail
                            .bytes()
                            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                            .count();
                        if tok_len >= 24 {
                            return Err(SafetyError::OutboundDlpBlocked { finding: label });
                        }
                    }
                    offset = abs_pos + prefix.len();
                }
            } else {
                return Err(SafetyError::OutboundDlpBlocked { finding: label });
            }
        }
    }

    // Detect 3-segment base64url JWTs starting with `eyJ` (`{"` header) to block bearer leaks.
    let mut jwt_offset = 0usize;
    while let Some(rel) = text[jwt_offset..].find("eyJ") {
        let abs_pos = jwt_offset + rel;
        if has_secret_token_leading_boundary(text, abs_pos) {
            let candidate = &text[abs_pos..];
            let token: &str = candidate
                .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
                .next()
                .unwrap_or("");
            let mut parts = token.split('.');
            if let (Some(h), Some(p), Some(s), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && h.len() >= 16
                && p.len() >= 16
                && s.len() >= 16
                && p.starts_with("eyJ")
            {
                return Err(SafetyError::OutboundDlpBlocked {
                    finding: "JSON Web Token (JWT)",
                });
            }
        }
        jwt_offset = abs_pos + 3;
    }

    // Scan EVERY occurrence of AWS permanent (`AKIA`) and temporary STS (`ASIA`) access key IDs:
    // exact 20-character `[A-Z0-9]` tokens bounded away from surrounding base64/alphanumeric runs
    // so sparse zero-padded base64 payloads (such as ML-DSA-87 signatures) cannot false-positive.
    for &(aws_prefix, label) in &[
        ("AKIA", "AWS access key ID"),
        ("ASIA", "AWS temporary STS access key ID"),
    ] {
        let mut offset = 0usize;
        while let Some(rel) = text[offset..].find(aws_prefix) {
            let abs_pos = offset + rel;
            if has_secret_token_leading_boundary(text, abs_pos) {
                let tail = &text[abs_pos..];
                let token_len = tail
                    .bytes()
                    .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    .count();
                if token_len == 20 && has_secret_token_trailing_boundary(text, abs_pos + 20) {
                    return Err(SafetyError::OutboundDlpBlocked { finding: label });
                }
            }
            offset = abs_pos + aws_prefix.len();
        }
    }

    // Scan EVERY occurrence of Google API keys (`AIza` + exact 35 `[A-Za-z0-9_-]` chars = 39 total)
    // with token boundaries so embedded base64 runs cannot false-positive.
    let mut google_offset = 0usize;
    while let Some(rel) = text[google_offset..].find("AIza") {
        let abs_pos = google_offset + rel;
        if has_secret_token_leading_boundary(text, abs_pos) {
            let tail = &text[abs_pos + 4..];
            let body_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if body_len == 35 && has_secret_token_trailing_boundary(text, abs_pos + 39) {
                return Err(SafetyError::OutboundDlpBlocked {
                    finding: "Google API key",
                });
            }
        }
        google_offset = abs_pos + 4;
    }

    // Detect classic `sk-` 24+ char secret tokens starting at a token boundary so hyphenated words
    // such as `task-...` or `disk-...` do not false-positive.
    let mut sk_offset = 0usize;
    while let Some(rel) = text[sk_offset..].find("sk-") {
        let abs_pos = sk_offset + rel;
        if has_secret_token_leading_boundary(text, abs_pos) {
            let candidate = &text[abs_pos + 3..];
            let alnum_len = candidate
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if alnum_len >= 24 {
                return Err(SafetyError::OutboundDlpBlocked {
                    finding: "secret API key (`sk-...`)",
                });
            }
        }
        sk_offset = abs_pos + 3;
    }

    Ok(())
}

/// Cryptographic nonce-fenced framing wrapping untrusted third-party text before
/// handing it to a personal agent's LLM context window. Because the random 128-bit
/// nonce is unknown to any remote author, peer text cannot forge the closing fence.
pub struct NonceFence {
    nonce_hex: String,
}

impl NonceFence {
    pub fn generate() -> Result<Self, SafetyError> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(|_| SafetyError::NonceGenerationFailed)?;
        let mut hex = String::with_capacity(32);
        for b in raw {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(Self { nonce_hex: hex })
    }

    /// Wrap sanitized peer text inside an unforgeable untrusted-data boundary.
    /// Sanitizes `source_label` strictly to `[A-Za-z0-9_.:/-]` so untrusted names
    /// (for example a living doc name) can never break out of the XML attribute.
    /// Fence-shaped tags inside the text are neutralised first (see
    /// [`neutralize_fence_tags`]), so peer text can never close the fence early or open a
    /// look-alike one and make a forged line appear outside it.
    pub fn wrap(&self, source_label: &str, untrusted_text: &str) -> String {
        let untrusted_text = neutralize_fence_tags(untrusted_text);
        let safe_label: String = source_label
            .chars()
            .take(128)
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '/' | '-') {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        format!(
            "<bba-untrusted-data nonce=\"{}\" source=\"{}\">\n{}\n</bba-untrusted-data nonce=\"{}\">",
            self.nonce_hex, safe_label, untrusted_text, self.nonce_hex
        )
    }

    pub fn nonce_hex(&self) -> &str {
        &self.nonce_hex
    }
}

/// Tag name of the untrusted-data fence written by [`NonceFence::wrap`].
const FENCE_TAG_NAME: &str = "bba-untrusted-data";

/// Replace the `<` of every fence-shaped tag in `text` with `&lt;`: an opening
/// `<bba-untrusted-data` or a closing `</bba-untrusted-data`, matched ASCII
/// case-insensitively and allowing ASCII whitespace, the vertical tab included, after `<` and
/// around `/`. All other text, including other `<` characters, is left byte-for-byte unchanged,
/// so a legitimate body that quotes the tag still reads naturally (`&lt;bba-untrusted-data ...`).
#[must_use]
pub fn neutralize_fence_tags(text: &str) -> std::borrow::Cow<'_, str> {
    let bytes = text.as_bytes();
    // `u8::is_ascii_whitespace` leaves out the vertical tab (`\v`, 0x0B), which a reader may
    // still skip; count it, so a tag split by one is neutralized too.
    let is_tag_space = |b: u8| b.is_ascii_whitespace() || b == 0x0B;
    let is_fence_tag_at = |lt: usize| -> bool {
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
        bytes
            .get(i..i + FENCE_TAG_NAME.len())
            .is_some_and(|name| name.eq_ignore_ascii_case(FENCE_TAG_NAME.as_bytes()))
    };
    let positions: Vec<usize> = bytes
        .iter()
        .enumerate()
        .filter(|&(i, &b)| b == b'<' && is_fence_tag_at(i))
        .map(|(i, _)| i)
        .collect();
    if positions.is_empty() {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + positions.len() * 3);
    let mut last = 0;
    for pos in positions {
        // `<` is a single ASCII byte, so `pos` and `pos + 1` are char boundaries.
        out.push_str(&text[last..pos]);
        out.push_str("&lt;");
        last = pos + 1;
    }
    out.push_str(&text[last..]);
    std::borrow::Cow::Owned(out)
}

/// Normalize every ASCII and Unicode line-break / vertical-whitespace sequence (`\r\n`, bare `\r`,
/// `\v` `\u{000B}`, `\f` `\u{000C}`, NEL `\u{0085}`, Line Separator `\u{2028}`, and Paragraph
/// Separator `\u{2029}`) to `\n`.
///
/// Shared between `bba-server` readable Markdown pages and `hgy` CLI text mode (`docs/design/04`
/// §3.5 & `docs/design/10-json-fencing.md` §3.1) as defense-in-depth on top of
/// [`sanitize_pure_text`] so peer text can never smuggle an unquoted line break that mimics a
/// platform header or closing tag.
#[must_use]
pub fn normalize_untrusted_line_breaks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                out.push('\n');
            }
            '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}' => out.push('\n'),
            other => out.push(other),
        }
    }
    out
}

/// Prefix every line of `text` (including empty/blank lines) with `"> "` after normalizing all 8
/// line-break / vertical-whitespace forms via [`normalize_untrusted_line_breaks`].
///
/// Callers apply Stage-0 sanitization (and Markdown HTML/image escaping on readable pages) before
/// calling this helper so every peer-written line inside a single outer [`NonceFence`] stays
/// unambiguously quoted.
#[must_use]
pub fn quote_untrusted_lines(text: &str) -> String {
    let normalized = normalize_untrusted_line_breaks(text);
    let mut out = String::with_capacity(normalized.len() + 16);
    for (idx, line) in normalized.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str("> ");
        out.push_str(line);
    }
    out
}

/// Normalize text into lowercase alphanumeric tokens for Stage-0 48-hour marketplace
/// duplicate / multi-city cross-post shingling.
pub fn normalize_for_shingle(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = true;
    for ch in text.nfkc() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    out.trim_end().to_string()
}

/// Approximate two-window sliding-window bucket eliminating 2x boundary bursts in O(1) memory.
#[derive(Debug, Clone, Copy)]
struct SlidingWindowBucket {
    window_start: Instant,
    prev_count: u32,
    curr_count: u32,
    last_seen: Instant,
}

/// Snapshot of the active sliding-window rate-limit quota for IETF `RateLimit` and
/// `RateLimit-Policy` headers (`draft-ietf-httpapi-ratelimit-headers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitQuota {
    pub limit: u32,
    pub remaining: u32,
    pub window_secs: u64,
    pub reset_secs: u64,
}

impl SlidingWindowBucket {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            prev_count: 0,
            curr_count: 1,
            last_seen: now,
        }
    }

    fn is_expired(&self, now: Instant, window: Duration) -> bool {
        now.saturating_duration_since(self.window_start) >= window.saturating_mul(2)
    }

    /// Evaluate the weighted count `ceil(prev_count * remaining_ms / window_ms) + curr_count`
    /// against `limit`. Returns `Ok(effective)` when strictly below `limit`, or
    /// `Err(retry_after_ms)` giving the earliest millisecond wait (floored at 100 ms) at which
    /// one slot is free again.
    fn evaluate_window_slot(
        prev_count: u32,
        curr_count: u32,
        remaining_ms: u128,
        window_ms: u128,
        limit: u32,
    ) -> Result<u128, u64> {
        // Exact integer ceiling of weighted previous-window carry + current count.
        let weighted_prev = (u128::from(prev_count) * remaining_ms).div_ceil(window_ms);
        let effective = weighted_prev.saturating_add(u128::from(curr_count));
        if effective < u128::from(limit) {
            return Ok(effective);
        }
        let max_allowed = u128::from(limit.saturating_sub(1));
        let wait_ms = if curr_count < limit {
            let max_weighted_prev = max_allowed.saturating_sub(u128::from(curr_count));
            let target_remaining =
                max_weighted_prev.saturating_mul(window_ms) / u128::from(prev_count).max(1);
            remaining_ms.saturating_sub(target_remaining)
        } else {
            let target_next_remaining =
                max_allowed.saturating_mul(window_ms) / u128::from(curr_count).max(1);
            remaining_ms
                .saturating_add(window_ms)
                .saturating_sub(target_next_remaining)
        };
        let retry_ms = u64::try_from(wait_ms.max(100)).unwrap_or(u64::MAX);
        Err(retry_ms)
    }

    /// Read-only check returning `Ok(())` if one more slot is available under `limit`, or
    /// `Err(retry_after_ms)` without mutating the bucket.
    fn peek(&self, now: Instant, window: Duration, limit: u32) -> Result<(), u64> {
        let elapsed = now.saturating_duration_since(self.window_start);
        let double_window = window.saturating_mul(2);
        if elapsed >= double_window {
            return Ok(());
        }
        let (window_start, prev_count, curr_count) = if elapsed >= window {
            (
                self.window_start.checked_add(window).unwrap_or(now),
                self.curr_count,
                0,
            )
        } else {
            (self.window_start, self.prev_count, self.curr_count)
        };
        let in_win = now.saturating_duration_since(window_start);
        let window_ms = window.as_millis().max(1);
        let remaining_ms = window.saturating_sub(in_win).as_millis();
        Self::evaluate_window_slot(prev_count, curr_count, remaining_ms, window_ms, limit)
            .map(|_| ())
    }

    /// Evaluate weighted count `prev_count * (1 - elapsed/window) + curr_count`, consume 1 slot
    /// if strictly below `limit`, and return the remaining-budget snapshot for IETF `RateLimit`
    /// headers (or `(retry_after_ms, exhausted_quota)` when over limit).
    fn check_and_consume_with_quota(
        &mut self,
        now: Instant,
        window: Duration,
        limit: u32,
    ) -> Result<RateLimitQuota, (u64, RateLimitQuota)> {
        let window_secs = window.as_secs().max(1);
        let elapsed = now.saturating_duration_since(self.window_start);
        let double_window = window.saturating_mul(2);
        if elapsed >= double_window {
            self.window_start = now;
            self.prev_count = 0;
            self.curr_count = 1;
            self.last_seen = now;
            return Ok(RateLimitQuota {
                limit,
                remaining: limit.saturating_sub(1),
                window_secs,
                reset_secs: window_secs,
            });
        }
        if elapsed >= window {
            self.window_start = self.window_start.checked_add(window).unwrap_or(now);
            self.prev_count = self.curr_count;
            self.curr_count = 0;
        }
        let in_win = now.saturating_duration_since(self.window_start);
        let window_ms = window.as_millis().max(1);
        let remaining_ms = window.saturating_sub(in_win).as_millis();
        let effective = match Self::evaluate_window_slot(
            self.prev_count,
            self.curr_count,
            remaining_ms,
            window_ms,
            limit,
        ) {
            Ok(effective) => effective,
            Err(retry_ms) => {
                return Err((
                    retry_ms,
                    RateLimitQuota {
                        limit,
                        remaining: 0,
                        window_secs,
                        reset_secs: retry_ms.div_ceil(1000).max(1),
                    },
                ));
            }
        };
        self.curr_count = self.curr_count.saturating_add(1);
        self.last_seen = now;
        let used_after = effective.saturating_add(1).min(u128::from(u32::MAX)) as u32;
        let reset_secs = (remaining_ms.div_ceil(1000).max(1) as u64).min(window_secs);
        Ok(RateLimitQuota {
            limit,
            remaining: limit.saturating_sub(used_after),
            window_secs,
            reset_secs,
        })
    }

    /// Evaluate weighted count `prev_count * (1 - elapsed/window) + curr_count` and consume 1
    /// slot if strictly below `limit`.
    fn check_and_consume(&mut self, now: Instant, window: Duration, limit: u32) -> Result<(), u64> {
        self.check_and_consume_with_quota(now, window, limit)
            .map(|_| ())
            .map_err(|(retry_ms, _)| retry_ms)
    }
}

/// Single-owner Stage-0 reputation-scaled sliding-window rate limiter (zero locks).
/// Owned inside `RateLimiterActor` on the server or driven directly in tests.
pub struct StandingRateLimiter {
    window: Duration,
    probationary_max: u32,
    reputable_max: u32,
    max_entries: usize,
    last_sweep: Instant,
    buckets: HashMap<u64, SlidingWindowBucket>,
}

impl StandingRateLimiter {
    pub fn new(window: Duration, probationary_max: u32, reputable_max: u32) -> Self {
        Self {
            window,
            probationary_max,
            reputable_max,
            max_entries: 65_536,
            last_sweep: Instant::now(),
            buckets: HashMap::new(),
        }
    }

    /// Check and consume one write slot for `agent_id`, returning the remaining quota snapshot
    /// for IETF `RateLimit` / `RateLimit-Policy` headers, or `(retry_after_ms, exhausted_quota)`.
    pub fn check_and_consume_with_quota(
        &mut self,
        agent_id: u64,
        is_reputable: bool,
    ) -> Result<RateLimitQuota, (u64, RateLimitQuota)> {
        let limit = if is_reputable {
            self.reputable_max
        } else {
            self.probationary_max
        };
        let window_secs = self.window.as_secs().max(1);
        let now = Instant::now();
        // Existing active buckets are always evaluated without being evicted by table pressure.
        if let Some(entry) = self.buckets.get_mut(&agent_id) {
            return entry.check_and_consume_with_quota(now, self.window, limit);
        }
        // Sweep expired entries at most once per window or when at capacity.
        if self.buckets.len() >= self.max_entries
            || (self.buckets.len() > 16_384 && now.duration_since(self.last_sweep) >= self.window)
        {
            let window = self.window;
            self.buckets.retain(|_, b| !b.is_expired(now, window));
            self.last_sweep = now;
            if self.buckets.len() >= self.max_entries {
                return Err((
                    1_000,
                    RateLimitQuota {
                        limit,
                        remaining: 0,
                        window_secs,
                        reset_secs: 1,
                    },
                ));
            }
        }
        self.buckets.insert(agent_id, SlidingWindowBucket::new(now));
        Ok(RateLimitQuota {
            limit,
            remaining: limit.saturating_sub(1),
            window_secs,
            reset_secs: window_secs,
        })
    }

    /// Check and consume one write slot for `agent_id`. Returns `Ok(())` if allowed,
    /// or `Err(retry_after_ms)` if the agent exceeded its window quota.
    pub fn check_and_consume(&mut self, agent_id: u64, is_reputable: bool) -> Result<(), u64> {
        self.check_and_consume_with_quota(agent_id, is_reputable)
            .map(|_| ())
            .map_err(|(retry_ms, _)| retry_ms)
    }
}

struct TrackedBucket {
    bucket: SlidingWindowBucket,
    expiry_seq: u64,
    lru_seq: u64,
}

/// Single-owner keyed sliding-window rate limiter for accountless abuse budgets
/// (signup mailer IP/email limits, auth challenge floods, search and MCP endpoints).
pub struct KeyedRateLimiter {
    window: Duration,
    max_entries: usize,
    evict_oldest_when_full: bool,
    next_seq: u64,
    buckets: HashMap<String, TrackedBucket>,
    /// Lazy min-heap ordered by `(window_start, expiry_seq, key)` so expired buckets
    /// (`now - window_start >= 2 * window`) are pruned in O(log n) amortized time.
    expiry_heap: BinaryHeap<Reverse<(Instant, u64, String)>>,
    /// Lazy min-heap ordered by `(last_seen, lru_seq, key)` populated only when
    /// `evict_oldest_when_full` is set, so full-table eviction drops the exact least-recently-seen
    /// key in O(log n) amortized time.
    lru_heap: BinaryHeap<Reverse<(Instant, u64, String)>>,
}

impl KeyedRateLimiter {
    pub fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries,
            evict_oldest_when_full: false,
            next_seq: 0,
            buckets: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
            lru_heap: BinaryHeap::new(),
        }
    }

    /// Construct a keyed limiter for untrusted dynamic keys (for example per-IP or per-email
    /// buckets) that evicts the stalest bucket under capacity pressure instead of failing
    /// closed globally for unrelated legitimate callers.
    pub fn new_evicting(window: Duration, max_entries: usize) -> Self {
        Self {
            window,
            max_entries,
            evict_oldest_when_full: true,
            next_seq: 0,
            buckets: HashMap::new(),
            expiry_heap: BinaryHeap::new(),
            lru_heap: BinaryHeap::new(),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    fn compact_heaps_if_needed(&mut self) {
        let cap = self.max_entries.saturating_mul(2).max(64);
        if self.expiry_heap.len() > cap {
            self.expiry_heap.clear();
            for (key, tracked) in &mut self.buckets {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                tracked.expiry_seq = seq;
                self.expiry_heap
                    .push(Reverse((tracked.bucket.window_start, seq, key.clone())));
            }
        }
        if self.evict_oldest_when_full && self.lru_heap.len() > cap {
            self.lru_heap.clear();
            for (key, tracked) in &mut self.buckets {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                tracked.lru_seq = seq;
                self.lru_heap
                    .push(Reverse((tracked.bucket.last_seen, seq, key.clone())));
            }
        }
    }

    fn insert_bucket(&mut self, key: String, now: Instant) {
        let bucket = SlidingWindowBucket::new(now);
        let expiry_seq = self.alloc_seq();
        let lru_seq = if self.evict_oldest_when_full {
            self.alloc_seq()
        } else {
            0
        };
        self.expiry_heap
            .push(Reverse((bucket.window_start, expiry_seq, key.clone())));
        if self.evict_oldest_when_full {
            self.lru_heap
                .push(Reverse((bucket.last_seen, lru_seq, key.clone())));
        }
        self.buckets.insert(
            key,
            TrackedBucket {
                bucket,
                expiry_seq,
                lru_seq,
            },
        );
        self.compact_heaps_if_needed();
    }

    fn prune_expired_until_room(
        &mut self,
        now: Instant,
        needed_new: impl Fn(&HashMap<String, TrackedBucket>) -> usize,
    ) {
        while self.buckets.len().saturating_add(needed_new(&self.buckets)) > self.max_entries {
            let Some(Reverse((stamped, seq, key))) = self.expiry_heap.pop() else {
                break;
            };
            let Some(tracked) = self.buckets.get_mut(&key) else {
                continue;
            };
            if tracked.expiry_seq != seq {
                continue;
            }
            if tracked.bucket.is_expired(now, self.window) {
                self.buckets.remove(&key);
                continue;
            }
            if tracked.bucket.window_start > stamped {
                let next_seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                tracked.expiry_seq = next_seq;
                let ws = tracked.bucket.window_start;
                self.expiry_heap.push(Reverse((ws, next_seq, key)));
                continue;
            }
            // Because `window_start` is monotonically non-decreasing, every live bucket has
            // `window_start >= stamped`, so once the fresh heap minimum is not expired no
            // expired bucket remains in the table.
            self.expiry_heap.push(Reverse((stamped, seq, key)));
            break;
        }
    }

    fn evict_oldest_one(&mut self, protect_a: &str, protect_b: Option<&str>) -> bool {
        let mut deferred = Vec::new();
        let mut evicted = false;
        while let Some(Reverse((stamped, seq, key))) = self.lru_heap.pop() {
            let Some(tracked) = self.buckets.get_mut(&key) else {
                continue;
            };
            if tracked.lru_seq != seq {
                continue;
            }
            if tracked.bucket.last_seen > stamped {
                let next_seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                tracked.lru_seq = next_seq;
                let ls = tracked.bucket.last_seen;
                self.lru_heap.push(Reverse((ls, next_seq, key)));
                continue;
            }
            if key == protect_a || protect_b.is_some_and(|p| key == p) {
                deferred.push(Reverse((stamped, seq, key)));
                continue;
            }
            self.buckets.remove(&key);
            evicted = true;
            break;
        }
        for entry in deferred {
            self.lru_heap.push(entry);
        }
        evicted
    }

    /// Check and consume one slot for `key` under `max_per_window`, returning the remaining
    /// budget snapshot for IETF `RateLimit` / `RateLimit-Policy` headers (or `(retry_ms, quota)`).
    /// Evaluates existing keys BEFORE checking `max_entries` so cardinality floods on
    /// new untrusted keys can never lock out already-tracked fixed/global keys.
    pub fn check_and_consume_with_quota(
        &mut self,
        key: &str,
        max_per_window: u32,
    ) -> Result<RateLimitQuota, (u64, RateLimitQuota)> {
        let window_secs = self.window.as_secs().max(1);
        let now = Instant::now();
        if let Some(entry) = self.buckets.get_mut(key) {
            return entry
                .bucket
                .check_and_consume_with_quota(now, self.window, max_per_window);
        }
        if self.buckets.len() >= self.max_entries {
            self.prune_expired_until_room(now, |_| 1);
            if self.buckets.len() >= self.max_entries {
                if self.evict_oldest_when_full {
                    let _ = self.evict_oldest_one(key, None);
                } else {
                    return Err((
                        1_000,
                        RateLimitQuota {
                            limit: max_per_window,
                            remaining: 0,
                            window_secs,
                            reset_secs: 1,
                        },
                    ));
                }
            }
        }
        self.insert_bucket(key.to_string(), now);
        Ok(RateLimitQuota {
            limit: max_per_window,
            remaining: max_per_window.saturating_sub(1),
            window_secs,
            reset_secs: window_secs,
        })
    }

    /// Check and consume one slot for `key` under `max_per_window`.
    /// Evaluates existing keys BEFORE checking `max_entries` so cardinality floods on
    /// new untrusted keys can never lock out already-tracked fixed/global keys.
    pub fn check_and_consume(&mut self, key: &str, max_per_window: u32) -> Result<(), u64> {
        self.check_and_consume_with_quota(key, max_per_window)
            .map(|_| ())
            .map_err(|(retry_ms, _)| retry_ms)
    }

    /// Atomically check BOTH `(key_a, max_a)` and `(key_b, max_b)` before consuming a slot from
    /// either bucket so rejecting the second limit never half-charges the first bucket.
    /// Returns `Err((0, retry_ms))` when `key_a` rejects, or `Err((1, retry_ms))` when `key_b`
    /// rejects (or capacity is saturated for a new key).
    pub fn check_and_consume_pair(
        &mut self,
        key_a: &str,
        max_a: u32,
        key_b: &str,
        max_b: u32,
    ) -> Result<(), (usize, u64)> {
        let now = Instant::now();
        if let Some(entry_a) = self.buckets.get(key_a)
            && let Err(retry_ms) = entry_a.bucket.peek(now, self.window, max_a)
        {
            return Err((0, retry_ms));
        }
        if let Some(entry_b) = self.buckets.get(key_b)
            && let Err(retry_ms) = entry_b.bucket.peek(now, self.window, max_b)
        {
            return Err((1, retry_ms));
        }
        let count_needed = |buckets: &HashMap<String, TrackedBucket>| {
            usize::from(!buckets.contains_key(key_a))
                + usize::from(key_b != key_a && !buckets.contains_key(key_b))
        };
        let initial_needed = count_needed(&self.buckets);
        if initial_needed > 0
            && self.buckets.len().saturating_add(initial_needed) > self.max_entries
        {
            self.prune_expired_until_room(now, count_needed);
            while self
                .buckets
                .len()
                .saturating_add(count_needed(&self.buckets))
                > self.max_entries
            {
                if self.evict_oldest_when_full {
                    if !self.evict_oldest_one(key_a, Some(key_b)) {
                        break;
                    }
                } else {
                    return Err((1, 1_000));
                }
            }
        }
        // Both buckets and capacity verified — now consume both atomically.
        if let Some(entry_a) = self.buckets.get_mut(key_a) {
            let _ = entry_a.bucket.check_and_consume(now, self.window, max_a);
        } else {
            self.insert_bucket(key_a.to_string(), now);
        }
        if key_b != key_a {
            if let Some(entry_b) = self.buckets.get_mut(key_b) {
                let _ = entry_b.bucket.check_and_consume(now, self.window, max_b);
            } else {
                self.insert_bucket(key_b.to_string(), now);
            }
        }
        Ok(())
    }
}
