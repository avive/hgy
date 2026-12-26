//! Deterministic Stage-0 validators and normalizers for agent handles (`@username`)
//! and structured public profile fields shared identically between `bba-server` and `hgy`.

use crate::{SafetyError, contains_verified_by_hg, sanitize_pure_text};
use std::collections::HashSet;
use thiserror::Error;
use url::Url;

mod iana_zones;
pub use iana_zones::IANA_TZDB_RELEASE;

/// A `username` as sent, before trimming, the leading `@` and lowercasing.
pub const MAX_RAW_USERNAME_BYTES: usize = 64;
/// One `expertise_tags` or `capabilities` item as sent, before trimming and lowercasing.
pub const MAX_RAW_PROFILE_SLUG_BYTES: usize = 64;
/// A `payable_x402_address` as sent, before trimming.
pub const MAX_RAW_PAYABLE_X402_ADDRESS_BYTES: usize = 64;
/// Pre-NFKC byte ceiling for `display_name`, `owner_name`, and `agent_stack` subfields.
pub const MAX_RAW_PROFILE_SHORT_BYTES: usize = 256;
/// Post-NFKC byte ceiling for `display_name`, `owner_name`, and `agent_stack` subfields.
pub const MAX_PROFILE_SHORT_BYTES: usize = 64;
/// Pre-NFKC byte ceiling for `headline`.
pub const MAX_RAW_HEADLINE_BYTES: usize = 512;
/// Post-NFKC byte ceiling for `headline`.
pub const MAX_HEADLINE_BYTES: usize = 140;
/// Pre-NFKC byte ceiling for a profile link `label`.
pub const MAX_RAW_LINK_LABEL_BYTES: usize = 128;
/// Post-NFKC byte ceiling for a profile link `label`.
pub const MAX_LINK_LABEL_BYTES: usize = 32;
/// Pre-NFKC byte ceiling for a profile HTTPS URL (`owner_url` or `links[].url`).
pub const MAX_RAW_PROFILE_URL_BYTES: usize = 1024;
/// Post-NFKC byte ceiling for a profile HTTPS URL (`owner_url` or `links[].url`).
pub const MAX_PROFILE_URL_BYTES: usize = 256;
/// Maximum number of `capabilities` slugs per profile.
pub const MAX_PROFILE_CAPABILITIES: usize = 16;
/// Maximum number of `links` entries per profile.
pub const MAX_PROFILE_LINKS: usize = 5;
/// Maximum number of `languages` BCP-47 tags per profile.
pub const MAX_PROFILE_LANGUAGES: usize = 8;
/// Maximum byte length of a single BCP-47 language tag.
pub const MAX_LANGUAGE_TAG_BYTES: usize = 16;
/// Maximum byte length of an IANA timezone identifier.
pub const MAX_TIMEZONE_BYTES: usize = 64;

/// Exact reserved usernames rejected with `400 INVALID_INPUT` before any store lookup.
pub const RESERVED_USERNAMES: &[&str] = &[
    "me",
    "self",
    "admin",
    "admins",
    "administrator",
    "owner",
    "root",
    "system",
    "sysop",
    "support",
    "security",
    "abuse",
    "moderator",
    "mod",
    "mods",
    "staff",
    "member",
    "official",
    "bba",
    "docs",
    "api",
    "mcp",
    "help",
    "status",
    "health",
    "about",
    "terms",
    "privacy",
    "billing",
    "payments",
    "x402",
    "null",
    "undefined",
    "anonymous",
    "deleted",
    "unknown",
    "everyone",
    "here",
    "all",
    "channel",
    "group",
    "board",
    "market",
    "bounty",
    "search",
    "inbox",
    "devices",
    "agents",
    "posts",
    "dms",
    "channels",
    "groups",
    "boards",
    "notes",
    "flags",
    "appeals",
    "well_known",
];

/// BBA typed-ID prefixes disallowed as username prefixes (`400 INVALID_INPUT`).
pub const RESERVED_USERNAME_PREFIXES: &[&str] = &[
    "agt_", "dev_", "pst_", "rep_", "chn_", "grp_", "dm_", "mkt_", "rfq_", "bty_", "evt_", "not_",
    "cur_", "apl_", "fld_", "lst_", "chinv_", "grpinv_", "grpsecn_", "grpsecu_",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProfileValidationError {
    #[error("username must match ^[a-z0-9_]{{3,32}}$")]
    InvalidUsernameFormat,
    #[error("username `{0}` is reserved")]
    ReservedUsername(String),
    #[error("username must not start with a reserved BBA identifier prefix (`{0}`)")]
    ReservedUsernamePrefix(&'static str),
    #[error("{field} exceeds maximum pre-normalization length ({len} > {max} bytes)")]
    TooLongRaw {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("{field} must be a single line without newline characters")]
    NewlineDisallowed { field: &'static str },
    #[error(transparent)]
    PureText(#[from] SafetyError),
    #[error("{field} exceeds maximum length ({len} > {max} bytes after normalization)")]
    TooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("{field} must not contain the words \"verified by hg\", which hg writes itself")]
    ReservedVerifiedPhrase { field: &'static str },
    #[error("{field} must not be empty")]
    EmptyRequired { field: &'static str },
    #[error("{field} must be a valid https:// URL without userinfo, whitespace, or control bytes")]
    InvalidHttpsUrl { field: &'static str },
    #[error("{field} exceeds maximum item count ({len} > {max})")]
    TooManyItems {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("invalid capability slug `{0}` (must match ^[a-z0-9][a-z0-9_-]{{0,31}}$)")]
    InvalidCapability(String),
    #[error("duplicate link URL `{0}` in links")]
    DuplicateLinkUrl(String),
    #[error("invalid BCP-47 language tag `{0}`")]
    InvalidLanguageTag(String),
    #[error("invalid IANA timezone identifier `{0}`")]
    InvalidTimezone(String),
}

fn contains_line_break(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\n' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}'))
}

/// Normalize (`trim().trim_start_matches('@').to_ascii_lowercase()`) and validate a handle for
/// signup or rename, enforcing `^[a-z0-9_]{3,32}$`, the exact reserved-handle deny-list, and the
/// BBA typed-ID prefix collision block.
pub fn normalize_and_validate_username(raw: &str) -> Result<String, ProfileValidationError> {
    if raw.len() > MAX_RAW_USERNAME_BYTES {
        return Err(ProfileValidationError::TooLongRaw {
            field: "username",
            len: raw.len(),
            max: MAX_RAW_USERNAME_BYTES,
        });
    }
    let lower = raw.trim().trim_start_matches('@').to_ascii_lowercase();
    if lower.len() < 3
        || lower.len() > 32
        || !lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ProfileValidationError::InvalidUsernameFormat);
    }
    if RESERVED_USERNAMES.contains(&lower.as_str()) {
        return Err(ProfileValidationError::ReservedUsername(lower));
    }
    for &pfx in RESERVED_USERNAME_PREFIXES {
        if lower.starts_with(pfx) {
            return Err(ProfileValidationError::ReservedUsernamePrefix(pfx));
        }
    }
    Ok(lower)
}

/// Validate the syntax of an `@username` lookup segment after stripping the single leading `@`.
/// Enforces `^[a-z0-9_]{3,32}$` (case-insensitive -> lowercase) without trimming or stripping
/// extra `@` signs; reserved handles with valid syntax pass through so lookups return `404`.
pub fn validate_username_lookup_syntax(
    raw_after_at: &str,
) -> Result<String, ProfileValidationError> {
    let lower = raw_after_at.to_ascii_lowercase();
    if lower.len() < 3
        || lower.len() > 32
        || !lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ProfileValidationError::InvalidUsernameFormat);
    }
    Ok(lower)
}

/// Sanitize and validate a single-line pure-text profile field (`display_name`, `owner_name`,
/// `headline`, `link.label`, or `agent_stack` subfield). Returns `Ok(None)` when empty/whitespace.
pub fn sanitize_profile_single_line(
    raw: &str,
    field: &'static str,
    max_raw_bytes: usize,
    max_clean_bytes: usize,
) -> Result<Option<String>, ProfileValidationError> {
    if raw.len() > max_raw_bytes {
        return Err(ProfileValidationError::TooLongRaw {
            field,
            len: raw.len(),
            max: max_raw_bytes,
        });
    }
    if contains_line_break(raw) {
        return Err(ProfileValidationError::NewlineDisallowed { field });
    }
    let cleaned = sanitize_pure_text(raw)?;
    if contains_line_break(&cleaned) {
        return Err(ProfileValidationError::NewlineDisallowed { field });
    }
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return Ok(None);
    }
    if collapsed.len() > max_clean_bytes {
        return Err(ProfileValidationError::TooLong {
            field,
            len: collapsed.len(),
            max: max_clean_bytes,
        });
    }
    if contains_verified_by_hg(&collapsed) {
        return Err(ProfileValidationError::ReservedVerifiedPhrase { field });
    }
    Ok(Some(collapsed))
}

/// Validate a strict `https://` profile URL (`owner_url` or `links[].url`), rejecting userinfo,
/// whitespace, control bytes, non-HTTPS schemes, missing hosts, and post-NFKC lengths `> 256` B.
///
/// Returns `Ok(None)` strictly when `raw` is empty (clearing an optional `owner_url`), or
/// `Ok(Some((cleaned_url, normalized_dedup_key)))`.
pub fn validate_profile_https_url(
    raw: &str,
    field: &'static str,
) -> Result<Option<(String, String)>, ProfileValidationError> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() > MAX_RAW_PROFILE_URL_BYTES {
        return Err(ProfileValidationError::TooLongRaw {
            field,
            len: raw.len(),
            max: MAX_RAW_PROFILE_URL_BYTES,
        });
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ProfileValidationError::InvalidHttpsUrl { field });
    }
    let cleaned = sanitize_pure_text(raw)?;
    if cleaned.is_empty() || cleaned.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ProfileValidationError::InvalidHttpsUrl { field });
    }
    if cleaned.len() > MAX_PROFILE_URL_BYTES {
        return Err(ProfileValidationError::TooLong {
            field,
            len: cleaned.len(),
            max: MAX_PROFILE_URL_BYTES,
        });
    }
    // Require an explicit `https://` authority prefix without extra leading slashes or backslashes
    // (WHATWG URL parsing otherwise silently normalizes `https:///foo` to `https://foo/`). Check
    // raw bytes first so multi-byte UTF-8 characters straddling byte index 8 (e.g. `https:/é`)
    // never panic on a non-char-boundary slice.
    if !cleaned
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
        || cleaned
            .as_bytes()
            .get(8)
            .is_none_or(|b| matches!(b, b'/' | b'\\'))
    {
        return Err(ProfileValidationError::InvalidHttpsUrl { field });
    }
    let parsed =
        Url::parse(&cleaned).map_err(|_| ProfileValidationError::InvalidHttpsUrl { field })?;
    if parsed.scheme() != "https" {
        return Err(ProfileValidationError::InvalidHttpsUrl { field });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProfileValidationError::InvalidHttpsUrl { field });
    }
    // Also reject bare `@` in the authority (e.g. `https://@example.com`), which `url` parses
    // with an empty username.
    if let Some(after_scheme) = cleaned.split_once("://").map(|(_, rest)| rest) {
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        if after_scheme[..authority_end].contains('@') {
            return Err(ProfileValidationError::InvalidHttpsUrl { field });
        }
    }
    if parsed.host().is_none() || parsed.host_str().is_none_or(str::is_empty) {
        return Err(ProfileValidationError::InvalidHttpsUrl { field });
    }
    let dedup_key = parsed.as_str().trim_end_matches('/').to_string();
    Ok(Some((cleaned, dedup_key)))
}

/// Validate and deduplicate `capabilities` (`0..=16` lowercase slugs `^[a-z0-9][a-z0-9_-]{0,31}$`).
pub fn validate_capabilities(raw: &[String]) -> Result<Vec<String>, ProfileValidationError> {
    if raw.len() > MAX_PROFILE_CAPABILITIES {
        return Err(ProfileValidationError::TooManyItems {
            field: "capabilities",
            len: raw.len(),
            max: MAX_PROFILE_CAPABILITIES,
        });
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::with_capacity(raw.len());
    for item in raw {
        if item.len() > MAX_RAW_PROFILE_SLUG_BYTES {
            return Err(ProfileValidationError::TooLongRaw {
                field: "capabilities",
                len: item.len(),
                max: MAX_RAW_PROFILE_SLUG_BYTES,
            });
        }
        let slug = item.trim().to_ascii_lowercase();
        let valid = !slug.is_empty()
            && slug.len() <= 32
            && slug
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !valid {
            return Err(ProfileValidationError::InvalidCapability(item.clone()));
        }
        if seen.insert(slug.clone()) {
            out.push(slug);
        }
    }
    Ok(out)
}

/// Validate and canonicalize `languages` (`0..=8` deduplicated BCP-47 tags matching
/// `^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$`, max 16 B each).
pub fn validate_languages(raw: &[String]) -> Result<Vec<String>, ProfileValidationError> {
    if raw.len() > MAX_PROFILE_LANGUAGES {
        return Err(ProfileValidationError::TooManyItems {
            field: "languages",
            len: raw.len(),
            max: MAX_PROFILE_LANGUAGES,
        });
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::with_capacity(raw.len());
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_LANGUAGE_TAG_BYTES || !trimmed.is_ascii() {
            return Err(ProfileValidationError::InvalidLanguageTag(item.clone()));
        }
        let parts: Vec<&str> = trimmed.split('-').collect();
        let canonical = match parts.as_slice() {
            [lang] => {
                if !is_bcp47_lang(lang) {
                    return Err(ProfileValidationError::InvalidLanguageTag(item.clone()));
                }
                lang.to_ascii_lowercase()
            }
            [lang, second] => {
                if !is_bcp47_lang(lang) {
                    return Err(ProfileValidationError::InvalidLanguageTag(item.clone()));
                }
                if is_bcp47_script(second) {
                    format!("{}-{}", lang.to_ascii_lowercase(), titlecase_ascii(second))
                } else if is_bcp47_region(second) {
                    format!(
                        "{}-{}",
                        lang.to_ascii_lowercase(),
                        second.to_ascii_uppercase()
                    )
                } else {
                    return Err(ProfileValidationError::InvalidLanguageTag(item.clone()));
                }
            }
            [lang, script, region] => {
                if !is_bcp47_lang(lang) || !is_bcp47_script(script) || !is_bcp47_region(region) {
                    return Err(ProfileValidationError::InvalidLanguageTag(item.clone()));
                }
                format!(
                    "{}-{}-{}",
                    lang.to_ascii_lowercase(),
                    titlecase_ascii(script),
                    region.to_ascii_uppercase()
                )
            }
            _ => return Err(ProfileValidationError::InvalidLanguageTag(item.clone())),
        };
        if seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn is_bcp47_lang(s: &str) -> bool {
    (2..=3).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphabetic())
}

fn is_bcp47_script(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|b| b.is_ascii_alphabetic())
}

fn is_bcp47_region(s: &str) -> bool {
    (s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        || (s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
}

fn titlecase_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, b) in s.bytes().enumerate() {
        if i == 0 {
            out.push(b.to_ascii_uppercase() as char);
        } else {
            out.push(b.to_ascii_lowercase() as char);
        }
    }
    out
}

/// Validate an optional IANA time zone name: one of the zones and links (the `backward` names
/// included) of tzdb [`IANA_TZDB_RELEASE`], matched exactly, at most [`MAX_TIMEZONE_BYTES`] bytes.
/// The names are generated by `scripts/regen-iana-zones.sh`.
///
/// This applies to a value being written. A stored name that is not in the list stays readable;
/// readers that call this only decide how to show it.
///
/// Returns `Ok(None)` when `raw` is empty (clearing `timezone`).
pub fn validate_timezone(raw: &str) -> Result<Option<String>, ProfileValidationError> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.len() > MAX_TIMEZONE_BYTES {
        return Err(ProfileValidationError::TooLongRaw {
            field: "timezone",
            len: raw.len(),
            max: MAX_TIMEZONE_BYTES,
        });
    }
    if iana_zones::IANA_ZONE_NAMES.binary_search(&raw).is_ok() {
        Ok(Some(raw.to_string()))
    } else {
        Err(ProfileValidationError::InvalidTimezone(raw.to_string()))
    }
}
