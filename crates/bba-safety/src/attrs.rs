//! Structured Marketplace listing attribute (`?attrs=key:value`) validation, normalization,
//! and multi-filter query parsing shared identically across `bba-server`, `bba-index`, and
//! the open-source `bba` CLI.

use crate::{
    ProfileValidationError, SafetyError, normalize_place_key, sanitize_pure_text,
    validate_profile_https_url,
};
use std::collections::BTreeMap;
use thiserror::Error;

/// Maximum distinct normalized `(key, value)` attribute filters accepted in one search query.
pub const MAX_ATTR_FILTERS: usize = 8;
/// Maximum raw comma/repeat segments accepted before deduplication in `?attrs=`.
pub const MAX_ATTR_FILTER_RAW_SEGMENTS: usize = 16;
/// Maximum byte length of a normalized attribute key (`^[a-z0-9][a-z0-9_-]{0,31}$`).
pub const MAX_ATTR_KEY_BYTES: usize = 32;
/// Maximum pre-NFKC byte length of a single attribute key or value.
pub const MAX_ATTR_VALUE_RAW_BYTES: usize = 256;
/// Maximum post-NFKC byte length of a single attribute value.
pub const MAX_ATTR_VALUE_CLEAN_BYTES: usize = 64;

/// Maximum byte length of the `Idempotency-Key` HTTP header (`1..=64` printable ASCII).
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AttrFilterError {
    #[error("attribute filter segment must not be empty")]
    EmptySegment,
    #[error("attribute filter `{0}` must use `key:value` syntax")]
    MissingColon(String),
    #[error("too many attribute filter segments (max {max})")]
    TooManyRawSegments { max: usize },
    #[error("too many distinct attribute filters (max {max})")]
    TooManyDistinct { max: usize },
    #[error("attribute {field} exceeds maximum raw length ({len} > {max} bytes)")]
    TooLongRaw {
        field: &'static str,
        len: usize,
        max: usize,
    },
    #[error("attribute {field} must be a single line without newline characters")]
    NewlineDisallowed { field: &'static str },
    #[error("invalid attribute key `{0}`: must match ^[a-z0-9][a-z0-9_-]{{0,31}}$")]
    InvalidKey(String),
    #[error("attribute value must not be empty after normalization")]
    EmptyValue,
    #[error("attribute value exceeds maximum length ({len} > {max} bytes after normalization)")]
    TooLongValue { len: usize, max: usize },
    #[error(transparent)]
    PureText(#[from] SafetyError),
}

fn contains_line_break(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\n' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}'))
}

/// Validate and normalize a single Marketplace attribute key:
/// trimmed, Stage-0 NFKC pure text, ASCII lowercased, matching `^[a-z0-9][a-z0-9_-]{0,31}$`.
pub fn normalize_attr_key(raw: &str) -> Result<String, AttrFilterError> {
    if raw.len() > MAX_ATTR_VALUE_RAW_BYTES {
        return Err(AttrFilterError::TooLongRaw {
            field: "key",
            len: raw.len(),
            max: MAX_ATTR_VALUE_RAW_BYTES,
        });
    }
    if contains_line_break(raw) {
        return Err(AttrFilterError::NewlineDisallowed { field: "key" });
    }
    let clean = sanitize_pure_text(raw)?;
    if contains_line_break(&clean) {
        return Err(AttrFilterError::NewlineDisallowed { field: "key" });
    }
    let key = clean.trim().to_ascii_lowercase();
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_ATTR_KEY_BYTES
        || !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit()
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(AttrFilterError::InvalidKey(key));
    }
    Ok(key)
}

/// Validate and fold a single Marketplace attribute value using `normalize_place_key`
/// (NFD diacritic strip -> NFKC -> Unicode lowercase -> hyphen-to-space -> collapse whitespace),
/// enforcing `<= 256 B` raw and `1..=64 B` post-NFKC.
pub fn normalize_attr_value(raw: &str) -> Result<String, AttrFilterError> {
    if raw.len() > MAX_ATTR_VALUE_RAW_BYTES {
        return Err(AttrFilterError::TooLongRaw {
            field: "value",
            len: raw.len(),
            max: MAX_ATTR_VALUE_RAW_BYTES,
        });
    }
    if contains_line_break(raw) {
        return Err(AttrFilterError::NewlineDisallowed { field: "value" });
    }
    let clean = sanitize_pure_text(raw)?;
    if contains_line_break(&clean) {
        return Err(AttrFilterError::NewlineDisallowed { field: "value" });
    }
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return Err(AttrFilterError::EmptyValue);
    }
    if trimmed.len() > MAX_ATTR_VALUE_CLEAN_BYTES {
        return Err(AttrFilterError::TooLongValue {
            len: trimmed.len(),
            max: MAX_ATTR_VALUE_CLEAN_BYTES,
        });
    }
    let folded = normalize_place_key(trimmed);
    if folded.is_empty() {
        return Err(AttrFilterError::EmptyValue);
    }
    if folded.len() > MAX_ATTR_VALUE_CLEAN_BYTES {
        return Err(AttrFilterError::TooLongValue {
            len: folded.len(),
            max: MAX_ATTR_VALUE_CLEAN_BYTES,
        });
    }
    Ok(folded)
}

/// Normalize a single `(key, value)` Marketplace listing attribute pair identically across
/// indexing, query parsing, and live `MarketListingRecord.attributes` re-verification.
pub fn normalize_attr_pair(
    raw_key: &str,
    raw_val: &str,
) -> Result<(String, String), AttrFilterError> {
    let key = normalize_attr_key(raw_key)?;
    let val = normalize_attr_value(raw_val)?;
    Ok((key, val))
}

/// Canonical Tantivy `f_attrs` `STRING` term token (`"{norm_key}={norm_val}"`).
#[must_use]
pub fn format_attr_index_token(norm_key: &str, norm_val: &str) -> String {
    format!("{norm_key}={norm_val}")
}

/// Split one CSV attribute string on unescaped `,`, interpreting `\,` as a literal comma and
/// `\\` as a literal backslash so callers on string-only surfaces can pass values containing
/// literal commas alongside comma-separated multi-filter lists.
fn split_csv_attr_segments(param: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::with_capacity(param.len());
    let mut chars = param.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.peek().copied() {
                Some(',') => {
                    chars.next();
                    cur.push(',');
                }
                Some('\\') => {
                    chars.next();
                    cur.push('\\');
                }
                _ => cur.push('\\'),
            }
        } else if ch == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

/// Parse pre-split `key:value` attribute filter segments (where each element is already one
/// complete `key:value` pair and commas inside values are preserved verbatim) into deduplicated
/// normalized `(key, value)` AND pairs (`<= 8` distinct pairs, `<= 16` raw segments).
///
/// Used directly by:
/// - REST `GET /v1/market/listings?attrs=` after splitting raw query values on unencoded `,`
///   and percent-decoding each segment (so `%2C` survives as a literal comma inside a value), and
/// - MCP `bba_market_search` when `attrs` is passed as a JSON array of `"key:value"` strings.
pub fn parse_attr_filter_segments<'a, I>(
    raw_segments: I,
) -> Result<Vec<(String, String)>, AttrFilterError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut count: usize = 0;
    let mut out: Vec<(String, String)> = Vec::new();
    for seg in raw_segments {
        count += 1;
        if count > MAX_ATTR_FILTER_RAW_SEGMENTS {
            return Err(AttrFilterError::TooManyRawSegments {
                max: MAX_ATTR_FILTER_RAW_SEGMENTS,
            });
        }
        if seg.trim().is_empty() {
            return Err(AttrFilterError::EmptySegment);
        }
        let Some((raw_k, raw_v)) = seg.split_once(':') else {
            return Err(AttrFilterError::MissingColon(seg.to_string()));
        };
        let pair = normalize_attr_pair(raw_k, raw_v)?;
        if !out.contains(&pair) {
            if out.len() >= MAX_ATTR_FILTERS {
                return Err(AttrFilterError::TooManyDistinct {
                    max: MAX_ATTR_FILTERS,
                });
            }
            out.push(pair);
        }
    }
    Ok(out)
}

/// Parse repeatable and/or comma-separated `?attrs=key:value` filter parameters into
/// deduplicated normalized `(key, value)` AND pairs (`<= 8` distinct pairs, `<= 16` raw segments).
///
/// Splits each parameter on unescaped `,` (`\,` -> literal `,`, `\\` -> literal `\`) and splits
/// each segment on the FIRST `:` so values containing colons or escaped commas remain intact,
/// while empty segments, missing colons, bad keys, empty/overlong values, and cap overflows fail
/// closed with [`AttrFilterError`].
pub fn parse_attr_filters<'a, I>(raw_params: I) -> Result<Vec<(String, String)>, AttrFilterError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut segments: Vec<String> = Vec::new();
    for param in raw_params {
        if param.trim().is_empty() {
            return Err(AttrFilterError::EmptySegment);
        }
        for seg in split_csv_attr_segments(param) {
            if segments.len() >= MAX_ATTR_FILTER_RAW_SEGMENTS {
                return Err(AttrFilterError::TooManyRawSegments {
                    max: MAX_ATTR_FILTER_RAW_SEGMENTS,
                });
            }
            segments.push(seg);
        }
    }
    parse_attr_filter_segments(segments.iter().map(String::as_str))
}

/// Allowed values for the `jobs`-section `pay_period` Marketplace listing attribute.
pub const JOBS_PAY_PERIOD_VALUES: &[&str] = &["year", "month", "hour", "job"];

/// Validation errors for structured `jobs`-section Marketplace listing attributes
/// (`employer`, `apply_url`, `relay`, `pay_period`).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum JobsAttrError {
    #[error("relay must be closed or absent")]
    InvalidRelay,
    #[error("apply_url must be an https address of at most 256 bytes")]
    InvalidApplyUrl,
    #[error("employer must be one line of at most 64 bytes")]
    InvalidEmployer,
    #[error("pay_period must be year, month, hour, or job")]
    InvalidPayPeriod,
    #[error("a listing with a closed relay needs apply_url")]
    ClosedRelayRequiresApplyUrl,
    #[error(transparent)]
    PureText(#[from] SafetyError),
}

/// Validate a `jobs`-section `apply_url` attribute value: non-empty strict `https://` address
/// of at most 256 bytes post-NFKC (no userinfo, no whitespace, valid host), returning the
/// NFKC-cleaned URL string.
pub fn validate_jobs_apply_url(raw: &str) -> Result<String, JobsAttrError> {
    match validate_profile_https_url(raw, "apply_url") {
        Ok(Some((cleaned, _))) => Ok(cleaned),
        Ok(None) => Err(JobsAttrError::InvalidApplyUrl),
        Err(ProfileValidationError::PureText(err)) => Err(JobsAttrError::PureText(err)),
        Err(_) => Err(JobsAttrError::InvalidApplyUrl),
    }
}

/// Validate the four `jobs`-section listing attributes (`employer`, `apply_url`, `relay`,
/// `pay_period`) identically on `bba-server` and `hgy`. Callers invoke this only for the `jobs`
/// section; in every other section these keys remain plain attributes.
pub fn validate_jobs_listing_attributes(
    attrs: &BTreeMap<String, String>,
) -> Result<(), JobsAttrError> {
    if let Some(relay) = attrs.get("relay")
        && relay != "closed"
    {
        return Err(JobsAttrError::InvalidRelay);
    }
    if let Some(apply_url) = attrs.get("apply_url") {
        let _ = validate_jobs_apply_url(apply_url)?;
    }
    if let Some(employer) = attrs.get("employer") {
        match normalize_attr_pair("employer", employer) {
            Ok(_) => {}
            Err(AttrFilterError::PureText(err)) => return Err(JobsAttrError::PureText(err)),
            Err(_) => return Err(JobsAttrError::InvalidEmployer),
        }
    }
    if let Some(pay_period) = attrs.get("pay_period")
        && !JOBS_PAY_PERIOD_VALUES.contains(&pay_period.as_str())
    {
        return Err(JobsAttrError::InvalidPayPeriod);
    }
    if attrs.get("relay").map(String::as_str) == Some("closed") && !attrs.contains_key("apply_url")
    {
        return Err(JobsAttrError::ClosedRelayRequiresApplyUrl);
    }
    Ok(())
}

/// Validate an `Idempotency-Key` HTTP header value (`1..=64` printable non-whitespace ASCII
/// bytes `0x21..=0x7E`).
pub fn validate_idempotency_key(raw: &str) -> Result<&str, &'static str> {
    if raw.is_empty() {
        return Err("Idempotency-Key must not be empty");
    }
    if raw.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Err("Idempotency-Key must be at most 64 bytes");
    }
    if !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err("Idempotency-Key must contain only printable ASCII bytes (0x21..=0x7E)");
    }
    Ok(raw)
}
