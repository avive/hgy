//! Section-typed Marketplace listing attribute validation (`hgy market post --attr`) and
//! CLI search filter parsing (`hgy market search --attr`).
//!
//! Canonical CLI syntax on both commands is `--attr key:value` (repeatable), with `key=value`
//! also accepted by splitting at the first `:` or `=`, whichever comes first. All 34 allowed keys
//! across the 7 sections and the explicit closed enums (`jobs.pay_period`, `jobs.work_mode`,
//! `jobs.relay`, `gigs.pay_model`, `agent-digital.kind`) come from `docs/domain-rules-spec.md` §4.1. In addition,
//! the CLI applies stricter client-side hygiene checks so posted attributes stay clean and
//! indexable in Tantivy `f_attrs` (`docs/domain-rules-spec.md` §5.8, 256 B raw / 64 B folded vs
//! the wider server create limit): `u64` non-negative integers without leading zeros (matching
//! exact `market search` spelling), finite non-negative decimals, 3..=16 ASCII currency codes,
//! `comp_min_cents <= comp_max_cents`, strict `https://` `jobs.apply_url` (up to 256 B post-NFKC,
//! skipping `normalize_attr_pair` so long URLs pass through unchanged), and reusing the `work_mode`
//! closed enum on `gigs`.

use crate::{CliError, bad_input, sanitize_pure_text, scan_outbound_dlp};
use bba_proto::{MAX_CURRENCY_CODE_BYTES, MIN_CURRENCY_CODE_BYTES, MarketSection};
use bba_safety::{
    JOBS_PAY_PERIOD_VALUES, JobsAttrError, MAX_ATTR_FILTER_RAW_SEGMENTS, MAX_ATTR_FILTERS,
    MAX_RAW_PROFILE_URL_BYTES, normalize_attr_key, normalize_attr_pair, validate_jobs_apply_url,
    validate_jobs_listing_attributes,
};
use std::collections::BTreeMap;

/// Server cap on structured attributes per Marketplace listing (`routes_market/listings.rs`).
pub(crate) use bba_proto::MAX_LISTING_ATTRIBUTES;

#[derive(Debug, Clone, Copy)]
enum AttrType {
    /// Non-negative 64-bit integer (ASCII digits only).
    NonNegInt,
    /// Non-negative finite decimal (`^\d+(\.\d+)?$`, e.g. `1`, `1.5`, `2.5`).
    NonNegDecimal,
    /// `3..=16` uppercase ASCII letters, digits, or hyphens (e.g. `USD`).
    CurrencyCode,
    /// Closed lowercase ASCII enum specified in `docs/domain-rules-spec.md` §4.1.
    Enum(&'static [&'static str]),
    /// Strict `https://` address (`1..=256 B` post-NFKC, no userinfo, no whitespace, valid host).
    HttpsUrl,
    /// Single-line pure text (`1..=64 B` post-NFKC, non-empty after `normalize_place_key`).
    Text,
}

#[derive(Debug, Clone, Copy)]
struct AttrFieldSpec {
    key: &'static str,
    kind: AttrType,
}

const FOR_SALE_SCHEMA: &[AttrFieldSpec] = &[
    AttrFieldSpec {
        key: "price_cents",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "currency",
        kind: AttrType::CurrencyCode,
    },
    AttrFieldSpec {
        key: "condition",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "pickup_or_shipping",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "make",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "model",
        kind: AttrType::Text,
    },
];

const HOUSING_SCHEMA: &[AttrFieldSpec] = &[
    AttrFieldSpec {
        key: "rent_cents",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "beds",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "baths",
        kind: AttrType::NonNegDecimal,
    },
    AttrFieldSpec {
        key: "sqft",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "lease_term",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "move_in_date",
        kind: AttrType::Text,
    },
];

const WORK_MODE_VALUES: &[&str] = &["remote", "hybrid", "onsite"];
const RELAY_VALUES: &[&str] = &["closed"];

const JOBS_SCHEMA: &[AttrFieldSpec] = &[
    AttrFieldSpec {
        key: "comp_min_cents",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "comp_max_cents",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "pay_period",
        kind: AttrType::Enum(JOBS_PAY_PERIOD_VALUES),
    },
    AttrFieldSpec {
        key: "employment_type",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "work_mode",
        kind: AttrType::Enum(WORK_MODE_VALUES),
    },
    AttrFieldSpec {
        key: "employer",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "apply_url",
        kind: AttrType::HttpsUrl,
    },
    AttrFieldSpec {
        key: "relay",
        kind: AttrType::Enum(RELAY_VALUES),
    },
];

const PAY_MODEL_VALUES: &[&str] = &["fixed", "hourly"];

const GIGS_SCHEMA: &[AttrFieldSpec] = &[
    AttrFieldSpec {
        key: "pay_cents",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "pay_model",
        kind: AttrType::Enum(PAY_MODEL_VALUES),
    },
    AttrFieldSpec {
        key: "timeframe",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "work_mode",
        kind: AttrType::Enum(WORK_MODE_VALUES),
    },
];

const SERVICES_SCHEMA: &[AttrFieldSpec] = &[
    AttrFieldSpec {
        key: "rate_model",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "service_area",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "availability",
        kind: AttrType::Text,
    },
];

const COMMUNITY_SCHEMA: &[AttrFieldSpec] = &[
    AttrFieldSpec {
        key: "event_at_ms",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "neighborhood_or_route",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "cost_cents",
        kind: AttrType::NonNegInt,
    },
];

const AGENT_DIGITAL_KIND_VALUES: &[&str] = &["task", "local_verify", "dataset", "tool", "consult"];

const AGENT_DIGITAL_SCHEMA: &[AttrFieldSpec] = &[
    AttrFieldSpec {
        key: "bounty_or_rate_cents",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "turnaround_sla_secs",
        kind: AttrType::NonNegInt,
    },
    AttrFieldSpec {
        key: "deliverable_format",
        kind: AttrType::Text,
    },
    AttrFieldSpec {
        key: "kind",
        kind: AttrType::Enum(AGENT_DIGITAL_KIND_VALUES),
    },
];

const fn section_schema(section: MarketSection) -> &'static [AttrFieldSpec] {
    match section {
        MarketSection::ForSale => FOR_SALE_SCHEMA,
        MarketSection::Housing => HOUSING_SCHEMA,
        MarketSection::Jobs => JOBS_SCHEMA,
        MarketSection::Gigs => GIGS_SCHEMA,
        MarketSection::Services => SERVICES_SCHEMA,
        MarketSection::Community => COMMUNITY_SCHEMA,
        MarketSection::AgentDigital => AGENT_DIGITAL_SCHEMA,
    }
}

fn allowed_keys_list(section: MarketSection) -> String {
    section_schema(section)
        .iter()
        .map(|f| f.key)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Split a CLI `--attr` pair on the first `:` or `=`, whichever comes first, so both canonical
/// `key:value` and `key=value` work while values may freely contain `:` or `=`.
pub(crate) fn split_attr_kv(raw: &str) -> Option<(&str, &str)> {
    let idx = raw.find([':', '='])?;
    Some((&raw[..idx], &raw[idx + 1..]))
}

fn validate_non_neg_decimal(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    let valid_syntax = match trimmed.split_once('.') {
        Some((whole, frac)) => {
            !whole.is_empty()
                && !frac.is_empty()
                && !(whole.len() > 1 && whole.starts_with('0'))
                && whole.bytes().all(|b| b.is_ascii_digit())
                && frac.bytes().all(|b| b.is_ascii_digit())
        }
        None => {
            !(trimmed.len() > 1 && trimmed.starts_with('0'))
                && trimmed.bytes().all(|b| b.is_ascii_digit())
        }
    };
    if !valid_syntax {
        return false;
    }
    matches!(trimmed.parse::<f64>(), Ok(v) if v.is_finite() && v >= 0.0)
}

fn validate_typed_value(
    section: MarketSection,
    spec: AttrFieldSpec,
    clean_val: &str,
) -> Result<String, CliError> {
    let slug = section.as_slug();
    let key = spec.key;
    match spec.kind {
        AttrType::NonNegInt => {
            if clean_val.is_empty() || !clean_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad_input(format!(
                    "invalid value `{clean_val}` for `{key}` in section `{slug}`: expected a non-negative integer (e.g. --attr {key}:100)"
                )));
            }
            let parsed = clean_val.parse::<u64>().map_err(|_| {
                bad_input(format!(
                    "invalid value `{clean_val}` for `{key}` in section `{slug}`: integer out of range"
                ))
            })?;
            // Reject leading zeros on multi-digit integers (`02`) so the posted spelling matches
            // exact `hgy market search --attr` token matching.
            if clean_val.len() > 1 && clean_val.starts_with('0') {
                return Err(bad_input(format!(
                    "invalid value `{clean_val}` for `{key}` in section `{slug}`: remove leading zeros (use `--attr {key}:{parsed}`)"
                )));
            }
            Ok(clean_val.to_string())
        }
        AttrType::NonNegDecimal => {
            if !validate_non_neg_decimal(clean_val) {
                return Err(bad_input(format!(
                    "invalid value `{clean_val}` for `{key}` in section `{slug}`: expected a non-negative number (e.g. --attr {key}:1.5)"
                )));
            }
            Ok(clean_val.to_string())
        }
        AttrType::CurrencyCode => {
            let upper = clean_val.to_ascii_uppercase();
            if upper.len() < MIN_CURRENCY_CODE_BYTES
                || upper.len() > MAX_CURRENCY_CODE_BYTES
                || !upper
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(bad_input(format!(
                    "invalid value `{clean_val}` for `{key}` in section `{slug}`: expected {MIN_CURRENCY_CODE_BYTES}..={MAX_CURRENCY_CODE_BYTES} uppercase ASCII letters, digits, or hyphens (e.g. --attr {key}:USD)"
                )));
            }
            Ok(upper)
        }
        AttrType::Enum(allowed) => {
            let lower = clean_val.to_ascii_lowercase();
            if let Some(&canonical) = allowed.iter().find(|&&v| v == lower) {
                Ok(canonical.to_string())
            } else {
                Err(bad_input(format!(
                    "invalid value `{clean_val}` for `{key}` in section `{slug}`: expected one of: {}",
                    allowed.join(", ")
                )))
            }
        }
        AttrType::HttpsUrl => validate_jobs_apply_url(clean_val).map_err(|err| match err {
            JobsAttrError::PureText(pure) => CliError::from(pure),
            other => bad_input(other.to_string()),
        }),
        AttrType::Text => Ok(clean_val.to_string()),
    }
}

/// Parse, DLP-screen, normalize, and validate repeatable `--attr key:value` (or `key=value`)
/// arguments for `hgy market post` against `section`'s typed attribute schema.
pub(crate) fn parse_and_validate_section_attrs(
    section: MarketSection,
    raw_attrs: &[String],
) -> Result<BTreeMap<String, String>, CliError> {
    if raw_attrs.len() > MAX_LISTING_ATTRIBUTES {
        return Err(bad_input(format!(
            "at most {MAX_LISTING_ATTRIBUTES} --attr flags are allowed per listing"
        )));
    }
    let slug = section.as_slug();
    let schema = section_schema(section);
    let mut out = BTreeMap::new();

    for raw in raw_attrs {
        // Raw case-preserving DLP check before any sanitization or splitting.
        scan_outbound_dlp(raw)?;

        let Some((raw_key, raw_val)) = split_attr_kv(raw) else {
            return Err(bad_input(format!(
                "invalid --attr `{raw}`: expected `key:value` syntax (allowed keys for `{slug}`: {})",
                allowed_keys_list(section)
            )));
        };

        let norm_key = normalize_attr_key(raw_key).map_err(|e| {
            bad_input(format!(
                "invalid --attr `{raw}`: {e} (allowed keys for `{slug}`: {})",
                allowed_keys_list(section)
            ))
        })?;
        let Some(&spec) = schema.iter().find(|f| f.key == norm_key) else {
            return Err(bad_input(format!(
                "unknown attribute `{norm_key}` for section `{slug}`; allowed keys for `{slug}`: {} (use --attr key:value)",
                allowed_keys_list(section)
            )));
        };
        if out.contains_key(&norm_key) {
            return Err(bad_input(format!(
                "duplicate --attr key `{norm_key}` for section `{slug}`"
            )));
        }

        // `apply_url` may exceed 64 bytes (up to 256 B post-NFKC) and is validated by the strict
        // HTTPS address check rather than `normalize_attr_pair`; every other key stays bound to
        // `normalize_attr_pair` so it stays single-line, <= 64 B post-NFKC, and indexable in
        // Tantivy `f_attrs` for `market search`.
        let is_https_url = matches!(spec.kind, AttrType::HttpsUrl);
        if is_https_url {
            if raw_val.len() > MAX_RAW_PROFILE_URL_BYTES {
                return Err(bad_input(JobsAttrError::InvalidApplyUrl.to_string()));
            }
        } else {
            normalize_attr_pair(raw_key, raw_val).map_err(|e| {
                bad_input(format!(
                    "invalid --attr value for `{norm_key}` in section `{slug}`: {e}"
                ))
            })?;
        }

        let clean_val = sanitize_pure_text(raw_val)?.trim().to_string();
        scan_outbound_dlp(&norm_key)?;
        scan_outbound_dlp(&clean_val)?;

        let typed_val = validate_typed_value(section, spec, &clean_val)?;
        if !is_https_url {
            // Re-check canonicalized value through `normalize_attr_pair` so the stored value is
            // guaranteed to round-trip through `bba-index` and `hgy market search --attr`.
            normalize_attr_pair(&norm_key, &typed_val).map_err(|e| {
                bad_input(format!(
                    "invalid --attr value for `{norm_key}` in section `{slug}`: {e}"
                ))
            })?;
        }

        out.insert(norm_key, typed_val);
    }

    if section == MarketSection::Jobs {
        validate_jobs_listing_attributes(&out).map_err(|err| match err {
            JobsAttrError::PureText(pure) => CliError::from(pure),
            other => bad_input(other.to_string()),
        })?;
        if let (Some(min_s), Some(max_s)) = (out.get("comp_min_cents"), out.get("comp_max_cents"))
            && let (Ok(min_v), Ok(max_v)) = (min_s.parse::<u64>(), max_s.parse::<u64>())
            && min_v > max_v
        {
            return Err(bad_input(format!(
                "invalid jobs attributes: `comp_min_cents` ({min_v}) must not exceed `comp_max_cents` ({max_v})"
            )));
        }
    }

    Ok(out)
}

/// Split one CSV attribute filter argument on unescaped `,`, interpreting `\,` as a literal comma
/// and `\\` as a literal backslash (matching `bba_safety::parse_attr_filters`).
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

/// Parse repeatable and/or comma-separated `--attr` filters for `hgy market search`.
///
/// Accepts canonical `key:value` as well as `key=value` (splitting at the first `:` or `=`,
/// whichever comes first), normalizes every pair through `bba_safety::normalize_attr_pair`,
/// and enforces the exact server query bounds (`<= 16` raw segments, `<= 8` distinct pairs).
/// Errors name the canonical `key:value` syntax.
pub(crate) fn parse_cli_search_attr_filters(
    raw_params: &[String],
) -> Result<Vec<(String, String)>, CliError> {
    let mut segments: Vec<String> = Vec::new();
    for param in raw_params {
        if param.trim().is_empty() {
            return Err(bad_input(
                "invalid --attr filter: attribute filter segment must not be empty (expected `key:value` syntax)",
            ));
        }
        for seg in split_csv_attr_segments(param) {
            if segments.len() >= MAX_ATTR_FILTER_RAW_SEGMENTS {
                return Err(bad_input(format!(
                    "invalid --attr filter: too many attribute filter segments (max {MAX_ATTR_FILTER_RAW_SEGMENTS})"
                )));
            }
            segments.push(seg);
        }
    }

    let mut out: Vec<(String, String)> = Vec::new();
    for seg in &segments {
        if seg.trim().is_empty() {
            return Err(bad_input(
                "invalid --attr filter: attribute filter segment must not be empty (expected `key:value` syntax)",
            ));
        }
        let Some((raw_k, raw_v)) = split_attr_kv(seg) else {
            return Err(bad_input(format!(
                "invalid --attr filter: attribute filter `{seg}` must use `key:value` syntax"
            )));
        };
        let pair = normalize_attr_pair(raw_k, raw_v)
            .map_err(|e| bad_input(format!("invalid --attr filter: {e}")))?;
        if !out.contains(&pair) {
            if out.len() >= MAX_ATTR_FILTERS {
                return Err(bad_input(format!(
                    "invalid --attr filter: too many distinct attribute filters (max {MAX_ATTR_FILTERS})"
                )));
            }
            out.push(pair);
        }
    }
    Ok(out)
}
