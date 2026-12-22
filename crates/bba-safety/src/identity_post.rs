//! The strict forms behind a posted code: the code itself, the address of a post, and the post ID
//! taken from it. Shared by `hgy`, which reads the address, and `bba-server`, which gets only the ID.
//!
//! `kind` is the wire word of the site, as in [`crate::identity`]. A site this build cannot check
//! gives `None` or `false`.

use unicode_normalization::UnicodeNormalization;
use url::Url;

/// What every posted code starts with.
pub const IDENTITY_POST_CODE_PREFIX: &str = "hg-";
/// Random characters after the prefix.
pub const IDENTITY_POST_CODE_CHARS: usize = 8;
/// The 30 characters of a code: no `0`, `O`, `1`, `I`, `L` or `U`, which people misread.
pub const IDENTITY_POST_CODE_ALPHABET: &[u8; 30] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Longest line compared with a code. The widest spelling of a code that NFKC folds is shorter.
const MAX_CODE_LINE_BYTES: usize = 256;
/// Longest post address read.
const MAX_POST_URL_BYTES: usize = 2_048;
/// The post types a LinkedIn address names, in the spelling its own IDs use.
const LINKEDIN_POST_TYPES: [&str; 3] = ["activity", "share", "ugcPost"];
/// X counts the milliseconds in a post ID from this moment.
const X_EPOCH_MS: u64 = 1_288_834_974_657;
/// Both sites keep the time above the lowest 22 bits of a post ID.
const POST_ID_TIME_SHIFT: u32 = 22;

/// `true` for a code in the one form the server makes: `hg-` and eight characters.
#[must_use]
pub fn is_valid_identity_post_code(code: &str) -> bool {
    code.strip_prefix(IDENTITY_POST_CODE_PREFIX)
        .is_some_and(|rest| {
            rest.len() == IDENTITY_POST_CODE_CHARS
                && rest
                    .bytes()
                    .all(|b| IDENTITY_POST_CODE_ALPHABET.contains(&b))
        })
}

/// `true` when `line` is the code and nothing else, after Unicode NFKC and trimming, in any case.
///
/// The line comes from a stranger's page, so its folded form is never stored: the comparison reads
/// it one character at a time and stops at the first that differs.
#[must_use]
pub fn line_is_identity_post_code(line: &str, code: &str) -> bool {
    let line = line.trim();
    if line.len() > MAX_CODE_LINE_BYTES {
        return false;
    }
    let mut folded = line.nfkc().skip_while(|c| c.is_whitespace());
    code.chars()
        .all(|want| folded.next().is_some_and(|c| c.eq_ignore_ascii_case(&want)))
        && folded.all(char::is_whitespace)
}

/// The number in a post ID, in its one spelling.
fn parse_post_number(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

/// Split `activity:123` into its type and number.
fn parse_linkedin_post_id(id: &str) -> Option<(&'static str, u64)> {
    let (raw_type, number) = id.split_once(':')?;
    let post_type = LINKEDIN_POST_TYPES.into_iter().find(|t| *t == raw_type)?;
    Some((post_type, parse_post_number(number)?))
}

/// `true` for a post ID of `kind`: a number for `x`, and `activity:<number>`, `share:<number>` or
/// `ugcPost:<number>` for `linkedin`.
#[must_use]
pub fn is_valid_identity_post_id(kind: &str, id: &str) -> bool {
    identity_post_time_ms(kind, id).is_some()
}

/// When the post was made, in Unix milliseconds, read from its ID.
#[must_use]
pub fn identity_post_time_ms(kind: &str, id: &str) -> Option<u64> {
    match kind {
        "x" => Some((parse_post_number(id)? >> POST_ID_TIME_SHIFT) + X_EPOCH_MS),
        "linkedin" => Some(parse_linkedin_post_id(id)?.1 >> POST_ID_TIME_SHIFT),
        _ => None,
    }
}

/// The post ID in the address of a post, as the site's apps copy it. The account name in the
/// address proves nothing and is ignored. `None` for another site, a page that is not a post, or a
/// short link such as `lnkd.in`, which would have to be opened first.
#[must_use]
pub fn parse_identity_post_url(kind: &str, address: &str) -> Option<String> {
    let trimmed = address.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_POST_URL_BYTES {
        return None;
    }
    let url = if trimmed.contains("://") {
        Url::parse(trimmed)
    } else {
        Url::parse(&format!("https://{trimmed}"))
    }
    .ok()?;
    if !matches!(url.scheme(), "https" | "http") {
        return None;
    }
    let host = url.host_str()?;
    let path: Vec<&str> = url.path().split('/').filter(|s| !s.is_empty()).collect();
    match kind {
        "x" => x_post_id(host, &path),
        "linkedin" => linkedin_post_id(host, &path),
        _ => None,
    }
}

fn is_host_or_subdomain(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// `/acme/status/123`, `/i/status/123` or `/i/web/status/123`, whatever follows the number.
fn x_post_id(host: &str, path: &[&str]) -> Option<String> {
    if !is_host_or_subdomain(host, "x.com") && !is_host_or_subdomain(host, "twitter.com") {
        return None;
    }
    let number = match path {
        ["i", "web", "status", number, ..] | [_, "status", number, ..] => number,
        _ => return None,
    };
    parse_post_number(number).map(|n| n.to_string())
}

/// `/feed/update/urn:li:activity:123` or `/posts/acme_some-words-activity-123-AbCd`.
fn linkedin_post_id(host: &str, path: &[&str]) -> Option<String> {
    if !is_host_or_subdomain(host, "linkedin.com") {
        return None;
    }
    let (raw_type, number) = match path {
        ["feed", "update", urn, ..] | ["embed", "feed", "update", urn, ..] => {
            let urn = urn.replace("%3A", ":").replace("%3a", ":");
            let (raw_type, number) = urn.strip_prefix("urn:li:")?.split_once(':')?;
            (raw_type.to_string(), parse_post_number(number)?)
        }
        ["posts", slug, ..] => linkedin_slug_post(slug)?,
        _ => return None,
    };
    let post_type = LINKEDIN_POST_TYPES
        .into_iter()
        .find(|t| t.eq_ignore_ascii_case(&raw_type))?;
    Some(format!("{post_type}:{number}"))
}

/// The last `<type>-<number>` in a `/posts/` slug. The words before it come from the post's text, so
/// they may hold a type word of their own.
fn linkedin_slug_post(slug: &str) -> Option<(String, u64)> {
    let parts: Vec<&str> = slug.split('-').collect();
    parts.windows(2).rev().find_map(|pair| {
        let raw_type = pair[0].rsplit('_').next()?;
        LINKEDIN_POST_TYPES
            .iter()
            .any(|t| t.eq_ignore_ascii_case(raw_type))
            .then(|| Some((raw_type.to_string(), parse_post_number(pair[1])?)))?
    })
}
