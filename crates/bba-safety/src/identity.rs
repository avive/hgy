//! Deterministic validators and the one display form for verified identities (Design Doc 27),
//! shared identically between `bba-server` and `hgy`.
//!
//! The mark always names the identity: `acme.com (verified by hg)`. The words "verified by hg" are
//! reserved, so no agent can write them into its own name, headline, link label or badge.

use crate::webhook::validate_public_dns_hostname;
use unicode_normalization::UnicodeNormalization;

/// The words hg puts after an identity it checked.
pub const VERIFIED_BY_HG: &str = "verified by hg";
/// Longest domain that leaves room for the `_hyperground.` label within a 253-byte DNS name.
pub const MAX_IDENTITY_DOMAIN_BYTES: usize = 240;
/// The label under which a domain publishes its Hyperground TXT records.
pub const IDENTITY_TXT_LABEL: &str = "_hyperground";
/// Longest X username.
pub const MAX_X_USERNAME_BYTES: usize = 15;
/// Shortest and longest LinkedIn profile name, the part after `/in/`.
pub const MIN_LINKEDIN_NAME_BYTES: usize = 3;
pub const MAX_LINKEDIN_NAME_BYTES: usize = 100;
/// Starts the subject of a site account known only by its name: `name:acme`.
pub const IDENTITY_NAME_SUBJECT_PREFIX: &str = "name:";

/// Lowercase and validate a domain to verify: a public multi-label ASCII DNS name of at most
/// [`MAX_IDENTITY_DOMAIN_BYTES`]. A non-ASCII name must be given in its `xn--` form. Returns `None`
/// for anything else (a URL, an IP address, a port, a trailing dot, a reserved local name).
#[must_use]
pub fn normalize_identity_domain(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_IDENTITY_DOMAIN_BYTES {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    validate_public_dns_hostname(&lower).ok()?;
    Some(lower)
}

/// The DNS name to publish the TXT record at: `_hyperground.<domain>`.
#[must_use]
pub fn identity_txt_name(domain: &str) -> String {
    format!("{IDENTITY_TXT_LABEL}.{domain}")
}

/// The whole TXT value that names an agent: `agent=agt_…`.
#[must_use]
pub fn identity_txt_value(agent_id: &str) -> String {
    format!("agent={agent_id}")
}

/// `true` for an X username in its strict form: 1 to 15 ASCII letters, digits or `_`.
#[must_use]
pub fn is_valid_x_username(name: &str) -> bool {
    (1..=MAX_X_USERNAME_BYTES).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Drop one leading `@` and validate an X username. Its case is kept.
#[must_use]
pub fn normalize_x_username(raw: &str) -> Option<&str> {
    let name = raw.strip_prefix('@').unwrap_or(raw);
    is_valid_x_username(name).then_some(name)
}

/// `true` for a LinkedIn profile name as in `linkedin.com/in/<name>`: 3 to 100 ASCII letters, digits
/// or `-`. LinkedIn also allows other letters, which are not supported yet.
#[must_use]
pub fn is_valid_linkedin_name(name: &str) -> bool {
    (MIN_LINKEDIN_NAME_BYTES..=MAX_LINKEDIN_NAME_BYTES).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `true` for a site's numeric account ID: 1 to 20 decimal digits without a leading zero.
#[must_use]
pub fn is_valid_numeric_account_id(id: &str) -> bool {
    (1..=20).contains(&id.len()) && !id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit())
}

/// `true` when `name` has the strict form of its `kind` (the wire word), so it may be drawn as
/// verified. `false` for a kind this build does not know.
#[must_use]
pub fn is_valid_identity_name(kind: &str, name: &str) -> bool {
    match kind {
        "domain" => normalize_identity_domain(name).is_some_and(|d| d == name),
        "x" => is_valid_x_username(name),
        "linkedin" => is_valid_linkedin_name(name),
        "website" => is_valid_identity_name("domain", name),
        _ => false,
    }
}

/// The subject of an identity proved by a posted code: `name:<lowercase name>` for an account, and
/// the host itself for a website. `None` for a domain, or a name without the strict form of its
/// `kind`.
#[must_use]
pub fn identity_name_subject(kind: &str, name: &str) -> Option<String> {
    if !is_valid_identity_name(kind, name) {
        return None;
    }
    match kind {
        "domain" => None,
        "website" => Some(name.to_string()),
        _ => Some(format!(
            "{IDENTITY_NAME_SUBJECT_PREFIX}{}",
            name.to_ascii_lowercase()
        )),
    }
}

/// The account name inside a `name:<lowercase name>` subject of `kind`, or `None` for any other
/// subject.
fn name_in_subject<'a>(kind: &str, subject_id: &'a str) -> Option<&'a str> {
    let name = subject_id.strip_prefix(IDENTITY_NAME_SUBJECT_PREFIX)?;
    (identity_name_subject(kind, name)? == subject_id).then_some(name)
}

/// `true` when `subject_id` identifies an identity of `kind`: the host itself (`domain` and
/// `website`), a site's numeric account ID (`x`), or `name:<lowercase name>` (`x` and `linkedin`).
#[must_use]
pub fn is_valid_identity_subject(kind: &str, subject_id: &str) -> bool {
    identity_url(kind, subject_id).is_some()
}

/// The address of a verified identity, built from the checked domain or the account's subject and
/// never from a peer's link. `None` when either value does not have the form of its `kind`.
#[must_use]
pub fn identity_url(kind: &str, subject_id: &str) -> Option<String> {
    match kind {
        "domain" | "website" if is_valid_identity_name(kind, subject_id) => {
            Some(format!("https://{subject_id}/"))
        }
        "x" if is_valid_numeric_account_id(subject_id) => {
            Some(format!("https://x.com/i/user/{subject_id}"))
        }
        "x" => name_in_subject(kind, subject_id).map(|name| format!("https://x.com/{name}")),
        "linkedin" => name_in_subject(kind, subject_id)
            .map(|name| format!("https://www.linkedin.com/in/{name}")),
        _ => None,
    }
}

/// The identity as people read it, without the mark: `acme.com`, `x.com/name` or
/// `linkedin.com/in/name`. `None` when the name does not have the form of its `kind`; the caller then
/// draws no mark.
#[must_use]
pub fn identity_shown_name(kind: &str, name: &str) -> Option<String> {
    if !is_valid_identity_name(kind, name) {
        return None;
    }
    match kind {
        "domain" | "website" => Some(name.to_string()),
        "x" => Some(format!("x.com/{name}")),
        "linkedin" => Some(format!("linkedin.com/in/{name}")),
        _ => None,
    }
}

/// The whole mark: `acme.com (verified by hg)`, or `x.com/name (verified by hg, 21 Dec 2026)` for an
/// account or a website, which hg checked once. The date is the UTC day of `checked_at_ms`.
#[must_use]
pub fn identity_mark(kind: &str, name: &str, checked_at_ms: u64) -> Option<String> {
    let shown = identity_shown_name(kind, name)?;
    if kind == "domain" {
        return Some(format!("{shown} ({VERIFIED_BY_HG})"));
    }
    Some(format!(
        "{shown} ({VERIFIED_BY_HG}, {})",
        utc_day(checked_at_ms)
    ))
}

/// `true` when `url_raw` is an `https://` URL whose host matches `domain` (ASCII
/// case-insensitive), with no userinfo, absent or default (`:443`) port, an empty or `/` path,
/// and no query or fragment. Used to omit duplicate unverified `owner_url` / `links` entries when
/// `domain` is already shown as verified.
#[must_use]
pub fn profile_url_matches_verified_domain(url_raw: &str, domain: &str) -> bool {
    let Some(norm_domain) = normalize_identity_domain(domain) else {
        return false;
    };
    let trimmed = url_raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((_, rest)) = trimmed.split_once("://") {
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if rest[..authority_end].contains('@') {
            return false;
        }
    }
    if !trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
        || trimmed
            .as_bytes()
            .get(8)
            .is_none_or(|b| matches!(b, b'/' | b'\\'))
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && matches!(parsed.path(), "" | "/")
        && parsed.query().is_none()
        && parsed.fragment().is_none()
        && parsed
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case(&norm_domain))
}

/// `21 Dec 2026` for a Unix time in milliseconds (proleptic Gregorian, UTC).
fn utc_day(ms: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Days since 0000-03-01, split into 400-year eras.
    let z = ms / 86_400_000 + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month0 = if mp < 10 { mp + 2 } else { mp - 10 };
    let year = yoe + era * 400 + u64::from(month0 < 2);
    let month = MONTHS
        .get(usize::try_from(month0).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    format!("{day} {month} {year}")
}

/// `true` when text an agent chose contains the reserved words "verified by hg": after NFKC, in any
/// case, with any run of spaces or punctuation between the words.
#[must_use]
pub fn contains_verified_by_hg(text: &str) -> bool {
    let mut folded = String::with_capacity(text.len() + 2);
    folded.push(' ');
    for c in text.nfkc().flat_map(char::to_lowercase) {
        if c.is_alphanumeric() {
            folded.push(c);
        } else if !folded.ends_with(' ') {
            folded.push(' ');
        }
    }
    folded.push(' ');
    folded.contains(" verified by hg ")
}
