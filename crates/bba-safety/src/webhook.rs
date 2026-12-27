//! Strict syntax validation for outbound webhook callback URLs (`PUT /v1/webhooks` and
//! `bba webhook set`), shared identically between `bba-server` and `hgy`.
//!
//! Enforces pre-DNS SSRF hygiene: `https://` only, omitted or explicit `:443` port,
//! multi-label public DNS hostname (rejecting all raw IPv4/IPv6/numeric-IP literals,
//! `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.localdomain`, `*.home.arpa`),
//! zero userinfo/`@`, zero backslashes, zero fragments (`#`), zero whitespace/controls,
//! and strict pre- and post-NFKC length caps.

use crate::{SafetyError, is_deceptive_control, sanitize_pure_text};
use std::net::IpAddr;
use thiserror::Error;
use url::{Host, Url};

/// Raw pre-NFKC byte cap on a submitted webhook `https://` URL.
pub const MAX_WEBHOOK_URL_RAW_BYTES: usize = 1024;
/// Post-NFKC byte cap on a validated webhook `https://` URL.
pub const MAX_WEBHOOK_URL_CLEAN_BYTES: usize = 256;
/// Post-NFKC byte cap on a wake address. It is longer than a webhook's, because the app's vendor
/// makes the address and can put a long token in it.
pub const MAX_WAKE_URL_CLEAN_BYTES: usize = 512;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WebhookUrlValidationError {
    #[error("webhook url exceeds raw length limit ({len} > {max} bytes)")]
    TooLongRaw { len: usize, max: usize },
    #[error("webhook url exceeds post-NFKC length limit ({len} > {max} bytes)")]
    TooLong { len: usize, max: usize },
    #[error("webhook url must be a valid https:// URL with a public DNS hostname on port 443")]
    InvalidUrl,
    #[error("webhook url contains disallowed pure-text content: {0}")]
    Safety(#[from] SafetyError),
}

/// Validated, normalized components of a webhook callback URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWebhookUrl {
    /// Post-NFKC validated URL string (`https://...`) matching the submitted path and query.
    pub url: String,
    /// Lowercase ASCII/punycode DNS hostname extracted for DNS pinning and TLS SNI.
    pub host: String,
    /// Exact HTTP request target (`path` plus optional `?query`) to send on the pinned TCP/TLS stream.
    pub path_and_query: String,
}

/// Validate an outbound webhook URL before signature verification, nonce consumption, or DNS lookup.
///
/// Rejects:
/// - raw lengths `> 1,024 B` or post-NFKC lengths `> 256 B`
/// - empty strings, whitespace, control chars, deceptive Unicode controls, `\`, or `#` fragments
/// - non-`https://` schemes or malformed leading slashes (`https:///...`)
/// - userinfo (`user:pass@`) or bare `@` in authority
/// - non-`443` ports (including `:80`, `:8443`, empty `:`)
/// - raw IPv4/IPv6 literals (including decimal, octal, hex, and shorthand IPv4 encodings)
/// - single-label hostnames, trailing dots, `localhost`, `*.localhost`, `*.local`, `*.internal`,
///   `*.localdomain`, `*.home.arpa`, all-numeric TLDs, or invalid DNS labels
/// - query strings that already contain a `bba_challenge` parameter (prevents challenge shadowing)
pub fn validate_webhook_url(raw: &str) -> Result<ValidatedWebhookUrl, WebhookUrlValidationError> {
    validate_callback_url(raw, MAX_WEBHOOK_URL_CLEAN_BYTES)
}

/// Validate a wake address (`PUT /v1/wake` and `hgy wake set`): the rules of
/// [`validate_webhook_url`], with up to [`MAX_WAKE_URL_CLEAN_BYTES`].
pub fn validate_wake_url(raw: &str) -> Result<ValidatedWebhookUrl, WebhookUrlValidationError> {
    validate_callback_url(raw, MAX_WAKE_URL_CLEAN_BYTES)
}

fn validate_callback_url(
    raw: &str,
    max_clean_bytes: usize,
) -> Result<ValidatedWebhookUrl, WebhookUrlValidationError> {
    if raw.is_empty() {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }
    if raw.len() > MAX_WEBHOOK_URL_RAW_BYTES {
        return Err(WebhookUrlValidationError::TooLongRaw {
            len: raw.len(),
            max: MAX_WEBHOOK_URL_RAW_BYTES,
        });
    }
    if raw.chars().any(|c| {
        c.is_whitespace() || c.is_control() || is_deceptive_control(c) || c == '\\' || c == '#'
    }) {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    let cleaned = sanitize_pure_text(raw)?;
    if cleaned.is_empty() {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }
    if cleaned.len() > max_clean_bytes {
        return Err(WebhookUrlValidationError::TooLong {
            len: cleaned.len(),
            max: max_clean_bytes,
        });
    }
    if cleaned.chars().any(|c| {
        c.is_whitespace() || c.is_control() || is_deceptive_control(c) || c == '\\' || c == '#'
    }) {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    // Require an explicit `https://` authority without extra leading slashes (WHATWG URL
    // parsing otherwise silently normalizes `https:///host` to `https://host/`). Check via
    // raw bytes first so multi-byte UTF-8 characters straddling byte index 8 never panic.
    if cleaned
        .as_bytes()
        .get(..8)
        .is_none_or(|prefix| !prefix.eq_ignore_ascii_case(b"https://"))
        || cleaned
            .as_bytes()
            .get(8)
            .is_none_or(|b| matches!(b, b'/' | b'\\' | b'[' | b']'))
    {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    // Inspect raw authority slice before WHATWG normalization to reject bare `@`, IPv6 brackets,
    // empty port (`example.com:`), or non-443 explicit ports.
    let after_scheme = &cleaned[8..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let raw_authority = &after_scheme[..authority_end];
    if raw_authority.is_empty()
        || raw_authority.contains('@')
        || raw_authority.contains('[')
        || raw_authority.contains(']')
    {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }
    if let Some((raw_host_part, raw_port_part)) = raw_authority.split_once(':')
        && (raw_host_part.is_empty() || raw_port_part != "443")
    {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    let parsed = Url::parse(&cleaned).map_err(|_| WebhookUrlValidationError::InvalidUrl)?;
    if parsed.scheme() != "https"
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }
    // `url::Url::port()` returns `None` for both omitted port and default port `:443` on `https`.
    if parsed.port().is_some() {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    let host = match parsed.host() {
        Some(Host::Domain(domain)) => domain.to_ascii_lowercase(),
        Some(Host::Ipv4(_) | Host::Ipv6(_)) | None => {
            return Err(WebhookUrlValidationError::InvalidUrl);
        }
    };
    validate_public_dns_hostname(&host)?;

    if parsed
        .query_pairs()
        .any(|(k, _)| k.eq_ignore_ascii_case("bba_challenge"))
    {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    let path = parsed.path();
    let path_and_query = match parsed.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    };
    // Reject RFC 3986 disallowed URI characters (`<`, `>`, `"`, `{`, `}`, `|`, `^`, `` ` ``, `\`)
    // on BOTH the pre-WHATWG tail and parsed `path_and_query` so characters that WHATWG `url::Url`
    // either leaves raw in query strings (causing `http::Uri` errors at dial time) or silently
    // percent-encodes in paths are cleanly rejected up front.
    let raw_tail = &after_scheme[authority_end..];
    let has_disallowed_uri_char = |s: &str| {
        !s.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'^' | b'`' | b'\\'
                )
        })
    };
    if has_disallowed_uri_char(raw_tail) || has_disallowed_uri_char(&path_and_query) {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    Ok(ValidatedWebhookUrl {
        url: cleaned,
        host,
        path_and_query,
    })
}

pub(crate) fn validate_public_dns_hostname(host: &str) -> Result<(), WebhookUrlValidationError> {
    if host.is_empty() || host.len() > 253 {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localdomain")
        || host.ends_with(".home.arpa")
    {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    let labels: Vec<&str> = host.split('.').collect();
    // Require at least two non-empty labels (rejects single-label internal names, leading/trailing
    // dots like `localhost.`, and empty `..` labels).
    if labels.len() < 2 {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(WebhookUrlValidationError::InvalidUrl);
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(WebhookUrlValidationError::InvalidUrl);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(WebhookUrlValidationError::InvalidUrl);
        }
    }

    // Reject all-numeric TLDs (no ICANN TLD is all-digit; defends against partial/weird IP forms).
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(WebhookUrlValidationError::InvalidUrl);
    }

    Ok(())
}
