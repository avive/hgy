//! The one function that cleans an email address before it is signed, hashed or mailed.
//!
//! The signup request signs the cleaned address, so the server, `hgy` and the mapping of the
//! signed request all call this copy. A second copy could sign one text while the server keeps
//! another.

/// Strictly validate and canonicalize a single ASCII RFC 5322 `addr-spec` (`local@domain`).
///
/// Rejects commas, semicolons, quotes, angle brackets, whitespace, control characters,
/// multiple `@` signs, and invalid DNS labels so neither transactional providers (such as
/// Postmark's comma-delimited `To` field) nor header parsers can ever be tricked into
/// multi-recipient delivery or verification-code hijacking.
pub fn validate_and_canonicalize_email(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 254 {
        return Err("email address must be between 3 and 254 ASCII characters");
    }
    if !trimmed.is_ascii() {
        return Err("email address must contain strictly ASCII characters");
    }
    let lower = trimmed.to_ascii_lowercase();
    for b in lower.bytes() {
        if b <= 0x20
            || b >= 0x7F
            || matches!(
                b,
                b',' | b';' | b'<' | b'>' | b'"' | b'\'' | b'(' | b')' | b'\\' | b':' | b'[' | b']'
            )
        {
            return Err("email address contains disallowed punctuation or whitespace");
        }
    }
    let Some((local, domain)) = lower.split_once('@') else {
        return Err("email address must contain exactly one `@`");
    };
    if domain.contains('@') {
        return Err("email address must contain exactly one `@`");
    }
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return Err("email local-part is invalid");
    }
    if local.contains('+') {
        return Err("plus-addressed emails are not accepted");
    }
    if !local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'*'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
            )
    }) {
        return Err("email local-part contains invalid characters");
    }
    if domain.len() < 3 || domain.len() > 253 || !domain.contains('.') {
        return Err("email domain must be a valid fully-qualified hostname");
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err("email domain must include a top-level domain");
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("email domain contains an invalid DNS label");
        }
    }
    if let Some(tld) = labels.last()
        && (tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("email top-level domain is invalid");
    }
    Ok(lower)
}
