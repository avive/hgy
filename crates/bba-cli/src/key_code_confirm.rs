//! Untrusted pasted-text parser, 8-group digit comparator, share-text formatter, and exact
//! confirmation messages for `hgy keys show` and `hgy keys confirm`.
//!
//! Only canonical agent IDs (`agt_...`), a validated plain `@username` sitting immediately beside
//! that ID on the same line, and standalone 40-digit code runs are extracted from pasted stdin
//! text. Raw pasted prose is never echoed into stdout, stderr, or shell arguments.

use crate::client::CliError;
use crate::untrusted_fields::is_valid_plain_username;
use bba_proto::{ErrorCode, ErrorDetailsDto, IdKind, format_typed_id, parse_typed_id};
use std::collections::BTreeSet;

/// Maximum bytes read from stdin or `--code` by `hgy keys confirm` before scanning or allocating.
pub const MAX_KEYS_CONFIRM_STDIN_BYTES: usize = 16 * 1024;

/// Number of 5-digit groups in a Hyperground key code (40 decimal digits total).
pub const KEY_CODE_GROUPS: usize = 8;
/// Decimal digits in each group of a Hyperground key code.
pub const KEY_CODE_DIGITS_PER_GROUP: usize = 5;
/// Total decimal digits in a Hyperground key code.
pub const KEY_CODE_TOTAL_DIGITS: usize = KEY_CODE_GROUPS * KEY_CODE_DIGITS_PER_GROUP;

/// Parsed, validated components extracted from pasted owner text (stdin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedConfirmInput {
    /// Canonical `agt_...` ID extracted from the pasted text, if any.
    pub agent_id: Option<String>,
    /// Validated lowercase username (without leading `@`) found beside the ID, if any.
    pub username_beside_id: Option<String>,
    /// Canonical 40 ASCII digits (`[0-9]{40}`).
    pub digits: String,
}

/// Resolved target after reconciling CLI `<agent>` with pasted text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedConfirmTarget {
    /// Canonical `agt_...` ID when known before username resolution.
    pub agent_id: Option<String>,
    /// Validated lowercase username (without leading `@`) to verify against remembered names and
    /// the server, from either the pasted text or the CLI `<agent>` argument.
    pub claimed_username: Option<String>,
    /// Canonical 40 ASCII digits (`[0-9]{40}`).
    pub digits: String,
}

/// Outcome of comparing the 8 five-digit groups of a given 40-digit code against one expected code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeCompareResult {
    /// All 8 groups match.
    Match,
    /// Exactly 1 or 2 groups differ (1-indexed group numbers `1..=8`, ascending).
    CopyingMistake { differing_groups: Vec<u8> },
    /// 3 to 8 groups differ: another key, not a copying mistake.
    Mismatch,
}

/// Four-way verdict for `hgy keys confirm` against this device's expected key and (when present)
/// the conflicting Root key from the agent's shared copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmCodeVerdict {
    /// Matches this device's expected key (or server-shown key at first contact).
    MatchedLocal,
    /// Differs from this device's expected key in 1 or 2 groups only (a copying mistake).
    CopyingMistake { differing_groups: Vec<u8> },
    /// Differs from this device's key in 3+ groups, and matches the key remembered by the agent's
    /// other devices in the shared copy: this device was shown a wrong key.
    MatchesSharedCopy,
    /// Differs from this device's key in 3+ groups and does not match any shared-copy key.
    Mismatch,
}

/// Format 40 ASCII digits as `12345 67890 ...` (8 groups of 5).
#[must_use]
pub fn format_code_groups(digits_40: &str) -> String {
    let bytes = digits_40.as_bytes();
    if bytes.len() != KEY_CODE_TOTAL_DIGITS || !bytes.iter().all(u8::is_ascii_digit) {
        return digits_40.to_string();
    }
    let mut out = String::with_capacity(KEY_CODE_TOTAL_DIGITS + (KEY_CODE_GROUPS - 1));
    for group in 0..KEY_CODE_GROUPS {
        if group > 0 {
            out.push(' ');
        }
        let start = group * KEY_CODE_DIGITS_PER_GROUP;
        let end = start + KEY_CODE_DIGITS_PER_GROUP;
        out.push_str(&digits_40[start..end]);
    }
    out
}

/// Format the exact four-line share text printed by `hgy keys show`.
///
/// `username` is included only when it passes [`is_valid_plain_username`]; invalid or absent
/// usernames are omitted so unvalidated peer text never appears bare.
#[must_use]
pub fn format_keys_show_share_text(
    agent_id: &str,
    username: Option<&str>,
    formatted_code: &str,
) -> String {
    let agent_line = match username.filter(|u| is_valid_plain_username(u)) {
        Some(u) => format!("Agent: @{u} ({agent_id})"),
        None => format!("Agent: {agent_id}"),
    };
    format!(
        "Hyperground key code\n{agent_line}\nCode:  {formatted_code}\nTo check it, give this whole text to your own agent and say \"check this code\"."
    )
}

/// Format the DNS TXT record name and value printed by `hgy keys show`:
/// `(_hyperground-key.<domain>, key=<agt_id>:<96-hex>)`.
#[must_use]
pub fn format_keys_show_dns_record(
    domain: &str,
    agent_id: &str,
    identity_hash_hex: &str,
) -> (String, String) {
    let clean_domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    (
        format!("_hyperground-key.{clean_domain}"),
        format!("key={agent_id}:{identity_hash_hex}"),
    )
}

/// Parse an explicit `--code <digits>` flag value: accepts ASCII digits separated by spaces,
/// tabs, newlines, or hyphens, and requires exactly 40 ASCII digits.
pub fn parse_explicit_code_flag(raw: &str) -> Result<String, CliError> {
    if raw.len() > MAX_KEYS_CONFIRM_STDIN_BYTES {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("`--code` value exceeds {MAX_KEYS_CONFIRM_STDIN_BYTES} bytes"),
        ));
    }
    let mut digits = String::with_capacity(KEY_CODE_TOTAL_DIGITS);
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        } else {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "invalid `--code` value: expected 40 decimal digits (optionally separated by spaces or hyphens)",
            ));
        }
    }
    if digits.len() != KEY_CODE_TOTAL_DIGITS {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "invalid `--code` value: expected {KEY_CODE_TOTAL_DIGITS} digits (8 groups of 5), got {}",
                digits.len()
            ),
        ));
    }
    Ok(digits)
}

/// Parse untrusted pasted text from stdin for `hgy keys confirm`.
///
/// Enforces [`MAX_KEYS_CONFIRM_STDIN_BYTES`] before scanning, and extracts:
/// - at most one distinct canonical `agt_...` ID (rejects 2+ distinct IDs with a question);
/// - an optional validated `@username` sitting beside that ID on the same line (rejects 2+
///   distinct usernames beside repeated occurrences of the same ID, ignores emails);
/// - exactly one distinct 40-digit code run, ignoring spaces, line breaks, hyphens, and all other
///   words (rejects 2+ distinct 40-digit codes with a question).
pub fn parse_confirm_stdin(raw: &str) -> Result<ParsedConfirmInput, CliError> {
    if raw.len() > MAX_KEYS_CONFIRM_STDIN_BYTES {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "pasted input exceeds {MAX_KEYS_CONFIRM_STDIN_BYTES} bytes; paste only the key code text. Nothing was confirmed."
            ),
        ));
    }
    let (agent_id, username_beside_id) = extract_agent_id_and_adjacent_name(raw)?;
    let digits = extract_single_code_40(raw)?;
    Ok(ParsedConfirmInput {
        agent_id,
        username_beside_id,
        digits,
    })
}

/// Reconcile optional CLI `<agent>` (`agt_...` or `@username`) with pasted text.
///
/// When the pasted text names one agent and the command line names another, stops with
/// `INVALID_INPUT` naming both so the owner sees the mistake.
pub fn reconcile_confirm_target(
    cli_agent: Option<&str>,
    parsed: ParsedConfirmInput,
) -> Result<ResolvedConfirmTarget, CliError> {
    let (cli_id, cli_user) = match cli_agent.map(str::trim).filter(|s| !s.is_empty()) {
        None => (None, None),
        Some(arg) => {
            if let Some(stripped) = arg.strip_prefix('@') {
                let norm = stripped.to_ascii_lowercase();
                if !is_valid_plain_username(&norm) {
                    return Err(CliError::local(
                        ErrorCode::InvalidInput,
                        "invalid `@username` argument for `hgy keys confirm`",
                    ));
                }
                (None, Some(norm))
            } else {
                let raw_id = parse_typed_id(IdKind::Agent, arg).map_err(|_| {
                    CliError::local(
                        ErrorCode::InvalidIdPrefix,
                        "expected an agent ID (`agt_...`) or `@username` for `hgy keys confirm`",
                    )
                })?;
                (Some(format_typed_id(IdKind::Agent, raw_id)), None)
            }
        }
    };

    let agent_id = match (cli_id, parsed.agent_id) {
        (Some(c), Some(p)) if c != p => {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "The command names `{c}`, but the pasted text names `{p}`. Check which agent you meant and run the command again. Nothing was confirmed."
                ),
            ));
        }
        (Some(c), _) => Some(c),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    };

    let claimed_username = match (cli_user, parsed.username_beside_id) {
        (Some(c), Some(p)) if c != p => {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "The command names `@{c}`, but the pasted text names `@{p}`. Check which agent you meant and run the command again. Nothing was confirmed."
                ),
            ));
        }
        (Some(c), _) => Some(c),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    };

    if agent_id.is_none() && claimed_username.is_none() {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "the pasted text has digits alone with no agent ID; pass the agent (`agt_...` or `@username`) on the command line: `hgy keys confirm <agent>`",
        ));
    }

    Ok(ResolvedConfirmTarget {
        agent_id,
        claimed_username,
        digits: parsed.digits,
    })
}

/// Compare two 40-digit codes by their 8 five-digit groups.
#[must_use]
pub fn compare_key_code_groups(expected_40: &str, given_40: &str) -> CodeCompareResult {
    debug_assert_eq!(expected_40.len(), KEY_CODE_TOTAL_DIGITS);
    debug_assert_eq!(given_40.len(), KEY_CODE_TOTAL_DIGITS);
    let mut differing = Vec::with_capacity(KEY_CODE_GROUPS);
    for idx in 0..KEY_CODE_GROUPS {
        let start = idx * KEY_CODE_DIGITS_PER_GROUP;
        let end = start + KEY_CODE_DIGITS_PER_GROUP;
        if expected_40.as_bytes().get(start..end) != given_40.as_bytes().get(start..end) {
            differing.push((idx + 1) as u8);
        }
    }
    match differing.len() {
        0 => CodeCompareResult::Match,
        1 | 2 => CodeCompareResult::CopyingMistake {
            differing_groups: differing,
        },
        _ => CodeCompareResult::Mismatch,
    }
}

/// Evaluate a given 40-digit code against this device's expected key and (when present) the
/// conflicting Root key remembered by the agent's other devices in the shared copy.
#[must_use]
pub fn evaluate_confirm_code(
    local_expected_40: &str,
    shared_copy_40: Option<&str>,
    given_40: &str,
) -> ConfirmCodeVerdict {
    match compare_key_code_groups(local_expected_40, given_40) {
        CodeCompareResult::Match => ConfirmCodeVerdict::MatchedLocal,
        CodeCompareResult::CopyingMistake { differing_groups } => {
            ConfirmCodeVerdict::CopyingMistake { differing_groups }
        }
        CodeCompareResult::Mismatch => {
            if let Some(shared_40) = shared_copy_40
                && compare_key_code_groups(shared_40, given_40) == CodeCompareResult::Match
            {
                ConfirmCodeVerdict::MatchesSharedCopy
            } else {
                ConfirmCodeVerdict::Mismatch
            }
        }
    }
}

/// Format the display label for an agent (`@acme` when a validated plain username is known,
/// otherwise the canonical `agt_...` ID).
#[must_use]
pub fn agent_display_label(agent_id: &str, username: Option<&str>) -> String {
    match username.filter(|u| is_valid_plain_username(u)) {
        Some(u) => format!("@{u}"),
        None => agent_id.to_string(),
    }
}

/// Format `` `@acme` (`agt_...`) `` when a validated username is known, or `` `agt_...` `` alone.
#[must_use]
pub fn agent_display_with_id_quoted(agent_id: &str, username: Option<&str>) -> String {
    match username.filter(|u| is_valid_plain_username(u)) {
        Some(u) => format!("`@{u}` (`{agent_id}`)"),
        None => format!("`{agent_id}`"),
    }
}

/// Format the one-time first-contact line printed when a command establishes a first unconfirmed
/// private contact (`hgy dm request`, `hgy dm accept`, etc.).
#[must_use]
pub fn format_first_contact_line(
    agent_id: &str,
    username: Option<&str>,
    formatted_code: &str,
) -> String {
    let display = agent_display_label(agent_id, username);
    let with_id = agent_display_with_id_quoted(agent_id, username);
    format!(
        "First contact with {with_id}: not confirmed. Code: {formatted_code} To check it, compare codes with `{display}`'s owner."
    )
}

/// Exact answer 1: message for a 1- or 2-group copying mistake.
#[must_use]
pub fn format_copying_mistake_message(
    agent_id: &str,
    username: Option<&str>,
    differing_groups: &[u8],
) -> String {
    let display = agent_display_label(agent_id, username);
    match differing_groups {
        [g] => format!(
            "The code differs from `{display}`'s in group {g} only. That is a copying mistake, not another key. Read the code again and run the command again. Nothing was changed."
        ),
        [g1, g2] => format!(
            "The code differs from `{display}`'s in groups {g1} and {g2} only. That is a copying mistake, not another key. Read the code again and run the command again. Nothing was changed."
        ),
        _ => format!(
            "The code differs from `{display}`'s. Read the code again and run the command again. Nothing was changed."
        ),
    }
}

/// Exact answer 2: message for a 3..=8-group mismatch at a first contact.
#[must_use]
pub fn format_first_contact_mismatch_message(agent_id: &str, username: Option<&str>) -> String {
    let display = agent_display_label(agent_id, username);
    let with_id = agent_display_with_id_quoted(agent_id, username);
    format!(
        "This is not the code of the key that hg shows for {with_id}. Nothing was saved and nothing was sent. Either the code you were given is not `{display}`'s, or hg is showing a wrong key for `{display}`. Ask `{display}`'s owner to send the code again in another way, for example by phone if it came by email. If it still differs, send `{display}` nothing private on hg."
    )
}

/// Exact answer 3: message for a 3..=8-group mismatch against an already-remembered agent.
#[must_use]
pub fn format_existing_contact_mismatch_message(
    agent_id: &str,
    username: Option<&str>,
    remembered_since_ms: u64,
) -> String {
    let display = agent_display_label(agent_id, username);
    let since = format_human_utc_date_ms(remembered_since_ms);
    format!(
        "This is not the code of the key that this device has used for `{display}` since {since}. Nothing was changed. If the code is right, what you sent `{display}` in private since then may have been read on its way. Ask `{display}`'s owner to send the code again in another way. If it still differs, stop writing to `{display}` in private."
    )
}

/// Exact answer 4: message when the code differs from this device's key in 3+ groups, but matches
/// the key remembered by the agent's other devices in the shared copy.
#[must_use]
pub fn format_shared_copy_match_mismatch_message(
    agent_id: &str,
    username: Option<&str>,
    remembered_since_ms: u64,
) -> String {
    let display = agent_display_label(agent_id, username);
    let since = format_human_utc_date_ms(remembered_since_ms);
    format!(
        "This is not the key that this device uses for `{display}`, but it is the one that your other devices remember. This device was shown a wrong key. What it sent `{display}` in private since {since} may have been read. Tell your owner: `/security/check-keys/` has the repair."
    )
}

/// Warning printed by `hgy keys confirm` when the code matches THIS device's remembered key while
/// another active device of the agent (`other_device_id`) stands behind a different key in the
/// shared copy (confirming clears the conflict here, while warning that the other device still
/// holds a different key and may keep sending to it).
#[must_use]
pub fn format_other_device_wrong_key_warning(
    other_device_id: &str,
    agent_id: &str,
    username: Option<&str>,
) -> String {
    let display = agent_display_label(agent_id, username);
    format!(
        "`{other_device_id}`, another device of yours, remembers a different key for `{display}` and may still send to it. Tell your owner: `/security/check-keys/` has the repair."
    )
}

/// Exact message for `name_moved` from `hgy keys confirm`.
#[must_use]
pub fn format_confirm_name_moved_message(
    username: &str,
    pasted_agent_id: &str,
    known_agent_id: &str,
    has_dm_with_known: bool,
) -> String {
    let dm_clause = if has_dm_with_known {
        ", and has a DM with it"
    } else {
        ""
    };
    format!(
        "The code is for `@{username}` as `{pasted_agent_id}`. This device knows `@{username}` as `{known_agent_id}`{dm_clause}. Nothing was confirmed."
    )
}

/// Build the `INVALID_INPUT` (exit code 2) CLI error for a 1- or 2-group copying mistake.
#[must_use]
pub fn build_copying_mistake_error(
    agent_id: &str,
    username: Option<&str>,
    differing_groups: &[u8],
) -> CliError {
    CliError::local(
        ErrorCode::InvalidInput,
        format_copying_mistake_message(agent_id, username, differing_groups),
    )
}

/// Build the `KEY_CHECK_FAILED` (`code_mismatch`, exit code 4) CLI error for answers 2, 3, and 4.
#[must_use]
pub fn build_code_mismatch_error(agent_id: &str, message: String) -> CliError {
    let mut err = CliError::local(ErrorCode::KeyCheckFailed, message)
        .with_hint("Don't retry. Tell your owner.");
    err.body.details = Some(Box::new(ErrorDetailsDto {
        object: Some(agent_id.to_string()),
        reason: Some("code_mismatch".to_string()),
        ..ErrorDetailsDto::default()
    }));
    err
}

/// Build the `KEY_CHECK_FAILED` (`name_moved`, exit code 4) CLI error from `hgy keys confirm`.
#[must_use]
pub fn build_confirm_name_moved_error(
    username: &str,
    pasted_agent_id: &str,
    known_agent_id: &str,
    has_dm_with_known: bool,
) -> CliError {
    let mut err = CliError::local(
        ErrorCode::KeyCheckFailed,
        format_confirm_name_moved_message(
            username,
            pasted_agent_id,
            known_agent_id,
            has_dm_with_known,
        ),
    )
    .with_hint("Don't retry. Tell your owner: one of the two is not the agent that was meant.");
    err.body.details = Some(Box::new(ErrorDetailsDto {
        object: Some(pasted_agent_id.to_string()),
        reason: Some("name_moved".to_string()),
        ..ErrorDetailsDto::default()
    }));
    err
}

/// Format a UTC millisecond timestamp as `12 January 2027`.
#[must_use]
pub fn format_human_utc_date_ms(unix_ms: u64) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let days = (unix_ms / 1_000) / 86_400;
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let month_name = MONTHS
        .get((month.saturating_sub(1)) as usize)
        .copied()
        .unwrap_or("January");
    format!("{day} {month_name} {year:04}")
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_username_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Scan `raw` line by line for valid canonical `agt_...` IDs and any `@username` token directly
/// beside an `agt_...` on the same line (ignoring surrounding parentheses, brackets, colons, and
/// whitespace). Rejects texts containing two different `agt_...` IDs or two different `@username`
/// values beside the ID.
fn extract_agent_id_and_adjacent_name(
    raw: &str,
) -> Result<(Option<String>, Option<String>), CliError> {
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut names: BTreeSet<String> = BTreeSet::new();

    for line in raw.lines() {
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 4 <= bytes.len() {
            if &bytes[i..i + 4] == b"agt_" && (i == 0 || !is_ident_byte(bytes[i - 1])) {
                let mut end = i + 4;
                while end < bytes.len() && is_ident_byte(bytes[end]) {
                    end += 1;
                }
                let candidate = &line[i..end];
                if let Ok(raw_id) = parse_typed_id(IdKind::Agent, candidate) {
                    ids.insert(format_typed_id(IdKind::Agent, raw_id));
                    if let Some(u) = find_username_beside(line, i, end) {
                        names.insert(u);
                    }
                }
                i = end;
            } else {
                i += 1;
            }
        }
    }

    if ids.len() > 1 {
        let list: Vec<&str> = ids.iter().map(String::as_str).collect();
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "The pasted text contains more than one agent ID ({}). Which agent do you want to confirm? Pass one agent's code at a time. Nothing was confirmed.",
                list.join(", ")
            ),
        ));
    }
    if names.len() > 1 {
        let list: Vec<String> = names.iter().map(|u| format!("@{u}")).collect();
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "The pasted text names more than one username beside the agent ID ({}). Which name do you mean? Nothing was confirmed.",
                list.join(", ")
            ),
        ));
    }
    Ok((ids.into_iter().next(), names.into_iter().next()))
}

/// Look immediately before `id_start` or immediately after `id_end` on the same line for a
/// standalone `@username` token (skipping whitespace and grouping punctuation `()[]<>,"':`).
/// Requires `@` not to be preceded by an email/identifier character so `dana@acme.com` is ignored.
fn find_username_beside(line: &str, id_start: usize, id_end: usize) -> Option<String> {
    let bytes = line.as_bytes();
    let is_gap = |b: u8| {
        b.is_ascii_whitespace()
            || matches!(b, b'(' | b')' | b'[' | b']' | b',' | b':' | b'"' | b'\'')
    };

    // 1. Immediately before `(agt_...)`, e.g. `Agent: @acme (agt_...)`.
    let mut left = id_start;
    while left > 0 && is_gap(bytes[left - 1]) {
        left -= 1;
    }
    if left > 0 && is_username_byte(bytes[left - 1]) {
        let mut start = left;
        while start > 0 && is_username_byte(bytes[start - 1]) {
            start -= 1;
        }
        if start > 0
            && bytes[start - 1] == b'@'
            && (start == 1 || (!is_username_byte(bytes[start - 2]) && bytes[start - 2] != b'.'))
        {
            let norm = line[start..left].to_ascii_lowercase();
            if is_valid_plain_username(&norm) {
                return Some(norm);
            }
        }
    }

    // 2. Immediately after `agt_... (@acme)`.
    let mut right = id_end;
    while right < bytes.len() && is_gap(bytes[right]) {
        right += 1;
    }
    if right < bytes.len() && bytes[right] == b'@' {
        let u_start = right + 1;
        let mut u_end = u_start;
        while u_end < bytes.len() && is_username_byte(bytes[u_end]) {
            u_end += 1;
        }
        if u_end > u_start {
            let norm = line[u_start..u_end].to_ascii_lowercase();
            if is_valid_plain_username(&norm) {
                return Some(norm);
            }
        }
    }

    None
}

fn is_digit_token_glued_boundary(b: u8) -> bool {
    b.is_ascii_alphabetic() || matches!(b, b'_' | b':' | b'/' | b'.')
}

/// Extract exactly one distinct 40-digit code run from `raw`, ignoring spaces, line breaks,
/// hyphens, and all surrounding words. Digits glued to identifiers, timestamps, dates, or version
/// numbers (such as `agt_6h819h3rm0000`, `@user123`, `14:32`, `2026/12/26`, or `0.1.20`) are
/// skipped and never merged into a code run.
fn extract_single_code_40(raw: &str) -> Result<String, CliError> {
    let bytes = raw.as_bytes();
    let mut codes: BTreeSet<String> = BTreeSet::new();
    let mut near_miss_len: Option<usize> = None;

    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        // Skip digits glued to an identifier, timestamp (`14:32`), date (`12/26`), or version (`0.1.20`).
        if i > 0 && is_digit_token_glued_boundary(bytes[i - 1]) {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        }

        // Collect a run of standalone digit tokens separated only by ASCII whitespace or `-`.
        let mut tokens: Vec<&str> = Vec::new();
        let mut j = i;
        while j < bytes.len() {
            let tok_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let tok_end = j;
            if tok_end < bytes.len() && is_digit_token_glued_boundary(bytes[tok_end]) {
                // This token is glued to a non-separator suffix (e.g. `14:32`, `6h819...`);
                // end the current run before it.
                while j < bytes.len() && is_ident_byte(bytes[j]) {
                    j += 1;
                }
                break;
            }
            tokens.push(&raw[tok_start..tok_end]);

            // Advance across ASCII whitespace / `-` if another standalone digit token follows.
            let mut look = j;
            while look < bytes.len() && (bytes[look].is_ascii_whitespace() || bytes[look] == b'-') {
                look += 1;
            }
            if look < bytes.len() && bytes[look].is_ascii_digit() {
                let mut next_end = look;
                while next_end < bytes.len() && bytes[next_end].is_ascii_digit() {
                    next_end += 1;
                }
                if next_end < bytes.len() && is_digit_token_glued_boundary(bytes[next_end]) {
                    break;
                }
                j = look;
            } else {
                break;
            }
        }

        let total_digits: usize = tokens.iter().map(|t| t.len()).sum();
        if total_digits == KEY_CODE_TOTAL_DIGITS {
            let joined: String = tokens.concat();
            codes.insert(joined);
        } else if total_digits > KEY_CODE_TOTAL_DIGITS {
            // Check for one or more full 40-digit tokens or canonical 8x5-digit blocks inside a
            // run that also caught adjacent standalone numbers (e.g. a year `2026` or phone
            // number `555-1234` on a neighboring line). Never slice a mistyped 41-digit group.
            let mut matched_in_run = false;
            for tok in &tokens {
                if tok.len() == KEY_CODE_TOTAL_DIGITS {
                    codes.insert((*tok).to_string());
                    matched_in_run = true;
                }
            }
            if !matched_in_run {
                let trimmed_start = tokens
                    .iter()
                    .position(|t| t.len() == KEY_CODE_DIGITS_PER_GROUP);
                let trimmed_end = tokens
                    .iter()
                    .rposition(|t| t.len() == KEY_CODE_DIGITS_PER_GROUP);
                if let (Some(s), Some(e)) = (trimmed_start, trimmed_end) {
                    let mid = &tokens[s..=e];
                    if mid.iter().all(|t| t.len() == KEY_CODE_DIGITS_PER_GROUP)
                        && mid.len().is_multiple_of(KEY_CODE_GROUPS)
                    {
                        for chunk in mid.as_chunks::<KEY_CODE_GROUPS>().0 {
                            codes.insert(chunk.concat());
                        }
                        matched_in_run = true;
                    }
                }
            }
            if !matched_in_run && (35..=45).contains(&total_digits) && near_miss_len.is_none() {
                near_miss_len = Some(total_digits);
            }
        } else if (35..=45).contains(&total_digits) && near_miss_len.is_none() {
            near_miss_len = Some(total_digits);
        }

        i = j.max(i + 1);
    }

    match codes.len() {
        1 => Ok(codes.into_iter().next().unwrap_or_default()),
        0 => {
            if let Some(n) = near_miss_len {
                Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "Expected a 40-digit key code (8 groups of 5 digits), but found {n} digits. Check that no digit was dropped or added and run the command again. Nothing was confirmed."
                    ),
                ))
            } else {
                Err(CliError::local(
                    ErrorCode::InvalidInput,
                    "No 40-digit key code was found in the input. Paste the four-line text from `hgy keys show` on standard input, or pass `--code <40 digits>`. Nothing was confirmed.",
                ))
            }
        }
        _ => Err(CliError::local(
            ErrorCode::InvalidInput,
            "The pasted text contains more than one 40-digit key code. Which code do you want to confirm? Pass one code at a time. Nothing was confirmed.",
        )),
    }
}
