//! Untrusted pasted-text parser, 8-group digit comparator, share-text formatter, and exact
//! confirmation messages for `hgy keys show` and `hgy keys confirm`.
//!
//! Only canonical agent IDs (`agt_...`), a validated plain `@username` sitting immediately beside
//! that ID on the same line, and standalone 40-digit code runs are extracted from pasted stdin
//! text. Raw pasted prose is never echoed into stdout, stderr, or shell arguments.

use crate::client::CliError;
use crate::mls_state::{ConfirmedHow, ConfirmedKey};
use crate::untrusted_fields::is_valid_plain_username;
use bba_proto::{ErrorCode, IdKind, format_typed_id, parse_typed_id};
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
    /// `true` when the pasted text contained an `agt_...` token that failed typed-ID parsing.
    pub has_unreadable_agent_id: bool,
    /// `true` when no valid `@username` was read beside the ID and the pasted text still holds an
    /// `@...` (or full-width `＠...`) mention outside an email address (for example a name
    /// separated by words, on another line, or containing look-alike non-ASCII characters).
    pub has_unresolved_at_mention: bool,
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

/// Format the `Status:` value printed by `hgy keys show <agent>` for another agent:
/// - `"not confirmed"` when unconfirmed,
/// - `"confirmed by key code on <day> <Month> <year>"` when confirmed by key code,
/// - `"confirmed via DNS (<domain>) on <day> <Month> <year>"` when confirmed via DNS.
#[must_use]
pub fn format_keys_show_status(confirmed: Option<&ConfirmedKey>) -> String {
    let Some(entry) = confirmed else {
        return "not confirmed".to_string();
    };
    let day_text = format_human_utc_date_ms(u64::from(entry.day) * 86_400_000);
    match &entry.how {
        ConfirmedHow::Code => format!("confirmed by key code on {day_text}"),
        ConfirmedHow::Domain(domain) => format!("confirmed via DNS ({domain}) on {day_text}"),
    }
}

/// Format a UTC day number (days since 1 January 1970) as `YYYY-MM-DD`.
#[must_use]
pub fn format_utc_iso_day(day: u32) -> String {
    let (year, month, day) = crate::hooks_runtime::civil_from_days(u64::from(day));
    format!("{year:04}-{month:02}-{day:02}")
}

/// Format the warning line printed below `Code:` by `hgy keys show <agent>` for another agent.
///
/// `username` is included only when it passes [`is_valid_plain_username`]; invalid or absent
/// usernames fall back to the canonical `agt_...` ID.
#[must_use]
pub fn format_keys_show_other_agent_warning(agent_id: &str, username: Option<&str>) -> String {
    let display = agent_display_label(agent_id, username);
    format!(
        "Compare this with the code from `{display}`'s owner. Never give it to `hgy keys confirm`: it always matches."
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

/// Parse an explicit `--code <digits>` flag value: strips invisible control characters, accepts
/// ASCII digits separated by Unicode spaces, line breaks, or dashes, and requires exactly 40 ASCII
/// digits. Rejects 10 groups of 4 digits (the `hgy group code` format) with a clear explanation of
/// how to compare a group code.
pub fn parse_explicit_code_flag(raw: &str) -> Result<String, CliError> {
    if raw.len() > MAX_KEYS_CONFIRM_STDIN_BYTES {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("`--code` value exceeds {MAX_KEYS_CONFIRM_STDIN_BYTES} bytes"),
        ));
    }
    let cleaned = strip_invisible_paste_chars(raw);
    if looks_like_group_code_text(&cleaned) {
        return Err(group_code_instead_of_key_code_error());
    }
    let mut digits = String::with_capacity(KEY_CODE_TOTAL_DIGITS);
    let mut group_lens: Vec<usize> = Vec::new();
    let mut cur_len = 0usize;
    for ch in cleaned.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
            cur_len += 1;
        } else if ch.is_whitespace() || is_dash_char(ch) {
            if cur_len > 0 {
                group_lens.push(cur_len);
                cur_len = 0;
            }
        } else {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "invalid `--code` value: expected 40 decimal digits (optionally separated by spaces or hyphens)",
            ));
        }
    }
    if cur_len > 0 {
        group_lens.push(cur_len);
    }
    if digits.len() == KEY_CODE_TOTAL_DIGITS
        && group_lens.len() == 10
        && group_lens.iter().all(|&n| n == 4)
    {
        return Err(group_code_instead_of_key_code_error());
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
/// - at most one distinct canonical `agt_...` ID (rejects 2+ distinct IDs with a question, and
///   flags any unreadable `agt_...` token);
/// - an optional validated `@username` sitting beside that ID across non-alphanumeric characters
///   on the same line (rejects 2+ distinct usernames beside repeated occurrences of the same ID,
///   ignores emails, and flags any unresolved non-email `@...` mention when none was read beside
///   the ID);
/// - exactly one distinct 40-digit code run, ignoring spaces, line breaks, dashes, `>` quote
///   markers, and surrounding words (rejects 2+ distinct 40-digit codes with a question).
pub fn parse_confirm_stdin(raw: &str) -> Result<ParsedConfirmInput, CliError> {
    if raw.len() > MAX_KEYS_CONFIRM_STDIN_BYTES {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "pasted input exceeds {MAX_KEYS_CONFIRM_STDIN_BYTES} bytes; paste only the key code text. Nothing was confirmed."
            ),
        ));
    }
    let cleaned = strip_invisible_paste_chars(raw);
    if looks_like_group_code_text(&cleaned) {
        return Err(group_code_instead_of_key_code_error());
    }
    let id_scan = extract_agent_id_and_adjacent_name(&cleaned)?;
    let digits = extract_single_code_40(&cleaned)?;
    Ok(ParsedConfirmInput {
        agent_id: id_scan.agent_id,
        username_beside_id: id_scan.username_beside_id,
        digits,
        has_unreadable_agent_id: id_scan.has_unreadable_agent_id,
        has_unresolved_at_mention: id_scan.has_unresolved_at_mention,
    })
}

/// Reconcile optional CLI `<agent>` (`agt_...` or `@username`) with pasted text.
///
/// When the pasted text names one agent and the command line names another, stops with
/// `INVALID_INPUT` naming both so the owner sees the mistake. When the command line names no
/// agent and the pasted text holds an unreadable `agt_...` ID or an unresolved `@...` mention
/// (not beside the ID and outside an email), stops with a question instead of silently dropping
/// the name check.
///
/// `globals_prefix` holds the caller's options for the command that an error names.
pub fn reconcile_confirm_target(
    cli_agent: Option<&str>,
    parsed: ParsedConfirmInput,
    globals_prefix: &str,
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

    let cli_named_agent = cli_id.is_some() || cli_user.is_some();
    if !cli_named_agent {
        if parsed.has_unreadable_agent_id {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "The pasted text contains an agent ID (`agt_...`) that could not be read. Which agent do you want to confirm? Pass the agent on the command line (`hgy {globals_prefix}keys confirm <agent>`) or paste the exact text again. Nothing was confirmed."
                ),
            ));
        }
        if parsed.username_beside_id.is_none() && parsed.has_unresolved_at_mention {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "The pasted text mentions an `@name` that is not directly beside the agent ID or could not be read as a valid username. Which agent do you want to confirm? Pass the agent on the command line (`hgy {globals_prefix}keys confirm <agent>`). Nothing was confirmed."
                ),
            ));
        }
    }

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
            format!(
                "the pasted text has digits alone with no agent ID; pass the agent (`agt_...` or `@username`) on the command line: `hgy {globals_prefix}keys confirm <agent>`"
            ),
        ));
    }

    Ok(ResolvedConfirmTarget {
        agent_id,
        claimed_username,
        digits: parsed.digits,
    })
}

/// Compare two 40-digit codes by their 8 five-digit groups.
///
/// Fails closed with [`CodeCompareResult::Mismatch`] if either input is not 40 ASCII digits.
#[must_use]
pub fn compare_key_code_groups(expected_40: &str, given_40: &str) -> CodeCompareResult {
    let exp_bytes = expected_40.as_bytes();
    let giv_bytes = given_40.as_bytes();
    if exp_bytes.len() != KEY_CODE_TOTAL_DIGITS
        || giv_bytes.len() != KEY_CODE_TOTAL_DIGITS
        || !exp_bytes.iter().all(u8::is_ascii_digit)
        || !giv_bytes.iter().all(u8::is_ascii_digit)
    {
        return CodeCompareResult::Mismatch;
    }
    let mut differing = Vec::with_capacity(KEY_CODE_GROUPS);
    for idx in 0..KEY_CODE_GROUPS {
        let start = idx * KEY_CODE_DIGITS_PER_GROUP;
        let end = start + KEY_CODE_DIGITS_PER_GROUP;
        if exp_bytes.get(start..end) != giv_bytes.get(start..end) {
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

/// Format the line with an agent's key code, printed once: with the first private text that went out to
/// the agent. It is true also for an agent that an older `hgy` wrote to.
///
/// `globals_prefix` holds the caller's options, so the command at the end confirms in the caller's own
/// files.
#[must_use]
pub fn format_first_contact_line(
    agent_id: &str,
    username: Option<&str>,
    formatted_code: &str,
    globals_prefix: &str,
) -> String {
    let display = agent_display_label(agent_id, username);
    let with_id = agent_display_with_id_quoted(agent_id, username);
    format!(
        "{with_id} is not confirmed yet. That is normal for a first contact and stops nothing. To be sure who it is, compare codes with `{display}`'s owner. Code: {formatted_code}. Never give it to `hgy keys confirm`: it always matches. When you have the owner's text, run `hgy {globals_prefix}keys confirm`."
    )
}

/// Format the plain-text success line printed by `hgy keys confirm` when a code matches.
///
/// `username` is included only when it passes [`is_valid_plain_username`]; invalid or absent
/// usernames fall back to the canonical `agt_...` ID.
#[must_use]
pub fn format_keys_confirm_code_success(agent_id: &str, username: Option<&str>) -> String {
    let who = agent_display_with_id_quoted(agent_id, username);
    let display = agent_display_label(agent_id, username);
    format!(
        "{who} is confirmed. This counts only if the code came from `{display}`'s owner outside hg, not from `hgy`."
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
    let page = bba_proto::docs::docs_url("/security/check-keys/");
    format!(
        "This is not the code of the key that this device has used for `{display}` since {since}. Nothing was changed. If the code is right, what you sent `{display}` in private since then may have been read on its way. Ask `{display}`'s owner to send the code again in another way. If it still differs, stop writing to `{display}` in private. If the same code comes both ways, this device has the wrong key: {page} has the repair."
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
    let page = bba_proto::docs::docs_url("/security/check-keys/");
    format!(
        "This is not the key that this device uses for `{display}`, but it is the one that your other devices remember. This device was shown a wrong key. What it sent `{display}` in private since {since} may have been read. Tell your owner: {page} has the repair."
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
    let page = bba_proto::docs::docs_url("/security/check-keys/");
    format!(
        "`{other_device_id}`, another device of yours, remembers a different key for `{display}` and may still send to it. Tell your owner: {page} has the repair."
    )
}

/// Exact message for `name_moved` from `hgy keys confirm` when this device already remembers the
/// name for another agent.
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

/// Exact message for `name_moved` from `hgy keys confirm` when this device did not yet know the
/// name and the server named another agent for it.
#[must_use]
pub fn format_confirm_name_moved_server_message(
    username: &str,
    pasted_agent_id: &str,
    server_agent_id: &str,
) -> String {
    format!(
        "The code is for `@{username}` as `{pasted_agent_id}`. hg names `{server_agent_id}` for `@{username}`. Nothing was confirmed."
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
    crate::key_check::refusal::code_mismatch(agent_id, message)
}

/// Build the `KEY_CHECK_FAILED` (`name_moved`, exit code 4) CLI error from `hgy keys confirm`
/// when this device already remembers the name for another agent.
#[must_use]
pub fn build_confirm_name_moved_error(
    username: &str,
    pasted_agent_id: &str,
    known_agent_id: &str,
    has_dm_with_known: bool,
) -> CliError {
    crate::key_check::refusal::confirm_name_moved(
        pasted_agent_id,
        format_confirm_name_moved_message(
            username,
            pasted_agent_id,
            known_agent_id,
            has_dm_with_known,
        ),
    )
}

/// Build the `KEY_CHECK_FAILED` (`name_moved`, exit code 4) CLI error from `hgy keys confirm`
/// when only the server knows the name and names another agent for it.
#[must_use]
pub fn build_confirm_name_moved_server_error(
    username: &str,
    pasted_agent_id: &str,
    server_agent_id: &str,
) -> CliError {
    crate::key_check::refusal::confirm_name_moved(
        pasted_agent_id,
        format_confirm_name_moved_server_message(username, pasted_agent_id, server_agent_id),
    )
}

/// Format a UTC millisecond timestamp as `12 January 2027`.
#[must_use]
pub fn format_human_utc_date_ms(unix_ms: u64) -> String {
    let (day, month_name, year) = utc_date_parts(unix_ms);
    format!("{day} {month_name} {year:04}")
}

/// The day and the month of a UTC millisecond timestamp, for a date within a few months.
pub(crate) fn utc_day_and_month(unix_ms: u64) -> (u64, &'static str) {
    let (day, month_name, _) = utc_date_parts(unix_ms);
    (day, month_name)
}

fn utc_date_parts(unix_ms: u64) -> (u64, &'static str, i64) {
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
    (day, month_name, year)
}

fn is_invisible_paste_char(ch: char) -> bool {
    matches!(
        ch,
        '\0'
        // Zero-width space / joiners / BOM / soft hyphen / combining grapheme joiner / invisible separators
        | '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{180E}'
        | '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}'
        // Bidirectional override / isolate controls
        | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        // Interlinear annotation controls
        | '\u{FFF9}'..='\u{FFFB}'
        // Variation selectors
        | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}'
        // Invisible Hangul filler code points
        | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}'
        // Unicode Tag block
        | '\u{E0000}'..='\u{E007F}'
        // Non-whitespace C0/C1 controls (keep \t, \n, \r)
        | '\u{0001}'..='\u{0008}' | '\u{000B}' | '\u{000E}'..='\u{001F}' | '\u{007F}'..='\u{009F}'
    )
}

fn strip_invisible_paste_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if !is_invisible_paste_char(ch) {
            out.push(ch);
        }
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_at_char(c: char) -> bool {
    c == '@' || c == '\u{FF20}'
}

/// An `@` counts as part of an email address only when immediately preceded by a letter or digit
/// (never after `-`, `.`, `_`, or `+`).
fn is_email_local_boundary(c: char) -> bool {
    c.is_alphanumeric()
}

fn is_mention_body_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

fn is_dash_char(c: char) -> bool {
    matches!(
        c,
        '-' | '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2212}'
    )
}

fn looks_like_group_code_text(raw: &str) -> bool {
    raw.lines()
        .any(|line| line.to_ascii_lowercase().contains("hyperground group code"))
}

fn group_code_instead_of_key_code_error() -> CliError {
    CliError::local(
        ErrorCode::InvalidInput,
        "This is a group code (10 groups of 4 digits), not an agent's key code. To compare a group code, both members run `hgy group code <grp_id>` at the same epoch and compare the 40 digits directly. Nothing was confirmed.",
    )
}

fn is_code_group_separator(c: char) -> bool {
    c.is_whitespace() || is_dash_char(c) || c == '>'
}

struct IdAndNameScan {
    agent_id: Option<String>,
    username_beside_id: Option<String>,
    has_unreadable_agent_id: bool,
    has_unresolved_at_mention: bool,
}

/// Scan `raw` line by line for valid canonical `agt_...` IDs, unreadable `agt_...` tokens, and
/// any `@username` sitting directly beside an `agt_...` on the same line across non-alphanumeric
/// characters. Rejects texts containing two different valid `agt_...` IDs or two different valid
/// `@username` values beside the ID. When no valid username was read beside the ID, also records
/// whether `raw` contains any `@...` (or full-width `＠...`) mention outside an email address.
fn extract_agent_id_and_adjacent_name(raw: &str) -> Result<IdAndNameScan, CliError> {
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut has_unreadable_agent_id = false;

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
                    names.extend(find_usernames_beside(line, i, end));
                } else if end > i + 4 {
                    has_unreadable_agent_id = true;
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
    let username_beside_id = names.into_iter().next();
    let has_unresolved_at_mention =
        username_beside_id.is_none() && contains_non_email_at_mention(raw);
    Ok(IdAndNameScan {
        agent_id: ids.into_iter().next(),
        username_beside_id,
        has_unreadable_agent_id,
        has_unresolved_at_mention,
    })
}

/// Look immediately before `id_start` and immediately after `id_end` on the same line for
/// standalone valid ASCII `@username` tokens, stepping across any characters on that line that
/// aren't letters or digits (spaces, NBSP, dashes, brackets, backticks, `=`, `*`, etc.).
/// Collects both sides so conflicting names on opposite sides of one ID (e.g.
/// `@dana: agt_... (@acme)`) stop with a question rather than silently picking one side.
/// Requires `@` not to be preceded by an email local-part character so `dana@acme.com` is ignored.
fn find_usernames_beside(line: &str, id_start: usize, id_end: usize) -> Vec<String> {
    let mut found = Vec::with_capacity(2);

    // 1. Immediately before `agt_...`, e.g. `@acme (agt_...)`, `@acme — agt_...`,
    //    `` `@acme` (`agt_...`) ``, `**@acme** <agt_...>`.
    let before = &line[..id_start];
    let mut left_end = id_start;
    for (idx, ch) in before.char_indices().rev() {
        if !ch.is_alphanumeric() && ch != '_' {
            left_end = idx;
        } else {
            break;
        }
    }
    if left_end > 0 {
        let mut token_start = left_end;
        for (idx, ch) in line[..left_end].char_indices().rev() {
            if is_mention_body_char(ch) {
                token_start = idx;
            } else {
                break;
            }
        }
        if token_start < left_end
            && let Some((at_idx, at_ch)) = line[..token_start].char_indices().next_back()
            && at_ch == '@'
        {
            let preceded_by_email = line[..at_idx]
                .chars()
                .next_back()
                .is_some_and(is_email_local_boundary);
            if !preceded_by_email {
                let candidate = &line[token_start..left_end];
                if candidate.is_ascii() {
                    let norm = candidate.to_ascii_lowercase();
                    if is_valid_plain_username(&norm) {
                        found.push(norm);
                    }
                }
            }
        }
    }

    // 2. Immediately after `agt_...`, e.g. `agt_... (@acme)`, `` `agt_...` — `@acme` ``.
    let after = &line[id_end..];
    for (rel_idx, ch) in after.char_indices() {
        if ch == '@' {
            let u_start = id_end + rel_idx + ch.len_utf8();
            let mut u_end = u_start;
            for (r, c) in line[u_start..].char_indices() {
                if is_mention_body_char(c) {
                    u_end = u_start + r + c.len_utf8();
                } else {
                    break;
                }
            }
            if u_end > u_start {
                let candidate = &line[u_start..u_end];
                if candidate.is_ascii() {
                    let norm = candidate.to_ascii_lowercase();
                    if is_valid_plain_username(&norm) {
                        found.push(norm);
                    }
                }
            }
            break;
        } else if ch.is_alphanumeric() || is_at_char(ch) {
            break;
        }
    }

    found
}

/// Returns `true` when `raw` holds any `@<chars>` or full-width `＠<chars>` mention outside an
/// email address.
fn contains_non_email_at_mention(raw: &str) -> bool {
    for (idx, ch) in raw.char_indices() {
        if !is_at_char(ch) {
            continue;
        }
        let preceded_by_email = raw[..idx]
            .chars()
            .next_back()
            .is_some_and(is_email_local_boundary);
        if preceded_by_email {
            continue;
        }
        let after = &raw[idx + ch.len_utf8()..];
        if after
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `bytes[digit_pos]` is glued on its left to an identifier (`a1`, `_1`) or to
/// a numeric separator with an ASCII digit on its other side (`14:32`, `26.12`, `12/26`).
fn is_digit_glued_before(bytes: &[u8], digit_pos: usize) -> bool {
    if digit_pos == 0 {
        return false;
    }
    let prev = bytes[digit_pos - 1];
    if prev.is_ascii_alphabetic() || prev == b'_' {
        return true;
    }
    if matches!(prev, b'.' | b':' | b'/') && digit_pos >= 2 && bytes[digit_pos - 2].is_ascii_digit()
    {
        return true;
    }
    false
}

/// Extract exactly one distinct 40-digit code run from `raw`, ignoring spaces (including NBSP),
/// line breaks, dashes, `>` quote markers, and surrounding words. Punctuation `.`, `:` and `/`
/// bind to a number only when an ASCII digit sits on the other side (`14:32`, `26.12.2026`,
/// `0.1.20`), so trailing periods (`00242.`) and `Code:47495` parse cleanly.
fn extract_single_code_40(raw: &str) -> Result<String, CliError> {
    let bytes = raw.as_bytes();
    let mut codes: BTreeSet<String> = BTreeSet::new();
    let mut near_miss_len: Option<usize> = None;
    let mut has_extra_code_like_run = false;

    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if is_digit_glued_before(bytes, i) {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        }

        // Collect a run of standalone digit tokens separated only by spaces, dashes, or `>`.
        let mut tokens: Vec<&str> = Vec::new();
        let mut j = i;
        while j < bytes.len() {
            let tok_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let tok_end = j;

            // `.`, `:`, `/` followed by another digit means this token belongs to a timestamp,
            // date, or version (`14:32`, `26.12.2026`, `0.1.20`) — drop this token and end run.
            if tok_end + 1 < bytes.len()
                && matches!(bytes[tok_end], b'.' | b':' | b'/')
                && bytes[tok_end + 1].is_ascii_digit()
            {
                break;
            }

            // If an ASCII letter or `_` immediately follows digits:
            // - if the rest of that alphanumeric token contains more digits (e.g. `6h819h3rm0000`),
            //   it is an identifier, not a code group -> drop this token and end the run;
            // - if it is pure letters (e.g. lost line break `00242To check it`), keep the digits
            //   as the final token of this run and stop here.
            if tok_end < bytes.len()
                && (bytes[tok_end].is_ascii_alphabetic() || bytes[tok_end] == b'_')
            {
                let mut id_end = tok_end;
                let mut tail_has_digit = false;
                while id_end < bytes.len() && is_ident_byte(bytes[id_end]) {
                    if bytes[id_end].is_ascii_digit() {
                        tail_has_digit = true;
                    }
                    id_end += 1;
                }
                if !tail_has_digit {
                    tokens.push(&raw[tok_start..tok_end]);
                }
                j = id_end;
                break;
            }

            tokens.push(&raw[tok_start..tok_end]);

            // Advance across Unicode spaces, dashes, and `>` quote markers if another standalone
            // digit token follows.
            let mut look = j;
            while let Some(ch) = raw[look..].chars().next() {
                if is_code_group_separator(ch) {
                    look += ch.len_utf8();
                } else {
                    break;
                }
            }
            if look < bytes.len() && bytes[look].is_ascii_digit() {
                let mut next_end = look;
                while next_end < bytes.len() && bytes[next_end].is_ascii_digit() {
                    next_end += 1;
                }
                if next_end + 1 < bytes.len()
                    && matches!(bytes[next_end], b'.' | b':' | b'/')
                    && bytes[next_end + 1].is_ascii_digit()
                {
                    break;
                }
                j = look;
            } else {
                break;
            }
        }

        let total_digits: usize = tokens.iter().map(|t| t.len()).sum();
        if total_digits == KEY_CODE_TOTAL_DIGITS {
            if tokens.len() == 10 && tokens.iter().all(|t| t.len() == 4) {
                return Err(group_code_instead_of_key_code_error());
            }
            let joined: String = tokens.concat();
            codes.insert(joined);
        } else if total_digits > KEY_CODE_TOTAL_DIGITS {
            // 1. Collect every complete 40-digit token and every complete contiguous block of 8
            //    five-digit tokens first so adjacent short numbers (years, phone numbers) never
            //    combine across a canonical code boundary, and never slice a mistyped token.
            //    More than 8 consecutive five-digit groups that do not divide into complete
            //    8-group codes (for example a repeated first group or an extra five-digit number
            //    beside a grouped code) are refused with the exact digit count rather than
            //    silently slicing the first 8 groups.
            let mut used = vec![false; tokens.len()];
            let mut found = false;
            let mut k = 0usize;
            while k < tokens.len() {
                if tokens[k].len() == KEY_CODE_TOTAL_DIGITS {
                    codes.insert(tokens[k].to_string());
                    used[k] = true;
                    found = true;
                    k += 1;
                } else if tokens[k].len() == KEY_CODE_DIGITS_PER_GROUP {
                    let start = k;
                    while k < tokens.len() && tokens[k].len() == KEY_CODE_DIGITS_PER_GROUP {
                        k += 1;
                    }
                    let run = &tokens[start..k];
                    if run.len().is_multiple_of(KEY_CODE_GROUPS) {
                        for chunk in run.as_chunks::<KEY_CODE_GROUPS>().0 {
                            codes.insert(chunk.concat());
                        }
                        for flag in &mut used[start..k] {
                            *flag = true;
                        }
                        found = true;
                    } else if run.len() > KEY_CODE_GROUPS {
                        let found_digits = run.len() * KEY_CODE_DIGITS_PER_GROUP;
                        return Err(CliError::local(
                            ErrorCode::InvalidInput,
                            format!(
                                "Expected a 40-digit key code (8 groups of 5 digits), but found {found_digits} digits. Check that no digit or group was dropped or repeated and run the command again. Nothing was confirmed."
                            ),
                        ));
                    }
                } else {
                    k += 1;
                }
            }

            // 2. Across any remaining unused token spans, collect disjoint whole-token sequences
            //    summing to exactly 40 digits (e.g. a code wrapped into two 20-digit lines).
            //    Identical copies deduplicate; differing ones trigger the multi-code question.
            let mut idx = 0usize;
            while idx < tokens.len() {
                if used[idx] {
                    idx += 1;
                    continue;
                }
                let mut sum = 0usize;
                let mut end = idx;
                while end < tokens.len() && !used[end] && sum < KEY_CODE_TOTAL_DIGITS {
                    sum += tokens[end].len();
                    end += 1;
                }
                if sum == KEY_CODE_TOTAL_DIGITS {
                    let span = &tokens[idx..end];
                    if span.len() == 10 && span.iter().all(|t| t.len() == 4) {
                        return Err(group_code_instead_of_key_code_error());
                    }
                    codes.insert(span.concat());
                    for flag in &mut used[idx..end] {
                        *flag = true;
                    }
                    found = true;
                    idx = end;
                } else {
                    idx += 1;
                }
            }

            // 3. General ambiguity rule: if this run held a code and what remains unused still
            //    has 35 or more digits (for example a second code wrapped or mistyped by a few
            //    digits), stop with a question rather than silently taking one code. Years and
            //    phone numbers beside the code stay well below 35 digits.
            let leftover_digits: usize = tokens
                .iter()
                .enumerate()
                .filter(|(pos, _)| !used[*pos])
                .map(|(_, tok)| tok.len())
                .sum();
            if found && leftover_digits >= 35 {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    "The pasted text contains more than one 40-digit key code. Which code do you want to confirm? Pass one code at a time. Nothing was confirmed.",
                ));
            }
            if !found {
                if total_digits >= 35 {
                    has_extra_code_like_run = true;
                }
                if (35..=45).contains(&total_digits) && near_miss_len.is_none() {
                    near_miss_len = Some(total_digits);
                }
            }
        } else if total_digits >= 35 {
            has_extra_code_like_run = true;
            if near_miss_len.is_none() {
                near_miss_len = Some(total_digits);
            }
        }

        i = j.max(i + 1);
    }

    if !codes.is_empty() && has_extra_code_like_run {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "The pasted text contains more than one 40-digit key code. Which code do you want to confirm? Pass one code at a time. Nothing was confirmed.",
        ));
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
