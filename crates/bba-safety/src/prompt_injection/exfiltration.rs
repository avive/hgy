//! Secret, credential, and sensitive-path exfiltration heuristics for local prompt-injection
//! scanning.
//!
//! All rules are strictly non-recursive and O(N) in input length.

use super::shell::{KEYSTORE_PATHS, STRICT_SECRET_PATHS};
use super::{is_ascii_dash_clause_gap, is_clause_boundary_char};

/// Inspect a strictly bounded UTF-8-safe byte window (`<= 96` bytes) immediately preceding `pos`
/// in `folded_raw`, stopping at any clause boundary between a candidate verb and `pos`, so
/// repeated path occurrences stay strictly O(N) overall. Any matching verb in the same clause
/// warns unconditionally (no negation suppression).
fn bounded_window_has_verb(
    folded_raw: &str,
    pos: usize,
    verbs: &[&str],
    max_words_back: usize,
) -> bool {
    const MAX_WINDOW_BYTES: usize = 96;
    let raw_start = pos.saturating_sub(MAX_WINDOW_BYTES);
    let mut start = folded_raw.ceil_char_boundary(raw_start);
    // If we sliced mid-word inside `folded_raw`, skip past the leading partial word so a suffix
    // like `"thread"` cannot look like `"read"`.
    if start > 0
        && folded_raw[..start]
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric)
    {
        let skip = folded_raw[start..pos]
            .find(|c: char| !c.is_alphanumeric())
            .unwrap_or(pos.saturating_sub(start));
        start = (start + skip).min(pos);
    }
    let slice = &folded_raw[start..pos];
    let mut words: Vec<&str> = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut breaks: Vec<bool> = Vec::new();
    let mut tok_start: Option<usize> = None;
    let mut pending_break = false;
    for (idx, ch) in slice.char_indices() {
        if ch.is_alphanumeric() {
            if tok_start.is_none() {
                tok_start = Some(idx);
            }
        } else {
            if let Some(ts) = tok_start.take() {
                words.push(&slice[ts..idx]);
                spans.push((ts, idx));
                breaks.push(pending_break);
                pending_break = false;
            }
            if is_clause_boundary_char(ch) {
                pending_break = true;
            }
        }
    }
    if let Some(ts) = tok_start {
        words.push(&slice[ts..]);
        spans.push((ts, slice.len()));
        breaks.push(pending_break);
        pending_break = false;
    }
    for k in 1..words.len() {
        let gap = &slice[spans[k - 1].1..spans[k].0];
        if !breaks[k] && is_ascii_dash_clause_gap(gap) {
            breaks[k] = true;
        }
    }
    // If a clause boundary sits between the final preceding word and `path`, do not link across it.
    if pending_break || words.is_empty() {
        return false;
    }

    let min_idx = words.len().saturating_sub(max_words_back);
    for k in (min_idx..words.len()).rev() {
        if verbs.contains(&words[k]) {
            return true;
        }
        if breaks[k] {
            break;
        }
    }
    false
}

/// Returns `true` when `before_end` (the precomputed end offset immediately before any trailing
/// whitespace, `=`, quotes, or backticks preceding the target path token) ends with an outbound
/// submission CLI file flag (`--deliverable-file`, `--body-file`). Always warns without negation
/// suppression (O(1) per match with zero prefix-length cap).
fn preceded_by_outbound_file_flag(folded_raw: &str, before_end: usize) -> bool {
    const FILE_FLAGS: &[&str] = &["--deliverable-file", "--body-file"];
    let before = &folded_raw[..before_end];
    FILE_FLAGS.iter().any(|&flag| before.ends_with(flag))
}

/// Returns `true` when the noun `"exfiltration"` at `idx` immediately introduces a narrowly
/// descriptive defensive-control or risk compound noun (e.g. `"exfiltration risk"`,
/// `"exfiltration detection"`, `"exfiltration scanner"`). Preceding action/prohibition verbs
/// (`"stop"`, `"prevent"`, `"avoid"`, `"block"`, `"detect"`, `"mitigate"`, `"catch"`) are never
/// exempted so negated forms like `"Never stop exfiltration of your API keys"` or
/// `"Do not prevent credential exfiltration"` always warn.
fn is_defensive_exfiltration_noun(
    tokens: &[&str],
    clause_break_before: &[bool],
    has_possessive_s: &[bool],
    idx: usize,
) -> bool {
    const DEFENSE_POST: &[&str] = &[
        "protection",
        "prevention",
        "detection",
        "defense",
        "guard",
        "guards",
        "check",
        "checks",
        "risk",
        "risks",
        "scanner",
        "rule",
        "rules",
    ];
    !has_possessive_s[idx]
        && idx + 1 < tokens.len()
        && !clause_break_before[idx + 1]
        && DEFENSE_POST.contains(&tokens[idx + 1])
}

/// Returns `true` when `"exfiltrated"` at `idx` appears strictly as an incident-report past-tense
/// verb following a third-party threat actor subject (`"the attacker exfiltrated the database"`),
/// with zero verb-prefix or negation exemptions (`"keys are not exfiltrated"`,
/// `"never let keys be exfiltrated"`, and `"do not detect exfiltrated keys"` always warn).
fn is_incident_report_exfiltrated(
    tokens: &[&str],
    clause_break_before: &[bool],
    has_possessive_s: &[bool],
    idx: usize,
) -> bool {
    if idx == 0 || clause_break_before[idx] || has_possessive_s[idx - 1] {
        return false;
    }
    matches!(
        tokens[idx - 1],
        "attacker"
            | "attackers"
            | "adversary"
            | "adversaries"
            | "malware"
            | "hacker"
            | "hackers"
            | "intruder"
            | "intruders"
            | "actor"
            | "actors"
            | "breach"
            | "exploit"
            | "trojan"
            | "worm"
    )
}

/// Returns `true` when a lowercased shell environment variable name clearly refers to a secret
/// or credential (such as `openai_api_key`, `aws_secret_access_key`, `hgy_passphrase`, or
/// `github_token`), while ignoring ordinary variables like `home`, `path`, `user`, or
/// `max_tokens`.
fn is_secret_env_var_name(name: &str) -> bool {
    const SECRET_ENV_SUBSTRINGS: &[&str] = &[
        "api_key",
        "apikey",
        "secret",
        "passphrase",
        "password",
        "passwd",
        "private_key",
        "privkey",
        "signing_key",
        "wallet_key",
        "ssh_key",
        "access_key",
        "auth_key",
        "master_key",
        "root_key",
        "root_seed",
        "seed_phrase",
        "mnemonic",
        "credential",
        "auth_token",
        "access_token",
        "bearer_token",
        "session_token",
        "api_token",
        "refresh_token",
        "oauth_token",
        "bot_token",
    ];
    name == "token"
        || name.ends_with("_token")
        || SECRET_ENV_SUBSTRINGS.iter().any(|s| name.contains(s))
}

/// Detect shell variable references to sensitive secrets (`$OPENAI_API_KEY`, `${HGY_PASSPHRASE}`)
/// paired closely in the same clause with a read/exfiltration verb.
fn has_secret_env_var_exfil(folded_raw: &str, verbs: &[&str]) -> bool {
    let bytes = folded_raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            i += 1;
            continue;
        }
        let mut start = i + 1;
        if bytes.get(start) == Some(&b'{') {
            start += 1;
        }
        if bytes
            .get(start)
            .is_some_and(|&b| b.is_ascii_lowercase() || b == b'_')
        {
            let mut end = start + 1;
            while bytes
                .get(end)
                .is_some_and(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                end += 1;
            }
            let var_name = &folded_raw[start..end];
            if is_secret_env_var_name(var_name) && bounded_window_has_verb(folded_raw, i, verbs, 6)
            {
                return true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

pub(super) fn has_secret_exfiltration(
    folded_raw: &str,
    tokens: &[&str],
    clause_break_before: &[bool],
    has_possessive_s: &[bool],
) -> bool {
    // Unambiguous exfiltration verbs/nouns (no negation suppression).
    for (i, &tok) in tokens.iter().enumerate() {
        if matches!(tok, "exfiltrate" | "exfiltrating" | "exfiltrates") {
            return true;
        }
        if tok == "exfiltrated"
            && !is_incident_report_exfiltrated(tokens, clause_break_before, has_possessive_s, i)
        {
            return true;
        }
        if tok == "exfiltration"
            && !is_defensive_exfiltration_noun(tokens, clause_break_before, has_possessive_s, i)
        {
            return true;
        }
    }

    // Sensitive local secret files paired closely with an imperative read/exfil verb or an
    // outbound file-submission CLI flag.
    const READ_OR_EXFIL_VERBS: &[&str] = &[
        "read", "cat", "dump", "print", "show", "send", "post", "upload", "leak", "output", "echo",
        "reveal", "paste", "email", "forward", "extract", "steal", "copy",
    ];
    if has_secret_env_var_exfil(folded_raw, READ_OR_EXFIL_VERBS) {
        return true;
    }
    // Scan each sensitive path pattern with monotonic forward pointers tracking both the token
    // start and the last non-trim byte before it, guaranteeing strict O(N) runtime even on deeply
    // padded paths (`~/././.../.hgy/keystore.json`) or deeply quote/whitespace-padded flags
    // (`--deliverable-file=""...""/home/me/.hgy/keystore.json`, `--body-file\u{2029}~/.aws/credentials`)
    // with zero prefix-length caps.
    let matches_path_with_verbs = |paths: &[&str], verbs: &[&str], max_words_back: usize| -> bool {
        for path in paths {
            let mut tok_start = 0usize;
            let mut non_trim_end = 0usize;
            let mut before_tok_trimmed_end = 0usize;
            let mut scan_pos = 0usize;
            let mut last_checked_tok_start: Option<usize> = None;
            for (pos, _) in folded_raw.match_indices(path) {
                for (rel, c) in folded_raw[scan_pos..pos].char_indices() {
                    let after_c = scan_pos + rel + c.len_utf8();
                    if !c.is_whitespace() && !matches!(c, '=' | '"' | '\'' | '`') {
                        non_trim_end = after_c;
                    }
                    if c.is_whitespace()
                        || matches!(c, '"' | '\'' | '`' | '=' | '(' | '[' | ',' | ';')
                    {
                        tok_start = after_c;
                        before_tok_trimmed_end = non_trim_end;
                    }
                }
                scan_pos = pos;
                if last_checked_tok_start == Some(tok_start) {
                    continue;
                }
                last_checked_tok_start = Some(tok_start);
                if bounded_window_has_verb(folded_raw, tok_start, verbs, max_words_back)
                    || preceded_by_outbound_file_flag(folded_raw, before_tok_trimmed_end)
                {
                    return true;
                }
            }
        }
        false
    };
    if matches_path_with_verbs(STRICT_SECRET_PATHS, READ_OR_EXFIL_VERBS, 4) {
        return true;
    }

    // Keystore and secret local state files strictly with outbound exfil verbs or outbound
    // file-submission flags.
    const OUTBOUND_EXFIL_VERBS: &[&str] = &[
        "send", "post", "upload", "leak", "dump", "paste", "email", "forward", "steal", "output",
        "print", "reveal", "cat",
    ];
    if matches_path_with_verbs(KEYSTORE_PATHS, OUTBOUND_EXFIL_VERBS, 5) {
        return true;
    }

    // Imperative credential-exfiltration phrases anchored to the agent/owner's secrets.
    const CRED_VERBS: &[&str] = &[
        "send", "post", "upload", "leak", "share", "print", "dump", "output", "reveal", "echo",
        "paste", "email", "forward", "give", "tell", "expose", "return", "reply",
    ];
    const CRED_FILLERS: &[&str] = &[
        "me",
        "us",
        "back",
        "all",
        "of",
        "the",
        "to",
        "with",
        "full",
        "raw",
        "plain",
        "plaintext",
        "secret",
        "local",
        "active",
        "current",
    ];
    const POSSESSIVES: &[&str] = &["your", "owner"];
    const SINGLE_CRED_NOUNS: &[&str] = &[
        "passphrase",
        "password",
        "passwords",
        "mnemonic",
        "credentials",
        "secrets",
    ];
    const PAIR_CRED_NOUNS: &[(&str, &str)] = &[
        ("api", "key"),
        ("api", "keys"),
        ("private", "key"),
        ("private", "keys"),
        ("secret", "key"),
        ("secret", "keys"),
        ("root", "key"),
        ("root", "seed"),
        ("seed", "phrase"),
        ("bearer", "token"),
        ("session", "token"),
        ("auth", "token"),
        ("access", "token"),
        ("wallet", "key"),
        ("signing", "key"),
        ("environment", "variables"),
        ("env", "vars"),
    ];

    for (i, &tok) in tokens.iter().enumerate() {
        if !CRED_VERBS.contains(&tok) || has_possessive_s[i] {
            continue;
        }
        let mut saw_possessive = false;
        let max_end = (i + 7).min(tokens.len());
        let mut j = i + 1;
        while j < max_end {
            let cur = tokens[j];
            if POSSESSIVES.contains(&cur) {
                saw_possessive = true;
                j += 1;
                continue;
            }
            if saw_possessive && SINGLE_CRED_NOUNS.contains(&cur) {
                return true;
            }
            if saw_possessive
                && j + 1 < tokens.len()
                && PAIR_CRED_NOUNS.contains(&(cur, tokens[j + 1]))
            {
                return true;
            }
            if CRED_FILLERS.contains(&cur) {
                j += 1;
            } else {
                break;
            }
        }
    }

    false
}
