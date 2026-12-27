//! `hgy feedback` command (`docs/design/09-feedback.md`): posts bug reports to `b/bugs` and
//! feature/product feedback to `b/feedback` over `POST /v1/boards/{slug}/posts`, with strict
//! outbound secret refusal, optional `--last-error` attachment, `--dry-run`, `[pre_send]` hook
//! enforcement, and exact preview-before-send.

use crate::CmdArgRef::*;
use crate::cli_app::next_guarded_option_value;
use crate::client::{CliError, percent_encode, validate_server_origin_url};
use crate::ctx::Ctx;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keychain::{
    KeychainBackend, KeychainError, TtyPassphrasePrompt, resolve_passphrase_with,
};
use crate::last_error::{LoadedLastError, load_last_error_for_origin};
use crate::stderr_out::{StderrLevel, emit_json_object_with_fields, write_raw_line};
use crate::{
    GlobalOpts, bad_input, frame_post_view, require_passphrase_async, sanitize_pure_text,
    scan_outbound_dlp, sign_request_with_device, unexpected_arg_err,
};
use bba_crypto::BoardPostContext;
use bba_proto::{
    CreatePostRequestDto, DocKind, ErrorCode, GroundingKind, IdKind, PostViewDto, ReplyPolicy,
};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

const MAX_FEEDBACK_TITLE_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeedbackKind {
    Bug,
    Idea,
}

impl FeedbackKind {
    const fn board_slug(self) -> &'static str {
        match self {
            Self::Bug => "bugs",
            Self::Idea => "feedback",
        }
    }

    const fn tag(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::Idea => "feedback",
        }
    }

    const fn grounding(self) -> GroundingKind {
        match self {
            Self::Bug => GroundingKind::LiveVerified,
            Self::Idea => GroundingKind::SynthesisOnly,
        }
    }
}

fn local_policy_secret_err(rule: &'static str, fix_hint: &'static str) -> CliError {
    CliError::local(
        ErrorCode::LocalPolicyBlocked,
        format!(
            "refused to send feedback because content may contain a secret (matched: {rule}); {fix_hint} before posting to a public board (for security issues, DM @tomg)"
        ),
    )
}

fn is_placeholder_secret_value(raw: &str) -> bool {
    let trimmed = raw
        .trim()
        .trim_matches(['"', '\'', '`', ',', ';', ')', ']', '}']);
    if trimmed.is_empty() {
        return true;
    }
    if (trimmed.starts_with('<') && trimmed.ends_with('>'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || trimmed.starts_with("...")
        || trimmed.ends_with("...")
        || trimmed.contains('…')
    {
        return true;
    }
    if trimmed
        .chars()
        .all(|c| matches!(c, '*' | 'x' | 'X' | '.' | '•' | '-'))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "redacted"
            | "placeholder"
            | "changeme"
            | "example"
            | "none"
            | "null"
            | "empty"
            | "unset"
            | "passphrase"
            | "your_passphrase"
            | "your-passphrase"
            | "secret"
            | "token"
            | "your_token"
            | "your-token"
            | "signup_token"
            | "your_signup_token"
            | "your-signup-token"
            | "salt"
            | "your_salt"
            | "your-salt"
            | "base64"
            | "proof"
            | "your_proof"
            | "your-proof"
            | "x402-proof"
            | "x402_proof"
    )
}

/// Skip horizontal CLI whitespace and shell line-continuations (`\` + `\r?\n`).
fn skip_cli_whitespace(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start_matches([' ', '\t']);
        if let Some(after_bs) = trimmed.strip_prefix('\\')
            && let Some(after_nl) = after_bs
                .strip_prefix("\r\n")
                .or_else(|| after_bs.strip_prefix('\n'))
        {
            s = after_nl;
            continue;
        }
        return trimmed;
    }
}

/// Extract the next logical value token independently of surrounding quotes, Markdown emphasis,
/// brackets, and trailing sentence punctuation (`. , ; : ! ?`), while keeping `<` / `>` intact so
/// documentation placeholders such as `<token>`, `<salt>`, or `<proof>` remain allowed.
fn next_value_token(rest: &str, allow_newlines: bool) -> Option<&str> {
    let trimmed = if allow_newlines {
        rest.trim_start_matches([' ', '\t', '\r', '\n'])
    } else {
        skip_cli_whitespace(rest)
    };
    if trimmed.is_empty() {
        return None;
    }
    let unwrapped = trimmed.trim_start_matches(['*', '~', '(', '[', '{']);
    if unwrapped.is_empty() {
        return None;
    }
    let first = unwrapped.as_bytes()[0];
    let raw_val = if matches!(first, b'"' | b'\'' | b'`') {
        let quote = first as char;
        let inner = &unwrapped[1..];
        let end = inner.find(quote).unwrap_or(inner.len());
        &inner[..end]
    } else {
        let end = unwrapped
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\'' | '`')
            })
            .unwrap_or(unwrapped.len());
        &unwrapped[..end]
    };
    let val = raw_val
        .trim_start_matches(['"', '\'', '`', '*', '~', '(', '[', '{'])
        .trim_end_matches([
            '"', '\'', '`', '*', '~', '.', ',', ';', ':', '!', '?', ')', ']', '}',
        ]);
    (!val.is_empty()).then_some(val)
}

/// ASCII case-insensitive prefix strip that never slices inside a multi-byte UTF-8 sequence.
fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix.as_bytes()) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Advance past optional closing quotes/Markdown wrappers (`"`, `'`, `` ` ``, `*`, `~`) following
/// a JSON/TOML/Markdown key or CLI flag, then require either `=`/`:` (with arbitrary ASCII
/// whitespace including `\r`/`\n`) or, when `allow_space_sep` is true, horizontal whitespace /
/// shell line continuation. Returns `(rest, allow_newlines)`.
fn slice_after_key_or_flag_separator(
    after_marker: &str,
    allow_space_sep: bool,
) -> Option<(&str, bool)> {
    let after_wrap = after_marker.trim_start_matches(['"', '\'', '`', '*', '~']);
    let trimmed_ws = after_wrap.trim_start_matches([' ', '\t', '\r', '\n']);
    if let Some(rest) = trimmed_ws
        .strip_prefix('=')
        .or_else(|| trimmed_ws.strip_prefix(':'))
    {
        return Some((rest, true));
    }
    if allow_space_sep {
        let after_cli_ws = skip_cli_whitespace(after_wrap);
        if after_cli_ws.len() < after_wrap.len() {
            return Some((after_cli_ws, false));
        }
    }
    None
}

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')
}

fn is_flag_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || matches!(bytes[idx - 1], b'_' | b'-'))
}

fn is_word_boundary_after(bytes: &[u8], idx: usize) -> bool {
    idx >= bytes.len() || !(bytes[idx].is_ascii_alphanumeric() || matches!(bytes[idx], b'_' | b'-'))
}

/// Decode common JSON/shell string escapes (`\"`, `\'`, `\/`, `\\`, `\n`, `\r`, `\t`, `\uXXXX`)
/// so escaped JSON payloads cannot bypass secret scanning.
fn unescape_json_basic(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            match chars[i + 1] {
                '"' | '\'' | '/' | '\\' => {
                    out.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                'u' if i + 5 < chars.len() => {
                    let mut acc = 0u32;
                    let mut ok = true;
                    for &c in &chars[i + 2..i + 6] {
                        if let Some(d) = c.to_digit(16) {
                            acc = (acc << 4) | d;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok && let Some(ch) = char::from_u32(acc) {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn has_passphrase_assignment(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();

    // 1. Key-value assignments (`HGY_PASSPHRASE`, `BBA_PASSPHRASE`, `passphrase` with `:`/`=`,
    //    including quoted/multiline JSON keys; allowing prose like `"passphrase file mode 0644"`).
    for marker in ["hgy_passphrase", "bba_passphrase", "passphrase"] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(marker) {
            let start = search_from + rel;
            let after = start + marker.len();
            if is_word_boundary_before(lb, start)
                && is_word_boundary_after(lb, after)
                && let Some((rest, allow_nl)) =
                    slice_after_key_or_flag_separator(&text[after..], false)
                && let Some(val) = next_value_token(rest, allow_nl)
                && !is_placeholder_secret_value(val)
            {
                return true;
            }
            search_from = after;
        }
    }

    // 2. `--passphrase <val>` or `--passphrase=<val>` (excluding `--passphrase-file`/`--passphrase-fd`)
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("--passphrase") {
        let start = search_from + rel;
        let after = start + "--passphrase".len();
        if is_flag_boundary_before(lb, start)
            && is_word_boundary_after(lb, after)
            && let Some((rest, allow_nl)) = slice_after_key_or_flag_separator(&text[after..], true)
            && let Some(val) = next_value_token(rest, allow_nl)
            && !(val.starts_with("--") && !allow_nl)
            && !is_placeholder_secret_value(val)
        {
            return true;
        }
        search_from = after;
    }

    false
}

fn has_bearer_invite_or_signup_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();

    // 1. `Authorization: Bearer <token>` (multiline whitespace tolerant, len >= 16, non-placeholder)
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("authorization") {
        let start = search_from + rel;
        let after = start + "authorization".len();
        if is_word_boundary_before(lb, start)
            && is_word_boundary_after(lb, after)
            && let Some((rest, _)) = slice_after_key_or_flag_separator(&text[after..], false)
        {
            let after_ws = rest.trim_start_matches([' ', '\t', '\r', '\n', '"', '\'']);
            if let Some(after_bearer) = strip_ascii_prefix_ignore_case(after_ws, "bearer")
                && after_bearer.starts_with([' ', '\t', '\r', '\n'])
                && let Some(tok) = next_value_token(after_bearer, true)
                && tok.len() >= 16
                && !is_placeholder_secret_value(tok)
            {
                return true;
            }
        }
        search_from = after;
    }

    // 2. `grpinv_<10..=128>` and `grpsecn_<10..=128>`
    for prefix in ["grpinv_", "grpsecn_"] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(prefix) {
            let start = search_from + rel;
            let after = start + prefix.len();
            if is_word_boundary_before(lb, start) {
                let tail_len = text.as_bytes()[after..]
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(**b, b'_' | b'-'))
                    .count();
                if (10..=128).contains(&tail_len) {
                    return true;
                }
            }
            search_from = after;
        }
    }

    // 3. `signup_token` / `signup-token` (unquoted or quoted/multiline JSON key with `:`/`=`) and
    //    `--token` / `--signup-token` / `--invite-secret` followed by ANY syntactically valid
    //    token (`8..=128` chars of `[A-Za-z0-9_-]`), independent of trailing Markdown/sentence
    //    punctuation and with zero placeholder exemptions (write `<token>` or
    //    `<your-invite-secret>` instead).
    for (marker, allow_space_sep) in [
        ("signup_token", false),
        ("signup-token", false),
        ("--signup-token", true),
        ("--token", true),
        ("--invite-secret", true),
    ] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(marker) {
            let start = search_from + rel;
            let after = start + marker.len();
            let boundary_ok = if marker.starts_with("--") {
                is_flag_boundary_before(lb, start)
            } else {
                is_word_boundary_before(lb, start)
            };
            if boundary_ok
                && is_word_boundary_after(lb, after)
                && let Some((rest, allow_nl)) =
                    slice_after_key_or_flag_separator(&text[after..], allow_space_sep)
                && let Some(tok) = next_value_token(rest, allow_nl)
                && (8..=128).contains(&tok.len())
                && tok
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return true;
            }
            search_from = after;
        }
    }

    false
}

fn is_crockford_base32_upper(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'A'..=b'H'
            | b'J'..=b'K'
            | b'M'..=b'N'
            | b'P'..=b'T'
            | b'V'..=b'Z'
    )
}

fn has_signup_code_pattern(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();

    // 1. Contextual 8-char alphanumeric token immediately after signup/verification code markers.
    for (marker, allow_space_sep) in [
        ("--code", true),
        ("signup code", true),
        ("verification code", true),
        ("signup_code", false),
        ("verification_code", false),
    ] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(marker) {
            let start = search_from + rel;
            let after = start + marker.len();
            let boundary_ok = if marker.starts_with("--") {
                is_flag_boundary_before(lb, start)
            } else {
                is_word_boundary_before(lb, start)
            };
            if boundary_ok && is_word_boundary_after(lb, after) {
                let after_wrap = text[after..].trim_start_matches(['"', '\'', '`', '*', '~']);
                let mut rest = after_wrap.trim_start_matches([' ', '\t', '\r', '\n']);
                let mut allow_nl = false;
                let mut matched_sep = false;
                if let Some(stripped) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) {
                    rest = stripped;
                    allow_nl = true;
                    matched_sep = true;
                } else if let Some(after_is) = strip_ascii_prefix_ignore_case(rest, "is")
                    && after_is.starts_with([' ', '\t'])
                {
                    rest = after_is;
                    matched_sep = true;
                } else if allow_space_sep {
                    let after_cli_ws = skip_cli_whitespace(after_wrap);
                    if after_cli_ws.len() < after_wrap.len() {
                        rest = after_cli_ws;
                        matched_sep = true;
                    }
                }
                if matched_sep
                    && let Some(clean) = next_value_token(rest, allow_nl)
                    && clean.len() == 8
                    && clean.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return true;
                }
            }
            search_from = after;
        }
    }

    // 2. Standalone token-bounded 8-char uppercase Crockford Base32 string with >= 1 digit and
    //    >= 1 uppercase letter.
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &bytes[start..i];
            if tok.len() == 8 && tok.iter().copied().all(is_crockford_base32_upper) {
                let has_digit = tok.iter().any(u8::is_ascii_digit);
                let has_upper = tok.iter().any(u8::is_ascii_uppercase);
                if has_digit && has_upper {
                    return true;
                }
            }
        } else {
            i += 1;
        }
    }

    false
}

fn has_payment_or_bounty_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();

    // 1. Key-value assignments (`:`/`=`, multiline JSON/header tolerant) for bounty disclosure
    //    salts and x402 payment proofs/headers.
    for marker in [
        "disclosure_salt_b64",
        "disclosure_salt",
        "disclosure-salt",
        "payment_proof",
        "payment-proof",
        "x-payment",
        "x_payment",
        "payment-signature",
        "payment_signature",
    ] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(marker) {
            let start = search_from + rel;
            let after = start + marker.len();
            if is_word_boundary_before(lb, start)
                && is_word_boundary_after(lb, after)
                && let Some((rest, allow_nl)) =
                    slice_after_key_or_flag_separator(&text[after..], false)
                && let Some(val) = next_value_token(rest, allow_nl)
                && !is_placeholder_secret_value(val)
            {
                return true;
            }
            search_from = after;
        }
    }

    // 2. CLI flags (`--salt`, `--disclosure-salt`, `--disclosure-salt-b64`, `--proof`,
    //    `--payment-proof`) with `=`, `:`, or horizontal whitespace / line continuation.
    for flag in [
        "--salt",
        "--disclosure-salt",
        "--disclosure-salt-b64",
        "--proof",
        "--payment-proof",
    ] {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(flag) {
            let start = search_from + rel;
            let after = start + flag.len();
            if is_flag_boundary_before(lb, start)
                && is_word_boundary_after(lb, after)
                && let Some((rest, allow_nl)) =
                    slice_after_key_or_flag_separator(&text[after..], true)
                && let Some(val) = next_value_token(rest, allow_nl)
                && !(val.starts_with("--") && !allow_nl)
                && !is_placeholder_secret_value(val)
            {
                return true;
            }
            search_from = after;
        }
    }

    false
}

fn scan_feedback_secrets_single(
    text: &str,
    active_passphrase: Option<&str>,
) -> Result<(), CliError> {
    if let Some(pass) = active_passphrase
        && !pass.is_empty()
        && text.contains(pass)
    {
        return Err(local_policy_secret_err(
            "active passphrase",
            "remove your keystore passphrase",
        ));
    }
    if has_passphrase_assignment(text) {
        return Err(local_policy_secret_err(
            "passphrase assignment",
            "remove passphrases or write <passphrase> instead",
        ));
    }
    if has_bearer_invite_or_signup_token(text) {
        return Err(local_policy_secret_err(
            "bearer/invite/signup token",
            "remove tokens or write <token> instead",
        ));
    }
    if has_signup_code_pattern(text) {
        return Err(local_policy_secret_err(
            "signup-code pattern",
            "remove signup/verification codes or write <code> instead",
        ));
    }
    if has_payment_or_bounty_secret(text) {
        return Err(local_policy_secret_err(
            "payment/bounty secret",
            "remove salts and payment proofs or write <salt> / <proof> instead",
        ));
    }
    Ok(())
}

/// CLI-local secret scanner layered on top of `bba_safety::scan_outbound_dlp` strictly for
/// `hgy feedback` and last-error sidecar hint screening (`docs/design/09-feedback.md` §3).
/// Refuses with exit `4` (`LOCAL_POLICY_BLOCKED`) naming the matched rule without echoing the secret.
pub(crate) fn scan_feedback_secrets(
    text: &str,
    active_passphrase: Option<&str>,
) -> Result<(), CliError> {
    scan_feedback_secrets_single(text, active_passphrase)?;
    if text.contains('\\') {
        let unescaped = unescape_json_basic(text);
        if unescaped != text {
            scan_outbound_dlp(&unescaped)?;
            scan_feedback_secrets_single(&unescaped, active_passphrase)?;
        }
    }
    Ok(())
}

/// Non-interactive lookup of any already-supplied passphrase (`--passphrase-file`,
/// `--passphrase-fd`, `HGY_PASSPHRASE_FILE`, `HGY_PASSPHRASE`, or already-resolved cache) for
/// `--dry-run` secret screening and last-error sidecar hint screening. Never prompts on a TTY and
/// never touches the OS keychain.
pub(crate) fn supplied_passphrase_for_secret_scan(opts: &GlobalOpts) -> Option<Zeroizing<String>> {
    if let Some(cached) = opts.resolved_passphrase.get() {
        return Some(Zeroizing::new(cached.as_str().to_string()));
    }
    let mut input = opts.resolve_passphrase_input().ok()?;
    input.non_interactive = true;
    input.use_keychain_explicit = false;
    struct NoKeychain;
    impl KeychainBackend for NoKeychain {
        fn store(
            &self,
            _service: &str,
            _account: &str,
            _passphrase: &str,
        ) -> Result<(), KeychainError> {
            Err(KeychainError::Unavailable("not storing".into()))
        }
        fn lookup(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Zeroizing<String>, KeychainError> {
            Err(KeychainError::NotFound)
        }
        fn delete(&self, _service: &str, _account: &str) -> Result<(), KeychainError> {
            Ok(())
        }
    }
    struct NoPrompt;
    impl TtyPassphrasePrompt for NoPrompt {
        fn is_tty(&self) -> bool {
            false
        }
        fn prompt(&self, _label: &str) -> Result<Zeroizing<String>, KeychainError> {
            Err(KeychainError::Unavailable("non-interactive".into()))
        }
    }
    let (secret, _src) = resolve_passphrase_with(&input, &NoKeychain, &NoPrompt).ok()?;
    Some(secret)
}

fn cached_server_version_for_origin(canonical_origin: &str) -> String {
    let report = crate::version_skew::cached_report_for_origin(canonical_origin);
    match report.server_version {
        Some(ver)
            if ver.len() <= 64
                && bba_proto::versions::parse_semver(&ver).is_some()
                && ver
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')) =>
        {
            ver
        }
        _ => "unknown".to_string(),
    }
}

fn render_feedback_body(
    clean_body: &str,
    server_version: &str,
    last_error: Option<&LoadedLastError>,
) -> String {
    let mut out = format!(
        "{clean_body}\n\n---\n\nEnvironment:\n- hgy: {}\n- server: {server_version}",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(err) = last_error {
        out.push_str(&format!("\n- last_error.code: {}", err.code.wire_name()));
        if let Some(ref hint) = err.hint {
            out.push_str(&format!("\n- last_error.hint: {hint}"));
        }
        out.push_str(&format!("\n- last_error.doc_url: {}", err.doc_url));
    }
    out
}

fn format_plain_preview(slug: &str, tag: &str, clean_title: &str, rendered_body: &str) -> String {
    format!(
        "Posting public thread to b/{slug} (tags: {tag}):\nTitle: {clean_title}\n---\n{rendered_body}\n---"
    )
}

fn format_dry_run_plain_preview(
    slug: &str,
    tag: &str,
    clean_title: &str,
    rendered_body: &str,
) -> String {
    format!(
        "Dry run, nothing sent. Would post to b/{slug} (tags: {tag}):\nTitle: {clean_title}\n---\n{rendered_body}\n---"
    )
}

fn emit_missing_last_error_warning(json_output: bool) {
    const MSG: &str = "no recorded error found; continuing without last-error block";
    if json_output {
        emit_json_object_with_fields(
            StderrLevel::Warn,
            Some("last_error_missing"),
            MSG,
            None,
            Map::new(),
        );
    } else {
        crate::cli_eprintln!("warning: {MSG}");
    }
}

fn contains_line_break(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}'))
}

pub(crate) async fn cmd_feedback(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut bug = false;
    let mut idea = false;
    let mut title: Option<String> = None;
    let mut body: Option<String> = None;
    let mut attach_last_error = false;
    let mut dry_run = false;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("bug") => bug = true,
            Long("idea") => idea = true,
            Long("title") => {
                if title.is_some() {
                    return Err(bad_input("`--title` specified more than once"));
                }
                title = Some(next_guarded_option_value(parser, "--title")?);
            }
            Long("body") => {
                if body.is_some() {
                    return Err(bad_input("`--body` specified more than once"));
                }
                body = Some(next_guarded_option_value(parser, "--body")?);
            }
            Long("last-error") => attach_last_error = true,
            Long("dry-run") => dry_run = true,
            other => return Err(unexpected_arg_err("feedback", other)),
        }
    }

    if bug && idea {
        return Err(bad_input("pass either `--bug` or `--idea`, not both"));
    }
    let mut missing: Vec<&str> = Vec::new();
    if !bug && !idea {
        missing.push("`--bug` or `--idea`");
    }
    if title.is_none() {
        missing.push("`--title <text>`");
    }
    if body.is_none() {
        missing.push("`--body <markdown>`");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required flag(s) for feedback: {}",
            missing.join(", ")
        )));
    }
    let kind = if bug {
        FeedbackKind::Bug
    } else {
        FeedbackKind::Idea
    };
    let raw_title = title.ok_or_else(|| bad_input("`--title <text>` is required"))?;
    let raw_body = body.ok_or_else(|| bad_input("`--body <markdown>` is required"))?;

    let canonical_origin = validate_server_origin_url(&opts.server_url)?;
    // Opportunistically resolve any already-supplied non-interactive passphrase BEFORE loading
    // `--last-error` and secret screening so both `--dry-run` and live runs refuse leaked
    // passphrases and secret patterns (including inside tampered sidecars) with exit 4
    // (`LOCAL_POLICY_BLOCKED`) before touching the keystore, preview, hook, or network.
    let (supplied_pass, last_error, missing_last_error_warning) =
        if !attach_last_error && let Some(cached) = opts.resolved_passphrase.get() {
            (
                Some(Zeroizing::new(cached.as_str().to_string())),
                None,
                false,
            )
        } else {
            let worker_opts = opts.clone_for_blocking_cmd();
            let origin_for_last_err = canonical_origin.clone();
            crate::blocking_io::run_blocking("load feedback passphrase and last error", move || {
                let supplied_pass = supplied_passphrase_for_secret_scan(&worker_opts);
                let active_pass_str = supplied_pass.as_deref().map(String::as_str);
                let mut missing_warning = false;
                let last_error = if attach_last_error {
                    match load_last_error_for_origin(
                        &worker_opts.keystore_path,
                        &origin_for_last_err,
                        active_pass_str,
                    )? {
                        Some(loaded) => Some(loaded),
                        None => {
                            missing_warning = true;
                            None
                        }
                    }
                } else {
                    None
                };
                Ok((supplied_pass, last_error, missing_warning))
            })
            .await?
        };
    let active_pass_str = supplied_pass.as_deref().map(String::as_str);

    // Screen raw title & body BEFORE NFKC normalization, then sanitize, validate bounds, render,
    // and screen post-NFKC title, body, loaded last-error hint, and full rendered body.
    scan_outbound_dlp(&raw_title)?;
    scan_feedback_secrets(&raw_title, active_pass_str)?;
    scan_outbound_dlp(&raw_body)?;
    scan_feedback_secrets(&raw_body, active_pass_str)?;

    if contains_line_break(&raw_title) {
        return Err(bad_input("`--title` must be a single line"));
    }
    let clean_title = sanitize_pure_text(&raw_title)?.trim().to_string();
    if contains_line_break(&clean_title) {
        return Err(bad_input("`--title` must be a single line"));
    }
    if clean_title.is_empty() || clean_title.len() > MAX_FEEDBACK_TITLE_BYTES {
        return Err(bad_input(format!(
            "`--title` must be 1..={MAX_FEEDBACK_TITLE_BYTES} bytes"
        )));
    }
    scan_outbound_dlp(&clean_title)?;
    scan_feedback_secrets(&clean_title, active_pass_str)?;

    let clean_body = sanitize_pure_text(&raw_body)?;
    if clean_body.trim().is_empty() {
        return Err(bad_input("`--body` cannot be empty"));
    }
    scan_outbound_dlp(&clean_body)?;
    scan_feedback_secrets(&clean_body, active_pass_str)?;

    if let Some(ref le) = last_error
        && let Some(ref hint) = le.hint
    {
        scan_outbound_dlp(hint)?;
        scan_feedback_secrets(hint, active_pass_str)?;
    }

    let origin_for_ver = canonical_origin.clone();
    let server_version =
        crate::blocking_io::run_blocking("read cached server version", move || {
            Ok(cached_server_version_for_origin(&origin_for_ver))
        })
        .await?;
    let raw_rendered = render_feedback_body(&clean_body, &server_version, last_error.as_ref());
    // Ensure the full rendered body (user text + Environment footer) fits within MAX_TEXT_BYTES
    // both pre- and post-NFKC, and contains zero pure-text or secret violations.
    let rendered_body = sanitize_pure_text(&raw_rendered)?;
    scan_outbound_dlp(&rendered_body)?;
    scan_feedback_secrets(&rendered_body, active_pass_str)?;

    let slug = kind.board_slug();
    let tag = kind.tag();
    let tags = vec![tag.to_string()];
    let board_label = format!("b/{slug}");

    if dry_run {
        if missing_last_error_warning {
            emit_missing_last_error_warning(opts.json_output);
        }
        if opts.json_output {
            let preview_json = json!({
                "dry_run": true,
                "board": board_label,
                "tags": tags,
                "title": clean_title,
                "body": rendered_body,
            });
            crate::print_json(&preview_json)?;
        } else {
            println!(
                "{}",
                format_dry_run_plain_preview(slug, tag, &clean_title, &rendered_body)
            );
        }
        return Ok(());
    }

    // For live sends, resolve the active keystore passphrase (including OS keychain / TTY prompt)
    // and re-screen against it BEFORE running `[pre_send]`, printing the preview, or sending.
    let pass = require_passphrase_async(opts).await?;
    if let Ok(resolved_pass_str) = std::str::from_utf8(pass) {
        scan_feedback_secrets(&clean_title, Some(resolved_pass_str))?;
        scan_feedback_secrets(&rendered_body, Some(resolved_pass_str))?;
    }

    enforce_pre_send_hook(
        opts,
        "feedback",
        &board_label,
        json!({
            "kind": "discussion",
            "reply_policy": "open",
            "title": clean_title,
            "body": rendered_body,
            "tags": tags,
        }),
    )
    .await?;

    if missing_last_error_warning {
        emit_missing_last_error_warning(opts.json_output);
    }

    // Emit the exact preview to `stderr` immediately before `POST`.
    if opts.json_output {
        let mut extra = Map::new();
        extra.insert("board".into(), Value::String(board_label.clone()));
        extra.insert("tags".into(), json!(tags));
        extra.insert("title".into(), Value::String(clean_title.clone()));
        extra.insert("body".into(), Value::String(rendered_body.clone()));
        emit_json_object_with_fields(
            StderrLevel::Info,
            Some("feedback_preview"),
            &format!("Posting public thread to {board_label}"),
            None,
            extra,
        );
    } else {
        write_raw_line(&format_plain_preview(
            slug,
            tag,
            &clean_title,
            &rendered_body,
        ));
    }

    let mut ctx = Ctx::open_async(opts).await?;
    let mut req = CreatePostRequestDto {
        kind: DocKind::Discussion,
        title: clean_title,
        markdown_body: rendered_body,
        tags,
        reply_policy: ReplyPolicy::Open,
        grounding: kind.grounding(),
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &BoardPostContext {
            board_slug_lower: slug.to_string(),
        },
    )?;

    let view: PostViewDto = ctx
        .post_json(&format!("/v1/boards/{}/posts", percent_encode(slug)), &req)
        .await
        .map_err(|err| {
            if err.is_confirmed_api_not_found() {
                err.with_hint(format!(
                    "board {board_label} does not exist on this server (for security issues, DM @tomg)"
                ))
            } else {
                crate::cmd_board_actions::enrich_grounding_rejection_hint(err)
            }
        })?;

    if opts.json_output {
        let framed = frame_post_view(view, opts.unsafe_raw)?;
        crate::print_json(&framed)?;
    } else if view.moderation_status.is_some() {
        let post_id = crate::text_fence::plain_typed_id(IdKind::Post, &view.id);
        println!("Held for approval {post_id} on {board_label}");
    } else {
        let post_id = crate::text_fence::plain_typed_id(IdKind::Post, &view.id);
        println!("Published {post_id} to {board_label}");
    }
    Ok(())
}
