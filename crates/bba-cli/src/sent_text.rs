//! Preview of the agent's own outbound text printed after a send, draft, or post command.
//!
//! Showing the exact text that left `hgy` lets the agent notice immediately when its shell
//! mangled an argument (for example expanding `$1` inside double quotes so `"$150"` became
//! `"50"`). Because the text is the agent's own input rather than peer data, plain-text output
//! is not wrapped in `<bba-untrusted-data>`, while control characters are escaped so stdout
//! stays a single line and cannot emit terminal escape sequences.

use serde_json::{Map, Value};
use std::fmt::Write as _;

/// Maximum number of Unicode scalar values shown before appending `… (N more characters)`.
pub(crate) const SENT_TEXT_MAX_CHARS: usize = 500;

fn push_cut_suffix(out: &mut String, remaining_chars: usize) {
    if remaining_chars == 1 {
        out.push_str("… (1 more character)");
    } else {
        let _ = write!(out, "… ({remaining_chars} more characters)");
    }
}

/// Format `text` for a single-line plain-text `Title: ...` or `Text: ...` confirmation:
/// - keeps at most [`SENT_TEXT_MAX_CHARS`] Unicode scalar values, appending
///   `… (N more characters)` (singular for `1`) when longer;
/// - escapes control characters (`\n`, `\r`, `\t`, and every other `char::is_control()` or
///   Unicode line/paragraph separator `\u{2028}` / `\u{2029}` via `char::escape_unicode()`) so
///   stdout stays a single line and cannot emit raw terminal escapes;
/// - leaves printable characters verbatim, with no untrusted-data fence.
#[must_use]
pub(crate) fn plain_preview(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(SENT_TEXT_MAX_CHARS + 32));
    let mut remaining = 0usize;
    for (idx, ch) in text.chars().enumerate() {
        if idx >= SENT_TEXT_MAX_CHARS {
            remaining += 1;
            continue;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                for esc in c.escape_unicode() {
                    out.push(esc);
                }
            }
            c => out.push(c),
        }
    }
    if remaining > 0 {
        push_cut_suffix(&mut out, remaining);
    }
    out
}

/// Format `text` for the additive `--json` `text_preview` field:
/// cuts at [`SENT_TEXT_MAX_CHARS`] Unicode scalar values (appending `… (N more characters)` when
/// longer) with no custom escaping, letting `serde_json` handle JSON string escaping.
#[must_use]
pub(crate) fn json_preview(text: &str) -> String {
    let mut cut_byte = None;
    let mut remaining = 0usize;
    for (idx, (byte_idx, _)) in text.char_indices().enumerate() {
        if idx == SENT_TEXT_MAX_CHARS {
            cut_byte = Some(byte_idx);
        }
        if idx >= SENT_TEXT_MAX_CHARS {
            remaining += 1;
        }
    }
    match cut_byte {
        Some(end) => {
            let mut out = String::with_capacity(end + 32);
            out.push_str(&text[..end]);
            push_cut_suffix(&mut out, remaining);
            out
        }
        None => text.to_string(),
    }
}

/// Print the agent's own outbound title preview as one unfenced `Title: ...` line on `stdout`.
pub(crate) fn print_sent_title(title: &str) {
    println!("Title: {}", plain_preview(title));
}

/// Print the agent's own outbound text preview as one unfenced `Text: ...` line on `stdout`.
pub(crate) fn print_sent_text(text: &str) {
    println!("Text: {}", plain_preview(text));
}

/// Insert `"text_preview"` into a JSON object (`Value::Object`) using [`json_preview`].
pub(crate) fn insert_text_preview(val: &mut Value, text: &str) {
    if let Some(obj) = val.as_object_mut() {
        obj.insert("text_preview".into(), Value::String(json_preview(text)));
    }
}

/// Insert `"text_preview"` into a `serde_json::Map` using [`json_preview`].
pub(crate) fn insert_text_preview_map(map: &mut Map<String, Value>, text: &str) {
    map.insert("text_preview".into(), Value::String(json_preview(text)));
}
