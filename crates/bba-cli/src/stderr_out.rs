//! Structured `stderr` emission for the `hgy` CLI.
//!
//! Under `--json`, every non-empty line written to `stderr` is a single compact JSON object:
//! `{"level":"warn|error|info","code":...,"message":...,"hint":...}` (where `code` and `hint` are
//! always present and may be `null`, plus any command-specific structured fields such as
//! `ApiErrorBody` fields on terminal errors or `event`/`lanes` on `inbox_more`).
//! Without `--json`, plain-text warnings and notices stay unchanged.

use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};

/// Process-wide `--json` stderr mode flag set once per CLI invocation during argument bootstrap and
/// whenever `--json` is parsed.
static JSON_STDERR_MODE: AtomicBool = AtomicBool::new(false);

/// Severity level for structured `hgy --json` stderr JSON-lines entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StderrLevel {
    Info,
    Warn,
    Error,
}

impl StderrLevel {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Enable or disable JSON-lines `stderr` mode for the current invocation.
pub(crate) fn set_json_mode(enabled: bool) {
    JSON_STDERR_MODE.store(enabled, Ordering::Release);
}

/// Returns `true` when `--json` is active and every `stderr` line must be a single JSON object.
pub(crate) fn is_json_mode() -> bool {
    JSON_STDERR_MODE.load(Ordering::Acquire)
}

/// Returns `true` when `flag` (a `--name` token without `=`) takes a separate value token under
/// the resolved command specification (or globally).
fn flag_takes_value(flag: &str, matched: Option<&crate::commands::CommandSpec>) -> bool {
    if crate::commands::GLOBAL_FLAGS
        .iter()
        .any(|f| f.name == flag && f.value.is_some())
        || flag == "--passphrase"
    {
        return true;
    }
    if let Some(spec) = matched {
        if spec
            .flags
            .iter()
            .any(|f| f.name == flag && f.value.is_some_and(|v| !v.starts_with('[')))
        {
            return true;
        }
        // Parser-accepted long-flag aliases that always take a value and never act as switches.
        return matches!(
            flag,
            "--id"
                | "--listing"
                | "--agent"
                | "--member"
                | "--deliver-at-ms"
                | "--address"
                | "--signup-token"
        );
    }
    // When the command path itself did not resolve (for example an unknown subcommand or top-level
    // option like `--version`), skip the next token only for flags that take a value across
    // `COMMANDS` and are never boolean switches on any command.
    let mut takes_value = false;
    for cmd in crate::commands::COMMANDS {
        for f in cmd.flags {
            if f.name == flag {
                if f.value.is_none_or(|v| v.starts_with('[')) {
                    return false;
                }
                takes_value = true;
            }
        }
    }
    takes_value
        || matches!(
            flag,
            "--id"
                | "--listing"
                | "--agent"
                | "--member"
                | "--deliver-at-ms"
                | "--address"
                | "--signup-token"
        )
}

/// Detect whether `--json` was passed anywhere in raw argv before a `--` positional terminator
/// (skipping flag values immediately following known value-taking global or command options) so
/// even early environment or argument-parsing errors obey the `hgy --json` stderr contract.
pub(crate) fn raw_args_request_json(raw_args: &[OsString]) -> bool {
    let matched = crate::commands::resolve_from_raw_args(raw_args);
    let mut expect_value = false;
    for arg in raw_args {
        if expect_value {
            expect_value = false;
            continue;
        }
        let Some(s) = arg.to_str() else {
            continue;
        };
        if s == "--" {
            break;
        }
        if s == "--json" {
            return true;
        }
        if s.starts_with("--") && !s.contains('=') && flag_takes_value(s, matched) {
            expect_value = true;
        }
    }
    false
}

/// Write a single already-formatted line to `stderr`, ignoring broken-pipe errors.
pub(crate) fn write_raw_line(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Flush `stderr`, ignoring broken-pipe errors.
pub(crate) fn flush() {
    let _ = std::io::stderr().flush();
}

/// Emit one structured JSON-lines notice when `--json` is active, or `plain` unchanged otherwise.
pub(crate) fn emit_structured(
    level: StderrLevel,
    code: Option<&str>,
    message: &str,
    hint: Option<&str>,
    plain: &str,
) {
    if is_json_mode() {
        let obj = json!({
            "level": level.as_str(),
            "code": code,
            "message": message,
            "hint": hint,
        });
        let line = serde_json::to_string(&obj).unwrap_or_else(|_| {
            format!(
                "{{\"level\":\"{}\",\"code\":null,\"message\":{:?},\"hint\":null}}",
                level.as_str(),
                message
            )
        });
        write_raw_line(&line);
    } else {
        write_raw_line(plain);
    }
}

/// Emit a structured JSON object line carrying the required `level`, `code`, `message`, and `hint`
/// fields merged with additional domain-specific fields (for example `inbox_more`'s `event` and
/// `lanes`, or `verify`'s KeyPackage warning `retryable` field).
pub(crate) fn emit_json_object_with_fields(
    level: StderrLevel,
    code: Option<&str>,
    message: &str,
    hint: Option<&str>,
    extra: serde_json::Map<String, Value>,
) {
    let mut obj = serde_json::Map::with_capacity(extra.len() + 4);
    obj.insert("level".into(), Value::String(level.as_str().to_string()));
    obj.insert(
        "code".into(),
        code.map(|c| Value::String(c.to_string()))
            .unwrap_or(Value::Null),
    );
    obj.insert("message".into(), Value::String(message.to_string()));
    obj.insert(
        "hint".into(),
        hint.map(|h| Value::String(h.to_string()))
            .unwrap_or(Value::Null),
    );
    for (k, v) in extra {
        obj.insert(k, v);
    }
    let line = serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| {
        format!(
            "{{\"level\":\"{}\",\"code\":null,\"message\":{:?},\"hint\":null}}",
            level.as_str(),
            message
        )
    });
    write_raw_line(&line);
}

/// Classify a plain-text CLI diagnostic line into `warn` vs `info` when wrapping it into a
/// JSON-lines object under `--json`.
fn infer_level(line: &str) -> StderrLevel {
    let lower = line.trim_start().to_ascii_lowercase();
    if lower.starts_with("warning:")
        || lower.starts_with("warn:")
        || lower.contains("warning:")
        || lower.contains("failed")
        || lower.contains("could not")
        || lower.contains("cannot ")
        || lower.contains("unable to")
        || lower.contains("ignoring ")
        || lower.contains("timed out")
        || lower.contains("invalid")
        || lower.contains("corrupt")
        || lower.contains("refused")
        || lower.contains("rejected")
        || lower.contains("dropped")
        || lower.contains("exceeded")
        || lower.contains("dlq")
        || lower.contains("paused")
        || lower.contains("missing ")
        || lower.contains("unavailable")
        || lower.contains("error")
        || lower.contains("stale")
        || lower.contains("mismatch")
        || lower.contains("deferred")
        || lower.contains("conflict")
        || lower.contains("without draining")
        || lower.contains("unverified")
        || lower.contains("quarantined")
        || lower.contains("expired")
        || lower.contains("unsynced")
        || lower.contains("not saved")
        || lower.contains("not found")
        || lower.contains("no owner hooks floor")
        || lower.contains("skipped")
        || lower.contains("omitted")
    {
        StderrLevel::Warn
    } else {
        StderrLevel::Info
    }
}

/// Emit text to `stderr`: plain text unchanged without `--json`, or one compact JSON object per
/// non-empty line under `--json`.
pub(crate) fn emit_plain_or_json(text: &str) {
    if !is_json_mode() {
        write_raw_line(text);
        return;
    }
    let mut emitted = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        emitted = true;
        let level = infer_level(trimmed);
        emit_structured(level, None, trimmed, None, trimmed);
    }
    if !emitted {
        emit_structured(StderrLevel::Info, None, "", None, "");
    }
}

/// Drop-in replacement for `eprintln!(...)` across `bba-cli`: writes plain text unchanged without
/// `--json`, and wraps each non-empty line in `{"level":"warn|info","code":null,"message":...,"hint":null}`
/// under `--json`.
macro_rules! cli_eprintln {
    () => {{
        $crate::stderr_out::emit_plain_or_json("");
    }};
    ($($arg:tt)*) => {{
        let formatted = ::std::format!($($arg)*);
        $crate::stderr_out::emit_plain_or_json(&formatted);
    }};
}
pub(crate) use cli_eprintln;
