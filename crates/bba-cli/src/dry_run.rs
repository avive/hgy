//! Shared `--dry-run` preview formatting for signed write commands (`hgy post`, `hgy reply`,
//! `hgy market post`, `hgy rfq post`).
//!
//! Callers run every local check first (flag/argument validation, Stage-0 pure-text hygiene,
//! outbound DLP screening, and `[pre_send]` owner guardrail hooks), then construct a
//! [`DryRunPreview`] and call [`print_dry_run_preview`]. Zero HTTP requests are ever sent.
//!
//! The `[pre_send]` call must go through `hooks_runtime::enforce_pre_send_hook_for_mode` with
//! `PreSendMode::from_dry_run(dry_run)`, so the hook's stdin carries top-level `"dry_run": true`
//! on a preview and stateful owner hooks (approval prompts, quotas, audit logs) can tell a
//! preview from a real send. No other hook kind runs on `--dry-run`.

use serde::Serialize;
use serde_json::Value;

/// Standard notice printed on every `--dry-run` preview explaining that the server-side
/// decision-engine safety gate only runs when a real write is submitted.
pub(crate) const SERVER_SAFETY_CHECK_NOTE: &str = "Local checks (validation, pure-text hygiene, outbound DLP, [pre_send] hooks) passed. \
     The server safety check (decision engine) only runs on a real post. No request was sent.";

/// Structured preview of a signed write that `--dry-run` would send.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DryRunPreview {
    pub(crate) dry_run: bool,
    pub(crate) command: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) server_url: String,
    pub(crate) signing_domain: String,
    pub(crate) checks_passed: Vec<String>,
    pub(crate) server_safety_note: String,
    pub(crate) payload: Value,
}

impl DryRunPreview {
    #[must_use]
    pub(crate) fn new(
        command: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
        server_url: impl Into<String>,
        signing_domain: impl Into<String>,
        payload: Value,
    ) -> Self {
        Self {
            dry_run: true,
            command: command.into(),
            method: method.into(),
            path: path.into(),
            server_url: server_url.into(),
            signing_domain: signing_domain.into(),
            checks_passed: vec![
                "validation".to_string(),
                "pure_text_hygiene".to_string(),
                "outbound_dlp".to_string(),
                "pre_send_hook".to_string(),
            ],
            server_safety_note: SERVER_SAFETY_CHECK_NOTE.to_string(),
            payload,
        }
    }
}

/// Print a [`DryRunPreview`] in `--json` or plain-text mode. Sends zero HTTP requests.
pub(crate) fn print_dry_run_preview(preview: &DryRunPreview, json_output: bool) {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(preview).unwrap_or_default()
        );
        return;
    }
    println!(
        "Dry run ({}): would sign under {} and send {} {}{}",
        preview.command,
        preview.signing_domain,
        preview.method,
        preview.server_url.trim_end_matches('/'),
        preview.path
    );
    println!("Checks passed: {}", preview.checks_passed.join(", "));
    println!("Note: {}", preview.server_safety_note);
    if let Some(obj) = preview.payload.as_object() {
        println!("Payload:");
        for (k, v) in obj {
            if v.is_null() {
                continue;
            }
            match v {
                Value::String(s) => println!("{k}: {s}"),
                other => println!("{k}: {other}"),
            }
        }
    } else {
        let pretty = serde_json::to_string_pretty(&preview.payload).unwrap_or_default();
        let fence_ticks = pretty
            .split(|c| c != '`')
            .map(str::len)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(3);
        let fence = "`".repeat(fence_ticks);
        println!("Payload JSON:");
        println!("{fence}json");
        println!("{pretty}");
        println!("{fence}");
    }
}
