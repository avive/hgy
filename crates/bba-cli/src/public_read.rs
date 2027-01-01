//! Client-side `[public_read]` hook screening for unencrypted peer-authored text displayed by `hgy`.
//!
//! Decoded server values remain untouched for writes, comparisons, and mutes; only the display
//! copy passes through [`BbaHttpClient::get_json_for_display`],
//! [`BbaHttpClient::authed_get_json_for_display`], [`BbaHttpClient::screen_for_display`],
//! [`screen_page`], or [`screen_stored_row`]. When `[public_read]` is not configured in
//! `hooks.toml`, every entry point passes the value through without copying or spawning a program.

use crate::client::{BbaHttpClient, CliError};
use crate::hooks_config::{PostDecryptHookConfig, PostDecryptHookEntry};
use crate::hooks_runtime::{PublicReadBatchVerdict, classify_public_read_batch_output};
use crate::text_fence::{is_safe_any_typed_id, is_safe_typed_id};
use crate::watch::{
    HookCommandError, MAX_HOOK_INPUT_BYTES, encode_bounded_hook_payload, run_encoded_hook_command,
};
use bba_proto::{ErrorCode, IdKind};
use bba_safety::{
    NonceFence, sanitize_pure_text_capped_for_read, sanitize_pure_text_for_read,
    scan_local_prompt_injection,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Replacement text placed in every text field of a row hidden by `[public_read]`.
pub const PUBLIC_READ_QUARANTINE_NOTICE: &str = "[quarantined by public_read hook]";

/// Replacement text placed in a field that fails Stage-0 pure-text validation before screening.
pub const PUBLIC_READ_PURE_TEXT_NOTICE: &str = "[quarantined: failed pure-text validation]";

/// Fixed safe placeholder substituted in unfenced hook metadata and `stderr` notices whenever a
/// row identifier fails its expected typed-ID or bounded-grammar check.
const UNSAFE_ROW_ID_PLACEHOLDER: &str = "[unsafe_id]";

/// Maximum aggregate fenced text bytes included in one `[public_read]` hook call (`2 MiB`).
const MAX_PUBLIC_READ_FENCED_BYTES: usize = 2 * 1024 * 1024;

/// Maximum cumulative wall-clock time spent inside `[public_read]` hooks per command, watch poll
/// pass, replay run, or export page (`15 seconds`, tracked in microseconds).
const MAX_PUBLIC_READ_PASS_BUDGET_US: u64 = 15_000_000;

/// Maximum UTF-8 byte cap for a stored `hgy watch` dead-letter `on_following_post` row passed to
/// [`screen_stored_row`].
const MAX_STORED_ROW_TEXT_BYTES: usize = crate::cmd_readable::MAX_READABLE_STDOUT_BYTES;

/// Upper bound on verified outer server-fence overhead (`<= 264` bytes in practice) so
/// [`screen_page`] can fail closed on grossly oversized byte buffers before cloning them onto a
/// blocking worker.
const MAX_OUTER_FENCE_OVERHEAD_BYTES: usize = 1024;

/// Machine-readable hint attached to `LOCAL_POLICY_BLOCKED` (exit 4) when `[public_read]` gives
/// no decision.
const PUBLIC_READ_NO_DECISION_HINT: &str = "public_read_no_decision";

/// Structured stderr code emitted once per page when `[public_read]` hides at least one row.
const PUBLIC_READ_QUARANTINED_STDERR_CODE: &str = "public_read_quarantined";

/// One row hidden by `[public_read]` during a page screen, reported on stderr as
/// `public_read_quarantined`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScreenedRow {
    pub kind: &'static str,
    pub id: String,
}

/// Summary of a completed `[public_read]` screen over one page or single display item.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Screened {
    pub hidden_rows: Vec<ScreenedRow>,
    pub(crate) hidden_slots: BTreeSet<usize>,
}

impl Screened {
    /// Number of rows hidden by `[public_read]`.
    #[must_use]
    pub fn hidden_count(&self) -> usize {
        self.hidden_rows.len()
    }

    /// Returns `true` when at least one row in the screened page was hidden.
    #[must_use]
    pub fn any_hidden(&self) -> bool {
        !self.hidden_rows.is_empty()
    }

    /// Returns `true` when the display row registered at 0-based `slot` was hidden by
    /// `[public_read]`.
    #[must_use]
    pub fn is_slot_hidden(&self, slot: usize) -> bool {
        self.hidden_slots.contains(&slot)
    }
}

/// Per-command `[public_read]` runtime state shared behind one `Arc` on `SharedHttpsClient`:
/// lazily loaded hook section, cached explicit `--hooks-config` recovery flag, cumulative elapsed
/// microseconds inside the program for the active pass, and a once-guard for the unfloored
/// warning. Lock-free by construction.
#[derive(Debug, Default)]
pub(crate) struct PublicReadState {
    config: OnceLock<Option<PostDecryptHookConfig>>,
    hooks_config_flag: OnceLock<Option<String>>,
    elapsed_us: AtomicU64,
    no_owner_floor_emitted: AtomicBool,
}

impl PublicReadState {
    /// Seed the cached `[public_read]` section from an already-validated `HooksConfig` load so
    /// subsequent reads reuse it without re-reading disk.
    pub(crate) fn seed_config(&self, cfg: Option<PostDecryptHookConfig>) {
        let _ = self.config.set(cfg);
    }

    /// Reset the cumulative execution-time counter for a new watch poll pass, replay, or export
    /// page.
    pub(crate) fn reset_pass_budget(&self) {
        self.elapsed_us.store(0, Ordering::Release);
    }
}

fn is_canonical_u16_decimal(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 5
        && raw.bytes().all(|b| b.is_ascii_digit())
        && (raw.len() == 1 || !raw.starts_with('0'))
        && raw.parse::<u16>().is_ok()
}

/// Validate a row identifier against the exact typed ID (or bounded grammar for non-typed
/// identifiers) allowed for `kind`, ensuring untrusted free text never enters unfenced hook
/// metadata or `hgy`'s own `stderr` lines.
fn is_valid_row_id(kind: &'static str, raw: &str) -> bool {
    match kind {
        "post" | "poll" | "blind_round" => is_safe_typed_id(IdKind::Post, raw),
        "reply" => is_safe_typed_id(IdKind::Reply, raw),
        "board" => is_safe_typed_id(IdKind::Board, raw),
        "community" => {
            is_safe_typed_id(IdKind::Community, raw)
                || raw == "onboarding"
                || is_canonical_u16_decimal(raw)
        }
        "group_card" => is_safe_typed_id(IdKind::Channel, raw),
        "directory_entry" => {
            is_safe_typed_id(IdKind::Community, raw)
                || is_safe_typed_id(IdKind::Board, raw)
                || is_safe_typed_id(IdKind::Channel, raw)
                || is_safe_typed_id(IdKind::Agent, raw)
        }
        "member" => {
            is_safe_typed_id(IdKind::Agent, raw) || is_safe_typed_id(IdKind::Community, raw)
        }
        "profile" => is_safe_typed_id(IdKind::Agent, raw),
        "listing" => is_safe_typed_id(IdKind::Market, raw),
        "rfq" => is_safe_typed_id(IdKind::Rfq, raw),
        "bounty" => is_safe_typed_id(IdKind::Bounty, raw),
        "item_card" => is_safe_typed_id(IdKind::Item, raw),
        "rating" | "audit_entry" => is_safe_typed_id(IdKind::Event, raw),
        "ban" => is_safe_typed_id(IdKind::Agent, raw) || is_safe_typed_id(IdKind::Event, raw),
        "note" | "pending_note" => is_safe_typed_id(IdKind::Note, raw),
        "appeal" => is_safe_typed_id(IdKind::Appeal, raw),
        "list" => is_safe_typed_id(IdKind::List, raw),
        "folder" => is_safe_typed_id(IdKind::Folder, raw),
        "identity" => bba_safety::is_valid_identity_post_code(raw),
        "export_row" => {
            is_safe_typed_id(IdKind::Appeal, raw)
                || is_safe_typed_id(IdKind::Post, raw)
                || is_safe_typed_id(IdKind::Reply, raw)
                || is_safe_typed_id(IdKind::Board, raw)
                || is_safe_typed_id(IdKind::Market, raw)
                || is_safe_typed_id(IdKind::Rfq, raw)
        }
        "page" => crate::cmd_readable::parse_readable_target(raw)
            .is_ok_and(|target| target.display_label() == raw),
        "replayed_post" => {
            is_safe_typed_id(IdKind::Event, raw)
                || is_safe_typed_id(IdKind::Post, raw)
                || is_safe_typed_id(IdKind::Reply, raw)
        }
        _ => is_safe_any_typed_id(raw),
    }
}

fn validate_row_id(kind: &'static str, raw: &str) -> String {
    if is_valid_row_id(kind, raw) {
        raw.to_string()
    } else {
        UNSAFE_ROW_ID_PLACEHOLDER.to_string()
    }
}

/// One raw display row collected without heavy CPU work on the async task; normalization,
/// prompt-injection scanning, cryptographic fencing, and batch JSON encoding run on a blocking
/// worker.
struct RawRow {
    slot: usize,
    kind: &'static str,
    id: String,
    fields: Vec<(usize, String, String)>,
}

/// Validated metadata for one collected row retained across screening so hidden notices preserve
/// display order and validated IDs without retaining raw peer text.
struct RowMeta {
    slot: usize,
    kind: &'static str,
    id: String,
}

enum SinkMode<'a> {
    Collect {
        rows: Vec<RawRow>,
        next_slot: usize,
    },
    Apply {
        hidden_slots: &'a BTreeSet<usize>,
        pure_text_failed: &'a BTreeSet<(usize, usize)>,
        next_slot: usize,
    },
}

/// Visitor sink passed to [`PublicRows::public_rows`] so each display response type declares its
/// rows and peer-authored text fields in display order.
pub struct RowSink<'a> {
    mode: SinkMode<'a>,
}

impl<'a> RowSink<'a> {
    fn collect() -> RowSink<'static> {
        RowSink {
            mode: SinkMode::Collect {
                rows: Vec::new(),
                next_slot: 0,
            },
        }
    }

    fn apply(
        hidden_slots: &'a BTreeSet<usize>,
        pure_text_failed: &'a BTreeSet<(usize, usize)>,
    ) -> Self {
        Self {
            mode: SinkMode::Apply {
                hidden_slots,
                pure_text_failed,
                next_slot: 0,
            },
        }
    }

    fn into_collected(self) -> Vec<RawRow> {
        match self.mode {
            SinkMode::Collect { rows, .. } => rows,
            SinkMode::Apply { .. } => Vec::new(),
        }
    }

    /// Declare one display row of type `kind` and identifier `id`, visiting its peer-authored text
    /// fields inside `f`.
    pub fn row<F>(&mut self, kind: &'static str, id: &str, f: F)
    where
        F: FnOnce(&mut RowFields<'_, '_>),
    {
        match &mut self.mode {
            SinkMode::Collect { rows, next_slot } => {
                let slot = *next_slot;
                *next_slot = slot.saturating_add(1);
                let mut row = RawRow {
                    slot,
                    kind,
                    id: validate_row_id(kind, id),
                    fields: Vec::new(),
                };
                let mut next_field_idx = 0usize;
                let mut fields = RowFields {
                    mode: RowFieldsMode::Collect {
                        row: &mut row,
                        next_field_idx: &mut next_field_idx,
                    },
                    _unused: std::marker::PhantomData,
                };
                f(&mut fields);
                if !row.fields.is_empty() {
                    rows.push(row);
                }
            }
            SinkMode::Apply {
                hidden_slots,
                pure_text_failed,
                next_slot,
            } => {
                let slot = *next_slot;
                *next_slot = slot.saturating_add(1);
                if hidden_slots.contains(&slot) {
                    let mut fields = RowFields {
                        mode: RowFieldsMode::Quarantine,
                        _unused: std::marker::PhantomData,
                    };
                    f(&mut fields);
                } else if pure_text_failed
                    .range((slot, 0)..=(slot, usize::MAX))
                    .next()
                    .is_some()
                {
                    let mut next_field_idx = 0usize;
                    let mut fields = RowFields {
                        mode: RowFieldsMode::PureTextReplace {
                            slot,
                            failed: pure_text_failed,
                            next_field_idx: &mut next_field_idx,
                        },
                        _unused: std::marker::PhantomData,
                    };
                    f(&mut fields);
                }
            }
        }
    }
}

enum RowFieldsMode<'r> {
    Collect {
        row: &'r mut RawRow,
        next_field_idx: &'r mut usize,
    },
    Quarantine,
    PureTextReplace {
        slot: usize,
        failed: &'r BTreeSet<(usize, usize)>,
        next_field_idx: &'r mut usize,
    },
}

/// Per-row field collector passed to the closure of [`RowSink::row`].
pub struct RowFields<'r, 'a> {
    mode: RowFieldsMode<'r>,
    // Keep the second lifetime parameter for stable public signatures across builders.
    _unused: std::marker::PhantomData<&'a mut ()>,
}

/// Built-in community role badges that are closed platform keywords rather than custom peer text.
pub(crate) fn is_fixed_community_role_badge(badge: &str) -> bool {
    matches!(badge, "owner" | "staff" | "member")
}

fn push_raw_field(row: &mut RawRow, next_field_idx: &mut usize, name: String, value: &str) {
    if value.is_empty() {
        return;
    }
    let fidx = *next_field_idx;
    *next_field_idx = fidx.saturating_add(1);
    row.fields.push((fidx, name, value.to_string()));
}

fn apply_pure_text_replacement(
    slot: usize,
    failed: &BTreeSet<(usize, usize)>,
    next_field_idx: &mut usize,
    value: &mut String,
) {
    if value.is_empty() {
        return;
    }
    let fidx = *next_field_idx;
    *next_field_idx = fidx.saturating_add(1);
    if failed.contains(&(slot, fidx)) {
        // A field failing Stage-0 pure-text validation is replaced in the display copy too
        // (including under `--unsafe-raw`) so no text reaches the agent that the hook could not
        // inspect.
        *value = PUBLIC_READ_PURE_TEXT_NOTICE.to_string();
    }
}

impl RowFields<'_, '_> {
    /// Register a required string field.
    pub fn field(&mut self, name: &str, value: &mut String) {
        match &mut self.mode {
            RowFieldsMode::Collect {
                row,
                next_field_idx,
            } => push_raw_field(row, next_field_idx, name.to_string(), value),
            RowFieldsMode::Quarantine => {
                if !value.is_empty() {
                    *value = PUBLIC_READ_QUARANTINE_NOTICE.to_string();
                }
            }
            RowFieldsMode::PureTextReplace {
                slot,
                failed,
                next_field_idx,
            } => apply_pure_text_replacement(*slot, failed, next_field_idx, value),
        }
    }

    /// Register an optional string field.
    pub fn opt_field(&mut self, name: &str, value: &mut Option<String>) {
        if let Some(inner) = value.as_mut() {
            self.field(name, inner);
        }
    }

    /// Register a post, reply, board, community, directory, listing, folder, or item tag list
    /// (unchanged when allowed, cleared when hidden).
    pub fn tags(&mut self, values: &mut Vec<String>) {
        match &mut self.mode {
            RowFieldsMode::Collect {
                row,
                next_field_idx,
            } => {
                for (idx, tag) in values.iter().enumerate() {
                    push_raw_field(row, next_field_idx, format!("tags.{idx}"), tag);
                }
            }
            RowFieldsMode::Quarantine => {
                values.clear();
            }
            RowFieldsMode::PureTextReplace {
                slot,
                failed,
                next_field_idx,
            } => {
                for tag in values.iter_mut() {
                    apply_pure_text_replacement(*slot, failed, next_field_idx, tag);
                }
            }
        }
    }

    /// Register an array of peer-authored strings that keeps its length when hidden.
    pub fn string_list(&mut self, name: &str, values: &mut [String]) {
        match &mut self.mode {
            RowFieldsMode::Collect {
                row,
                next_field_idx,
            } => {
                for (idx, item) in values.iter().enumerate() {
                    push_raw_field(row, next_field_idx, format!("{name}.{idx}"), item);
                }
            }
            RowFieldsMode::Quarantine => {
                for item in values.iter_mut() {
                    if !item.is_empty() {
                        *item = PUBLIC_READ_QUARANTINE_NOTICE.to_string();
                    }
                }
            }
            RowFieldsMode::PureTextReplace {
                slot,
                failed,
                next_field_idx,
            } => {
                for item in values.iter_mut() {
                    apply_pure_text_replacement(*slot, failed, next_field_idx, item);
                }
            }
        }
    }

    /// Register a badge list where only custom (non-built-in) strings are peer-authored text.
    pub fn custom_badges(&mut self, name: &str, values: &mut [String]) {
        match &mut self.mode {
            RowFieldsMode::Collect {
                row,
                next_field_idx,
            } => {
                for (idx, badge) in values.iter().enumerate() {
                    if !is_fixed_community_role_badge(badge) {
                        push_raw_field(row, next_field_idx, format!("{name}.{idx}"), badge);
                    }
                }
            }
            RowFieldsMode::Quarantine => {
                for badge in values.iter_mut() {
                    if !is_fixed_community_role_badge(badge) && !badge.is_empty() {
                        *badge = PUBLIC_READ_QUARANTINE_NOTICE.to_string();
                    }
                }
            }
            RowFieldsMode::PureTextReplace {
                slot,
                failed,
                next_field_idx,
            } => {
                for badge in values.iter_mut() {
                    if !is_fixed_community_role_badge(badge) {
                        apply_pure_text_replacement(*slot, failed, next_field_idx, badge);
                    }
                }
            }
        }
    }

    /// Register a map whose values are peer-authored text (keys stay unchanged).
    pub fn map_values(&mut self, name: &str, values: &mut BTreeMap<String, String>) {
        match &mut self.mode {
            RowFieldsMode::Collect {
                row,
                next_field_idx,
            } => {
                for (idx, (k, v)) in values.iter().enumerate() {
                    let field_key = if is_safe_field_key_segment(k) {
                        format!("{name}.{k}")
                    } else {
                        format!("{name}.{idx}")
                    };
                    push_raw_field(row, next_field_idx, field_key, v);
                }
            }
            RowFieldsMode::Quarantine => {
                for v in values.values_mut() {
                    if !v.is_empty() {
                        *v = PUBLIC_READ_QUARANTINE_NOTICE.to_string();
                    }
                }
            }
            RowFieldsMode::PureTextReplace {
                slot,
                failed,
                next_field_idx,
            } => {
                for v in values.values_mut() {
                    apply_pure_text_replacement(*slot, failed, next_field_idx, v);
                }
            }
        }
    }

    /// Register a map whose keys are peer-authored text (keys become `[quarantined 1]`,
    /// `[quarantined 2]`, ... when hidden so distinct counts do not collapse).
    pub fn map_keys<V>(&mut self, name: &str, values: &mut BTreeMap<String, V>) {
        match &mut self.mode {
            RowFieldsMode::Collect {
                row,
                next_field_idx,
            } => {
                for (idx, k) in values.keys().enumerate() {
                    push_raw_field(row, next_field_idx, format!("{name}.{idx}"), k);
                }
            }
            RowFieldsMode::Quarantine => {
                let mut rebuilt = BTreeMap::new();
                for (idx, (_k, v)) in std::mem::take(values).into_iter().enumerate() {
                    rebuilt.insert(format!("[quarantined {}]", idx + 1), v);
                }
                *values = rebuilt;
            }
            RowFieldsMode::PureTextReplace {
                slot,
                failed,
                next_field_idx,
            } => {
                let mut key_failures = Vec::with_capacity(values.len());
                let mut any_failed = false;
                for k in values.keys() {
                    if k.is_empty() {
                        key_failures.push(false);
                    } else {
                        let fidx = **next_field_idx;
                        **next_field_idx = fidx.saturating_add(1);
                        let is_fail = failed.contains(&(*slot, fidx));
                        if is_fail {
                            any_failed = true;
                        }
                        key_failures.push(is_fail);
                    }
                }
                if any_failed {
                    let mut rebuilt = BTreeMap::new();
                    for ((idx, (k, v)), is_fail) in std::mem::take(values)
                        .into_iter()
                        .enumerate()
                        .zip(key_failures)
                    {
                        let next_key = if is_fail {
                            let mut candidate = PUBLIC_READ_PURE_TEXT_NOTICE.to_string();
                            let mut suffix = idx.saturating_add(1);
                            while rebuilt.contains_key(&candidate) {
                                candidate = format!("{PUBLIC_READ_PURE_TEXT_NOTICE} {suffix}");
                                suffix = suffix.saturating_add(1);
                            }
                            candidate
                        } else {
                            k
                        };
                        rebuilt.insert(next_key, v);
                    }
                    *values = rebuilt;
                }
            }
        }
    }

    /// Register a string field stored inside a JSON `Value` (such as an export row).
    pub fn json_field(&mut self, name: &str, value: &mut Value) {
        if let Value::String(s) = value {
            self.field(name, s);
        }
    }

    /// Run a row-level replacement action strictly when this row is quarantined (for example,
    /// replacing a hidden export row with its quarantine placeholder object).
    pub fn on_quarantine<F>(&mut self, f: F)
    where
        F: FnOnce(),
    {
        if matches!(self.mode, RowFieldsMode::Quarantine) {
            f();
        }
    }
}

/// Declares the display rows and peer-authored text fields carried by a decoded server response or
/// local display type for `[public_read]` screening.
pub trait PublicRows {
    fn public_rows(&mut self, rows: &mut RowSink<'_>);
}

fn is_safe_field_key_segment(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn sanitize_fence_source_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '/' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

/// Strip query string and fragment from a request path so search terms or looked-up URLs never
/// reach `[public_read]`.
fn route_without_query(route: &str) -> &str {
    let no_query = route.split_once('?').map_or(route, |(p, _)| p);
    no_query.split_once('#').map_or(no_query, |(p, _)| p)
}

fn format_explicit_hooks_config_flag_blocking(explicit_cli: Option<&Path>) -> Option<String> {
    let path = explicit_cli
        .map(Path::to_path_buf)
        .or_else(crate::hooks_config::explicit_env_hooks_config_path)?;
    Some(
        crate::cli_app::format_explicit_path_flag("--hooks-config", &path)
            .unwrap_or_else(|_| "--hooks-config <hooks-config-path>".to_string()),
    )
}

fn format_hook_test_command(command: &[String], hooks_config_flag: Option<&str>) -> String {
    let mut out = String::from("hgy");
    if let Some(flag) = hooks_config_flag {
        out.push(' ');
        out.push_str(flag);
    }
    out.push_str(" hook-test");
    if let Some((bin, args)) = command.split_first() {
        out.push_str(" --program ");
        out.push_str(&crate::cli_app::posix_shell_quote_if_needed(bin));
        for arg in args {
            out.push_str(" --arg ");
            out.push_str(&crate::cli_app::posix_shell_quote_if_needed(arg));
        }
    }
    out.push_str(" --kind public_read");
    out
}

fn no_decision_error(
    hook: &PostDecryptHookEntry,
    hooks_config_flag: Option<&str>,
    cause: &str,
    is_hang: bool,
) -> CliError {
    let test_cmd = format_hook_test_command(&hook.command, hooks_config_flag);
    let err = CliError::local(
        ErrorCode::LocalPolicyBlocked,
        format!("public_read hook gave no decision ({cause}); test it with `{test_cmd}`"),
    )
    .with_hint(PUBLIC_READ_NO_DECISION_HINT);
    if is_hang {
        err.with_hook_hang_failure()
    } else {
        err.with_hook_runtime_failure()
    }
}

/// Format the single-line `public_read_quarantined` stderr notice in either plain-text or
/// `--json` structured format, re-validating every row ID so untrusted text can never reach
/// `hgy`'s stderr lines.
#[must_use]
pub fn format_quarantined_stderr_line(
    hidden_rows: &[ScreenedRow],
    json_mode: bool,
) -> Option<String> {
    if hidden_rows.is_empty() {
        return None;
    }
    let validated: Vec<(&'static str, String)> = hidden_rows
        .iter()
        .map(|r| (r.kind, validate_row_id(r.kind, &r.id)))
        .collect();
    let count = validated.len();
    let row_word = if count == 1 { "row" } else { "rows" };
    let list = validated
        .iter()
        .map(|(kind, id)| format!("{kind}:{id}"))
        .collect::<Vec<_>>()
        .join(", ");
    let message = format!("public_read hook hid {count} {row_word} ({list})");
    if json_mode {
        let mut obj = Map::with_capacity(5);
        obj.insert("level".into(), Value::String("warn".into()));
        obj.insert(
            "code".into(),
            Value::String(PUBLIC_READ_QUARANTINED_STDERR_CODE.into()),
        );
        obj.insert("message".into(), Value::String(message.clone()));
        obj.insert("hint".into(), Value::Null);
        obj.insert(
            "rows".into(),
            Value::Array(
                validated
                    .into_iter()
                    .map(|(kind, id)| json!({ "kind": kind, "id": id }))
                    .collect(),
            ),
        );
        Some(serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| {
            format!(
                "{{\"level\":\"warn\",\"code\":\"{PUBLIC_READ_QUARANTINED_STDERR_CODE}\",\"message\":{message:?},\"hint\":null,\"rows\":[]}}"
            )
        }))
    } else {
        Some(format!("{PUBLIC_READ_QUARANTINED_STDERR_CODE}: {message}"))
    }
}

fn emit_quarantined_stderr_notice(hidden_rows: &[ScreenedRow]) {
    if let Some(line) =
        format_quarantined_stderr_line(hidden_rows, crate::stderr_out::is_json_mode())
    {
        crate::stderr_out::write_raw_line(&line);
    }
}

async fn ensure_hooks_config_flag_cached(
    state: &PublicReadState,
    client: &BbaHttpClient,
) -> Result<(), CliError> {
    if state.hooks_config_flag.get().is_some() {
        return Ok(());
    }
    let explicit_cli = client.hooks_config_path().map(Path::to_path_buf);
    let has_env = explicit_cli.is_none()
        && std::env::var_os("HGY_HOOKS_CONFIG").is_some_and(|v| !v.is_empty());
    if explicit_cli.is_none() && !has_env {
        let _ = state.hooks_config_flag.set(None);
        return Ok(());
    }
    let flag = crate::blocking_io::run_blocking("format hooks-config recovery flag", move || {
        Ok(format_explicit_hooks_config_flag_blocking(
            explicit_cli.as_deref(),
        ))
    })
    .await?;
    let _ = state.hooks_config_flag.set(flag);
    Ok(())
}

async fn load_public_read_config(
    client: &BbaHttpClient,
) -> Result<Option<(&PublicReadState, &PostDecryptHookConfig, Option<&str>)>, CliError> {
    let state = client.public_read_state()?;
    if let Some(cached) = state.config.get() {
        let Some(cfg) = cached.as_ref() else {
            return Ok(None);
        };
        ensure_hooks_config_flag_cached(state, client).await?;
        let flag = state.hooks_config_flag.get().and_then(Option::as_deref);
        return Ok(Some((state.as_ref(), cfg, flag)));
    }
    let hooks_config_path = client.hooks_config_path().map(Path::to_path_buf);
    let flag_path_input = hooks_config_path.clone();
    #[cfg(feature = "test-doubles")]
    let floor_paths = client.floor_paths().clone();
    let (loaded, hooks_config_flag) =
        crate::blocking_io::run_blocking("load public_read hooks config", move || {
            let loaded = {
                #[cfg(feature = "test-doubles")]
                {
                    crate::hooks_config::load_hooks_config_detailed_with_paths_no_create(
                        hooks_config_path.as_deref(),
                        &floor_paths,
                    )?
                }
                #[cfg(not(feature = "test-doubles"))]
                {
                    crate::hooks_config::load_hooks_config_detailed_no_create(
                        hooks_config_path.as_deref(),
                    )?
                }
            };
            let flag = if loaded
                .config
                .as_ref()
                .and_then(|c| c.public_read.as_ref())
                .is_some()
            {
                format_explicit_hooks_config_flag_blocking(flag_path_input.as_deref())
            } else {
                None
            };
            Ok((loaded, flag))
        })
        .await?;
    let pr_cfg = loaded.config.and_then(|c| c.public_read);
    if pr_cfg.is_some()
        && !loaded.suppress_routine_no_owner_floor_warning
        && !client.floor_warning_handled_by_opts()
        && let Some(ref warn) = loaded.no_owner_floor_warning
        && !state.no_owner_floor_emitted.swap(true, Ordering::AcqRel)
    {
        crate::stderr_out::emit_structured(
            crate::stderr_out::StderrLevel::Warn,
            Some("no_owner_hooks_floor"),
            warn,
            Some(
                "install a root-owned /etc/hgy/hooks.toml or ~/.config/hgy/hooks.toml owner floor",
            ),
            warn,
        );
    }
    if pr_cfg.is_some() {
        let _ = state.hooks_config_flag.set(hooks_config_flag);
    }
    let _ = state.config.set(pr_cfg);
    Ok(state.config.get().and_then(Option::as_ref).map(|cfg| {
        let flag = state.hooks_config_flag.get().and_then(Option::as_deref);
        (state.as_ref(), cfg, flag)
    }))
}

struct SanitizedRow {
    slot: usize,
    kind: &'static str,
    id: String,
    fields: Vec<(String, String)>,
    pi_warnings: Vec<&'static str>,
}

struct PreparedBatch {
    slots: Vec<usize>,
    payload_bytes: Vec<u8>,
}

struct PreparedScreen {
    batches: Vec<PreparedBatch>,
    row_meta: Vec<RowMeta>,
    pure_text_failed: BTreeSet<(usize, usize)>,
}

fn decimal_digit_len(mut n: usize) -> usize {
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

fn prepare_batches_blocking(
    clean_route: &str,
    rows: &[SanitizedRow],
    hook_for_err: &PostDecryptHookEntry,
    hooks_config_flag: Option<&str>,
) -> Result<Vec<PreparedBatch>, CliError> {
    struct PreparedRow {
        slot: usize,
        item: Value,
        fenced_bytes: usize,
        item_json_bytes_n0: usize,
    }

    let envelope_base_bytes = serde_json::to_vec(&json!({
        "hook": "public_read",
        "route": clean_route,
        "items": [],
    }))
    .map_err(|_| {
        no_decision_error(
            hook_for_err,
            hooks_config_flag,
            "failed to encode hook request envelope",
            false,
        )
    })?
    .len();

    let mut prepared_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let safe_id = sanitize_fence_source_component(&row.id);
        let mut fields_map = Map::with_capacity(row.fields.len());
        let mut row_fenced_bytes: usize = 0;
        for (idx, (field_name, clean_text)) in row.fields.iter().enumerate() {
            let safe_field = sanitize_fence_source_component(field_name);
            let fence = NonceFence::generate().map_err(|_| {
                no_decision_error(
                    hook_for_err,
                    hooks_config_flag,
                    "failed to generate cryptographic nonce for untrusted-data framing",
                    false,
                )
            })?;
            let wrapped = fence.wrap(&format!("public:{safe_id}:{safe_field}"), clean_text);
            row_fenced_bytes = row_fenced_bytes.saturating_add(wrapped.len());
            if row_fenced_bytes > MAX_PUBLIC_READ_FENCED_BYTES {
                return Err(no_decision_error(
                    hook_for_err,
                    hooks_config_flag,
                    "single row exceeded 2 MiB fenced text cap",
                    false,
                ));
            }
            let key = if fields_map.contains_key(field_name) {
                format!("{field_name}.{idx}")
            } else {
                field_name.clone()
            };
            fields_map.insert(key, Value::String(wrapped));
        }

        let item = json!({
            "n": 0,
            "kind": row.kind,
            "id": row.id,
            "prompt_injection_warnings": row.pi_warnings,
            "fields": Value::Object(fields_map),
        });
        let item_json_bytes_n0 = serde_json::to_vec(&item)
            .map_err(|_| {
                no_decision_error(
                    hook_for_err,
                    hooks_config_flag,
                    "failed to encode hook input row",
                    false,
                )
            })?
            .len();
        if envelope_base_bytes.saturating_add(item_json_bytes_n0) > MAX_HOOK_INPUT_BYTES {
            return Err(no_decision_error(
                hook_for_err,
                hooks_config_flag,
                "single row exceeded 4 MiB hook input cap",
                false,
            ));
        }

        prepared_rows.push(PreparedRow {
            slot: row.slot,
            item,
            fenced_bytes: row_fenced_bytes,
            item_json_bytes_n0,
        });
    }

    let finalize_batch =
        |slots: Vec<usize>, items: Vec<Value>| -> Result<PreparedBatch, CliError> {
            let payload = json!({
                "hook": "public_read",
                "route": clean_route,
                "items": items,
            });
            let payload_bytes = encode_bounded_hook_payload(&payload).map_err(|err| match err {
                HookCommandError::InputTooLarge { .. } => no_decision_error(
                    hook_for_err,
                    hooks_config_flag,
                    "single row exceeded 4 MiB hook input cap",
                    false,
                ),
                _ => no_decision_error(
                    hook_for_err,
                    hooks_config_flag,
                    "failed to encode hook batch",
                    false,
                ),
            })?;
            Ok(PreparedBatch {
                slots,
                payload_bytes,
            })
        };

    let mut batches: Vec<PreparedBatch> = Vec::new();
    let mut cur_items: Vec<Value> = Vec::new();
    let mut cur_slots: Vec<usize> = Vec::new();
    let mut cur_fenced_bytes: usize = 0;
    let mut cur_json_bytes: usize = envelope_base_bytes;

    for mut prep in prepared_rows {
        let mut n = cur_items.len();
        let sep_bytes = usize::from(!cur_items.is_empty());
        let mut projected_item_bytes = prep
            .item_json_bytes_n0
            .saturating_add(decimal_digit_len(n).saturating_sub(1))
            .saturating_add(sep_bytes);

        if !cur_items.is_empty()
            && (cur_fenced_bytes.saturating_add(prep.fenced_bytes) > MAX_PUBLIC_READ_FENCED_BYTES
                || cur_json_bytes.saturating_add(projected_item_bytes) > MAX_HOOK_INPUT_BYTES)
        {
            batches.push(finalize_batch(
                std::mem::take(&mut cur_slots),
                std::mem::take(&mut cur_items),
            )?);
            cur_fenced_bytes = 0;
            cur_json_bytes = envelope_base_bytes;
            n = 0;
            projected_item_bytes = prep.item_json_bytes_n0;
        }

        if let Some(obj) = prep.item.as_object_mut() {
            obj.insert("n".to_string(), json!(n));
        }
        cur_fenced_bytes = cur_fenced_bytes.saturating_add(prep.fenced_bytes);
        cur_json_bytes = cur_json_bytes.saturating_add(projected_item_bytes);
        cur_slots.push(prep.slot);
        cur_items.push(prep.item);
    }

    if !cur_items.is_empty() {
        batches.push(finalize_batch(cur_slots, cur_items)?);
    }

    Ok(batches)
}

fn prepare_screen_blocking(
    clean_route: &str,
    raw_rows: Vec<RawRow>,
    hook_for_err: &PostDecryptHookEntry,
    hooks_config_flag: Option<&str>,
) -> Result<PreparedScreen, CliError> {
    let mut pure_text_failed: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut sanitized_rows: Vec<SanitizedRow> = Vec::with_capacity(raw_rows.len());
    let mut row_meta: Vec<RowMeta> = Vec::with_capacity(raw_rows.len());

    for raw in raw_rows {
        let mut fields = Vec::with_capacity(raw.fields.len());
        let mut pi_warnings = Vec::new();
        for (fidx, field_name, raw_text) in raw.fields {
            let clean = match sanitize_pure_text_for_read(&raw_text) {
                Ok(clean) => {
                    for w in scan_local_prompt_injection(&clean) {
                        if !pi_warnings.contains(&w) {
                            pi_warnings.push(w);
                        }
                    }
                    clean
                }
                Err(_) => {
                    pure_text_failed.insert((raw.slot, fidx));
                    PUBLIC_READ_PURE_TEXT_NOTICE.to_string()
                }
            };
            fields.push((field_name, clean));
        }
        row_meta.push(RowMeta {
            slot: raw.slot,
            kind: raw.kind,
            id: raw.id.clone(),
        });
        sanitized_rows.push(SanitizedRow {
            slot: raw.slot,
            kind: raw.kind,
            id: raw.id,
            fields,
            pi_warnings,
        });
    }

    let batches = prepare_batches_blocking(
        clean_route,
        &sanitized_rows,
        hook_for_err,
        hooks_config_flag,
    )?;
    Ok(PreparedScreen {
        batches,
        row_meta,
        pure_text_failed,
    })
}

async fn run_prepared_batches(
    state: &PublicReadState,
    pr_cfg: &PostDecryptHookConfig,
    batches: Vec<PreparedBatch>,
    hooks_config_flag: Option<&str>,
) -> Result<BTreeSet<usize>, CliError> {
    let mut hidden_slots: BTreeSet<usize> = BTreeSet::new();

    for batch in batches {
        let batch_len = batch.slots.len();
        for hook in &pr_cfg.hooks {
            let spent_us = state.elapsed_us.load(Ordering::Acquire);
            if spent_us >= MAX_PUBLIC_READ_PASS_BUDGET_US {
                return Err(no_decision_error(
                    hook,
                    hooks_config_flag,
                    "15-second public_read execution budget exhausted",
                    true,
                ));
            }
            let remaining_us = MAX_PUBLIC_READ_PASS_BUDGET_US - spent_us;
            let remaining_ms = remaining_us.div_ceil(1_000).max(1);
            let effective_timeout_ms = hook.timeout_ms.min(remaining_ms).max(1);
            let clamped_by_budget = remaining_ms < hook.timeout_ms;

            let t0 = Instant::now();
            let res = run_encoded_hook_command(
                &hook.command[0],
                &hook.command[1..],
                &batch.payload_bytes,
                Some(Duration::from_millis(effective_timeout_ms)),
                pr_cfg.system_floor.as_ref(),
            )
            .await;
            let call_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            state.elapsed_us.fetch_add(call_us, Ordering::AcqRel);

            if clamped_by_budget && res.as_ref().is_err_and(HookCommandError::is_timeout) {
                return Err(no_decision_error(
                    hook,
                    hooks_config_flag,
                    "15-second public_read execution budget exhausted",
                    true,
                ));
            }

            match classify_public_read_batch_output(res.as_ref(), batch_len) {
                PublicReadBatchVerdict::Allow => {}
                PublicReadBatchVerdict::QuarantineAll { .. } => {
                    hidden_slots.extend(batch.slots.iter().copied());
                    break;
                }
                PublicReadBatchVerdict::QuarantineItems { indices, .. } => {
                    for idx in indices {
                        if let Some(&slot) = batch.slots.get(idx) {
                            hidden_slots.insert(slot);
                        }
                    }
                }
                PublicReadBatchVerdict::FailClosed { reason, is_hang } => {
                    return Err(no_decision_error(hook, hooks_config_flag, &reason, is_hang));
                }
            }
        }
    }

    Ok(hidden_slots)
}

/// Load and validate `[public_read]` configuration without starting any program.
pub(crate) async fn ensure_public_read_config_inner(
    client: &BbaHttpClient,
) -> Result<(), CliError> {
    let _ = load_public_read_config(client).await?;
    Ok(())
}

/// Screen a decoded display value through the configured `[public_read]` hook (if any).
pub(crate) async fn screen_for_display_inner<T: PublicRows + ?Sized>(
    client: &BbaHttpClient,
    route: &str,
    value: &mut T,
) -> Result<Screened, CliError> {
    let Some((state, pr_cfg, hooks_config_flag)) = load_public_read_config(client).await? else {
        return Ok(Screened::default());
    };
    let Some(first_hook) = pr_cfg.hooks.first() else {
        return Ok(Screened::default());
    };

    let mut sink = RowSink::collect();
    value.public_rows(&mut sink);
    let raw_rows = sink.into_collected();
    if raw_rows.is_empty() {
        return Ok(Screened::default());
    }

    let clean_route = route_without_query(route).to_string();
    let hook_for_err = first_hook.clone();
    let owned_flag = hooks_config_flag.map(str::to_string);
    let prepared = crate::blocking_io::run_blocking("prepare public_read batches", move || {
        prepare_screen_blocking(&clean_route, raw_rows, &hook_for_err, owned_flag.as_deref())
    })
    .await?;

    let hidden_slots =
        run_prepared_batches(state, pr_cfg, prepared.batches, hooks_config_flag).await?;
    if hidden_slots.is_empty() && prepared.pure_text_failed.is_empty() {
        return Ok(Screened::default());
    }

    let mut apply_sink = RowSink::apply(&hidden_slots, &prepared.pure_text_failed);
    value.public_rows(&mut apply_sink);

    if hidden_slots.is_empty() {
        return Ok(Screened::default());
    }

    let hidden_rows: Vec<ScreenedRow> = prepared
        .row_meta
        .into_iter()
        .filter(|row| hidden_slots.contains(&row.slot))
        .map(|row| ScreenedRow {
            kind: row.kind,
            id: row.id,
        })
        .collect();
    emit_quarantined_stderr_notice(&hidden_rows);
    Ok(Screened {
        hidden_rows,
        hidden_slots,
    })
}

/// Screen a readable Markdown page (`hgy readable`) through `[public_read]` before stdout or
/// `--out` output.
pub async fn screen_page(
    client: &BbaHttpClient,
    route: &str,
    page_id: &str,
    raw_bytes: &mut Vec<u8>,
) -> Result<Screened, CliError> {
    let Some((state, pr_cfg, hooks_config_flag)) = load_public_read_config(client).await? else {
        return Ok(Screened::default());
    };
    let Some(first_hook) = pr_cfg.hooks.first() else {
        return Ok(Screened::default());
    };
    if raw_bytes.len()
        > crate::cmd_readable::MAX_READABLE_STDOUT_BYTES + MAX_OUTER_FENCE_OVERHEAD_BYTES
    {
        return Err(no_decision_error(
            first_hook,
            hooks_config_flag,
            "readable page exceeded 512 KiB or failed pure-text validation",
            false,
        ));
    }

    let safe_page_id = validate_row_id("page", page_id);
    let owned_bytes = raw_bytes.clone();
    let clean_route = route_without_query(route).to_string();
    let hook_for_err = first_hook.clone();
    let owned_flag = hooks_config_flag.map(str::to_string);
    let page_id_for_worker = safe_page_id.clone();

    let maybe_batches =
        crate::blocking_io::run_blocking("prepare public_read page batch", move || {
            let raw_text = std::str::from_utf8(&owned_bytes).map_err(|_| {
                no_decision_error(
                    &hook_for_err,
                    owned_flag.as_deref(),
                    "readable page is not valid UTF-8",
                    false,
                )
            })?;
            let unwrapped = crate::cmd_readable::strip_verified_outer_fence(raw_text);
            let clean = sanitize_pure_text_capped_for_read(
                unwrapped,
                crate::cmd_readable::MAX_READABLE_STDOUT_BYTES,
            )
            .map_err(|_| {
                no_decision_error(
                    &hook_for_err,
                    owned_flag.as_deref(),
                    "readable page exceeded 512 KiB or failed pure-text validation",
                    false,
                )
            })?;
            if unwrapped.is_empty() {
                return Ok(None);
            }
            let pi_warnings = scan_local_prompt_injection(&clean);
            let sanitized = vec![SanitizedRow {
                slot: 0,
                kind: "page",
                id: page_id_for_worker,
                fields: vec![("body".to_string(), clean)],
                pi_warnings,
            }];
            let batches = prepare_batches_blocking(
                &clean_route,
                &sanitized,
                &hook_for_err,
                owned_flag.as_deref(),
            )?;
            Ok(Some(batches))
        })
        .await?;

    let Some(batches) = maybe_batches else {
        return Ok(Screened::default());
    };
    let hidden_slots = run_prepared_batches(state, pr_cfg, batches, hooks_config_flag).await?;
    if !hidden_slots.contains(&0) {
        return Ok(Screened::default());
    }

    *raw_bytes = PUBLIC_READ_QUARANTINE_NOTICE.as_bytes().to_vec();
    let hidden_rows = vec![ScreenedRow {
        kind: "page",
        id: safe_page_id,
    }];
    emit_quarantined_stderr_notice(&hidden_rows);
    Ok(Screened {
        hidden_rows,
        hidden_slots,
    })
}

/// Screen a stored `hgy watch` dead-letter `on_following_post` row through `[public_read]` before
/// replay delivery.
pub async fn screen_stored_row(
    client: &BbaHttpClient,
    route: &str,
    row_id: &str,
    stored_text: &mut String,
) -> Result<Screened, CliError> {
    let Some((state, pr_cfg, hooks_config_flag)) = load_public_read_config(client).await? else {
        return Ok(Screened::default());
    };
    let Some(first_hook) = pr_cfg.hooks.first() else {
        return Ok(Screened::default());
    };
    if stored_text.is_empty() {
        return Ok(Screened::default());
    }

    let safe_row_id = validate_row_id("replayed_post", row_id);
    let owned_text = (stored_text.len() <= MAX_STORED_ROW_TEXT_BYTES).then(|| stored_text.clone());
    let clean_route = route_without_query(route).to_string();
    let hook_for_err = first_hook.clone();
    let owned_flag = hooks_config_flag.map(str::to_string);
    let row_id_for_worker = safe_row_id.clone();

    let (batches, replaced_pure_text) =
        crate::blocking_io::run_blocking("prepare public_read stored row batch", move || {
            let (clean, pi_warnings, replaced_pure_text) = match owned_text.as_deref() {
                Some(raw) => {
                    match sanitize_pure_text_capped_for_read(raw, MAX_STORED_ROW_TEXT_BYTES) {
                        Ok(clean) => {
                            let pi = scan_local_prompt_injection(&clean);
                            (clean, pi, false)
                        }
                        Err(_) => (PUBLIC_READ_PURE_TEXT_NOTICE.to_string(), Vec::new(), true),
                    }
                }
                None => (PUBLIC_READ_PURE_TEXT_NOTICE.to_string(), Vec::new(), true),
            };
            let sanitized = vec![SanitizedRow {
                slot: 0,
                kind: "replayed_post",
                id: row_id_for_worker,
                fields: vec![("body".to_string(), clean)],
                pi_warnings,
            }];
            let batches = prepare_batches_blocking(
                &clean_route,
                &sanitized,
                &hook_for_err,
                owned_flag.as_deref(),
            )?;
            Ok((batches, replaced_pure_text))
        })
        .await?;

    let hidden_slots = run_prepared_batches(state, pr_cfg, batches, hooks_config_flag).await?;
    if !hidden_slots.contains(&0) {
        if replaced_pure_text {
            *stored_text = PUBLIC_READ_PURE_TEXT_NOTICE.to_string();
        }
        return Ok(Screened::default());
    }

    *stored_text = PUBLIC_READ_QUARANTINE_NOTICE.to_string();
    let hidden_rows = vec![ScreenedRow {
        kind: "replayed_post",
        id: safe_row_id,
    }];
    emit_quarantined_stderr_notice(&hidden_rows);
    Ok(Screened {
        hidden_rows,
        hidden_slots,
    })
}
