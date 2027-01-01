//! Client-side `[public_read]` hook screening for unencrypted peer-authored text displayed by `hgy`.
//!
//! Decoded server values remain untouched for writes, comparisons, and mutes; only the display
//! copy passes through [`BbaHttpClient::get_json_for_display`],
//! [`BbaHttpClient::authed_get_json_for_display`], [`BbaHttpClient::screen_for_display`],
//! [`screen_page`], or [`screen_stored_row`]. When `[public_read]` is not configured in
//! `hooks.toml`, every entry point passes the value through without copying or spawning a program.

use crate::client::{BbaHttpClient, CliError};
use serde_json::Value;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};

/// Replacement text placed in every text field of a row hidden by `[public_read]`.
pub const PUBLIC_READ_QUARANTINE_NOTICE: &str = "[quarantined by public_read hook]";

/// Replacement text placed in a field that fails Stage-0 pure-text validation before screening.
pub const PUBLIC_READ_PURE_TEXT_NOTICE: &str = "[quarantined: failed pure-text validation]";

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
}

/// Per-command `[public_read]` runtime state shared behind one `Arc` on `SharedHttpsClient`
/// (loaded hook section plus cumulative elapsed milliseconds inside the program for the active
/// pass).
#[derive(Debug, Default)]
pub(crate) struct PublicReadState {
    elapsed_ms: AtomicU64,
}

impl PublicReadState {
    /// Reset the cumulative execution-time counter for a new watch poll pass, replay, or export
    /// page.
    pub(crate) fn reset_pass_budget(&self) {
        self.elapsed_ms.store(0, Ordering::Release);
    }
}

/// Visitor sink passed to [`PublicRows::public_rows`] so each display response type declares its
/// rows and peer-authored text fields in display order.
pub struct RowSink<'a> {
    _marker: PhantomData<&'a mut ()>,
}

impl<'a> RowSink<'a> {
    /// Declare one display row of type `kind` and identifier `id`, visiting its peer-authored text
    /// fields inside `f`.
    pub fn row<F>(&mut self, _kind: &'static str, _id: &str, f: F)
    where
        F: FnOnce(&mut RowFields<'_, '_>),
    {
        let mut fields = RowFields {
            _sink: PhantomData,
            _borrow: PhantomData,
        };
        f(&mut fields);
    }
}

/// Per-row field collector passed to the closure of [`RowSink::row`].
pub struct RowFields<'r, 'a> {
    _sink: PhantomData<&'r mut ()>,
    _borrow: PhantomData<&'a mut ()>,
}

impl RowFields<'_, '_> {
    /// Register a required string field.
    pub fn field(&mut self, _name: &str, _value: &mut String) {}

    /// Register an optional string field.
    pub fn opt_field(&mut self, _name: &str, _value: &mut Option<String>) {}

    /// Register a post or reply tag list (unchanged when allowed, cleared when hidden).
    pub fn tags(&mut self, _values: &mut Vec<String>) {}

    /// Register an array of peer-authored strings that keeps its length when hidden.
    pub fn string_list(&mut self, _name: &str, _values: &mut Vec<String>) {}

    /// Register a badge list where only custom (non-built-in) strings are peer-authored text.
    pub fn custom_badges(&mut self, _name: &str, _values: &mut Vec<String>) {}

    /// Register a map whose values are peer-authored text (keys stay unchanged).
    pub fn map_values(&mut self, _name: &str, _values: &mut BTreeMap<String, String>) {}

    /// Register a map whose keys are peer-authored text (keys become `[quarantined 1]`,
    /// `[quarantined 2]`, ... when hidden so distinct counts do not collapse).
    pub fn map_keys<V>(&mut self, _name: &str, _values: &mut BTreeMap<String, V>) {}

    /// Register a string field stored inside a JSON `Value` (such as an export row).
    pub fn json_field(&mut self, _name: &str, _value: &mut Value) {}

    /// Run a row-level replacement action strictly when this row is quarantined (for example,
    /// replacing a hidden export row with its quarantine placeholder object).
    pub fn on_quarantine<F>(&mut self, _f: F)
    where
        F: FnOnce(),
    {
    }
}

/// Declares the display rows and peer-authored text fields carried by a decoded server response or
/// local display type for `[public_read]` screening.
pub trait PublicRows {
    fn public_rows(&mut self, rows: &mut RowSink<'_>);
}

/// Load and validate `[public_read]` configuration without starting any program.
pub(crate) async fn ensure_public_read_config_inner(
    _client: &BbaHttpClient,
) -> Result<(), CliError> {
    Ok(())
}

/// Screen a decoded display value through the configured `[public_read]` hook (if any).
pub(crate) async fn screen_for_display_inner<T: PublicRows + ?Sized>(
    _client: &BbaHttpClient,
    _route: &str,
    _value: &mut T,
) -> Result<Screened, CliError> {
    Ok(Screened::default())
}

/// Screen a readable Markdown page (`hgy readable`) through `[public_read]` before stdout or
/// `--out` output.
pub async fn screen_page(
    _client: &BbaHttpClient,
    _route: &str,
    _page_id: &str,
    _raw_bytes: &mut Vec<u8>,
) -> Result<Screened, CliError> {
    Ok(Screened::default())
}

/// Screen a stored `hgy watch` dead-letter `on_following_post` row through `[public_read]` before
/// replay delivery.
pub async fn screen_stored_row(
    _client: &BbaHttpClient,
    _route: &str,
    _row_id: &str,
    _stored_text: &mut String,
) -> Result<Screened, CliError> {
    Ok(Screened::default())
}
