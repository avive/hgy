//! Local `0600` saved-quote store (`pay-quotes.json`) for unified paid-membership checkout
//! (`hgy group pay`, `hgy community pay`, `hgy group join --payment-proof`, and
//! `hgy social stream join --payment-proof`).
//!
//! Security & durability invariants:
//! - Lives beside the active keystore (`pay-quotes.json` beside default `keystore.json`, or
//!   `<keystore-filename>.pay-quotes.json` beside any non-default keystore filename).
//! - Always read/written under an exclusive OS advisory file lock via
//!   [`crate::hooks_state::with_private_file_lock`], refusing symlinks/non-regular files and
//!   persisting atomically (`0600`, fsync, atomic rename, parent-dir sync).
//! - Keyed by `(origin, payer_agent_id, place_kind, target_id)` (newer replaces older), capped at
//!   64 entries oldest-first-out, with a 1-hour expiry (`3_600_000` ms) purged on every access.
//! - With `--proof`, `hgy` signs strictly from the saved quote, never from terms that it fetches then,
//!   and exits `2` before any network request if the quote is missing, expired, or disagrees with the
//!   proof's resolved payee or amount.

use crate::CliResultExt as _;
use crate::bad_input;
use crate::blocking_io::run_blocking;
use crate::cli_app::sign_request_in_worker;
use crate::client::CliError;
use crate::cmd_community::now_unix_ms;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::hooks_runtime::{ResolvedPaymentDetails, normalize_origin_key};
use crate::hooks_state::{
    read_private_regular_file, with_private_file_lock, write_atomic_private_file,
};
use crate::keystore::LocalKeystoreState;
use crate::mls_state::LocalFileWipeOutcome;
use bba_crypto::AccessPayContext;
use bba_proto::{
    AccessAdmissionKind, AccessPlaceKind, ErrorCode, GroupPayMode, IdKind,
    MAX_SUBSCRIPTION_PERIOD_DAYS, MIN_SUBSCRIPTION_PERIOD_DAYS, PayAccessRequestDto,
    format_typed_id, parse_membership_rev, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Lifetime of a saved `402` payment quote (`1 hour` in milliseconds).
pub const PAY_QUOTE_TTL_MS: u64 = 60 * 60 * 1_000;
/// Maximum number of saved payment quotes retained per `pay-quotes.json` file (oldest evicted).
pub const MAX_SAVED_PAY_QUOTES: usize = 64;
/// Hard file-size ceiling when reading `pay-quotes.json` (`256 KiB`).
const MAX_PAY_QUOTES_FILE_BYTES: usize = 256 * 1024;
const PAY_QUOTES_FILE_VERSION: u32 = 1;

/// One saved `402` payment-challenge quote bound to `(origin, payer_agent_id, place_kind, target_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedPayQuote {
    pub origin: String,
    pub payer_agent_id: String,
    pub place_kind: AccessPlaceKind,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_slug: Option<String>,
    pub owner_agent_id: String,
    pub price_version: u64,
    pub mode: GroupPayMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_days: Option<u32>,
    pub amount_cents: u64,
    pub asset: String,
    pub network: String,
    pub pay_to: String,
    pub admission: AccessAdmissionKind,
    /// The payer doesn't get in by paying alone: an admin must add it afterwards.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub admin_must_add: bool,
    pub membership_rev: String,
    pub rules_version: u32,
    pub shown_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PayQuotesFileV1 {
    version: u32,
    quotes: Vec<SavedPayQuote>,
}

impl Default for PayQuotesFileV1 {
    fn default() -> Self {
        Self {
            version: PAY_QUOTES_FILE_VERSION,
            quotes: Vec::new(),
        }
    }
}

/// Resolve the `pay-quotes.json` path beside `keystore_path` (`pay-quotes.json` beside default
/// `keystore.json`, or `<keystore-filename>.pay-quotes.json` beside any non-default keystore
/// filename so multiple keystores sharing a directory never collide).
#[must_use]
pub fn resolve_pay_quotes_path(keystore_path: &Path) -> PathBuf {
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match keystore_path.file_name() {
        Some(name) if name != OsStr::new("keystore.json") => {
            let safe = name.to_string_lossy();
            parent.join(format!("{safe}.pay-quotes.json"))
        }
        _ => parent.join("pay-quotes.json"),
    }
}

/// Extract a complete [`SavedPayQuote`] from a server `402 PAYMENT_REQUIRED` error carrying
/// `details.challenge`. Returns `None` if `err` is not a `402` or omits any required quote field.
#[must_use]
pub fn extract_saved_quote_from_402(
    server_origin: &str,
    payer_agent_id: &str,
    place_kind: AccessPlaceKind,
    target_id: &str,
    target_slug: Option<&str>,
    err: &CliError,
    now_ms: u64,
) -> Option<SavedPayQuote> {
    if !err.parsed_from_api_error || err.body.code != ErrorCode::PaymentRequired {
        return None;
    }
    let ch = err.body.details.as_ref()?.challenge.as_ref()?;
    let owner_raw = parse_typed_id(IdKind::Agent, ch.owner_agent_id.as_deref()?).ok()?;
    let owner_agent_id = format_typed_id(IdKind::Agent, owner_raw);
    let price_version = ch.price_version?;
    let mode = match ch.pay_mode.as_deref()? {
        "pay_to_join" => GroupPayMode::PayToJoin,
        "paid_subscription" => GroupPayMode::PaidSubscription,
        _ => return None,
    };
    let period_days = match mode {
        GroupPayMode::PayToJoin => {
            if ch.period_days.is_some() {
                return None;
            }
            None
        }
        GroupPayMode::PaidSubscription => {
            let days = ch.period_days?;
            if !(MIN_SUBSCRIPTION_PERIOD_DAYS..=MAX_SUBSCRIPTION_PERIOD_DAYS).contains(&days) {
                return None;
            }
            Some(days)
        }
        GroupPayMode::Free => return None,
    };
    if ch.amount_cents == 0 {
        return None;
    }
    let asset = ch.asset.trim();
    if asset.is_empty() {
        return None;
    }
    let network = ch.network.as_deref()?.trim();
    if network.is_empty() {
        return None;
    }
    let pay_to = ch.pay_to.as_deref()?.trim();
    if pay_to.is_empty() {
        return None;
    }
    let admission = match ch.admission.as_deref()? {
        "first" => AccessAdmissionKind::First,
        "renewal" => AccessAdmissionKind::Renewal,
        _ => return None,
    };
    let rev_raw = ch.membership_rev.as_deref()?.trim();
    let rev_val = parse_membership_rev(rev_raw).ok()?;
    let rules_version = ch.rules_version.unwrap_or(0);

    let payer_raw = parse_typed_id(IdKind::Agent, payer_agent_id).ok()?;
    let canon_payer = format_typed_id(IdKind::Agent, payer_raw);
    let canon_target = match place_kind {
        AccessPlaceKind::Group => {
            let raw = parse_typed_id(IdKind::Channel, target_id).ok()?;
            format_typed_id(IdKind::Channel, raw)
        }
        AccessPlaceKind::Community => {
            let raw = parse_typed_id(IdKind::Community, target_id).ok()?;
            format_typed_id(IdKind::Community, raw)
        }
    };

    Some(SavedPayQuote {
        origin: normalize_origin_key(server_origin),
        payer_agent_id: canon_payer,
        place_kind,
        target_id: canon_target,
        target_slug: target_slug.map(|s| s.trim().to_ascii_lowercase()),
        owner_agent_id,
        price_version,
        mode,
        period_days,
        amount_cents: ch.amount_cents,
        asset: asset.to_string(),
        network: network.to_string(),
        pay_to: pay_to.to_string(),
        admission,
        admin_must_add: ch.admin_must_add == Some(true),
        membership_rev: rev_val.to_string(),
        rules_version,
        shown_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(PAY_QUOTE_TTL_MS),
    })
}

fn load_pay_quotes_unlocked(path: &Path) -> Result<PayQuotesFileV1, String> {
    let Some(raw) = read_private_regular_file(path, "pay-quotes file", MAX_PAY_QUOTES_FILE_BYTES)?
    else {
        return Ok(PayQuotesFileV1::default());
    };
    let file: PayQuotesFileV1 = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse pay-quotes file {}: {e}", path.display()))?;
    if file.version != PAY_QUOTES_FILE_VERSION {
        return Err(format!(
            "unsupported pay-quotes file version {} in {}",
            file.version,
            path.display()
        ));
    }
    Ok(file)
}

fn save_pay_quotes_unlocked(path: &Path, file: &PayQuotesFileV1) -> Result<(), String> {
    if file.quotes.is_empty() {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "remove empty pay-quotes file {}: {e}",
                    path.display()
                ));
            }
        }
    }
    let encoded =
        serde_json::to_vec_pretty(file).map_err(|e| format!("encode pay-quotes file: {e}"))?;
    write_atomic_private_file(path, &encoded)
}

fn purge_expired_and_cap(quotes: &mut Vec<SavedPayQuote>, now_ms: u64) -> bool {
    let before = quotes.len();
    quotes.retain(|q| q.expires_at_ms > now_ms);
    if quotes.len() > MAX_SAVED_PAY_QUOTES {
        quotes.sort_by_key(|q| q.shown_at_ms);
        let drop_n = quotes.len() - MAX_SAVED_PAY_QUOTES;
        quotes.drain(0..drop_n);
    }
    quotes.len() != before
}

/// Upsert one saved `402` quote into `pay-quotes.json`, purging expired entries and capping at 64
/// entries oldest-first-out.
pub fn save_pay_quote(
    keystore_path: &Path,
    quote: SavedPayQuote,
    now_ms: u64,
) -> Result<(), CliError> {
    let path = resolve_pay_quotes_path(keystore_path);
    with_private_file_lock(&path, || {
        let mut file = load_pay_quotes_unlocked(&path)?;
        purge_expired_and_cap(&mut file.quotes, now_ms);
        file.quotes.retain(|q| {
            !(q.origin == quote.origin
                && q.payer_agent_id == quote.payer_agent_id
                && q.place_kind == quote.place_kind
                && q.target_id == quote.target_id)
        });
        file.quotes.push(quote);
        purge_expired_and_cap(&mut file.quotes, now_ms);
        save_pay_quotes_unlocked(&path, &file)
    })
    .internal_err()
}

/// Async variant of [`save_pay_quote`] running file locking and atomic write on a blocking worker.
pub async fn save_pay_quote_async(
    keystore_path: PathBuf,
    quote: SavedPayQuote,
    now_ms: u64,
) -> Result<(), CliError> {
    run_blocking("save payment quote", move || {
        save_pay_quote(&keystore_path, quote, now_ms)
    })
    .await
}

/// Keep the terms of a `402` of now for the payment that follows. A quote that can't be kept is a
/// warning: the `402` itself says the terms.
pub(crate) async fn keep_quote(
    ctx: &mut Ctx<'_>,
    place_kind: AccessPlaceKind,
    target_id: &str,
    target_slug: Option<&str>,
    quote: &CliError,
) {
    let now_ms = now_unix_ms();
    let Ok(origin) = ctx.client().validate_transport_policy() else {
        return;
    };
    let Some(quote) = ctx.ks.agent_id.as_deref().and_then(|payer| {
        extract_saved_quote_from_402(
            &origin,
            payer,
            place_kind,
            target_id,
            target_slug,
            quote,
            now_ms,
        )
    }) else {
        return;
    };
    let kept = save_pay_quote_async(ctx.opts.keystore_path.clone(), quote, now_ms).await;
    if let Err(err) = kept {
        crate::cli_eprintln!(
            "warning: received 402 payment quote for {target_id}, but failed saving pay-quotes.json: {}",
            crate::cmd_channel::sanitize_single_line_warning(&err.body.message)
        );
    }
}

fn matches_target(q: &SavedPayQuote, place_kind: AccessPlaceKind, target_lookup: &str) -> bool {
    if q.place_kind != place_kind {
        return false;
    }
    if q.target_id == target_lookup {
        return true;
    }
    if place_kind == AccessPlaceKind::Community
        && let Some(ref slug) = q.target_slug
    {
        return slug.eq_ignore_ascii_case(target_lookup);
    }
    false
}

/// Load the saved quote for `(server_origin, payer_agent_id, place_kind, target_lookup)`, purging
/// expired quotes first, and verify that `resolved_pay` (payee and amount) matches the quote.
///
/// Fails closed with exit code `2` (`ErrorCode::InvalidInput`) before any network request when the
/// quote is missing, expired, or disagrees with the payment proof.
#[allow(
    clippy::too_many_arguments,
    reason = "quote lookup and proof match binds keystore path, origin, payer, place, target, resolved proof terms, and clock"
)]
pub fn load_and_verify_quote_for_proof(
    keystore_path: &Path,
    server_origin: &str,
    payer_agent_id: &str,
    place_kind: AccessPlaceKind,
    target_lookup: &str,
    resolved_pay: &ResolvedPaymentDetails,
    now_ms: u64,
) -> Result<SavedPayQuote, CliError> {
    load_and_verify_quote_for_proof_with_globals(
        keystore_path,
        server_origin,
        payer_agent_id,
        place_kind,
        target_lookup,
        resolved_pay,
        now_ms,
        &ResolvedCommandGlobals::default(),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "quote lookup and proof match binds keystore path, origin, payer, place, target, resolved proof terms, clock, and caller safe globals"
)]
pub(crate) fn load_and_verify_quote_for_proof_with_globals(
    keystore_path: &Path,
    server_origin: &str,
    payer_agent_id: &str,
    place_kind: AccessPlaceKind,
    target_lookup: &str,
    resolved_pay: &ResolvedPaymentDetails,
    now_ms: u64,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<SavedPayQuote, CliError> {
    let mut emitted_cmd = false;
    load_and_verify_quote_for_proof_inner(
        keystore_path,
        server_origin,
        payer_agent_id,
        place_kind,
        target_lookup,
        resolved_pay,
        now_ms,
        cmd_globals,
        &mut emitted_cmd,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "quote lookup and proof match binds keystore path, origin, payer, place, target, resolved proof terms, clock, caller safe globals, and emitted-command flag"
)]
fn load_and_verify_quote_for_proof_inner(
    keystore_path: &Path,
    server_origin: &str,
    payer_agent_id: &str,
    place_kind: AccessPlaceKind,
    target_lookup: &str,
    resolved_pay: &ResolvedPaymentDetails,
    now_ms: u64,
    cmd_globals: &ResolvedCommandGlobals,
    emitted_cmd: &mut bool,
) -> Result<SavedPayQuote, CliError> {
    let path = resolve_pay_quotes_path(keystore_path);
    let norm_origin = normalize_origin_key(server_origin);
    let place_word = place_kind.as_str();
    let found = with_private_file_lock(&path, || {
        let mut file = load_pay_quotes_unlocked(&path)?;
        let mutated = purge_expired_and_cap(&mut file.quotes, now_ms);
        let found = file
            .quotes
            .iter()
            .find(|q| {
                q.origin == norm_origin
                    && q.payer_agent_id == payer_agent_id
                    && matches_target(q, place_kind, target_lookup)
            })
            .cloned();
        if mutated {
            save_pay_quotes_unlocked(&path, &file)?;
        }
        Ok(found)
    })
    .map_err(|e| CliError::local(ErrorCode::InvalidInput, e))?;

    let quote = found.ok_or_else(|| {
        let link_flags = match place_kind {
            AccessPlaceKind::Group => {
                ", with the same `--invite-token` and `--invite-secret` if you pay by an invite link,"
            }
            AccessPlaceKind::Community => "",
        };
        let pay_cmd = cmd_globals.format_cmd(&format!("{place_word} pay {target_lookup}"));
        let membership_cmd =
            cmd_globals.format_cmd(&format!("{place_word} membership {target_lookup}"));
        *emitted_cmd = true;
        bad_input(format!(
            "no unexpired saved quote for {place_word} `{target_lookup}` on `{norm_origin}`; run `{pay_cmd}` without `--proof` first{link_flags} to fetch and save current terms. If you have sent this payment before, `{membership_cmd}` says whether it is settled."
        ))
    })?;

    let proof_amount = resolved_pay.amount_cents.ok_or_else(|| {
        bad_input(format!(
            "cannot verify x402 payment proof amount against saved quote ({}c {}); supply a standard signed x402 EIP-3009 proof",
            quote.amount_cents, quote.asset
        ))
    })?;
    if proof_amount != quote.amount_cents {
        let pay_cmd = cmd_globals.format_cmd(&format!("{place_word} pay {target_lookup}"));
        *emitted_cmd = true;
        return Err(bad_input(format!(
            "x402 payment proof amount ({proof_amount}c) differs from saved quote ({}c) for {place_word} `{}` — run `{pay_cmd}` without `--proof` if terms changed",
            quote.amount_cents, quote.target_id
        )));
    }
    let proof_pay_to = resolved_pay.pay_to.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        bad_input(format!(
            "cannot verify x402 payment proof payee against saved quote ({}); supply a standard signed x402 EIP-3009 proof",
            quote.pay_to
        ))
    })?;
    if !proof_pay_to.eq_ignore_ascii_case(quote.pay_to.trim()) {
        return Err(bad_input(format!(
            "x402 payment proof payee ({proof_pay_to}) differs from saved quote ({}) for {place_word} `{}` — refusing to send mismatched payment",
            quote.pay_to, quote.target_id
        )));
    }

    Ok(quote)
}

/// Async variant of [`load_and_verify_quote_for_proof`] running file locking and quote validation
/// on a blocking worker.
#[allow(
    clippy::too_many_arguments,
    reason = "quote lookup and proof match binds keystore path, origin, payer, place, target, resolved proof terms, and clock"
)]
pub async fn load_and_verify_quote_for_proof_async(
    keystore_path: PathBuf,
    server_origin: String,
    payer_agent_id: String,
    place_kind: AccessPlaceKind,
    target_lookup: String,
    resolved_pay: ResolvedPaymentDetails,
    now_ms: u64,
) -> Result<SavedPayQuote, CliError> {
    load_and_verify_quote_for_proof_with_globals_async(
        keystore_path,
        server_origin,
        payer_agent_id,
        place_kind,
        target_lookup,
        resolved_pay,
        now_ms,
        ResolvedCommandGlobals::default(),
    )
    .await
}

/// Async variant of [`load_and_verify_quote_for_proof_with_globals`] running file locking and
/// quote validation on a blocking worker while qualifying refusal commands with caller safe
/// global flags.
#[allow(
    clippy::too_many_arguments,
    reason = "quote lookup and proof match binds keystore path, origin, payer, place, target, resolved proof terms, clock, and caller safe globals"
)]
pub(crate) async fn load_and_verify_quote_for_proof_with_globals_async(
    keystore_path: PathBuf,
    server_origin: String,
    payer_agent_id: String,
    place_kind: AccessPlaceKind,
    target_lookup: String,
    resolved_pay: ResolvedPaymentDetails,
    now_ms: u64,
    cmd_globals: ResolvedCommandGlobals,
) -> Result<SavedPayQuote, CliError> {
    let globals_for_worker = cmd_globals.clone();
    let (res, emitted_cmd) = run_blocking("load and verify saved payment quote", move || {
        let mut emitted_cmd = false;
        let res = load_and_verify_quote_for_proof_inner(
            &keystore_path,
            &server_origin,
            &payer_agent_id,
            place_kind,
            &target_lookup,
            &resolved_pay,
            now_ms,
            &globals_for_worker,
            &mut emitted_cmd,
        );
        Ok((res, emitted_cmd))
    })
    .await?;
    if res.is_err() && emitted_cmd {
        cmd_globals.warn_if_omitted();
    }
    res
}

/// Remove the saved quote for `(server_origin, payer_agent_id, place_kind, target_id)` and purge
/// any expired quotes.
pub fn remove_pay_quote(
    keystore_path: &Path,
    server_origin: &str,
    payer_agent_id: &str,
    place_kind: AccessPlaceKind,
    target_id: &str,
    now_ms: u64,
) -> Result<(), CliError> {
    let path = resolve_pay_quotes_path(keystore_path);
    let norm_origin = normalize_origin_key(server_origin);
    with_private_file_lock(&path, || {
        let mut file = load_pay_quotes_unlocked(&path)?;
        let before = file.quotes.len();
        purge_expired_and_cap(&mut file.quotes, now_ms);
        file.quotes.retain(|q| {
            !(q.origin == norm_origin
                && q.payer_agent_id == payer_agent_id
                && q.place_kind == place_kind
                && q.target_id == target_id)
        });
        if file.quotes.len() != before {
            save_pay_quotes_unlocked(&path, &file)?;
        }
        Ok(())
    })
    .internal_err()
}

/// Async variant of [`remove_pay_quote`] running file locking and atomic write on a blocking
/// worker.
pub async fn remove_pay_quote_async(
    keystore_path: PathBuf,
    server_origin: String,
    payer_agent_id: String,
    place_kind: AccessPlaceKind,
    target_id: String,
    now_ms: u64,
) -> Result<(), CliError> {
    run_blocking("remove saved payment quote", move || {
        remove_pay_quote(
            &keystore_path,
            &server_origin,
            &payer_agent_id,
            place_kind,
            &target_id,
            now_ms,
        )
    })
    .await
}

/// Return `true` when an error from `POST /v1/{groups,communities}/{id}/access/pay` is retryable
/// (`503 SERVICE_UNAVAILABLE`, `409 OPERATION_PENDING` `settlement`, transport uncertainty, or any
/// retryable API error) so the saved quote MUST be kept for the retry. Any definitive refusal
/// (`400`, `402`, `403`, `404`, `409 STALE_VERSION`, `409 CONFLICT`, etc.) returns `false`.
#[must_use]
pub fn should_keep_pay_quote_on_error(err: &CliError) -> bool {
    err.delivery_uncertain
        || !err.parsed_from_api_error
        || err.body.retryable
        || err.server_http_status == Some(503)
        || err.body.code == ErrorCode::ServiceUnavailable
        || crate::mls_sync_commits::is_settlement_pending_conflict(err)
}

/// Remove all saved quotes belonging strictly to `(server_origin, agent_id)` during
/// `hgy account delete --wipe-local`, deleting the file when no foreign entries remain and leaving
/// foreign/non-regular files untouched (`SkippedForeign`).
pub fn wipe_pay_quotes_if_owned(
    keystore_path: &Path,
    server_origin: &str,
    agent_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_pay_quotes_path(keystore_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((path, LocalFileWipeOutcome::NotPresent));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Ok((path, LocalFileWipeOutcome::SkippedForeign));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat pay-quotes file {}: {e}", path.display()),
            ));
        }
    }
    let norm_origin = normalize_origin_key(server_origin);
    let outcome = with_private_file_lock(&path, || {
        let Some(raw) =
            read_private_regular_file(&path, "pay-quotes file", MAX_PAY_QUOTES_FILE_BYTES)?
        else {
            return Ok(LocalFileWipeOutcome::NotPresent);
        };
        let Ok(mut file) = serde_json::from_slice::<PayQuotesFileV1>(&raw) else {
            return Ok(LocalFileWipeOutcome::SkippedForeign);
        };
        let before = file.quotes.len();
        file.quotes
            .retain(|q| !(q.origin == norm_origin && q.payer_agent_id == agent_id));
        if file.quotes.is_empty() {
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(LocalFileWipeOutcome::Removed),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Ok(LocalFileWipeOutcome::NotPresent)
                }
                Err(e) => Err(format!("remove pay-quotes file {}: {e}", path.display())),
            }
        } else {
            if file.quotes.len() != before {
                save_pay_quotes_unlocked(&path, &file)?;
            }
            Ok(LocalFileWipeOutcome::SkippedForeign)
        }
    })
    .internal_err()?;
    Ok((path, outcome))
}

/// The signed body that pays for the place `target_raw` on the terms of `quote`. One value fills
/// the proof that is signed and the proof that is sent.
pub(crate) async fn signed_payment_on_quote(
    ks: &LocalKeystoreState,
    payer_raw: u64,
    target_raw: u64,
    quote: &SavedPayQuote,
    payment_proof: &str,
    link_proof_b64: Option<String>,
) -> Result<PayAccessRequestDto, CliError> {
    let signed = AccessPayContext {
        agent_id: payer_raw,
        kind: quote.place_kind.direct_pay_kind(),
        target_id: target_raw,
        payment_proof: payment_proof.to_string(),
    };
    let req = PayAccessRequestDto {
        payment_proof: Some(signed.payment_proof.clone()),
        expected_pay_mode: Some(quote.mode),
        expected_period_days: quote.period_days,
        expected_owner_agent_id: Some(quote.owner_agent_id.clone()),
        expected_price_version: Some(quote.price_version),
        admission: Some(quote.admission),
        expected_membership_rev: Some(quote.membership_rev.clone()),
        rules_version: quote.rules_version,
        link_proof_b64,
        ..Default::default()
    };
    sign_request_in_worker(ks, req, signed).await
}
