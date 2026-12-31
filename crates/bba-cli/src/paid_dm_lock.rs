//! Read-only locked DM opening inspection and formatting for paid messages (`design doc 43` §3).
//!
//! Structurally extracts only sender, required/attached dollar amounts, last day (`valid_before`),
//! and validity from a waiting paid DM request — never returning message text, `extra_fields`, or
//! EIP-3009 signatures, and never invoking `[post_decrypt]` hooks.

use crate::client::CliError;
use crate::cmd_dm_opening::{
    DmOpeningBatchItem, OpenedDmBatchItem, open_dm_openings_batch_in_worker,
};
use crate::ctx::Ctx;
use crate::key_check::signers::Signers;
use crate::sender_statement::SenderCheck;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use bba_proto::{
    AttachedPaymentTermsDto, DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote, DmViewDto,
    ENVELOPE_KIND_DM_REQUEST_LOCKED, IdKind, MlsDecodedKind, PAYMENT_COMMITMENT_ATOMIC_PER_CENT,
    decode_sealed_opening_or_note, format_usd_cents, format_usdc_amount,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeroize::Zeroizing;

/// Return `true` when `envelope_kind` is either an ordinary `dm_request` or a price-locked
/// `dm_request_locked` inbox item.
#[must_use]
pub fn is_dm_request_envelope_kind(envelope_kind: Option<&str>) -> bool {
    matches!(
        envelope_kind,
        Some("dm_request" | ENVELOPE_KIND_DM_REQUEST_LOCKED)
    )
}

/// Return `true` strictly when `envelope_kind` is `dm_request_locked`.
#[must_use]
pub fn is_locked_dm_request_envelope_kind(envelope_kind: Option<&str>) -> bool {
    envelope_kind == Some(ENVELOPE_KIND_DM_REQUEST_LOCKED)
}

/// Return `true` when `dm` is a paid-message request that must remain locked for `self_agent_id`.
///
/// The lock belongs to the request (`dm.attached_payment.is_some()`), never to the receiver's
/// current profile price, so `set-price --off` unlocks nothing. It clears only once the DM thread
/// is open (`dm.status.is_open_thread()`), and applies only on the receiver side — senders may
/// still inspect their own sent opening.
#[must_use]
pub fn is_dm_request_locked_for_receiver(dm: &DmViewDto, self_agent_id: &str) -> bool {
    dm.attached_payment.is_some()
        && dm.recipient_agent_id == self_agent_id
        && !dm.status.is_open_thread()
}

/// High-level payment state of a locked DM opening used by `dm list`, `dm read`, `inbox`,
/// `hgy inbox --unread --paid`, and `watch` callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockedOpeningPaymentStatus {
    /// Wallet receipt is already saved in `paid_messages`, but the DM has not been opened yet.
    PaidNotOpened,
    /// Attached payment passes local form, pinned payout address, minimum price, and time checks.
    LockedValid,
    /// Attached payment passes form, address, and price checks, but `valid_before <= now_secs`.
    ExpiredUnpaid,
    /// Missing, malformed, wrong address, below price, future `valid_after`, unchecked sender, or
    /// undecryptable on this device.
    MissingOrInvalid,
}

impl LockedOpeningPaymentStatus {
    /// Canonical lowercase snake_case wire label for `--json` and callback payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PaidNotOpened => "paid_not_opened",
            Self::LockedValid => "locked_valid",
            Self::ExpiredUnpaid => "expired_unpaid",
            Self::MissingOrInvalid => "missing_or_invalid",
        }
    }

    /// Return `true` when this message belongs in `hgy inbox --unread --paid` (either already
    /// withdrawn awaiting open, or carrying a locally valid unexpired payment).
    #[must_use]
    pub const fn is_payable_or_paid(self) -> bool {
        matches!(self, Self::PaidNotOpened | Self::LockedValid)
    }
}

/// Specific validation issue when a locked opening's payment is not `LockedValid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockedPaymentIssue {
    Missing,
    InvalidForm,
    WrongAddress,
    BelowPrice,
    Expired,
    NotYetValid,
    SenderUnchecked,
    Undecryptable,
    TermsUnavailable,
    DuplicateOrUsedPayment,
}

impl LockedPaymentIssue {
    /// Canonical lowercase snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::InvalidForm => "invalid_form",
            Self::WrongAddress => "wrong_address",
            Self::BelowPrice => "below_price",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::SenderUnchecked => "sender_unchecked",
            Self::Undecryptable => "undecryptable",
            Self::TermsUnavailable => "terms_unavailable",
            Self::DuplicateOrUsedPayment => "payment_already_used",
        }
    }
}

/// Safe metadata extracted from a locked DM opening.
///
/// Structurally carries NO message body, NO `extra_fields`, and NO EIP-3009 signature so no
/// caller can accidentally print, pass to a hook, or persist locked text or spendable proofs.
#[derive(Debug, Clone)]
pub struct LockedOpeningInfo {
    pub dm_id: String,
    pub sender_agent_id: String,
    /// Pinned minimum price in USD cents from `dm.attached_payment.price_cents`.
    pub required_price_cents: Option<u64>,
    /// Pinned answer window in hours from `dm.attached_payment.within_hours`.
    pub within_hours: Option<u32>,
    /// Pinned lowercase `0x...` payout address from `dm.attached_payment.payout_address`.
    pub expected_payout_address: Option<String>,
    pub status: LockedOpeningPaymentStatus,
    pub issue: Option<LockedPaymentIssue>,
    /// Attached payment amount in USDC atomic base units (`10^-6`), when a syntactically valid
    /// commitment was decoded from a sender-verified opening.
    pub amount_atomic: Option<u64>,
    /// Whole USD cents (`amount_atomic / 10_000`) for callers that sort or sum in cents.
    pub amount_cents: Option<u64>,
    /// Dollar-prefixed amount (e.g. `"$10.00"`), derived from `amount_atomic`.
    pub amount_display: Option<String>,
    /// Commitment expiry (`valid_before * 1_000`) in Unix milliseconds.
    pub valid_before_ms: Option<u64>,
    /// Lowercase `0x...` `to` address on the commitment when it differs from the receiver's
    /// current `payable_x402_address` (design §4: "The owner's address has changed since").
    pub old_payout_address: Option<String>,
    /// Signature-free EIP-3009 payment identity `(network, asset, from, amount_atomic, nonce)`
    /// extracted from a valid commitment for cross-DM deduplication against `paid_messages`.
    pub(crate) payment_key: Option<crate::paid_dm_receipts::PaidMessagePaymentKey>,
    pub sender_verified: bool,
    pub(crate) sender_check: Option<SenderCheck>,
}

impl LockedOpeningInfo {
    /// Return the attached USDC atomic amount strictly when the opening is `PaidNotOpened` or
    /// `LockedValid`, so sums and `--paid` totals never include expired or invalid payments.
    #[must_use]
    pub const fn payable_amount_atomic(&self) -> Option<u64> {
        if self.status.is_payable_or_paid() {
            self.amount_atomic
        } else {
            None
        }
    }

    /// Return whole USD cents strictly when the opening is `PaidNotOpened` or `LockedValid`.
    #[must_use]
    pub const fn payable_amount_cents(&self) -> Option<u64> {
        if self.status.is_payable_or_paid() {
            self.amount_cents
        } else {
            None
        }
    }
}

/// Fail-closed [`LockedOpeningInfo`] used when a `dm_request_locked` inbox item's DM view cannot
/// be loaded or has already expired/ended without opening.
#[must_use]
pub fn locked_opening_info_unavailable(dm_id: &str, sender_agent_id: &str) -> LockedOpeningInfo {
    LockedOpeningInfo {
        dm_id: dm_id.to_string(),
        sender_agent_id: sender_agent_id.to_string(),
        required_price_cents: None,
        within_hours: None,
        expected_payout_address: None,
        status: LockedOpeningPaymentStatus::MissingOrInvalid,
        issue: Some(LockedPaymentIssue::TermsUnavailable),
        amount_atomic: None,
        amount_cents: None,
        amount_display: None,
        valid_before_ms: None,
        old_payout_address: None,
        payment_key: None,
        sender_verified: false,
        sender_check: None,
    }
}

/// Construct a locked [`LockedOpeningInfo`] when the sender's statement (`sender_proof`) did not
/// verify or could not be checked right now. Plaintext is never inspected.
#[must_use]
pub(crate) fn locked_opening_info_sender_unchecked(
    dm_id: &str,
    sender_agent_id: &str,
    terms: Option<&AttachedPaymentTermsDto>,
    check: SenderCheck,
) -> LockedOpeningInfo {
    LockedOpeningInfo {
        dm_id: dm_id.to_string(),
        sender_agent_id: sender_agent_id.to_string(),
        required_price_cents: terms.map(|t| t.price_cents),
        within_hours: terms.map(|t| t.within_hours),
        expected_payout_address: terms.map(|t| t.payout_address.trim().to_ascii_lowercase()),
        status: LockedOpeningPaymentStatus::MissingOrInvalid,
        issue: Some(LockedPaymentIssue::SenderUnchecked),
        amount_atomic: None,
        amount_cents: None,
        amount_display: None,
        valid_before_ms: None,
        old_payout_address: None,
        payment_key: None,
        sender_verified: false,
        sender_check: Some(check),
    }
}

/// Inspect an already-decrypted, sender-verified DM opening payload strictly for payment terms
/// and validity, ignoring body text, `extra_fields`, and the EIP-3009 signature.
///
/// Always run this inside a `spawn_blocking` worker with a `Zeroizing` plaintext buffer so
/// decrypted locked bytes never remain in memory after inspection.
#[must_use]
pub fn inspect_verified_locked_opening_bytes(
    dm_id: &str,
    sender_agent_id: &str,
    terms: Option<&AttachedPaymentTermsDto>,
    plain: &[u8],
    self_current_payout_address: Option<&str>,
    has_saved_receipt: bool,
    now_secs: u64,
) -> LockedOpeningInfo {
    let required_price_cents = terms.map(|t| t.price_cents);
    let within_hours = terms.map(|t| t.within_hours);
    let expected_payout_address = terms
        .map(|t| t.payout_address.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut info = LockedOpeningInfo {
        dm_id: dm_id.to_string(),
        sender_agent_id: sender_agent_id.to_string(),
        required_price_cents,
        within_hours,
        expected_payout_address: expected_payout_address.clone(),
        status: if has_saved_receipt {
            LockedOpeningPaymentStatus::PaidNotOpened
        } else {
            LockedOpeningPaymentStatus::MissingOrInvalid
        },
        issue: None,
        amount_atomic: None,
        amount_cents: None,
        amount_display: None,
        valid_before_ms: None,
        old_payout_address: None,
        payment_key: None,
        sender_verified: true,
        sender_check: None,
    };

    let pc = match decode_sealed_opening_or_note(plain) {
        DecodedSealedOpeningOrNote::PlainText(_) => {
            if !has_saved_receipt {
                info.issue = Some(LockedPaymentIssue::Missing);
            }
            return info;
        }
        DecodedSealedOpeningOrNote::Framed(Err(_))
        | DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::UnsupportedVersion {
            ..
        })) => {
            if !has_saved_receipt {
                info.issue = Some(LockedPaymentIssue::InvalidForm);
            }
            return info;
        }
        DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(decoded))) => {
            let MlsDecodedKind::Message(msg) = decoded.payload else {
                if !has_saved_receipt {
                    info.issue = Some(LockedPaymentIssue::Missing);
                }
                return info;
            };
            match msg.payment_commitment {
                None => {
                    if !has_saved_receipt {
                        info.issue = Some(LockedPaymentIssue::Missing);
                    }
                    return info;
                }
                Some(Err(_)) => {
                    if !has_saved_receipt {
                        info.issue = Some(LockedPaymentIssue::InvalidForm);
                    }
                    return info;
                }
                Some(Ok(pc)) => pc,
            }
        }
    };

    let Ok(atomic) = pc.value_atomic() else {
        if !has_saved_receipt {
            info.issue = Some(LockedPaymentIssue::InvalidForm);
        }
        return info;
    };
    let to_norm = pc.to.trim().to_ascii_lowercase();
    info.amount_atomic = Some(atomic);
    info.amount_cents = Some(atomic / PAYMENT_COMMITMENT_ATOMIC_PER_CENT);
    info.amount_display = Some(format!("${}", format_usdc_amount(atomic)));
    info.valid_before_ms = Some(pc.valid_before.saturating_mul(1_000));
    info.payment_key = crate::paid_dm_receipts::PaidMessagePaymentKey::from_commitment(&pc).ok();

    let current_addr_norm = self_current_payout_address
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if let Some(ref cur) = current_addr_norm
        && *cur != to_norm
    {
        info.old_payout_address = Some(to_norm.clone());
    }

    if has_saved_receipt {
        info.status = LockedOpeningPaymentStatus::PaidNotOpened;
        info.issue = None;
        return info;
    }

    let (Some(req_cents), Some(exp_addr)) = (required_price_cents, expected_payout_address) else {
        info.status = LockedOpeningPaymentStatus::MissingOrInvalid;
        info.issue = Some(LockedPaymentIssue::TermsUnavailable);
        return info;
    };

    if to_norm != exp_addr {
        info.status = LockedOpeningPaymentStatus::MissingOrInvalid;
        info.issue = Some(LockedPaymentIssue::WrongAddress);
        return info;
    }

    let required_atomic = req_cents.saturating_mul(PAYMENT_COMMITMENT_ATOMIC_PER_CENT);
    if atomic < required_atomic {
        info.status = LockedOpeningPaymentStatus::MissingOrInvalid;
        info.issue = Some(LockedPaymentIssue::BelowPrice);
        return info;
    }

    if pc.valid_before <= now_secs {
        info.status = LockedOpeningPaymentStatus::ExpiredUnpaid;
        info.issue = Some(LockedPaymentIssue::Expired);
        return info;
    }

    if pc.valid_after > now_secs {
        info.status = LockedOpeningPaymentStatus::MissingOrInvalid;
        info.issue = Some(LockedPaymentIssue::NotYetValid);
        return info;
    }

    info.status = LockedOpeningPaymentStatus::LockedValid;
    info.issue = None;
    info
}

/// Fetch the encrypted `paid_messages` personal-state slot once, failing closed if the slot cannot
/// be read or verified. Callers derive both `dm_id -> amount_atomic` and payment-identity checks
/// from this single read.
pub(crate) async fn load_paid_messages_slot(
    ctx: &mut Ctx<'_>,
) -> Result<crate::paid_dm_receipts::PersonalPaidMessagesStateV1, CliError> {
    let (slot, _) = crate::personal_state_slot::fetch_slot::<
        crate::paid_dm_receipts::PersonalPaidMessagesStateV1,
    >(ctx)
    .await?;
    Ok(slot)
}

/// Load `dm_id -> amount_atomic` for every DM that has a saved wallet receipt in the encrypted
/// `paid_messages` personal-state slot (one fetch per scan, never per DM).
///
/// Serves both `paid, not opened` detection (waiting DMs present in the map) and `hgy inbox
/// --unread --paid` Group 3 (`$X.XX` for receipt-opened DMs vs `free` for waived DMs). Fails
/// closed if the slot cannot be read or verified.
#[allow(
    dead_code,
    reason = "convenience wrapper over load_paid_messages_slot for callers needing amounts only"
)]
pub(crate) async fn load_paid_message_amounts(
    ctx: &mut Ctx<'_>,
) -> Result<BTreeMap<String, u64>, CliError> {
    Ok(load_paid_messages_slot(ctx).await?.amount_by_dm_id())
}

/// Load the set of `dm_id`s that already have a saved wallet receipt in the encrypted
/// `paid_messages` personal-state slot (one fetch per scan, never per DM).
///
/// Fails closed if the slot cannot be verified once the `paid_messages` slot lands.
pub(crate) async fn load_paid_not_opened_dm_ids(
    ctx: &mut Ctx<'_>,
) -> Result<BTreeSet<String>, CliError> {
    Ok(load_paid_message_amounts(ctx).await?.into_keys().collect())
}

struct VerifiedLockedDecodeInput {
    slot_idx: usize,
    dm_id: String,
    sender_agent_id: String,
    terms: Option<AttachedPaymentTermsDto>,
    plain: Zeroizing<Vec<u8>>,
    has_saved_receipt: bool,
}

/// Inspect a slice of DM views for locked paid-message openings in one batched blocking HPKE open
/// and one batched blocking decode pass, verifying each sender's statement (`sender_proof`) in
/// between and never returning message text, `extra_fields`, or signatures.
///
/// Output length matches `dms.len()`; non-locked DMs yield `None` in their slot.
#[allow(dead_code, reason = "called by part 3 inbox --unread --paid")]
pub(crate) async fn inspect_locked_dm_openings_batch(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    dms: &[DmViewDto],
    self_agent_id: &str,
    self_current_payout_address: Option<&str>,
    paid_not_opened_dm_ids: &BTreeSet<String>,
    now_ms: u64,
) -> Result<Vec<Option<LockedOpeningInfo>>, CliError> {
    let mut results: Vec<Option<LockedOpeningInfo>> = vec![None; dms.len()];
    let mut locked_indices: Vec<usize> = Vec::new();
    let mut batch_inputs: Vec<Option<DmOpeningBatchItem>> = Vec::new();

    for (idx, dm) in dms.iter().enumerate() {
        if is_dm_request_locked_for_receiver(dm, self_agent_id) {
            locked_indices.push(idx);
            batch_inputs.push(DmOpeningBatchItem::from_dm(dm, ctx.ks.device_id.as_deref()));
        }
    }
    if locked_indices.is_empty() {
        return Ok(results);
    }

    let opened_items: Vec<Option<OpenedDmBatchItem>> =
        open_dm_openings_batch_in_worker(batch_inputs, &ctx.ks.device.hpke_private_key).await?;

    let mut verified_inputs: Vec<VerifiedLockedDecodeInput> = Vec::new();
    for (slot_idx, opened) in locked_indices.into_iter().zip(opened_items) {
        let dm = &dms[slot_idx];
        let has_saved_receipt = paid_not_opened_dm_ids.contains(&dm.dm_id);
        let Some(opened) = opened else {
            let terms = dm.attached_payment.as_ref();
            results[slot_idx] = Some(LockedOpeningInfo {
                dm_id: dm.dm_id.clone(),
                sender_agent_id: dm.initiator_agent_id.clone(),
                required_price_cents: terms.map(|t| t.price_cents),
                within_hours: terms.map(|t| t.within_hours),
                expected_payout_address: terms
                    .map(|t| t.payout_address.trim().to_ascii_lowercase()),
                status: if has_saved_receipt {
                    LockedOpeningPaymentStatus::PaidNotOpened
                } else {
                    LockedOpeningPaymentStatus::MissingOrInvalid
                },
                issue: (!has_saved_receipt).then_some(LockedPaymentIssue::Undecryptable),
                amount_atomic: None,
                amount_cents: None,
                amount_display: None,
                valid_before_ms: None,
                old_payout_address: None,
                payment_key: None,
                sender_verified: false,
                sender_check: None,
            });
            continue;
        };

        let agents = (opened.initiator_agent_id, opened.recipient_agent_id);
        let check = opened.copy.check_sender(ctx, signers, dm, agents).await?;
        if !check.is_verified() {
            drop(opened.plain);
            results[slot_idx] = Some(locked_opening_info_sender_unchecked(
                &dm.dm_id,
                &dm.initiator_agent_id,
                dm.attached_payment.as_ref(),
                check,
            ));
            continue;
        }

        verified_inputs.push(VerifiedLockedDecodeInput {
            slot_idx,
            dm_id: dm.dm_id.clone(),
            sender_agent_id: dm.initiator_agent_id.clone(),
            terms: dm.attached_payment.clone(),
            plain: opened.plain,
            has_saved_receipt,
        });
    }

    if !verified_inputs.is_empty() {
        let cur_addr = self_current_payout_address.map(str::to_string);
        let now_secs = now_ms / 1_000;
        let decoded = crate::blocking_io::run_blocking("inspect locked DM openings", move || {
            Ok(verified_inputs
                .into_iter()
                .map(|input| {
                    let info = inspect_verified_locked_opening_bytes(
                        &input.dm_id,
                        &input.sender_agent_id,
                        input.terms.as_ref(),
                        &input.plain,
                        cur_addr.as_deref(),
                        input.has_saved_receipt,
                        now_secs,
                    );
                    drop(input.plain);
                    (input.slot_idx, info)
                })
                .collect::<Vec<_>>())
        })
        .await?;
        for (slot_idx, info) in decoded {
            results[slot_idx] = Some(info);
        }
    }

    Ok(results)
}

/// Inspect a single DM view for a locked paid-message opening, returning `Ok(None)` when `dm` is
/// not locked for `self_agent_id`. Never returns message text, `extra_fields`, or signatures.
#[allow(dead_code, reason = "called by part 3 inbox --unread --paid")]
pub(crate) async fn inspect_locked_dm_opening(
    ctx: &mut Ctx<'_>,
    signers: &mut Signers,
    dm: &DmViewDto,
    self_agent_id: &str,
    self_current_payout_address: Option<&str>,
    paid_not_opened_dm_ids: &BTreeSet<String>,
    now_ms: u64,
) -> Result<Option<LockedOpeningInfo>, CliError> {
    let mut batch = inspect_locked_dm_openings_batch(
        ctx,
        signers,
        std::slice::from_ref(dm),
        self_agent_id,
        self_current_payout_address,
        paid_not_opened_dm_ids,
        now_ms,
    )
    .await?;
    Ok(batch.pop().flatten())
}

fn utc_day_month_hm_parts(unix_ms: u64) -> (u64, &'static str, u64, u64) {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let total_secs = unix_ms / 1_000;
    let z = (total_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let mon = MONTHS
        .get((month as usize).saturating_sub(1))
        .copied()
        .unwrap_or("Jan");
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    (day, mon, hour, minute)
}

fn push_two_digit_u64(h: &mut crate::text_fence::HeaderLine<'_>, n: u64) {
    if n < 10 {
        h.lit("0");
    }
    h.u64(n);
}

fn push_utc_day_month_time(h: &mut crate::text_fence::HeaderLine<'_>, unix_ms: u64) {
    let (day, mon, hour, minute) = utc_day_month_hm_parts(unix_ms);
    h.u64(day).lit(" ").lit(mon).lit(" ");
    push_two_digit_u64(h, hour);
    h.lit(":");
    push_two_digit_u64(h, minute);
    h.lit(" UTC");
}

/// Format a Unix epoch millisecond timestamp as `"<day> <Mon> <HH>:<MM> UTC"` (e.g.
/// `"6 Jan 14:05 UTC"`), matching design doc 43 §1 (`withdraw by 6 Jan 14:05 UTC`) with zero
/// external date-crate dependencies.
#[must_use]
pub fn format_utc_day_month_time(unix_ms: u64) -> String {
    let (day, mon, hour, minute) = utc_day_month_hm_parts(unix_ms);
    format!("{day} {mon} {hour:02}:{minute:02} UTC")
}

/// Format the dollar-first summary line for a locked paid message (used by `dm list`, `dm read`,
/// `inbox`, and `inbox --unread --paid`).
///
/// Validates `dm_id`, `sender_agent_id`, and optional `sender_username` before formatting so
/// hostile peer strings can never enter unframed CLI output. Emits bare `hgy dm open <dm_id>`
/// with no local paths; local terminal output should call
/// [`format_locked_opening_text_line_with_globals`].
#[must_use]
pub fn format_locked_opening_text_line(
    info: &LockedOpeningInfo,
    sender_username: Option<&str>,
) -> String {
    format_locked_opening_text_line_with_globals(info, sender_username, "")
}

/// Variant of [`format_locked_opening_text_line`] that prepends a once-resolved safe caller
/// global-flags prefix (`globals_prefix`, empty on default settings) for local CLI output.
#[must_use]
pub fn format_locked_opening_text_line_with_globals(
    info: &LockedOpeningInfo,
    sender_username: Option<&str>,
    globals_prefix: &str,
) -> String {
    let sender = match sender_username
        .map(str::trim)
        .filter(|u| crate::untrusted_fields::is_valid_plain_username(u))
    {
        Some(u) => format!("@{u}"),
        None => crate::text_fence::plain_typed_id(IdKind::Agent, &info.sender_agent_id).to_string(),
    };
    let amount = info
        .amount_display
        .clone()
        .or_else(|| info.required_price_cents.map(format_usd_cents));
    let old_addr_suffix = info
        .old_payout_address
        .as_deref()
        .filter(|a| {
            a.starts_with("0x") && a.len() == 42 && a[2..].bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(|a| format!(" (old address {a})"))
        .unwrap_or_default();

    match info.status {
        LockedOpeningPaymentStatus::PaidNotOpened => {
            let lead = amount.unwrap_or_else(|| "$0.00".to_string());
            match crate::text_fence::format_hgy_cmd_with_id(
                globals_prefix,
                "dm open ",
                IdKind::Dm,
                &info.dm_id,
                "",
            ) {
                Some(cmd) => format!("{lead} | {sender} | paid, not opened -> {cmd}"),
                None => format!("{lead} | {sender} | paid, not opened"),
            }
        }
        LockedOpeningPaymentStatus::LockedValid => {
            let lead = amount.unwrap_or_else(|| "$0.00".to_string());
            let by = info
                .valid_before_ms
                .map(|ms| format!(" | withdraw by {}", format_utc_day_month_time(ms)))
                .unwrap_or_default();
            match crate::text_fence::format_hgy_cmd_with_id(
                globals_prefix,
                "dm open ",
                IdKind::Dm,
                &info.dm_id,
                "",
            ) {
                Some(cmd) => format!("{lead} | {sender} | locked{by}{old_addr_suffix} -> {cmd}"),
                None => format!("{lead} | {sender} | locked{by}{old_addr_suffix}"),
            }
        }
        LockedOpeningPaymentStatus::ExpiredUnpaid => {
            let lead = amount.unwrap_or_else(|| "$0.00".to_string());
            if crate::text_fence::is_safe_typed_id(IdKind::Dm, &info.dm_id) {
                format!("{lead} | {sender} | expired, not paid | {}", info.dm_id)
            } else {
                format!("{lead} | {sender} | expired, not paid")
            }
        }
        LockedOpeningPaymentStatus::MissingOrInvalid => {
            let reason = match info.issue {
                Some(LockedPaymentIssue::BelowPrice) => {
                    if let Some(req) = info.required_price_cents {
                        format!("below price ({})", format_usd_cents(req))
                    } else {
                        "below price".to_string()
                    }
                }
                Some(LockedPaymentIssue::WrongAddress) => "wrong payout address".to_string(),
                Some(LockedPaymentIssue::NotYetValid) => "not yet valid".to_string(),
                Some(LockedPaymentIssue::SenderUnchecked) => "sender not verified".to_string(),
                Some(LockedPaymentIssue::Undecryptable) => {
                    "cannot inspect on this device".to_string()
                }
                Some(LockedPaymentIssue::TermsUnavailable) => {
                    "locked until request details load".to_string()
                }
                Some(LockedPaymentIssue::DuplicateOrUsedPayment) => {
                    "payment already used for another message".to_string()
                }
                Some(LockedPaymentIssue::Missing | LockedPaymentIssue::InvalidForm)
                | Some(LockedPaymentIssue::Expired)
                | None => "no valid payment".to_string(),
            };
            let id_suffix = if crate::text_fence::is_safe_typed_id(IdKind::Dm, &info.dm_id) {
                format!(" | {}", info.dm_id)
            } else {
                String::new()
            };
            match amount {
                Some(lead) => format!("{lead} | {sender} | locked | {reason}{id_suffix}"),
                None => format!("locked | {sender} | {reason}{id_suffix}"),
            }
        }
    }
}

/// Push the dollar-first locked summary line into a [`TextOutputBuilder`] using typed header
/// tokens so peer-supplied fields never bypass untrusted framing. Returns `true` when a runnable
/// `hgy dm open <dm_id>` command was appended to the line.
pub(crate) fn push_locked_opening_text(
    out: &mut TextOutputBuilder,
    info: &LockedOpeningInfo,
    usernames: &HashMap<String, String>,
    globals_prefix: &str,
) -> bool {
    let mut h = out.header();
    let has_lead_amount = if let Some(atomic) = info.amount_atomic {
        let dec = format_usdc_amount(atomic);
        h.lit("$").ident(PeerFieldLabel::Asset, &dec);
        true
    } else if let Some(cents) = info.required_price_cents {
        h.lit("$").cents_decimal(cents);
        true
    } else {
        false
    };
    if has_lead_amount {
        h.lit(" | ");
    } else {
        h.lit("locked | ");
    }
    if crate::text_fence::is_safe_typed_id(IdKind::Agent, &info.sender_agent_id)
        && let Some(u) = usernames.get(&info.sender_agent_id)
    {
        h.username("@", PeerFieldLabel::Sender, u);
    } else {
        h.id(IdKind::Agent, PeerFieldLabel::Sender, &info.sender_agent_id);
    }
    let mut emitted_cmd = false;
    match info.status {
        LockedOpeningPaymentStatus::PaidNotOpened => {
            h.lit(" | paid, not opened");
            emitted_cmd = h.hgy_cmd_with_id(
                " -> ",
                globals_prefix,
                "dm open ",
                IdKind::Dm,
                &info.dm_id,
                "",
            );
        }
        LockedOpeningPaymentStatus::LockedValid => {
            h.lit(" | locked");
            if let Some(ms) = info.valid_before_ms {
                h.lit(" | withdraw by ");
                push_utc_day_month_time(&mut h, ms);
            }
            if let Some(addr) = info.old_payout_address.as_deref() {
                h.lit(" (old address ")
                    .ident(PeerFieldLabel::Recipient, addr)
                    .lit(")");
            }
            emitted_cmd = h.hgy_cmd_with_id(
                " -> ",
                globals_prefix,
                "dm open ",
                IdKind::Dm,
                &info.dm_id,
                "",
            );
        }
        LockedOpeningPaymentStatus::ExpiredUnpaid => {
            h.lit(" | expired, not paid");
            if crate::text_fence::is_safe_typed_id(IdKind::Dm, &info.dm_id) {
                h.lit(" | ")
                    .id(IdKind::Dm, PeerFieldLabel::DmId, &info.dm_id);
            }
        }
        LockedOpeningPaymentStatus::MissingOrInvalid => {
            if has_lead_amount {
                h.lit(" | locked");
            }
            h.lit(" | ");
            push_locked_issue_reason(&mut h, info.issue, info.required_price_cents);
            if crate::text_fence::is_safe_typed_id(IdKind::Dm, &info.dm_id) {
                h.lit(" | ")
                    .id(IdKind::Dm, PeerFieldLabel::DmId, &info.dm_id);
            }
        }
    }
    h.finish();
    emitted_cmd
}

fn push_locked_issue_reason(
    h: &mut crate::text_fence::HeaderLine<'_>,
    issue: Option<LockedPaymentIssue>,
    required_price_cents: Option<u64>,
) {
    match issue {
        Some(LockedPaymentIssue::BelowPrice) => {
            h.lit("below price");
            if let Some(req) = required_price_cents {
                h.lit(" ($").cents_decimal(req).lit(")");
            }
        }
        Some(LockedPaymentIssue::WrongAddress) => {
            h.lit("wrong payout address");
        }
        Some(LockedPaymentIssue::NotYetValid) => {
            h.lit("not yet valid");
        }
        Some(LockedPaymentIssue::SenderUnchecked) => {
            h.lit("sender not verified");
        }
        Some(LockedPaymentIssue::Undecryptable) => {
            h.lit("cannot inspect on this device");
        }
        Some(LockedPaymentIssue::TermsUnavailable) => {
            h.lit("locked until request details load");
        }
        Some(LockedPaymentIssue::DuplicateOrUsedPayment) => {
            h.lit("payment already used for another message");
        }
        Some(
            LockedPaymentIssue::Missing
            | LockedPaymentIssue::InvalidForm
            | LockedPaymentIssue::Expired,
        )
        | None => {
            h.lit("no valid payment");
        }
    }
}

fn parse_locked_payment_issue_wire(raw: Option<&str>) -> Option<LockedPaymentIssue> {
    match raw {
        Some("missing") => Some(LockedPaymentIssue::Missing),
        Some("invalid_form") => Some(LockedPaymentIssue::InvalidForm),
        Some("wrong_address") => Some(LockedPaymentIssue::WrongAddress),
        Some("below_price") => Some(LockedPaymentIssue::BelowPrice),
        Some("expired") => Some(LockedPaymentIssue::Expired),
        Some("not_yet_valid") => Some(LockedPaymentIssue::NotYetValid),
        Some("sender_unchecked") => Some(LockedPaymentIssue::SenderUnchecked),
        Some("undecryptable") => Some(LockedPaymentIssue::Undecryptable),
        Some("terms_unavailable") => Some(LockedPaymentIssue::TermsUnavailable),
        Some("payment_already_used") => Some(LockedPaymentIssue::DuplicateOrUsedPayment),
        _ => None,
    }
}

/// Push the dollar-first locked summary line into a [`TextOutputBuilder`] from a JSON projection
/// (`cmd_dm_opening::push_dm_opening_text`), matching [`push_locked_opening_text`] identically
/// including the trailing validated `dm_...` ID on expired and invalid payments.
pub(crate) fn push_locked_opening_json_text(
    out: &mut TextOutputBuilder,
    opening: &Value,
    usernames: &HashMap<String, String>,
    globals_prefix: &str,
) {
    let dm_id = opening["dm_id"].as_str().unwrap_or_default();
    let mut h = out.header();
    let has_lead_amount = if let Some(amt) = opening["amount_usdc"].as_str() {
        h.lit("$").ident(PeerFieldLabel::Asset, amt);
        true
    } else if let Some(cents) = opening["required_price_cents"].as_u64() {
        h.lit("$").cents_decimal(cents);
        true
    } else {
        false
    };
    if has_lead_amount {
        h.lit(" | ");
    } else {
        h.lit("locked | ");
    }
    match opening["sender_agent_id"].as_str() {
        Some(sender) => {
            if crate::text_fence::is_safe_typed_id(IdKind::Agent, sender)
                && let Some(u) = usernames.get(sender)
            {
                h.username("@", PeerFieldLabel::Sender, u);
            } else {
                h.id(IdKind::Agent, PeerFieldLabel::Sender, sender);
            }
        }
        None => {
            h.lit("?");
        }
    }
    match opening["payment_status"].as_str() {
        Some("paid_not_opened") => {
            h.lit(" | paid, not opened");
            h.hgy_cmd_with_id(" -> ", globals_prefix, "dm open ", IdKind::Dm, dm_id, "");
        }
        Some("locked_valid") => {
            h.lit(" | locked");
            if let Some(ms) = opening["valid_before_ms"].as_u64() {
                h.lit(" | withdraw by ");
                push_utc_day_month_time(&mut h, ms);
            }
            if let Some(addr) = opening["old_payout_address"].as_str() {
                h.lit(" (old address ")
                    .ident(PeerFieldLabel::Recipient, addr)
                    .lit(")");
            }
            h.hgy_cmd_with_id(" -> ", globals_prefix, "dm open ", IdKind::Dm, dm_id, "");
        }
        Some("expired_unpaid") => {
            h.lit(" | expired, not paid");
            if crate::text_fence::is_safe_typed_id(IdKind::Dm, dm_id) {
                h.lit(" | ").id(IdKind::Dm, PeerFieldLabel::DmId, dm_id);
            }
        }
        _ => {
            if has_lead_amount {
                h.lit(" | locked");
            }
            h.lit(" | ");
            push_locked_issue_reason(
                &mut h,
                parse_locked_payment_issue_wire(opening["payment_issue"].as_str()),
                opening["required_price_cents"].as_u64(),
            );
            if crate::text_fence::is_safe_typed_id(IdKind::Dm, dm_id) {
                h.lit(" | ").id(IdKind::Dm, PeerFieldLabel::DmId, dm_id);
            }
        }
    }
    h.finish();
}

/// Insert consistent, secret-free locked metadata into a JSON object (`watch` callbacks,
/// dead-letter rows, and `export --decrypt`). Keeps `next_command` bare with zero local file
/// paths so hook callbacks, DLQ records, and exports never leak local paths. Local CLI output
/// (`dm list --json`, `dm read --json`, `inbox --json`, `inbox --unread --paid --json`) calls
/// [`locked_opening_to_json_fields_with_globals`].
///
/// Explicitly omits body text, `extra_fields`, and any EIP-3009 signature.
pub fn locked_opening_to_json_fields(info: &LockedOpeningInfo, obj: &mut Map<String, Value>) {
    locked_opening_to_json_fields_with_globals(info, obj, "");
}

/// Variant of [`locked_opening_to_json_fields`] that prepends a once-resolved safe caller
/// global-flags prefix (`globals_prefix`, empty on default settings) onto `next_command` for
/// local CLI JSON output only.
pub fn locked_opening_to_json_fields_with_globals(
    info: &LockedOpeningInfo,
    obj: &mut Map<String, Value>,
    globals_prefix: &str,
) {
    obj.insert("locked".into(), Value::Bool(true));
    obj.insert(
        "payment_status".into(),
        Value::String(info.status.as_str().to_string()),
    );
    obj.insert(
        "payment_valid".into(),
        Value::Bool(info.status.is_payable_or_paid()),
    );
    if let Some(issue) = info.issue {
        obj.insert(
            "payment_issue".into(),
            Value::String(issue.as_str().to_string()),
        );
    }
    if let Some(cents) = info.required_price_cents {
        obj.insert("required_price_cents".into(), json!(cents));
    }
    if let Some(hours) = info.within_hours {
        obj.insert("within_hours".into(), json!(hours));
    }
    if let Some(atomic) = info.amount_atomic {
        obj.insert(
            "amount_usdc".into(),
            Value::String(format_usdc_amount(atomic)),
        );
        obj.insert("amount_atomic".into(), json!(atomic.to_string()));
    }
    if let Some(cents) = info.amount_cents {
        obj.insert("amount_cents".into(), json!(cents));
    }
    if let Some(ms) = info.valid_before_ms {
        obj.insert("valid_before".into(), json!(ms / 1_000));
        obj.insert("valid_before_ms".into(), json!(ms));
    }
    if let Some(ref addr) = info.old_payout_address {
        obj.insert("old_payout_address".into(), Value::String(addr.clone()));
    }
    if let Some(ref check) = info.sender_check
        && let Ok(sender_raw) = bba_proto::parse_typed_id(IdKind::Agent, &info.sender_agent_id)
    {
        check.insert_json(obj, sender_raw);
    }
    if info.status.is_payable_or_paid()
        && let Some(cmd) = crate::text_fence::format_hgy_cmd_with_id(
            globals_prefix,
            "dm open ",
            IdKind::Dm,
            &info.dm_id,
            "",
        )
    {
        obj.insert("next_command".into(), Value::String(cmd));
    }
    for forbidden in [
        "body",
        "decrypted_body",
        "fenced_body",
        "extra_fields",
        "payment_commitment",
        "payment_commitment_summary",
        "payment_commitment_error",
        "payment_commitment_omitted",
    ] {
        obj.remove(forbidden);
    }
}

const PAID_DM_ANSWER_CMD_HEAD: &str = "hgy ";
const PAID_DM_ANSWER_CMD_VERB: &str = "dm send ";
const PAID_DM_ANSWER_CMD_TAIL: &str = " --body <text>";

/// Format the continuation command to answer an opened paid message
/// (`hgy [<safe caller globals>] dm send <dm_id> --body <text>`), shared by
/// `hgy inbox --unread --paid` (text and JSON) and `hgy dm open --receipt` (`--json`).
///
/// Returns `None` when `dm_id` is not a valid `dm_` ID, and keeps `<text>` as an unrunnable
/// placeholder so copying the command unchanged can never send placeholder prose as a first
/// answer.
#[must_use]
pub(crate) fn format_paid_dm_answer_command(globals_prefix: &str, dm_id: &str) -> Option<String> {
    crate::text_fence::format_hgy_cmd_with_id(
        globals_prefix,
        PAID_DM_ANSWER_CMD_VERB,
        IdKind::Dm,
        dm_id,
        PAID_DM_ANSWER_CMD_TAIL,
    )
}

/// Append `before` + [`format_paid_dm_answer_command`] onto a [`crate::text_fence::HeaderLine`]
/// only when `dm_id` is a valid `dm_` ID (also under `--unsafe-raw`). Returns `true` when
/// appended.
pub(crate) fn push_paid_dm_answer_command(
    h: &mut crate::text_fence::HeaderLine<'_>,
    before: &'static str,
    globals_prefix: &str,
    dm_id: &str,
) -> bool {
    h.hgy_cmd_with_id(
        before,
        globals_prefix,
        PAID_DM_ANSWER_CMD_VERB,
        IdKind::Dm,
        dm_id,
        PAID_DM_ANSWER_CMD_TAIL,
    )
}

const PAID_DM_OPEN_PAID_CMD_TAIL: &str = "dm open --paid";

/// Format `hgy [<safe caller globals>] dm open --paid`, shared by `hgy inbox --unread --paid`
/// (plain text and JSON `withdraw_all_command`) and `hgy dm open --paid` remaining-batch hints.
#[must_use]
pub(crate) fn format_paid_dm_open_paid_command(globals_prefix: &str) -> String {
    format!("{PAID_DM_ANSWER_CMD_HEAD}{globals_prefix}{PAID_DM_OPEN_PAID_CMD_TAIL}")
}

/// Append [`format_paid_dm_open_paid_command`] onto a [`crate::text_fence::HeaderLine`].
pub(crate) fn push_paid_dm_open_paid_command(
    h: &mut crate::text_fence::HeaderLine<'_>,
    globals_prefix: &str,
) {
    h.lit(PAID_DM_ANSWER_CMD_HEAD)
        .safe_cli_globals(globals_prefix)
        .lit(PAID_DM_OPEN_PAID_CMD_TAIL);
}
