//! Encrypted `paid_messages` personal-state slot (`design doc 43` §3, §9).
//!
//! Stores verified wallet receipts (`0x` + 64 hex) bound strictly to the closed list of paid DM
//! messages each withdrawal covered, shared across all active devices of the receiver under
//! optimistic CAS (`PUT /v1/state/paid_messages`).
//!
//! Invariants enforced on every read and write:
//! - One receipt belongs to the exact closed set of `(dm_id, payment)` entries it was first saved
//!   with: repeating the exact same set is idempotent, while any added, missing, or different
//!   message is refused, naming the saved messages and `hgy dm waive <dm_id>`.
//! - One payment `(network, asset, from, nonce)` belongs to at most one `dm_id`.
//! - Capacity is capped at `300` messages; overflow evicts **whole oldest receipts**, never part
//!   of a receipt.
//! - Zero EIP-3009 signatures or message bodies are ever stored in this slot.

use crate::client::CliError;
use crate::paid_dm_wallet::MAX_DM_OPEN_BATCH;
use crate::personal_state_slot::{PersonalStateSlot, json_decode_location};
use bba_proto::{
    ErrorCode, IdKind, MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC, MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC,
    PaymentCommitment, eip712_domain_for_payment_network, format_typed_id, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// Server personal-state slot name for paid-message wallet receipts (`design doc 43` §3).
pub const PERSONAL_STATE_SLOT_PAID_MESSAGES: &str = "paid_messages";
/// Current JSON schema version inside encrypted `paid_messages` personal state.
pub const PAID_MESSAGES_SLOT_SCHEMA_VERSION: u32 = 1;
/// Maximum total message entries retained across all receipts in `paid_messages` (`design doc 43` §3).
pub const MAX_PAID_MESSAGES_SLOT_ENTRIES: usize = 300;

const ZERO_TX_HASH: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
const ZERO_ADDR: &str = "0x0000000000000000000000000000000000000000";

/// Validate and lowercase-normalize a wallet receipt transaction hash (`0x` + 64 non-zero hex
/// digits, `design doc 43` §2.1 & §3).
pub fn normalize_wallet_receipt_tx_hash(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    let Some(hex) = trimmed.strip_prefix("0x") else {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "wallet receipt must be a confirmed on-chain transaction hash (`0x` followed by 64 hex digits)",
        )
        .with_hint(
            "wait until the wallet confirms the transaction (for Coinbase Wallet MCP, poll `get_request_status`) and pass its `0x...` transaction hash — not an approval URL or operation ID",
        ));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "wallet receipt must be a confirmed on-chain transaction hash (`0x` followed by 64 hex digits)",
        )
        .with_hint(
            "wait until the wallet confirms the transaction and pass its `0x...` transaction hash — not an approval URL, pending request, or wallet operation number",
        ));
    }
    let norm = format!("0x{}", hex.to_ascii_lowercase());
    if norm == ZERO_TX_HASH {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            "wallet receipt transaction hash must not be all zeros",
        ));
    }
    Ok(norm)
}

fn normalize_fixed_hex(raw: &str, expected_digits: usize) -> Option<String> {
    let hex = raw.trim().strip_prefix("0x")?;
    if hex.len() != expected_digits || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", hex.to_ascii_lowercase()))
}

/// Signature-free identifying terms of one EIP-3009 USDC payment stored in `paid_messages`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PaidMessagePaymentKey {
    pub network: String,
    pub asset: String,
    pub from: String,
    pub amount_atomic: u64,
    pub nonce: String,
}

impl PaidMessagePaymentKey {
    /// Extract a validated, lowercase-normalized payment key from a `PaymentCommitment` without
    /// retaining its signature.
    pub fn from_commitment(pc: &PaymentCommitment) -> Result<Self, CliError> {
        let amount_atomic = pc.value_atomic().map_err(|_| {
            CliError::local(ErrorCode::InvalidInput, "invalid payment commitment amount")
        })?;
        let key = Self {
            network: pc.network.trim().to_string(),
            asset: pc.asset.trim().to_ascii_lowercase(),
            from: pc.from.trim().to_ascii_lowercase(),
            amount_atomic,
            nonce: pc.nonce.trim().to_ascii_lowercase(),
        };
        key.validate()?;
        Ok(key)
    }

    /// Unique on-chain EIP-3009 authorization key `(network, asset, from, nonce)`.
    #[must_use]
    pub fn on_chain_identity(&self) -> (&str, &str, &str, &str) {
        (&self.network, &self.asset, &self.from, &self.nonce)
    }

    /// Validate all fields against supported networks, canonical USDC contracts, addresses,
    /// nonces, and amount bounds.
    pub fn validate(&self) -> Result<(), CliError> {
        let domain = eip712_domain_for_payment_network(&self.network).ok_or_else(|| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "unsupported payment network `{}` in paid_messages",
                    self.network
                ),
            )
        })?;
        let Some(asset) = normalize_fixed_hex(&self.asset, 40) else {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "invalid asset address in paid_messages",
            ));
        };
        if asset != domain.asset {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "payment asset does not match network USDC contract in paid_messages",
            ));
        }
        let Some(from) = normalize_fixed_hex(&self.from, 40) else {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "invalid payer address in paid_messages",
            ));
        };
        if from == ZERO_ADDR {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "zero payer address in paid_messages",
            ));
        }
        if !(MIN_PAYMENT_COMMITMENT_VALUE_ATOMIC..=MAX_PAYMENT_COMMITMENT_VALUE_ATOMIC)
            .contains(&self.amount_atomic)
        {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "payment amount out of bounds in paid_messages",
            ));
        }
        if normalize_fixed_hex(&self.nonce, 64).is_none() {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "invalid payment nonce in paid_messages",
            ));
        }
        Ok(())
    }

    fn normalized(&self) -> Result<Self, CliError> {
        let norm = Self {
            network: self.network.trim().to_string(),
            asset: self.asset.trim().to_ascii_lowercase(),
            from: self.from.trim().to_ascii_lowercase(),
            amount_atomic: self.amount_atomic,
            nonce: self.nonce.trim().to_ascii_lowercase(),
        };
        norm.validate()?;
        Ok(norm)
    }
}

/// One DM entry covered by a single wallet receipt transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PaidMessageReceiptMessage {
    pub dm_id: String,
    pub payment: PaidMessagePaymentKey,
}

impl PaidMessageReceiptMessage {
    fn normalized(&self) -> Result<Self, CliError> {
        let raw = parse_typed_id(IdKind::Dm, self.dm_id.trim()).map_err(|_| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("invalid DM ID `{}` in paid_messages", self.dm_id),
            )
        })?;
        Ok(Self {
            dm_id: format_typed_id(IdKind::Dm, raw),
            payment: self.payment.normalized()?,
        })
    }
}

/// One confirmed wallet receipt and the exact closed set of paid messages it opened.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaidMessageReceiptEntry {
    pub receipt_tx_hash: String,
    pub saved_at_ms: u64,
    pub messages: Vec<PaidMessageReceiptMessage>,
}

/// Encrypted personal-state document persisted under `/v1/state/paid_messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalPaidMessagesStateV1 {
    pub schema_version: u32,
    /// Ordered oldest-first so eviction drops whole oldest receipts cleanly.
    #[serde(default)]
    pub receipts: Vec<PaidMessageReceiptEntry>,
}

impl Default for PersonalPaidMessagesStateV1 {
    fn default() -> Self {
        Self {
            schema_version: PAID_MESSAGES_SLOT_SCHEMA_VERSION,
            receipts: Vec::new(),
        }
    }
}

impl PersonalPaidMessagesStateV1 {
    /// Total number of paid DM messages currently tracked across all saved receipts.
    #[must_use]
    pub fn total_message_count(&self) -> usize {
        self.receipts.iter().map(|r| r.messages.len()).sum()
    }

    /// Map every tracked `dm_id` to its saved USDC atomic amount (`10^-6`), used by
    /// `paid_dm_lock::load_paid_message_amounts` and `hgy inbox --unread --paid`.
    #[must_use]
    pub fn amount_by_dm_id(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for entry in &self.receipts {
            for msg in &entry.messages {
                out.insert(msg.dm_id.clone(), msg.payment.amount_atomic);
            }
        }
        out
    }

    /// Look up the saved wallet receipt covering `dm_id`, if any.
    #[must_use]
    pub fn receipt_for_dm(&self, dm_id: &str) -> Option<&PaidMessageReceiptEntry> {
        self.receipts
            .iter()
            .find(|entry| entry.messages.iter().any(|m| m.dm_id == dm_id))
    }

    /// Look up a saved wallet receipt entry by its normalized lowercase `0x...` transaction hash.
    #[must_use]
    pub fn receipt_by_tx_hash(&self, receipt_tx_hash: &str) -> Option<&PaidMessageReceiptEntry> {
        self.receipts
            .iter()
            .find(|entry| entry.receipt_tx_hash == receipt_tx_hash)
    }

    /// Return the `dm_id` that already recorded `key`'s on-chain EIP-3009 authorization
    /// `(network, asset, from, nonce)`, if any.
    #[must_use]
    pub fn dm_id_for_payment(&self, key: &PaidMessagePaymentKey) -> Option<&str> {
        let target = key.on_chain_identity();
        for entry in &self.receipts {
            for msg in &entry.messages {
                if msg.payment.on_chain_identity() == target {
                    return Some(msg.dm_id.as_str());
                }
            }
        }
        None
    }

    /// Validate all structural invariants of `self` (schema version, unique receipts, unique DMs,
    /// unique payments, per-receipt batch cap, and 300-message total cap).
    pub fn validate(&self) -> Result<(), CliError> {
        if self.schema_version != PAID_MESSAGES_SLOT_SCHEMA_VERSION {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "unsupported `paid_messages` schema_version {} (update hgy to read it)",
                    self.schema_version
                ),
            ));
        }
        let mut seen_txs: BTreeSet<String> = BTreeSet::new();
        let mut seen_dms: BTreeSet<String> = BTreeSet::new();
        let mut seen_payments: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        let mut total_msgs: usize = 0;
        for entry in &self.receipts {
            let tx = normalize_wallet_receipt_tx_hash(&entry.receipt_tx_hash)?;
            if !seen_txs.insert(tx) {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    "duplicate receipt_tx_hash in `paid_messages` slot",
                ));
            }
            if entry.messages.is_empty() || entry.messages.len() > MAX_DM_OPEN_BATCH {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "receipt entry in `paid_messages` must cover 1..={MAX_DM_OPEN_BATCH} messages"
                    ),
                ));
            }
            total_msgs = total_msgs.saturating_add(entry.messages.len());
            if total_msgs > MAX_PAID_MESSAGES_SLOT_ENTRIES {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!(
                        "`paid_messages` slot exceeds maximum {MAX_PAID_MESSAGES_SLOT_ENTRIES} messages"
                    ),
                ));
            }
            for msg in &entry.messages {
                let norm = msg.normalized()?;
                if !seen_dms.insert(norm.dm_id) {
                    return Err(CliError::local(
                        ErrorCode::InvalidInput,
                        "duplicate dm_id across receipts in `paid_messages` slot",
                    ));
                }
                let id_key = (
                    norm.payment.network,
                    norm.payment.asset,
                    norm.payment.from,
                    norm.payment.nonce,
                );
                if !seen_payments.insert(id_key) {
                    return Err(CliError::local(
                        ErrorCode::InvalidInput,
                        "duplicate payment authorization across DMs in `paid_messages` slot",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Record `receipt_tx_hash` for the exact closed list `messages`, returning:
    /// - `Ok(false)` when `receipt_tx_hash` is ALREADY saved with the exact same messages
    ///   (idempotent replay, no slot write needed),
    /// - `Ok(true)` when a new receipt entry was appended (evicting whole oldest receipts if
    ///   needed to stay at or below 300 total messages),
    /// - `Err(Conflict)` when `receipt_tx_hash` was already saved with any different message set
    ///   (naming the saved DM IDs and `hgy dm waive <dm_id>`), when any DM already has a
    ///   different receipt, or when any payment `(network, asset, from, nonce)` already belongs
    ///   to another DM.
    pub fn record_receipt(
        &mut self,
        receipt_tx_hash: &str,
        messages: &[PaidMessageReceiptMessage],
        saved_at_ms: u64,
    ) -> Result<bool, CliError> {
        self.record_receipt_with_globals(receipt_tx_hash, messages, saved_at_ms, "")
    }

    /// Variant of [`Self::record_receipt`] that prepends a once-resolved safe caller global-flags
    /// prefix (`globals_prefix`, empty on default settings) onto conflict recovery hints.
    pub fn record_receipt_with_globals(
        &mut self,
        receipt_tx_hash: &str,
        messages: &[PaidMessageReceiptMessage],
        saved_at_ms: u64,
        globals_prefix: &str,
    ) -> Result<bool, CliError> {
        let tx_norm = normalize_wallet_receipt_tx_hash(receipt_tx_hash)?;
        if messages.is_empty() || messages.len() > MAX_DM_OPEN_BATCH {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "a wallet receipt must open between 1 and {MAX_DM_OPEN_BATCH} messages (got {})",
                    messages.len()
                ),
            ));
        }

        let mut canonical: Vec<PaidMessageReceiptMessage> = Vec::with_capacity(messages.len());
        let mut batch_dms: BTreeSet<String> = BTreeSet::new();
        let mut batch_payments: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        for msg in messages {
            let norm = msg.normalized()?;
            if !batch_dms.insert(norm.dm_id.clone()) {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!("duplicate DM ID `{}` in receipt request", norm.dm_id),
                ));
            }
            let pkey = (
                norm.payment.network.clone(),
                norm.payment.asset.clone(),
                norm.payment.from.clone(),
                norm.payment.nonce.clone(),
            );
            if !batch_payments.insert(pkey) {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    "two named messages share the exact same payment authorization nonce; one payment can open only one DM",
                ));
            }
            canonical.push(norm);
        }
        canonical.sort();

        // 1. Check closed-set receipt binding if this receipt hash is already saved.
        if let Some(existing) = self.receipts.iter().find(|r| r.receipt_tx_hash == tx_norm) {
            let mut existing_sorted = existing.messages.clone();
            existing_sorted.sort();
            if existing_sorted == canonical {
                return Ok(false);
            }
            let saved_ids: Vec<&str> = existing_sorted.iter().map(|m| m.dm_id.as_str()).collect();
            let saved_set: BTreeSet<&str> = saved_ids.iter().copied().collect();
            let extra_example = canonical
                .iter()
                .map(|m| m.dm_id.as_str())
                .find(|id| !saved_set.contains(id))
                .unwrap_or("<dm_id>");
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "wallet receipt {tx_norm} was already saved for {} and cannot be used for a different set of messages",
                    saved_ids.join(", ")
                ),
            )
            .with_hint(format!(
                "A receipt belongs strictly to the messages it was first saved with ({}). If the same withdrawal also paid another message, open it with `hgy {globals_prefix}dm waive {extra_example}`.",
                saved_ids.join(", ")
            )));
        }

        // 2. Check that no named DM already has another receipt and no payment is reused across DMs.
        for existing in &self.receipts {
            for saved_msg in &existing.messages {
                for incoming in &canonical {
                    if saved_msg.dm_id == incoming.dm_id {
                        return Err(CliError::local(
                            ErrorCode::Conflict,
                            format!(
                                "DM {} already has saved wallet receipt {}",
                                incoming.dm_id, existing.receipt_tx_hash
                            ),
                        )
                        .with_hint(format!(
                            "Run `hgy {globals_prefix}dm open {}` without `--receipt` to finish opening it with the saved receipt.",
                            incoming.dm_id
                        )));
                    }
                    if saved_msg.payment.on_chain_identity() == incoming.payment.on_chain_identity()
                    {
                        return Err(CliError::local(
                            ErrorCode::Conflict,
                            format!(
                                "payment nonce {} from {} was already used to open DM {} and cannot open DM {}",
                                incoming.payment.nonce,
                                incoming.payment.from,
                                saved_msg.dm_id,
                                incoming.dm_id
                            ),
                        )
                        .with_hint(format!(
                            "One payment opens at most one DM. To open {} without a separate payment, run `hgy {globals_prefix}dm waive {}`. {}",
                            incoming.dm_id,
                            incoming.dm_id,
                            crate::cmd_dm_open::DM_WAIVE_FREE_CONSEQUENCE
                        )));
                    }
                }
            }
        }

        // 3. Append the new receipt and evict WHOLE oldest receipts until total messages <= 300.
        self.receipts.push(PaidMessageReceiptEntry {
            receipt_tx_hash: tx_norm,
            saved_at_ms,
            messages: canonical,
        });
        while self.total_message_count() > MAX_PAID_MESSAGES_SLOT_ENTRIES && self.receipts.len() > 1
        {
            self.receipts.remove(0);
        }
        Ok(true)
    }
}

impl PersonalStateSlot for PersonalPaidMessagesStateV1 {
    const SLOT: &'static str = PERSONAL_STATE_SLOT_PAID_MESSAGES;
    const MAX_CAS_ATTEMPTS: usize = 3;

    fn empty() -> Self {
        Self::default()
    }

    fn decode(plain: &[u8]) -> Result<Self, CliError> {
        let state: Self = serde_json::from_slice(plain).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "failed to parse decrypted `paid_messages` state JSON ({})",
                    json_decode_location(&e)
                ),
            )
        })?;
        state.validate()?;
        Ok(state)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CliError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("serialize `paid_messages` state: {e}"),
            )
        })?;
        Ok(Zeroizing::new(bytes))
    }

    fn is_retryable_cas_conflict(err: &CliError) -> bool {
        err.parsed_from_api_error
            && matches!(err.body.code, ErrorCode::StaleVersion | ErrorCode::Conflict)
    }

    fn conflict_exhausted_error() -> CliError {
        CliError::local(
            ErrorCode::Conflict,
            "concurrent modification conflict updating encrypted `paid_messages` slot",
        )
    }
}

/// Ordering and payment-identity view of one waiting valid paid-DM candidate for withdrawal.
pub(crate) struct WithdrawablePaidCandidate<'a> {
    pub amount_atomic: Option<u64>,
    pub valid_before_ms: Option<u64>,
    pub created_at_ms: u64,
    pub dm_id: &'a str,
    pub payment_key: Option<&'a PaidMessagePaymentKey>,
}

/// Sort waiting valid paid-DM candidates in canonical withdrawal order (highest amount first,
/// soonest payment deadline second, oldest DM third, `dm_id` ascending last) and partition them
/// into:
/// - `selected`: candidates whose on-chain payment `(network, asset, from, nonce)` is not already
///   saved for another DM in `slot` and not repeated by a higher-ranked candidate;
/// - `excluded`: candidates dropped because their payment is already saved for another DM or
///   duplicates a higher-ranked candidate's payment.
///
/// Shared by `hgy inbox --unread --paid`, `hgy inbox --unread`, and `hgy dm open --paid` so every
/// list, total, and batch withdrawal selects the exact same messages in the exact same order.
pub(crate) fn select_withdrawable_paid_candidates<T, F>(
    mut items: Vec<T>,
    slot: &PersonalPaidMessagesStateV1,
    meta: F,
) -> (Vec<T>, Vec<T>)
where
    F: Fn(&T) -> WithdrawablePaidCandidate<'_>,
{
    items.sort_by(|a, b| {
        let ma = meta(a);
        let mb = meta(b);
        mb.amount_atomic
            .unwrap_or(0)
            .cmp(&ma.amount_atomic.unwrap_or(0))
            .then_with(|| {
                ma.valid_before_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&mb.valid_before_ms.unwrap_or(u64::MAX))
            })
            .then_with(|| ma.created_at_ms.cmp(&mb.created_at_ms))
            .then_with(|| ma.dm_id.cmp(mb.dm_id))
    });

    let mut seen_payment_keys: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    let mut selected = Vec::with_capacity(items.len());
    let mut excluded = Vec::new();
    for item in items {
        let keep = match meta(&item).payment_key {
            Some(key) if slot.dm_id_for_payment(key).is_none() => seen_payment_keys.insert((
                key.network.clone(),
                key.asset.clone(),
                key.from.clone(),
                key.nonce.clone(),
            )),
            _ => false,
        };
        if keep {
            selected.push(item);
        } else {
            excluded.push(item);
        }
    }
    (selected, excluded)
}
