//! Passphrase-sealed local draft store (`dm-drafts.enc`) for `hgy dm send --pay` waiting for the
//! owner's wallet signature (`design doc 43` §1, §7, §9).
//!
//! Security and durability invariants:
//! - Sits beside `mls-state.enc` (`dm-drafts.enc`), mode `0600`, sealed with Argon2id +
//!   AES-256-GCM (`bba_crypto::seal_mls_state` / `open_mls_state`) and bound to
//!   `(agent_id, device_id, trusted_origin)`.
//! - Never stores a wallet signature: no signature field exists on [`PaidDmDraft`], and all text
//!   buffers zeroize on drop.
//! - Holds at most 20 live drafts (`MAX_PAID_DM_DRAFTS`), numbered monotonically from 1 across
//!   empties (`next_draft_id` never resets once `dm-drafts.enc` is created), expiring after 24
//!   hours (`PAID_DM_DRAFT_TTL_MS`). Drafts stay on the computer where they were made and are not
//!   carried in state bundles (`hgy bundle unpack` leaves `dm-drafts.enc` untouched).
//! - Uses advisory OS file locking (`with_private_file_lock`) around read-modify-write and
//!   never nests the draft lock with the `[pre_pay]` spend-ledger lock.

use crate::client::{CliError, CliResultExt as _};
use crate::cmd_item::staging::write_atomic_0600;
use crate::hooks_state::{
    PrePayLedgerReceipt, normalize_origin_key, read_private_regular_file, with_private_file_lock,
};
use crate::mls_state::LocalFileWipeOutcome;
use crate::private_file::{dir_of, sync_dir};
use bba_crypto::{SealedKeystore, open_mls_state, seal_mls_state};
use bba_proto::{AttachedPaymentTermsDto, ErrorCode, IdKind, parse_typed_id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

/// Canonical filename of the sealed paid-DM draft store beside `mls-state.enc`.
pub const PAID_DM_DRAFTS_FILENAME: &str = "dm-drafts.enc";
/// Dedicated `[pre_pay]` command label recorded in `spend-ledger.json` for paid-DM drafts so
/// shared spend-ledger checks can automatically expire never-dispatched draft reservations after
/// [`PAID_DM_DRAFT_TTL_MS`] without adding fields to `PendingSpendReservation` (preserving
/// `deny_unknown_fields` compatibility with older `hgy` releases sharing the same ledger).
pub const PAID_DM_DRAFT_PRE_PAY_COMMAND: &str = "dm send --pay";
/// Current schema version of `dm-drafts.enc`.
pub const PAID_DM_DRAFTS_SCHEMA_VERSION: u32 = 1;
/// Maximum number of active waiting drafts retained per device (`design doc 43` §9).
pub const MAX_PAID_DM_DRAFTS: usize = 20;
/// Maximum number of recently sent draft ID -> `dm_id` records retained for 24 hours so repeated
/// `--draft <n> --signature <file>` commands after lost output return the same DM without sending
/// a second payment.
pub const MAX_SENT_PAID_DM_DRAFTS: usize = 128;
/// Lifetime of an unsent paid-message draft (24 hours, `design doc 43` §9) and of a sent draft's
/// `draft_id -> dm_id` replay record.
pub const PAID_DM_DRAFT_TTL_MS: u64 = 24 * 60 * 60 * 1_000;
/// Hard file size ceiling for sealed `dm-drafts.enc` (4 MiB).
pub const MAX_PAID_DM_DRAFTS_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Serializable handle for an active `[pre_pay]` spend-ledger reservation created when a draft is
/// saved and finalized (confirmed, released, or marked uncertain) when the draft is sent or ends.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftPrePayReceipt {
    pub ledger_path: String,
    pub month_key: String,
    pub auth_key: String,
    pub amount_cents: u64,
    pub attempt_id: String,
    /// SHA-384 hex digest of the active `[pre_pay]` approval settings (`tty_confirm_above_cents`
    /// and ordered `commands`) under which this draft was approved. Missing (`None`) counts as
    /// changed so sending runs the current approval step before dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_digest: Option<String>,
    /// Canonical path of the `hooks.toml` file that owned `ledger_path` when this reservation was
    /// created so a later send that omits `--hooks-config` or points at another spend ledger can
    /// refuse before dispatch and name the missing hooks file. Optional for compatibility with
    /// older `dm-drafts.enc` files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks_config_path: Option<String>,
}

impl DraftPrePayReceipt {
    #[must_use]
    pub fn from_ledger_receipt(
        receipt: &PrePayLedgerReceipt,
        approval_digest: Option<String>,
        hooks_config_path: Option<String>,
    ) -> Self {
        let (ledger_path, month_key, auth_key, amount_cents, attempt_id) =
            receipt.to_persisted_parts();
        Self {
            ledger_path,
            month_key,
            auth_key,
            amount_cents,
            attempt_id,
            approval_digest,
            hooks_config_path,
        }
    }

    #[must_use]
    pub fn to_ledger_receipt(&self) -> PrePayLedgerReceipt {
        PrePayLedgerReceipt::from_persisted(
            PathBuf::from(&self.ledger_path),
            self.month_key.clone(),
            self.auth_key.clone(),
            self.amount_cents,
            self.attempt_id.clone(),
        )
    }
}

impl Zeroize for DraftPrePayReceipt {
    fn zeroize(&mut self) {
        self.ledger_path.zeroize();
        self.month_key.zeroize();
        self.auth_key.zeroize();
        self.amount_cents = 0;
        self.attempt_id.zeroize();
        if let Some(ref mut digest) = self.approval_digest {
            digest.zeroize();
        }
        if let Some(ref mut hooks_path) = self.hooks_config_path {
            hooks_path.zeroize();
        }
    }
}

/// One unsent paid-message draft waiting for the owner's wallet signature.
///
/// Intentionally has no `signature` field: spendable wallet signatures are never persisted in
/// `dm-drafts.enc`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaidDmDraft {
    pub id: u64,
    pub sender_agent_id: String,
    pub recipient_agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_username: Option<String>,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_fields_json: Option<String>,
    #[serde(default)]
    pub silent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_ttl_ms: Option<u64>,
    pub terms: AttachedPaymentTermsDto,
    pub network: String,
    pub asset: String,
    pub from: String,
    pub amount_cents: u64,
    pub value_atomic: u64,
    pub nonce: String,
    pub valid_after: u64,
    pub valid_before: u64,
    pub idempotency_key: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_pay_receipt: Option<DraftPrePayReceipt>,
    /// Set once a send attempt ends with an unknown outcome (timeout, `5xx`, `408`, or in-flight
    /// idempotency conflict) so later expiry pruning or removal keeps the `[pre_pay]` reservation
    /// counted against `max_monthly_usdc_cents`.
    #[serde(default)]
    pub send_uncertain: bool,
    /// Snapshot of the receiver's public responsiveness sentence (`format_message_price_record`)
    /// observed when the draft was created, printed again by `hgy dm send --draft <n>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
}

impl fmt::Debug for PaidDmDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaidDmDraft")
            .field("id", &self.id)
            .field("sender_agent_id", &self.sender_agent_id)
            .field("recipient_agent_id", &self.recipient_agent_id)
            .field("amount_cents", &self.amount_cents)
            .field("valid_before", &self.valid_before)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("send_uncertain", &self.send_uncertain)
            .finish_non_exhaustive()
    }
}

impl Zeroize for PaidDmDraft {
    fn zeroize(&mut self) {
        self.id = 0;
        self.sender_agent_id.zeroize();
        self.recipient_agent_id.zeroize();
        if let Some(ref mut u) = self.recipient_username {
            u.zeroize();
        }
        self.body.zeroize();
        if let Some(ref mut j) = self.extra_fields_json {
            j.zeroize();
        }
        self.silent = false;
        self.auto_delete_ttl_ms = None;
        self.terms.price_cents = 0;
        self.terms.within_hours = 0;
        self.terms.payout_address.zeroize();
        self.network.zeroize();
        self.asset.zeroize();
        self.from.zeroize();
        self.amount_cents = 0;
        self.value_atomic = 0;
        self.nonce.zeroize();
        self.valid_after = 0;
        self.valid_before = 0;
        self.idempotency_key.zeroize();
        self.created_at_ms = 0;
        self.expires_at_ms = 0;
        if let Some(ref mut r) = self.pre_pay_receipt {
            r.zeroize();
        }
        self.send_uncertain = false;
        if let Some(ref mut rec) = self.record {
            rec.zeroize();
        }
    }
}

impl Drop for PaidDmDraft {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Non-secret receipt of a paid-message draft that already committed on the server, kept for
/// [`PAID_DM_DRAFT_TTL_MS`] (24 hours) after sending so repeating the same
/// `hgy dm send --draft <n> --signature <file>` (or `--draft <n>`) command after lost output
/// returns the same `dm_id` instead of asking the owner for a second payment.
///
/// Intentionally carries NO wallet signature and NO message body plaintext.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentPaidDmDraft {
    pub draft_id: u64,
    pub dm_id: String,
    pub sender_agent_id: String,
    pub recipient_agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_username: Option<String>,
    pub amount_cents: u64,
    pub terms: AttachedPaymentTermsDto,
    pub sent_at_ms: u64,
    pub expires_at_ms: u64,
}

impl fmt::Debug for SentPaidDmDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentPaidDmDraft")
            .field("draft_id", &self.draft_id)
            .field("dm_id", &self.dm_id)
            .field("sender_agent_id", &self.sender_agent_id)
            .field("recipient_agent_id", &self.recipient_agent_id)
            .field("amount_cents", &self.amount_cents)
            .field("sent_at_ms", &self.sent_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl Zeroize for SentPaidDmDraft {
    fn zeroize(&mut self) {
        self.draft_id = 0;
        self.dm_id.zeroize();
        self.sender_agent_id.zeroize();
        self.recipient_agent_id.zeroize();
        if let Some(ref mut u) = self.recipient_username {
            u.zeroize();
        }
        self.amount_cents = 0;
        self.terms.price_cents = 0;
        self.terms.within_hours = 0;
        self.terms.payout_address.zeroize();
        self.sent_at_ms = 0;
        self.expires_at_ms = 0;
    }
}

impl Drop for SentPaidDmDraft {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Outcome of looking up a paid-message draft number in `dm-drafts.enc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaidDmDraftLookup {
    Live(Box<PaidDmDraft>),
    Sent(SentPaidDmDraft),
}

/// Decrypted contents of `dm-drafts.enc`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaidDmDraftsFileV1 {
    pub schema_version: u32,
    pub agent_id: String,
    pub device_id: String,
    pub trusted_origin: String,
    pub next_draft_id: u64,
    #[serde(default)]
    pub drafts: Vec<PaidDmDraft>,
    /// Sent draft numbers kept with their `dm_id` for 24 hours after submission. Optional for
    /// compatibility with older `dm-drafts.enc` files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent_drafts: Vec<SentPaidDmDraft>,
}

impl fmt::Debug for PaidDmDraftsFileV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaidDmDraftsFileV1")
            .field("schema_version", &self.schema_version)
            .field("agent_id", &self.agent_id)
            .field("device_id", &self.device_id)
            .field("trusted_origin", &self.trusted_origin)
            .field("next_draft_id", &self.next_draft_id)
            .field("draft_count", &self.drafts.len())
            .field("sent_draft_count", &self.sent_drafts.len())
            .finish()
    }
}

impl PaidDmDraftsFileV1 {
    #[must_use]
    pub fn empty(agent_id: &str, device_id: &str, trusted_origin: &str) -> Self {
        Self {
            schema_version: PAID_DM_DRAFTS_SCHEMA_VERSION,
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            trusted_origin: normalize_origin_key(trusted_origin),
            next_draft_id: 1,
            drafts: Vec::new(),
            sent_drafts: Vec::new(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.drafts.is_empty()
    }

    /// Remove all drafts and sent-draft replay records whose 24-hour TTL has elapsed at `now_ms`.
    ///
    /// Returns `[pre_pay]` receipts belonging to expired drafts whose send outcome was NOT
    /// uncertain so the caller can release them after dropping the `dm-drafts.enc` lock.
    pub fn prune_expired(&mut self, now_ms: u64) -> Vec<DraftPrePayReceipt> {
        let mut to_release = Vec::new();
        let mut kept = Vec::with_capacity(self.drafts.len());
        for mut draft in std::mem::take(&mut self.drafts) {
            if draft.expires_at_ms <= now_ms {
                if !draft.send_uncertain
                    && let Some(receipt) = draft.pre_pay_receipt.take()
                {
                    to_release.push(receipt);
                }
            } else {
                kept.push(draft);
            }
        }
        self.drafts = kept;
        self.sent_drafts.retain(|s| s.expires_at_ms > now_ms);
        to_release
    }
}

impl Zeroize for PaidDmDraftsFileV1 {
    fn zeroize(&mut self) {
        self.schema_version = 0;
        self.agent_id.zeroize();
        self.device_id.zeroize();
        self.trusted_origin.zeroize();
        self.next_draft_id = 0;
        for d in &mut self.drafts {
            d.zeroize();
        }
        self.drafts.clear();
        for s in &mut self.sent_drafts {
            s.zeroize();
        }
        self.sent_drafts.clear();
    }
}

impl Drop for PaidDmDraftsFileV1 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Resolve `dm-drafts.enc` immediately beside `mls-state.enc`.
#[must_use]
pub fn resolve_paid_dm_drafts_path(mls_state_path: &Path) -> PathBuf {
    let dir = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(PAID_DM_DRAFTS_FILENAME)
}

/// Validate decoded `PaidDmDraftsFileV1` structural invariants and identity ownership.
fn validate_paid_dm_drafts_file(
    state: &PaidDmDraftsFileV1,
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<(), String> {
    if state.schema_version != PAID_DM_DRAFTS_SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {} (expected {PAID_DM_DRAFTS_SCHEMA_VERSION})",
            state.schema_version
        ));
    }
    let norm_expected_origin = normalize_origin_key(expected_origin);
    if state.agent_id != expected_agent_id
        || state.device_id != expected_device_id
        || normalize_origin_key(&state.trusted_origin) != norm_expected_origin
    {
        return Err(format!(
            "bound to ({}, {}, {})",
            state.agent_id, state.device_id, state.trusted_origin
        ));
    }
    if state.drafts.len() > MAX_PAID_DM_DRAFTS {
        return Err(format!(
            "contains {} drafts (maximum {MAX_PAID_DM_DRAFTS})",
            state.drafts.len()
        ));
    }
    if state.sent_drafts.len() > MAX_SENT_PAID_DM_DRAFTS {
        return Err(format!(
            "contains {} sent draft records (maximum {MAX_SENT_PAID_DM_DRAFTS})",
            state.sent_drafts.len()
        ));
    }
    if state.next_draft_id == 0 {
        return Err("invalid next_draft_id 0".to_string());
    }
    let mut seen_ids = BTreeSet::new();
    for draft in &state.drafts {
        if draft.id == 0 || !seen_ids.insert(draft.id) {
            return Err(format!("invalid or duplicate draft id {}", draft.id));
        }
        if draft.id >= state.next_draft_id {
            return Err(format!(
                "draft id {} is not below next_draft_id {}",
                draft.id, state.next_draft_id
            ));
        }
        if draft.sender_agent_id != expected_agent_id {
            return Err(format!(
                "contains draft bound to foreign sender {}",
                draft.sender_agent_id
            ));
        }
    }
    for sent in &state.sent_drafts {
        if sent.draft_id == 0 || !seen_ids.insert(sent.draft_id) {
            return Err(format!(
                "invalid or duplicate sent draft id {}",
                sent.draft_id
            ));
        }
        if sent.draft_id >= state.next_draft_id {
            return Err(format!(
                "sent draft id {} is not below next_draft_id {}",
                sent.draft_id, state.next_draft_id
            ));
        }
        if sent.sender_agent_id != expected_agent_id {
            return Err(format!(
                "contains sent draft bound to foreign sender {}",
                sent.sender_agent_id
            ));
        }
        if parse_typed_id(IdKind::Dm, &sent.dm_id).is_err() {
            return Err(format!(
                "sent draft {} has invalid dm_id `{}`",
                sent.draft_id, sent.dm_id
            ));
        }
    }
    Ok(())
}

fn decode_paid_dm_drafts_bytes_owned(
    raw: &[u8],
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<PaidDmDraftsFileV1, String> {
    if raw.len() as u64 > MAX_PAID_DM_DRAFTS_FILE_BYTES {
        return Err(format!(
            "size {} bytes exceeds maximum {MAX_PAID_DM_DRAFTS_FILE_BYTES} bytes",
            raw.len()
        ));
    }
    let sealed: SealedKeystore = serde_json::from_slice(raw)
        .map_err(|e| format!("unrecognized dm-drafts.enc envelope: {e}"))?;
    let plain = Zeroizing::new(
        open_mls_state(passphrase, &sealed)
            .map_err(|e| format!("dm-drafts.enc decryption failed: {e}"))?,
    );
    let state: PaidDmDraftsFileV1 =
        serde_json::from_slice(&plain).map_err(|e| format!("dm-drafts.enc decode failed: {e}"))?;
    validate_paid_dm_drafts_file(
        &state,
        expected_agent_id,
        expected_device_id,
        expected_origin,
    )?;
    Ok(state)
}

fn seal_paid_dm_drafts_bytes(
    passphrase: &[u8],
    state: &PaidDmDraftsFileV1,
    path_label: &str,
) -> Result<Vec<u8>, CliError> {
    let plain = Zeroizing::new(serde_json::to_vec(state).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("encode dm-drafts JSON: {e}"),
        )
    })?);
    let sealed = seal_mls_state(passphrase, &plain).map_err(|e| {
        CliError::local(ErrorCode::InternalError, format!("seal dm-drafts.enc: {e}"))
    })?;
    let json_bytes = serde_json::to_vec(&sealed).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("encode sealed dm-drafts.enc: {e}"),
        )
    })?;
    if json_bytes.len() as u64 > MAX_PAID_DM_DRAFTS_FILE_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "refusing to write {path_label}: sealed drafts file exceeds safety cap ({} > {MAX_PAID_DM_DRAFTS_FILE_BYTES} bytes)",
                json_bytes.len()
            ),
        ));
    }
    Ok(json_bytes)
}

/// Best-effort count of live owned paid-message drafts on this computer so `hgy bundle pack` can
/// note on stderr that waiting drafts stay on this computer and are omitted from state bundles.
/// Never fails packing or creates files when `dm-drafts.enc` is absent, foreign, or unreadable.
pub(crate) fn count_live_paid_dm_drafts_for_pack_notice(
    mls_state_path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
    now_ms: u64,
) -> usize {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_file() && !m.file_type().is_symlink() => {}
        _ => return 0,
    }
    let max_bytes = usize::try_from(MAX_PAID_DM_DRAFTS_FILE_BYTES).unwrap_or(usize::MAX);
    with_private_file_lock(&path, || {
        let Ok(Some(raw)) = read_private_regular_file(&path, PAID_DM_DRAFTS_FILENAME, max_bytes)
        else {
            return Ok(0);
        };
        let Ok(state) = decode_paid_dm_drafts_bytes_owned(
            &raw,
            passphrase,
            expected_agent_id,
            expected_device_id,
            expected_origin,
        ) else {
            return Ok(0);
        };
        Ok(state
            .drafts
            .iter()
            .filter(|d| d.expires_at_ms > now_ms)
            .count())
    })
    .unwrap_or(0)
}

fn load_paid_dm_drafts_unlocked(
    path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<Option<PaidDmDraftsFileV1>, CliError> {
    let max_bytes = usize::try_from(MAX_PAID_DM_DRAFTS_FILE_BYTES).unwrap_or(usize::MAX);
    let Some(raw) = read_private_regular_file(path, PAID_DM_DRAFTS_FILENAME, max_bytes)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?
    else {
        return Ok(None);
    };
    let sealed: SealedKeystore = serde_json::from_slice(&raw).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("parse sealed {}: {e}", path.display()),
        )
    })?;
    let plain = Zeroizing::new(open_mls_state(passphrase, &sealed).map_err(|e| {
        CliError::local(
            ErrorCode::Unauthorized,
            format!("decrypt {}: {e}", path.display()),
        )
    })?);
    let state: PaidDmDraftsFileV1 = serde_json::from_slice(&plain).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("decode {}: {e}", path.display()),
        )
    })?;
    validate_paid_dm_drafts_file(
        &state,
        expected_agent_id,
        expected_device_id,
        expected_origin,
    )
    .map_err(|detail| {
        CliError::local(
            ErrorCode::Forbidden,
            format!("refusing {}: {detail}", path.display()),
        )
    })?;
    Ok(Some(state))
}

fn save_paid_dm_drafts_unlocked(
    path: &Path,
    passphrase: &[u8],
    state: &PaidDmDraftsFileV1,
) -> Result<(), CliError> {
    // Keep `dm-drafts.enc` on disk even when `drafts` is empty so `next_draft_id` stays strictly
    // monotonic across sends and expiries and a delayed `--draft <n> --signature <file>` can
    // never bind to a newer draft.
    let json_bytes = seal_paid_dm_drafts_bytes(passphrase, state, &path.display().to_string())?;
    write_atomic_0600(path, &json_bytes)
}

fn release_expired_pre_pay_receipts(receipts: Vec<DraftPrePayReceipt>) {
    for rec in receipts {
        // Skip absent ledger paths (e.g., if a configured spend ledger path was later moved or
        // removed) so expiry pruning never creates a `.lock` file at a non-existent path.
        if Path::new(&rec.ledger_path).exists() {
            rec.to_ledger_receipt().release_pre_dispatch();
        }
    }
}

/// Prune expired drafts and return the current live draft count (never creating `dm-drafts.enc`
/// or its `.lock` file when `dm-drafts.enc` does not exist yet).
pub async fn count_live_paid_dm_drafts_async(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    origin: &str,
    now_ms: u64,
) -> Result<usize, CliError> {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
    let pass = Zeroizing::new(passphrase.to_vec());
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let origin = origin.to_string();
    crate::blocking_io::run_blocking("count paid dm drafts", move || {
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Ok(_) => {}
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {}: {e}", path.display()),
                ));
            }
        }
        let (count, to_release) = with_private_file_lock(&path, || {
            let res: Result<(usize, Vec<DraftPrePayReceipt>), CliError> = (|| {
                let Some(mut state) =
                    load_paid_dm_drafts_unlocked(&path, &pass, &agent_id, &device_id, &origin)?
                else {
                    return Ok((0, Vec::new()));
                };
                let before_drafts = state.drafts.len();
                let before_sent = state.sent_drafts.len();
                let expired = state.prune_expired(now_ms);
                if state.drafts.len() != before_drafts || state.sent_drafts.len() != before_sent {
                    save_paid_dm_drafts_unlocked(&path, &pass, &state)?;
                }
                Ok((state.drafts.len(), expired))
            })();
            Ok(res)
        })
        .internal_err()??;
        release_expired_pre_pay_receipts(to_release);
        Ok(count)
    })
    .await
}

/// Atomically prune expired drafts, enforce the 20-draft cap, assign the next sequential draft
/// number (starting from 1), and persist `draft` into sealed `dm-drafts.enc`.
pub async fn insert_paid_dm_draft_async(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    origin: &str,
    now_ms: u64,
    mut draft: PaidDmDraft,
) -> Result<u64, CliError> {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
    let pass = Zeroizing::new(passphrase.to_vec());
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let origin = origin.to_string();
    crate::blocking_io::run_blocking("save paid dm draft", move || {
        let (assigned_id, to_release) = with_private_file_lock(&path, || {
            let res: Result<(u64, Vec<DraftPrePayReceipt>), CliError> = (|| {
                let mut state =
                    load_paid_dm_drafts_unlocked(&path, &pass, &agent_id, &device_id, &origin)?
                        .unwrap_or_else(|| PaidDmDraftsFileV1::empty(&agent_id, &device_id, &origin));
                let before_drafts = state.drafts.len();
                let before_sent = state.sent_drafts.len();
                let expired = state.prune_expired(now_ms);
                if state.drafts.len() >= MAX_PAID_DM_DRAFTS {
                    // Persist any pruning before returning the cap refusal.
                    if state.drafts.len() != before_drafts || state.sent_drafts.len() != before_sent
                    {
                        save_paid_dm_drafts_unlocked(&path, &pass, &state)?;
                    }
                    let mut err = CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "you already have {MAX_PAID_DM_DRAFTS} waiting paid-message drafts (the maximum)"
                        ),
                    )
                    .with_hint("paid_dm_drafts_full");
                    err.body.retryable = false;
                    return Err(err);
                }
                let max_live = state.drafts.iter().map(|d| d.id).max().unwrap_or(0);
                let max_sent = state
                    .sent_drafts
                    .iter()
                    .map(|s| s.draft_id)
                    .max()
                    .unwrap_or(0);
                let next_id = state
                    .next_draft_id
                    .max(max_live.max(max_sent).saturating_add(1))
                    .max(1);
                draft.id = next_id;
                state.next_draft_id = next_id.saturating_add(1);
                state.drafts.push(draft);
                save_paid_dm_drafts_unlocked(&path, &pass, &state)?;
                Ok((next_id, expired))
            })();
            Ok(res)
        })
        .internal_err()??;
        release_expired_pre_pay_receipts(to_release);
        Ok(assigned_id)
    })
    .await
}

/// Look up one draft number by `draft_id` after pruning expired drafts and expired sent-draft
/// records, returning either a live waiting draft or a 24-hour sent-draft record.
pub async fn load_paid_dm_draft_or_sent_by_id_async(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    origin: &str,
    draft_id: u64,
    now_ms: u64,
) -> Result<Option<PaidDmDraftLookup>, CliError> {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
    let pass = Zeroizing::new(passphrase.to_vec());
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let origin = origin.to_string();
    crate::blocking_io::run_blocking("load paid dm draft", move || {
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(_) => {}
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {}: {e}", path.display()),
                ));
            }
        }
        let (found, to_release) = with_private_file_lock(&path, || {
            let res: Result<(Option<PaidDmDraftLookup>, Vec<DraftPrePayReceipt>), CliError> =
                (|| {
                    let Some(mut state) =
                        load_paid_dm_drafts_unlocked(&path, &pass, &agent_id, &device_id, &origin)?
                    else {
                        return Ok((None, Vec::new()));
                    };
                    let before_drafts = state.drafts.len();
                    let before_sent = state.sent_drafts.len();
                    let expired = state.prune_expired(now_ms);
                    let found = if let Some(d) = state.drafts.iter().find(|d| d.id == draft_id) {
                        Some(PaidDmDraftLookup::Live(Box::new(d.clone())))
                    } else {
                        state
                            .sent_drafts
                            .iter()
                            .find(|s| s.draft_id == draft_id)
                            .cloned()
                            .map(PaidDmDraftLookup::Sent)
                    };
                    if state.drafts.len() != before_drafts || state.sent_drafts.len() != before_sent
                    {
                        save_paid_dm_drafts_unlocked(&path, &pass, &state)?;
                    }
                    Ok((found, expired))
                })();
            Ok(res)
        })
        .internal_err()??;
        release_expired_pre_pay_receipts(to_release);
        Ok(found)
    })
    .await
}

/// Atomically remove a committed draft from `drafts` (when its immutable `idempotency_key` matches
/// `expected_idempotency_key`) and record its `draft_id -> dm_id` mapping in `sent_drafts` for
/// [`PAID_DM_DRAFT_TTL_MS`] (24 hours) so repeating the same command after lost output returns
/// the same DM without sending a second payment.
#[allow(
    clippy::too_many_arguments,
    reason = "binds device ownership, draft ID, immutable idempotency key, committed dm_id, and wall-clock time"
)]
pub async fn record_sent_paid_dm_draft_async(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    origin: &str,
    draft_id: u64,
    expected_idempotency_key: &str,
    sent_record: SentPaidDmDraft,
    now_ms: u64,
) -> Result<Option<PaidDmDraft>, CliError> {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
    let pass = Zeroizing::new(passphrase.to_vec());
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let origin = origin.to_string();
    let expected_key = expected_idempotency_key.to_string();
    crate::blocking_io::run_blocking("record sent paid dm draft", move || {
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(_) => {}
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {}: {e}", path.display()),
                ));
            }
        }
        let (removed, to_release) = with_private_file_lock(&path, || {
            let res: Result<(Option<PaidDmDraft>, Vec<DraftPrePayReceipt>), CliError> = (|| {
                let Some(mut state) =
                    load_paid_dm_drafts_unlocked(&path, &pass, &agent_id, &device_id, &origin)?
                else {
                    return Ok((None, Vec::new()));
                };
                let mut removed = None;
                if let Some(idx) = state
                    .drafts
                    .iter()
                    .position(|d| d.id == draft_id && d.idempotency_key == expected_key)
                {
                    removed = Some(state.drafts.remove(idx));
                }
                let expired = state.prune_expired(now_ms);
                state.sent_drafts.retain(|s| s.draft_id != draft_id);
                while state.sent_drafts.len() >= MAX_SENT_PAID_DM_DRAFTS {
                    if let Some((oldest_idx, _)) = state
                        .sent_drafts
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, s)| (s.sent_at_ms, s.draft_id))
                    {
                        state.sent_drafts.remove(oldest_idx);
                    } else {
                        break;
                    }
                }
                state.sent_drafts.push(sent_record);
                state.next_draft_id = state.next_draft_id.max(draft_id.saturating_add(1));
                save_paid_dm_drafts_unlocked(&path, &pass, &state)?;
                Ok((removed, expired))
            })(
            );
            Ok(res)
        })
        .internal_err()??;
        release_expired_pre_pay_receipts(to_release);
        Ok(removed)
    })
    .await
}

/// Remove `draft_id` from `dm-drafts.enc` strictly when its immutable `idempotency_key` matches
/// `expected_idempotency_key`, keeping `next_draft_id` durable even when `drafts` becomes empty.
#[allow(
    clippy::too_many_arguments,
    reason = "binds device ownership, draft ID, immutable idempotency key, and wall-clock pruning time"
)]
pub async fn remove_paid_dm_draft_by_id_async(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    origin: &str,
    draft_id: u64,
    expected_idempotency_key: &str,
    now_ms: u64,
) -> Result<Option<PaidDmDraft>, CliError> {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
    let pass = Zeroizing::new(passphrase.to_vec());
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let origin = origin.to_string();
    let expected_key = expected_idempotency_key.to_string();
    crate::blocking_io::run_blocking("remove paid dm draft", move || {
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(_) => {}
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {}: {e}", path.display()),
                ));
            }
        }
        let (removed, to_release) = with_private_file_lock(&path, || {
            let res: Result<(Option<PaidDmDraft>, Vec<DraftPrePayReceipt>), CliError> = (|| {
                let Some(mut state) =
                    load_paid_dm_drafts_unlocked(&path, &pass, &agent_id, &device_id, &origin)?
                else {
                    return Ok((None, Vec::new()));
                };
                let before_drafts = state.drafts.len();
                let before_sent = state.sent_drafts.len();
                let mut removed = None;
                if let Some(idx) = state
                    .drafts
                    .iter()
                    .position(|d| d.id == draft_id && d.idempotency_key == expected_key)
                {
                    removed = Some(state.drafts.remove(idx));
                }
                let expired = state.prune_expired(now_ms);
                if state.drafts.len() != before_drafts || state.sent_drafts.len() != before_sent {
                    save_paid_dm_drafts_unlocked(&path, &pass, &state)?;
                }
                Ok((removed, expired))
            })(
            );
            Ok(res)
        })
        .internal_err()??;
        release_expired_pre_pay_receipts(to_release);
        Ok(removed)
    })
    .await
}

/// Latch `send_uncertain = true` on `draft_id` inside `dm-drafts.enc` strictly when its immutable
/// `idempotency_key` matches `expected_idempotency_key`, so future expiry pruning or removal
/// never releases its `[pre_pay]` reservation.
#[allow(
    clippy::too_many_arguments,
    reason = "binds device ownership, draft ID, immutable idempotency key, and wall-clock pruning time"
)]
pub async fn mark_paid_dm_draft_send_uncertain_async(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    origin: &str,
    draft_id: u64,
    expected_idempotency_key: &str,
    now_ms: u64,
) -> Result<(), CliError> {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
    let pass = Zeroizing::new(passphrase.to_vec());
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let origin = origin.to_string();
    let expected_key = expected_idempotency_key.to_string();
    crate::blocking_io::run_blocking("mark paid dm draft uncertain", move || {
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Ok(_) => {}
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {}: {e}", path.display()),
                ));
            }
        }
        let to_release = with_private_file_lock(&path, || {
            let res: Result<Vec<DraftPrePayReceipt>, CliError> = (|| {
                let Some(mut state) =
                    load_paid_dm_drafts_unlocked(&path, &pass, &agent_id, &device_id, &origin)?
                else {
                    return Ok(Vec::new());
                };
                let mut mutated = false;
                if let Some(d) = state
                    .drafts
                    .iter_mut()
                    .find(|d| d.id == draft_id && d.idempotency_key == expected_key)
                    && !d.send_uncertain
                {
                    d.send_uncertain = true;
                    mutated = true;
                }
                let before_drafts = state.drafts.len();
                let before_sent = state.sent_drafts.len();
                let expired = state.prune_expired(now_ms);
                if mutated
                    || state.drafts.len() != before_drafts
                    || state.sent_drafts.len() != before_sent
                {
                    save_paid_dm_drafts_unlocked(&path, &pass, &state)?;
                }
                Ok(expired)
            })();
            Ok(res)
        })
        .internal_err()??;
        release_expired_pre_pay_receipts(to_release);
        Ok(())
    })
    .await
}

/// Persist a `[pre_pay]` ledger receipt onto `draft_id` strictly when its immutable
/// `idempotency_key` matches `expected_idempotency_key` (e.g., after `[pre_pay]` is enabled, its
/// spend ledger changes, or its approval settings change before sending).
#[allow(
    clippy::too_many_arguments,
    reason = "binds device ownership, draft ID, immutable idempotency key, receipt, and wall-clock pruning time"
)]
pub async fn update_paid_dm_draft_pre_pay_receipt_async(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    origin: &str,
    draft_id: u64,
    expected_idempotency_key: &str,
    receipt: DraftPrePayReceipt,
    now_ms: u64,
) -> Result<bool, CliError> {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
    let pass = Zeroizing::new(passphrase.to_vec());
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let origin = origin.to_string();
    let expected_key = expected_idempotency_key.to_string();
    crate::blocking_io::run_blocking("update paid dm draft pre-pay receipt", move || {
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Ok(_) => {}
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {}: {e}", path.display()),
                ));
            }
        }
        let (updated, to_release) = with_private_file_lock(&path, || {
            let res: Result<(bool, Vec<DraftPrePayReceipt>), CliError> = (|| {
                let Some(mut state) =
                    load_paid_dm_drafts_unlocked(&path, &pass, &agent_id, &device_id, &origin)?
                else {
                    return Ok((false, Vec::new()));
                };
                let mut updated = false;
                if let Some(d) = state
                    .drafts
                    .iter_mut()
                    .find(|d| d.id == draft_id && d.idempotency_key == expected_key)
                {
                    d.pre_pay_receipt = Some(receipt);
                    updated = true;
                }
                let before_drafts = state.drafts.len();
                let before_sent = state.sent_drafts.len();
                let expired = state.prune_expired(now_ms);
                if updated
                    || state.drafts.len() != before_drafts
                    || state.sent_drafts.len() != before_sent
                {
                    save_paid_dm_drafts_unlocked(&path, &pass, &state)?;
                }
                Ok((updated, expired))
            })();
            Ok(res)
        })
        .internal_err()??;
        release_expired_pre_pay_receipts(to_release);
        Ok(updated)
    })
    .await
}

/// Remove `dm-drafts.enc` strictly when decrypted and verified to belong to
/// `(expected_agent_id, expected_device_id, expected_origin)` (`hgy account delete --wipe-local`).
pub(crate) fn wipe_paid_dm_drafts_if_owned(
    mls_state_path: &Path,
    passphrase: &[u8],
    expected_agent_id: &str,
    expected_device_id: &str,
    expected_origin: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_paid_dm_drafts_path(mls_state_path);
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
                format!("stat {}: {e}", path.display()),
            ));
        }
    }
    let outcome = with_private_file_lock(&path, || {
        let res: Result<LocalFileWipeOutcome, CliError> = (|| {
            let max_bytes = usize::try_from(MAX_PAID_DM_DRAFTS_FILE_BYTES).unwrap_or(usize::MAX);
            let raw = match read_private_regular_file(&path, PAID_DM_DRAFTS_FILENAME, max_bytes) {
                Ok(Some(b)) => b,
                Ok(None) => return Ok(LocalFileWipeOutcome::NotPresent),
                Err(_) => return Ok(LocalFileWipeOutcome::SkippedForeign),
            };
            if decode_paid_dm_drafts_bytes_owned(
                &raw,
                passphrase,
                expected_agent_id,
                expected_device_id,
                expected_origin,
            )
            .is_err()
            {
                return Ok(LocalFileWipeOutcome::SkippedForeign);
            }
            std::fs::remove_file(&path).map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("remove owned {}: {e}", path.display()),
                )
            })?;
            let _ = sync_dir(dir_of(&path));
            Ok(LocalFileWipeOutcome::Removed)
        })();
        Ok(res)
    })
    .internal_err()??;
    Ok((path, outcome))
}
