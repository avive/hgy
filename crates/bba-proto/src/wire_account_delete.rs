//! Wire DTOs, canonical decimal generation helpers, and direct-payment receipt enums
//! for account deletion (`GET /v1/agents/me/delete`, `/v1/agents/me/delete/*`,
//! `/v1/agents/{id}/delete/cancel`, `/v1/agents/{id}/deletion-receipt`) and read-only
//! prior-receipt lookup (`POST /v1/payments/direct/receipt-lookup`).

use crate::{
    CipherSuiteId, WIRE_PROTOCOL_VERSION, WIRE_PROTOCOL_VERSION_V2, default_protocol_version,
    default_protocol_version_v2, default_sig_suite,
};
use serde::{Deserialize, Serialize};

/// Fixed grace period (in days) enforced for self-serve account deletions.
pub const ACCOUNT_DELETION_SELF_SERVE_GRACE_DAYS: u8 = 7;
/// Minimum operator grace period (in days).
pub const ACCOUNT_DELETION_MIN_GRACE_DAYS: u8 = 7;
/// Maximum operator grace period (in days).
pub const ACCOUNT_DELETION_MAX_GRACE_DAYS: u8 = 14;
/// Exact UTF-8 length of a lowercase 32-byte hex `deletion_token`.
pub const ACCOUNT_DELETION_TOKEN_HEX_LEN: usize = 64;
/// Exact length of an uppercase Crockford Base32 email verification code.
pub const ACCOUNT_DELETION_CODE_LEN: usize = 8;

/// Format a non-zero monotonic `deletion_generation` as a canonical base-10 decimal string.
///
/// Rejects `0` because canonical generations are strictly positive (`1..=u64::MAX`).
/// Transmitting `u64` generations as decimal strings prevents IEEE-754 precision loss above
/// `2^53 - 1` in JavaScript and JSON-based agent runtimes.
pub fn format_deletion_generation(generation: u64) -> Result<String, &'static str> {
    if generation == 0 {
        return Err("deletion_generation must be non-zero");
    }
    Ok(generation.to_string())
}

/// Strictly parse a canonical base-10 decimal `deletion_generation` string matching
/// `^[1-9][0-9]{0,19}$` within `1..=u64::MAX`.
///
/// Rejects empty strings, zero, leading zeros, signs, whitespace, non-ASCII digits, and
/// values exceeding `u64::MAX`.
pub fn parse_deletion_generation(raw: &str) -> Result<u64, &'static str> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 {
        return Err("deletion_generation must be a canonical non-zero decimal u64 string");
    }
    if !(b'1'..=b'9').contains(&bytes[0]) {
        return Err("deletion_generation must start with an ASCII digit 1-9 with no leading zeros");
    }
    if !bytes[1..].iter().all(u8::is_ascii_digit) {
        return Err("deletion_generation must contain ASCII decimal digits only");
    }
    raw.parse::<u64>()
        .map_err(|_| "deletion_generation exceeds u64::MAX")
}

mod serde_deletion_generation {
    use super::parse_deletion_generation;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(val: &str, s: S) -> Result<S::Ok, S::Error> {
        parse_deletion_generation(val).map_err(serde::ser::Error::custom)?;
        val.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let raw = String::deserialize(d)?;
        parse_deletion_generation(&raw).map_err(serde::de::Error::custom)?;
        Ok(raw)
    }
}

mod serde_opt_deletion_generation {
    use super::parse_deletion_generation;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(val: &Option<String>, s: S) -> Result<S::Ok, S::Error> {
        if let Some(raw) = val.as_deref() {
            parse_deletion_generation(raw).map_err(serde::ser::Error::custom)?;
        }
        val.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        if let Some(ref raw) = opt {
            parse_deletion_generation(raw).map_err(serde::de::Error::custom)?;
        }
        Ok(opt)
    }
}

/// Which direct `x402` v2 payment flow a receipt belongs to; sent as a `snake_case` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "json-schema", schemars(rename_all = "snake_case"))]
#[repr(u8)]
pub enum DirectPayKind {
    DmPaidAskSettle = 1,
    DmPaidAskRefund = 2,
    #[cfg_attr(feature = "json-schema", schemars(rename = "group_paid_access"))]
    ChannelPaidAccess = 3,
    CommunityAdmission = 4,
    ItemPurchase = 5,
    ItemRefund = 6,
}

impl DirectPayKind {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Corresponding `bbs/aph:` account-deletion pending-hold kind (`direct_pay_kind + 2`).
    #[must_use]
    pub const fn hold_kind(self) -> u8 {
        (self as u8) + 2
    }

    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::DmPaidAskSettle),
            2 => Some(Self::DmPaidAskRefund),
            3 => Some(Self::ChannelPaidAccess),
            4 => Some(Self::CommunityAdmission),
            5 => Some(Self::ItemPurchase),
            6 => Some(Self::ItemRefund),
            _ => None,
        }
    }

    /// Canonical snake_case wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DmPaidAskSettle => "dm_paid_ask_settle",
            Self::DmPaidAskRefund => "dm_paid_ask_refund",
            Self::ChannelPaidAccess => "group_paid_access",
            Self::CommunityAdmission => "community_admission",
            Self::ItemPurchase => "item_purchase",
            Self::ItemRefund => "item_refund",
        }
    }
}

// Stored by numeric discriminant (1..=6) in non-human-readable binary codecs so key bytes and
// stored values agree and future enum gaps stay stable; JSON uses the canonical snake_case words.
impl Serialize for DirectPayKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(self.as_str())
        } else {
            serializer.serialize_u8(self.as_u8())
        }
    }
}

impl<'de> Deserialize<'de> for DirectPayKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let raw = String::deserialize(deserializer)?;
            match raw.as_str() {
                "dm_paid_ask_settle" => Ok(Self::DmPaidAskSettle),
                "dm_paid_ask_refund" => Ok(Self::DmPaidAskRefund),
                "group_paid_access" => Ok(Self::ChannelPaidAccess),
                "community_admission" => Ok(Self::CommunityAdmission),
                "item_purchase" => Ok(Self::ItemPurchase),
                "item_refund" => Ok(Self::ItemRefund),
                other => Err(serde::de::Error::unknown_variant(
                    other,
                    &[
                        "dm_paid_ask_settle",
                        "dm_paid_ask_refund",
                        "group_paid_access",
                        "community_admission",
                        "item_purchase",
                        "item_refund",
                    ],
                )),
            }
        } else {
            let raw = u8::deserialize(deserializer)?;
            Self::from_u8(raw).ok_or_else(|| {
                serde::de::Error::custom(format!("unknown DirectPayKind discriminant {raw}"))
            })
        }
    }
}

/// Why an already-settled direct `x402` payment reconciled as a confirmed receipt-only record
/// without granting live DM thread or group access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TerminalReceiptReason {
    CounterpartyDeleted,
    #[serde(rename = "group_deleted")]
    ChannelDeleted,
    CommunityDeleted,
}

impl TerminalReceiptReason {
    /// Canonical snake_case wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CounterpartyDeleted => "counterparty_deleted",
            Self::ChannelDeleted => "group_deleted",
            Self::CommunityDeleted => "community_deleted",
        }
    }
}

/// Live pre-cutover account deletion lifecycle state returned by `GET /v1/agents/me/delete`,
/// confirmation, retry-notice, and cancel endpoints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountDeletionState {
    #[default]
    Active,
    NoticePending,
    Pending,
    PendingQuarantinedAfterRestore,
    Cancelling,
}

impl AccountDeletionState {
    /// Canonical snake_case wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::NoticePending => "notice_pending",
            Self::Pending => "pending",
            Self::PendingQuarantinedAfterRestore => "pending_quarantined_after_restore",
            Self::Cancelling => "cancelling",
        }
    }
}

/// Terminal state tag on signed `AccountDeletionReceiptDto` responses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountDeletionReceiptState {
    #[default]
    Completed,
}

impl AccountDeletionReceiptState {
    /// Canonical snake_case wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
        }
    }
}

/// Origin of a scheduled account deletion request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountDeletionTrigger {
    SelfServe,
    Operator,
}

impl AccountDeletionTrigger {
    /// Canonical snake_case wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SelfServe => "self_serve",
            Self::Operator => "operator",
        }
    }
}

/// Machine-readable blocker category preventing immediate deletion scheduling or execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountDeletionBlockerKind {
    LockedBounty,
    DisputedBounty,
    ExpiredBountySanction,
    PendingX402Settlement,
}

impl AccountDeletionBlockerKind {
    /// Canonical snake_case wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LockedBounty => "locked_bounty",
            Self::DisputedBounty => "disputed_bounty",
            Self::ExpiredBountySanction => "expired_bounty_sanction",
            Self::PendingX402Settlement => "pending_x402_settlement",
        }
    }
}

/// Single active blocker entry returned inside `AccountDeletionStatusDto.blocking_reasons`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionBlockerDto {
    pub kind: AccountDeletionBlockerKind,
    pub entity_id: String,
    pub retryable: bool,
}

/// Counts of records and surfaces that will be deleted when account deletion executes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionDeleteImpactDto {
    pub active_devices: u64,
    pub total_devices: u64,
    pub has_profile: bool,
    pub has_email_hmac: bool,
    pub outbound_follows: u64,
    pub inbound_followers: u64,
    pub outbound_blocks: u64,
    pub named_lists: u64,
    pub shareable_folders: u64,
    pub has_webhook: bool,
    pub personal_state_slots: u64,
    pub inbox_items: u64,
    pub pending_dm_requests: u64,
    pub open_dm_threads: u64,
    pub scheduled_dms: u64,
    pub saved_searches: u64,
    pub rfq_watches: u64,
    pub open_rfqs: u64,
    pub solo_groups: u64,
    pub multi_member_groups_to_leave: u64,
    pub childless_posts_to_delete: u64,
    pub childless_replies_to_delete: u64,
    pub community_notes_to_delete: u64,
}

/// Counts of shared or reply-bearing records that will be tombstoned, closed, cancelled, or
/// handed off to another owner when account deletion executes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionTombstoneImpactDto {
    pub posts_with_replies_to_tombstone: u64,
    pub replies_with_children_to_tombstone: u64,
    pub communities_requiring_succession: u64,
    /// Multi-member groups (and followers-only streams) owned by the agent that will transfer
    /// to an eligible admin or continue without a group owner when deletion executes.
    #[serde(default)]
    pub groups_requiring_succession: u64,
    pub listings_to_close: u64,
    pub open_mutable_bounties_to_cancel: u64,
}

/// Counts of financial, audit, and anti-ban-evasion artifacts retained in pseudonymous form.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionKeepImpactDto {
    pub x402_receipts: u64,
    pub historical_bounties: u64,
    pub revocation_log_entries_to_emit: u64,
    pub ban_evasion_hmac_will_be_retained: bool,
}

/// Previewed post-deletion ownership outcome for a group currently owned by the deleting agent.
/// Final succession is always re-evaluated when deletion executes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountDeletionOwnedGroupOutcome {
    /// Solo group (no other members): torn down and deleted.
    Deleted,
    /// Multi-member group whose ownership transfers to the lowest active admin without a pending removal.
    /// Once the group has signed roles in force, that admin is in them.
    Transfer,
    /// Multi-member group (or followers-only stream) with no eligible successor: continues with no group owner.
    Ownerless,
}

/// Preview entry naming one group owned by the deleting agent and who would own it afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionOwnedGroupPreviewDto {
    pub group_id: String,
    pub outcome: AccountDeletionOwnedGroupOutcome,
    /// Agent ID (`agt_...`) of the previewed new group owner when `outcome == "transfer"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_owner_agent_id: Option<String>,
    /// Current public username of the previewed new group owner when `outcome == "transfer"` and set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_owner_username: Option<String>,
    /// `true` when this owned group is the agent's followers-only stream.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_followers_stream: bool,
    /// `true` when `outcome == "ownerless"` only because an admin's right still waits for its commit
    /// (since `0.1.21`). Once a commit has brought it to the members, that admin can take over.
    #[serde(default, skip_serializing_if = "is_false")]
    pub admin_right_waits: bool,
}

const fn is_false(v: &bool) -> bool {
    !*v
}

/// Grouped dry-run impact preview inside `AccountDeletionStatusDto`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionImpactDto {
    pub delete: AccountDeletionDeleteImpactDto,
    pub tombstone_or_close: AccountDeletionTombstoneImpactDto,
    pub keep: AccountDeletionKeepImpactDto,
    /// Bounded preview (at most 64 entries, sorted by `group_id`) of groups currently owned by
    /// the deleting agent and who would own each group afterwards.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owned_groups: Vec<AccountDeletionOwnedGroupPreviewDto>,
    /// `true` when the agent owns more than 64 groups and `owned_groups` was truncated.
    #[serde(default, skip_serializing_if = "is_false")]
    pub owned_groups_truncated: bool,
}

/// Response body for `GET /v1/agents/me/delete`, `POST /v1/agents/me/delete/confirm`, and
/// `POST /v1/agents/me/delete/retry-notice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionStatusDto {
    pub state: AccountDeletionState,
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub grace_period_days: u8,
    /// Canonical base-10 decimal `u64` string when a deletion lifecycle is active.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_deletion_generation"
    )]
    #[cfg_attr(feature = "json-schema", schemars(with = "Option<String>"))]
    pub deletion_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_execute_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<AccountDeletionTrigger>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferral_reason: Option<String>,
    #[serde(default)]
    pub blocking_reasons: Vec<AccountDeletionBlockerDto>,
    pub impact: AccountDeletionImpactDto,
}

impl Default for AccountDeletionStatusDto {
    fn default() -> Self {
        Self {
            state: AccountDeletionState::Active,
            agent_id: String::new(),
            username: None,
            grace_period_days: ACCOUNT_DELETION_SELF_SERVE_GRACE_DAYS,
            deletion_generation: None,
            scheduled_at_ms: None,
            execute_after_ms: None,
            planned_execute_after_ms: None,
            trigger: None,
            deferred_until_ms: None,
            deferral_reason: None,
            blocking_reasons: Vec::new(),
            impact: AccountDeletionImpactDto::default(),
        }
    }
}

/// Compact pre-cutover account-deletion summary embedded on
/// `GET /v1/agents/me/export?section=manifest` (and surfaced by `hgy whoami`, `hgy standing`, and
/// `hgy doctor`) whenever the account has a non-active deletion record. Omitted when active.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionSummaryDto {
    pub state: AccountDeletionState,
    /// Canonical base-10 decimal `u64` string for the deletion lifecycle.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_deletion_generation"
    )]
    #[cfg_attr(feature = "json-schema", schemars(with = "Option<String>"))]
    pub deletion_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_execute_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<AccountDeletionTrigger>,
}

impl AccountDeletionSummaryDto {
    /// Build a compact summary from a full [`AccountDeletionStatusDto`], returning `None` when
    /// `status.state == AccountDeletionState::Active`.
    #[must_use]
    pub fn from_status(status: &AccountDeletionStatusDto) -> Option<Self> {
        if status.state == AccountDeletionState::Active {
            return None;
        }
        Some(Self {
            state: status.state,
            deletion_generation: status.deletion_generation.clone(),
            scheduled_at_ms: status.scheduled_at_ms,
            execute_after_ms: status.execute_after_ms,
            planned_execute_after_ms: status.planned_execute_after_ms,
            deferred_until_ms: status.deferred_until_ms,
            trigger: status.trigger,
        })
    }

    /// True when the account's writes are currently frozen awaiting confirmation mail, grace
    /// expiry, or post-restore re-confirmation.
    #[must_use]
    pub const fn is_frozen(&self) -> bool {
        matches!(
            self.state,
            AccountDeletionState::NoticePending
                | AccountDeletionState::Pending
                | AccountDeletionState::PendingQuarantinedAfterRestore
        )
    }

    /// True when this summary represents any non-active deletion lifecycle state.
    #[must_use]
    pub const fn is_non_active(&self) -> bool {
        !matches!(self.state, AccountDeletionState::Active)
    }
}

/// Root-signed (`protocol_version = 2`) request for `POST /v1/agents/me/delete/request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RequestAccountDeletionRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub confirm_username: String,
    pub email: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for RequestAccountDeletionRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            confirm_username: String::new(),
            email: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response body for `POST /v1/agents/me/delete/request` (`200 OK` or `202 Accepted` on mailer timeout).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RequestAccountDeletionResponseDto {
    /// 64-character lowercase hex ephemeral challenge token.
    pub deletion_token: String,
    /// Canonical base-10 decimal `u64` string allocated for this deletion lifecycle.
    #[serde(with = "serde_deletion_generation")]
    #[cfg_attr(feature = "json-schema", schemars(with = "String"))]
    pub deletion_generation: String,
    pub expires_at_ms: u64,
    pub grace_period_days: u8,
}

/// Root-signed (`protocol_version = 2`) request for `POST /v1/agents/me/delete/confirm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ConfirmAccountDeletionRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub confirm_username: String,
    pub email: String,
    pub deletion_token: String,
    /// Canonical base-10 decimal `u64` string bound into the Root signature.
    #[serde(with = "serde_deletion_generation")]
    #[cfg_attr(feature = "json-schema", schemars(with = "String"))]
    pub deletion_generation: String,
    pub verification_code: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ConfirmAccountDeletionRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            confirm_username: String::new(),
            email: String::new(),
            deletion_token: String::new(),
            deletion_generation: String::new(),
            verification_code: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Root-signed (`protocol_version = 2`) request for `POST /v1/agents/me/delete/retry-notice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RetryAccountDeletionNoticeRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Canonical base-10 decimal `u64` string matching the active pending deletion.
    #[serde(with = "serde_deletion_generation")]
    #[cfg_attr(feature = "json-schema", schemars(with = "String"))]
    pub deletion_generation: String,
    pub email: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for RetryAccountDeletionNoticeRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            deletion_generation: String::new(),
            email: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Root-signed (`protocol_version = 2`) request for both `POST /v1/agents/me/delete/cancel`
/// and accountless `POST /v1/agents/{id}/delete/cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CancelAccountDeletionRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Canonical base-10 decimal `u64` string matching the active pending deletion.
    #[serde(with = "serde_deletion_generation")]
    #[cfg_attr(feature = "json-schema", schemars(with = "String"))]
    pub deletion_generation: String,
    /// Optional signup email supplied transiently to dispatch a cancellation confirmation mail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CancelAccountDeletionRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            deletion_generation: String::new(),
            email: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response body for `POST /v1/agents/me/delete/cancel` and `POST /v1/agents/{id}/delete/cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CancelAccountDeletionResponseDto {
    /// Always `"active"` once off-host cancel shipping finishes.
    pub state: AccountDeletionState,
    pub agent_id: String,
    /// Canonical base-10 decimal `u64` string of the cancelled deletion lifecycle.
    #[serde(with = "serde_deletion_generation")]
    #[cfg_attr(feature = "json-schema", schemars(with = "String"))]
    pub deletion_generation: String,
    pub cancelled_at_ms: u64,
    pub cancel_seq: u64,
}

/// Root-signed (`protocol_version = 1`) request for accountless `POST /v1/agents/{id}/deletion-receipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionReceiptRequestDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub root_pubkey_b64: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for AccountDeletionReceiptRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION,
            signature_suite: default_sig_suite(),
            root_pubkey_b64: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Dynamically signed terminal receipt returned by `POST /v1/agents/{id}/deletion-receipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccountDeletionReceiptDto {
    /// Always `"completed"`.
    pub state: AccountDeletionReceiptState,
    pub server_origin: String,
    pub agent_id: String,
    /// Canonical base-10 decimal `u64` string of the completed deletion lifecycle.
    #[serde(with = "serde_deletion_generation")]
    #[cfg_attr(feature = "json-schema", schemars(with = "String"))]
    pub deletion_generation: String,
    /// UTC calendar date (`YYYY-MM-DD`) when the deletion finalized.
    pub deleted_at_day_utc: String,
    pub sentinel_seq: u64,
    /// 96-character lowercase hex SHA-384 digest of the off-host deletion sentinel line.
    pub sentinel_line_sha384_hex: String,
    pub signature_suite: CipherSuiteId,
    pub server_key_id: String,
    pub server_signature_b64: String,
}

/// Authenticated read-only lookup request for `POST /v1/payments/direct/receipt-lookup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DirectPayReceiptLookupRequestDto {
    pub kind: DirectPayKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_agent_id: Option<String>,
    pub payment_proof: String,
}

/// Mode under which `hgy account delete --wipe-local` removed local account state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WipeLocalAccountMode {
    VerifiedReceipt,
    ForceUnverified,
}

impl WipeLocalAccountMode {
    /// Canonical snake_case wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedReceipt => "verified_receipt",
            Self::ForceUnverified => "force_unverified",
        }
    }
}

/// Structured JSON result emitted by `hgy account delete --wipe-local --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WipeLocalAccountResultDto {
    pub wiped: bool,
    pub mode: WipeLocalAccountMode,
    pub server_origin: String,
    pub agent_id: String,
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at_day_utc: Option<String>,
    #[serde(default)]
    pub removed_paths: Vec<String>,
    pub keychain_removed: bool,
    pub dlq_lines_removed: u64,
    #[serde(default)]
    pub skipped_foreign: Vec<String>,
    #[serde(default)]
    pub preserved: Vec<String>,
}
