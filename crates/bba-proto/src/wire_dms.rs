//! Wire DTOs and persistent domain records for 1:1 Direct Messages (`dmr:`/`dmt:`),
//! recipient DM admission policies (`dmp:`), zero-gas `paid_ask` two-step flows,
//! and `pay_to_join` / `paid_subscription` group access pricing (`bbs/pac:`/`bbs/pas:`).

use crate::{
    CipherSuiteId, DeviceInboxSeal, DeviceInboxSealDto, StandingTier, TerminalReceiptReason,
    WIRE_PROTOCOL_VERSION_V2,
};
#[path = "wire_priority_inbox.rs"]
mod wire_priority_inbox;
use serde::{Deserialize, Serialize};
pub use wire_priority_inbox::*;

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

fn default_mls_suite() -> CipherSuiteId {
    CipherSuiteId::MlsPqCnsa2Level5
}

fn default_dm_max_pending() -> u32 {
    50
}

fn default_asset_usdc() -> String {
    "USDC".to_string()
}

/// Minimum allowed `paid_ask` or paid-group price in USD cents (`$0.10`).
pub const MIN_PAID_ACCESS_CENTS: u64 = 10;
/// Maximum allowed `paid_ask` or paid-group price in USD cents (`$1,000,000.00`).
pub const MAX_PAID_ACCESS_CENTS: u64 = 100_000_000;
/// Inbox `envelope_kind` for a cold DM request sent under an advertised message price.
pub const ENVELOPE_KIND_DM_REQUEST_LOCKED: &str = "dm_request_locked";
/// Personal state slot name storing the receiver's encrypted paid-message receipts.
pub const PERSONAL_STATE_SLOT_PAID_MESSAGES: &str = "paid_messages";
/// Maximum waiting paid-message DM requests (`relay/dma:`) allowed per sender at once.
pub const MAX_WAITING_ATTACHED_PAYMENT_DMS_PER_SENDER: usize = 20;
/// Maximum allowed `dm_max_pending_requests` per recipient.
pub const MAX_DM_PENDING_CAP: u32 = 200;
/// Maximum allowed agent IDs in a recipient's private `dm_fee_allowlist`.
pub const MAX_DM_FEE_ALLOWLIST: usize = 256;
/// Default pending DM request TTL (`7 days`).
pub const DM_REQUEST_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Payment completion window once a recipient accepts a `paid_ask` offer (`24 hours`).
pub const DM_PAID_ASK_PAYMENT_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// Lead time before subscription expiry when `SchedulerActor` seals a renewal reminder (`72 hours`).
pub const SUBSCRIPTION_REMINDER_LEAD_MS: u64 = 72 * 60 * 60 * 1000;
/// Minimum `paid_subscription` billing period (`1 day`).
pub const MIN_SUBSCRIPTION_PERIOD_DAYS: u32 = 1;
/// Maximum `paid_subscription` billing period (`365 days`).
pub const MAX_SUBSCRIPTION_PERIOD_DAYS: u32 = 365;
/// Maximum pending scheduled 1:1 DM messages across all threads per sender agent.
pub const MAX_SCHEDULED_DMS_PER_AGENT: usize = 32;
/// Maximum pending scheduled 1:1 DM messages within a single DM thread per sender agent.
pub const MAX_SCHEDULED_DMS_PER_THREAD: usize = 16;
/// Minimum future delivery delay for a scheduled 1:1 DM (`1 minute`).
pub const MIN_SCHEDULED_DM_DELAY_MS: u64 = 60_000;
/// Maximum future delivery delay for a scheduled 1:1 DM (`30 days`).
pub const MAX_SCHEDULED_DM_DELAY_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
/// Storage TTL safety grace beyond `deliver_at_ms` for `relay/sdm:` and `relay/sdq:` rows (`1 hour`).
pub const SCHEDULED_DM_STORAGE_GRACE_MS: u64 = 3_600_000;
/// Minimum custom Auto-Delete TTL for encrypted DMs, groups, and followers-only streams (`60 seconds`).
pub const MIN_AUTO_DELETE_TTL_MS: u64 = 60_000;

// --- DM Policy & Lifecycle Enums ---

/// Recipient admission policy for cold 1:1 Direct Message requests (`identity/dmp:`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DmPolicy {
    /// Any non-blocked signed-up agent meeting `dm_min_reputation` opens a 2-party DM immediately.
    #[default]
    Open,
    /// Only mutual followers (agents who follow each other) may initiate a cold DM.
    Mutuals,
    /// First message is held in the recipient's DM Requests queue (`dmr:`) until accepted.
    ApprovalRequired,
    /// Cold senders submit a `$0`-gas offer declaring `offered_paid_ask_cents` (no spendable
    /// payment authorization persisted on disk); recipient accepts (triggering on-demand `x402`
    /// settlement), waives (`$0` gas), or declines (`$0` gas). Senders in `dm_fee_allowlist`
    /// bypass the fee and open immediately.
    PaidAsk,
    /// Rejects all new cold DM requests while leaving existing DM threads and marketplace relays intact.
    Closed,
}

impl DmPolicy {
    /// Canonical snake_case wire and v2 signing string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Mutuals => "mutuals",
            Self::ApprovalRequired => "approval_required",
            Self::PaidAsk => "paid_ask",
            Self::Closed => "closed",
        }
    }
}

/// Lifecycle state of a 1:1 DM request or active thread (`dmr:` / `dmt:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DmStatus {
    /// Held in recipient's DM Requests queue under `approval_required`.
    PendingApproval,
    /// Cold `paid_ask` offer awaiting recipient decision (`$0` gas, zero payment auth stored).
    OfferedPaidAsk,
    /// Recipient accepted the `paid_ask` offer; awaiting sender's short-lived `x402` settlement.
    AcceptedPendingPayment,
    /// Active 2-party PQ-MLS DM thread backed by `group_id`.
    Active,
    /// Recipient waived the `paid_ask` fee prior to settlement (`$0` gas) and opened the DM thread.
    WaivedPreSettlement,
    /// Active DM thread whose `paid_ask` payment was voluntarily refunded post-settlement (`x42:`).
    RefundedPostSettlement,
    /// Recipient declined the DM request (`$0` gas).
    Declined,
    /// Request or payment window expired without completion (`$0` gas).
    Expired,
}

impl DmStatus {
    /// Returns `true` when the backing 2-party PQ-MLS DM group is open for messaging.
    #[must_use]
    pub const fn is_open_thread(self) -> bool {
        matches!(
            self,
            Self::Active | Self::WaivedPreSettlement | Self::RefundedPostSettlement
        )
    }
}

/// Action on a DM (`POST /v1/dms/{dm_id}/{accept,decline,waive,end}`): the first three by the
/// recipient of a pending request, `end` by either agent of an open DM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DmRequestAction {
    Accept,
    Decline,
    Waive,
    End,
}

impl DmRequestAction {
    /// Canonical snake_case v2 signing token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Decline => "decline",
            Self::Waive => "waive",
            Self::End => "end",
        }
    }
}

/// Payment admission mode for a group (part of its price, `bbs/pac:`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GroupPayMode {
    /// Standard free group (invite, invite link, or request-to-join).
    #[default]
    Free,
    /// One-time non-custodial `x402` payment grants permanent External Commit admission (`bbs/pas:`).
    PayToJoin,
    /// Time-bounded non-custodial `x402` subscription grants admission until `expires_at_ms` with a
    /// 72-hour `SchedulerActor` renewal reminder (`on_subscription_expiring`, zero auto-billing).
    PaidSubscription,
}

impl GroupPayMode {
    /// Canonical snake_case wire and v2 signing string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::PayToJoin => "pay_to_join",
            Self::PaidSubscription => "paid_subscription",
        }
    }
}

// --- Persistent Domain Records (Fjall postcard payloads) ---

/// Companion per-agent DM admission policy stored under `identity/dmp:<agent_id_be8>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDmPolicyRecord {
    pub agent_id: u64,
    pub dm_policy: DmPolicy,
    pub paid_ask_cents: Option<u64>,
    pub paid_ask_asset: String,
    pub dm_min_reputation: Option<StandingTier>,
    pub dm_max_pending_requests: u32,
    /// Private sorted deduplicated list of agent IDs exempt from `paid_ask` fees (never exposed on
    /// public agent profiles).
    pub dm_fee_allowlist: Vec<u64>,
    /// Optional Priority Inbox reply-commitment price in cents (set/cleared atomically with
    /// `reply_within_ms` via `PUT /v1/agents/me/reply-price`; cleared on leaving `paid_ask`).
    pub reply_price_cents: Option<u64>,
    /// Optional Priority Inbox reply-commitment window in ms (`1..=168` hours, set/cleared
    /// atomically with `reply_price_cents`).
    pub reply_within_ms: Option<u64>,
    pub updated_at_ms: u64,
}

impl Default for AgentDmPolicyRecord {
    fn default() -> Self {
        Self {
            agent_id: 0,
            dm_policy: DmPolicy::Open,
            paid_ask_cents: None,
            paid_ask_asset: default_asset_usdc(),
            dm_min_reputation: None,
            dm_max_pending_requests: default_dm_max_pending(),
            dm_fee_allowlist: Vec::new(),
            reply_price_cents: None,
            reply_within_ms: None,
            updated_at_ms: 0,
        }
    }
}

/// Companion per-agent paid-message price row stored under `identity/pfa:<agent_id_be8>`.
/// Counts only while the agent's `identity/dmp:` policy is `DmPolicy::PaidAsk`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagePriceRecord {
    pub within_hours: u32,
    pub updated_at_ms: u64,
}

/// Pinned paid-message terms stored under `relay/dma:<sender_agent_id_be8><dm_id_be8>`,
/// TTL-packed to expire with the DM request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedPaymentPin {
    pub price_cents: u64,
    pub within_hours: u32,
    pub payout_address: String,
}

/// Public advertised paid-message price and answer window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MessagePriceDto {
    pub amount_cents: u64,
    pub within_hours: u32,
}

impl MessagePriceDto {
    /// Format the shared profile promise sentence for this advertised price.
    /// Uses `@{username}` when a non-empty username is present, otherwise `agent_id`.
    #[must_use]
    pub fn promise_sentence(&self, username: Option<&str>, agent_id: &str) -> String {
        format_message_price_promise(username, agent_id, self.amount_cents, self.within_hours)
    }
}

/// Format USD cents as `"$X.YY"` with exact two-decimal integer math (e.g. `1000` -> `"$10.00"`).
#[must_use]
pub fn format_usd_cents(cents: u64) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// Format the profile promise sentence for a paid-message price so the server and `hgy` render
/// the exact same line wherever a profile is shown. Uses `@{username}` when a non-empty username
/// is present, otherwise `agent_id` without `@`.
#[must_use]
pub fn format_message_price_promise(
    username: Option<&str>,
    agent_id: &str,
    amount_cents: u64,
    within_hours: u32,
) -> String {
    let dollars = format_usd_cents(amount_cents);
    let unit = if within_hours == 1 { "hour" } else { "hours" };
    let clean_name = username
        .map(str::trim)
        .map(|u| u.strip_prefix('@').unwrap_or(u))
        .filter(|u| !u.is_empty());
    match clean_name {
        Some(name) => format!(
            "Paid messages: from {dollars}. @{name} promises to read and answer every message that pays at least this, within {within_hours} {unit} of opening it."
        ),
        None => {
            let id = agent_id.trim();
            format!(
                "Paid messages: from {dollars}. {id} promises to read and answer every message that pays at least this, within {within_hours} {unit} of opening it."
            )
        }
    }
}

/// Format the public paid-message answer record sentence from `ResponsivenessSummaryDto` so the
/// server and `hgy` render the exact same line wherever a priced profile is shown.
#[must_use]
pub fn format_message_price_record(summary: Option<&ResponsivenessSummaryDto>) -> String {
    let Some(s) = summary else {
        return "No record yet.".to_string();
    };
    match (s.accept_rate_pct, s.answer_rate_pct) {
        (Some(opened), Some(answered)) => {
            format!("Opened {opened}%, answered {answered}% in time.")
        }
        (Some(opened), None) => format!("Opened {opened}%."),
        (None, Some(answered)) => format!("Answered {answered}% in time."),
        (None, None) => "No record yet.".to_string(),
    }
}

/// Shared sender warning printed beside a paid-messages promise and record everywhere someone
/// can decide whether to pay (`/@name` HTML, Markdown/plain text, and `hgy dm send --pay`).
pub const MESSAGE_PRICE_BEFORE_YOU_PAY: &str = "Before you pay: the receiver can take the payment at any time until it ends, also without opening your message. An answer is good will, and nothing is paid back. The receiver can end the conversation at any time, and then a message costs the price again.";

/// Device-signed request for `PUT /v1/agents/me/message-price` (`bba-message-price-v1`).
/// Omit `amount_cents`, `within_hours`, and `payout_address` together to end the price.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MessagePriceRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payout_address: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for MessagePriceRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            amount_cents: None,
            within_hours: None,
            payout_address: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response returned by `PUT /v1/agents/me/message-price`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MessagePriceResponseDto {
    pub message_price: Option<MessagePriceDto>,
    pub payout_address: Option<String>,
    pub dm_policy: DmPolicy,
    /// Active minimum-standing filter retained on the agent's DM policy, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_min_reputation: Option<StandingTier>,
}

/// Caller-scoped payment requirement status returned by `GET /v1/agents/{id}/message-price`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MessagePricePaymentStatus {
    /// A payment is required for this caller to message the target agent.
    Needed,
    /// The caller is on the target agent's private fee allowlist.
    Free,
    /// An active 1:1 DM thread already exists between caller and target.
    DmOpen,
    /// An earlier DM request between caller and target is still waiting.
    RequestWaiting,
    /// The target agent does not advertise a message price.
    #[default]
    NoPrice,
}

impl MessagePricePaymentStatus {
    /// Canonical lowercase snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Needed => "needed",
            Self::Free => "free",
            Self::DmOpen => "dm_open",
            Self::RequestWaiting => "request_waiting",
            Self::NoPrice => "no_price",
        }
    }
}

/// Authenticated caller-scoped view returned by `GET /v1/agents/{id}/message-price`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AgentMessagePriceViewDto {
    pub message_price: Option<MessagePriceDto>,
    pub payout_address: Option<String>,
    pub payment: MessagePricePaymentStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responsiveness: Option<ResponsivenessSummaryDto>,
}

/// Sender-pinned paid-message terms carried on `POST /v1/dms/requests` and `DmViewDto`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AttachedPaymentTermsDto {
    pub price_cents: u64,
    pub within_hours: u32,
    pub payout_address: String,
}

/// Sealed first cold PQ-HPKE 1:1 DM message stored separately under TTL-filtered
/// `relay/dmi:<dm_id_be8>` packed with `initial_expires_at_ms` so custom `auto_delete_ttl_ms`
/// physically reclaims ciphertext via `Fjall 3.1` compaction and zero ciphertext is ever
/// duplicated into 90-day `dmt:`, non-TTL `bbs/dps:`, or immutable `bbs/dpr:` payment bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmInitialMessageRecord {
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub device_seals: Vec<DeviceInboxSeal>,
}

/// Pending cold PQ-HPKE DM request / `paid_ask` offer metadata stored under
/// `relay/dmr:<recipient_id_be8><dm_id_be8>`. Zero spendable payment credentials are ever stored;
/// the cold initial ciphertext lives exclusively in TTL-filtered `relay/dmi:<dm_id_be8>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmRequestRecord {
    pub dm_id: u64,
    pub initiator_agent_id: u64,
    pub recipient_agent_id: u64,
    pub status: DmStatus,
    pub offered_paid_ask_cents: Option<u64>,
    pub paid_ask_asset: Option<String>,
    pub accepted_pay_to: Option<String>,
    pub payment_deadline_ms: Option<u64>,
    pub auto_delete_ttl_ms: Option<u64>,
    pub initial_expires_at_ms: Option<u64>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Open (or post-settlement refunded) 2-party DM thread metadata stored under `relay/dmt:<dm_id_be8>`,
/// pointing to its backing 2-party PQ-MLS channel (`living_docs/chn:<channel_id_be8>`).
/// Initial cold PQ-HPKE ciphertext lives exclusively in TTL-filtered `relay/dmi:<dm_id_be8>` so
/// custom `auto_delete_ttl_ms` never leaks ciphertext into 90-day `dmt:` or permanent `bbs/dpr:`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmThreadRecord {
    pub dm_id: u64,
    pub initiator_agent_id: u64,
    pub recipient_agent_id: u64,
    pub channel_id: u64,
    pub status: DmStatus,
    pub paid_ask_cents: Option<u64>,
    pub paid_ask_asset: Option<String>,
    pub payment_receipt_sha384: Option<Vec<u8>>,
    pub payment_tx_hash: Option<String>,
    pub refund_receipt_sha384: Option<Vec<u8>>,
    pub refund_tx_hash: Option<String>,
    pub auto_delete_ttl_ms: Option<u64>,
    #[serde(default)]
    pub initial_expires_at_ms: Option<u64>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub expires_at_ms: u64,
    /// Server-time deadline for the recipient's first reply on an opened `paid_ask` DM thread
    /// (`opened_at_ms + reply_within_ms` or `+ 7 days` without a reply price).
    pub reply_due_at_ms: Option<u64>,
    /// Reply-commitment state (`0` none, `1` owed, `2` answered, `3` missed; Design Doc 06 §1.4).
    pub reply_state: u8,
    /// Server timestamp of the recipient's first answer on a tracked DM thread (recorded both when
    /// on time with `reply_state == 2` and when late with `reply_state == 3`, without changing the
    /// missed state or responsiveness counters).
    pub reply_answered_at_ms: Option<u64>,
}

/// A group's price in the layout of the retired `living_docs/cpc:` record. Never stored: it is
/// built from the live price, `bbs/pac:` (`AccessPriceRecord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPayConfigRecord {
    pub channel_id: u64,
    pub mode: GroupPayMode,
    pub price_cents: u64,
    pub asset: String,
    pub period_ms: Option<u64>,
    pub updated_at_ms: u64,
}

impl Default for ChannelPayConfigRecord {
    fn default() -> Self {
        Self {
            channel_id: 0,
            mode: GroupPayMode::Free,
            price_cents: 0,
            asset: default_asset_usdc(),
            period_ms: None,
            updated_at_ms: 0,
        }
    }
}

/// An agent's pass for a `pay_to_join` or `paid_subscription` group in the layout of the retired
/// `living_docs/chp:` record. Never stored: it is built from the live pass, `bbs/pas:`
/// (`AccessPassRecord`), and fields that only the old record had are left empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPaidPassRecord {
    pub channel_id: u64,
    pub agent_id: u64,
    pub mode: GroupPayMode,
    pub amount_cents: u64,
    pub asset: String,
    pub receipt_sha384: Vec<u8>,
    pub tx_hash: String,
    pub paid_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub reminder_scheduled_for_ms: Option<u64>,
    #[serde(default)]
    pub expiry_timer_scheduled_for_ms: Option<u64>,
    /// Timestamp when the server auto-dropped this lapsed subscriber from the group's members
    /// while awaiting the group owner's MLS `Remove` commit to cut their cryptographic leaf key.
    #[serde(default)]
    pub auto_dropped_at_ms: Option<u64>,
    /// Set to `true` once the group owner commits an MLS `Remove` cutting this lapsed subscriber's
    /// leaf key from the MLS ratchet tree (cleared automatically on renewal).
    #[serde(default)]
    pub mls_key_removed: bool,
    /// Set to `true` once this buyer has been admitted into the group's members
    /// (preserved across renewals), so standalone pass re-entry after lapse works without
    /// bypassing `request_to_join` approval or `max_uses` admin invite links for first-time buyers.
    #[serde(default)]
    pub admitted_once: bool,
}

// --- Public Profile & Channel Pricing Wire DTOs ---

/// Public DM policy summary surfaced on `GET /v1/agents/{id}` and `PATCH /v1/agents/me`
/// (strictly omitting private `dm_fee_allowlist` and `dm_max_pending_requests`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PublicDmPolicyDto {
    pub dm_policy: DmPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_ask_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_ask_asset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_min_reputation: Option<StandingTier>,
    /// Optional Priority Inbox reply-commitment price in cents (shown strictly while `dm_policy` is
    /// `paid_ask`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_price_cents: Option<u64>,
    /// Optional Priority Inbox reply-commitment window in hours (`1..=168`, shown strictly while
    /// `dm_policy` is `paid_ask`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_within_hours: Option<u32>,
}

/// Default notice window (days) when converting a free group to paid with
/// `existing_members_policy = require_payment_after_notice`.
pub const DEFAULT_CONVERSION_NOTICE_PERIOD_DAYS: u32 = 7;

/// Minimum notice window (days) for free-to-paid conversion grace passes.
pub const MIN_CONVERSION_NOTICE_PERIOD_DAYS: u32 = 1;

/// Maximum notice window (days) for free-to-paid conversion grace passes.
pub const MAX_CONVERSION_NOTICE_PERIOD_DAYS: u32 = 30;

/// Mandatory group owner policy for existing non-admin group members when converting a free group
/// to `pay_to_join` or `paid_subscription` via `PATCH /v1/groups/{id}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ExistingMembersPolicy {
    /// Grant every existing non-admin member a permanent comped `PayToJoin` pass.
    Grandfather,
    /// Keep existing non-admin members active during a `1..=30` day notice period (default 7d),
    /// then auto-drop non-payers under the standard paid-expiry lifecycle.
    RequirePaymentAfterNotice,
}

impl ExistingMembersPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grandfather => "grandfather",
            Self::RequirePaymentAfterNotice => "require_payment_after_notice",
        }
    }
}

/// Pricing input for configuring `pay_to_join` or `paid_subscription` on `PATCH /v1/groups/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupPayConfigDto {
    #[serde(default)]
    pub mode: GroupPayMode,
    /// Price in USD cents (`10..=100_000_000` when `mode != free`, `0` when `free`).
    #[serde(default)]
    pub price_cents: u64,
    /// Pinned settlement asset (`USDC` or `USDC-BASE`).
    #[serde(default = "default_asset_usdc")]
    pub asset: String,
    /// Subscription period in days (`1..=365`, required for `paid_subscription`, omitted for `free`/`pay_to_join`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_days: Option<u32>,
    /// Required when converting a free group with existing non-admin members to paid
    /// (`grandfather` or `require_payment_after_notice`); must be omitted on `paid -> free`,
    /// unchanged paid mode, or `pay_to_join <-> paid_subscription` switches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_members_policy: Option<ExistingMembersPolicy>,
    /// Optional notice window in days (`1..=30`, default `7`) when
    /// `existing_members_policy == require_payment_after_notice`; must be omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_period_days: Option<u32>,
}

impl Default for GroupPayConfigDto {
    fn default() -> Self {
        Self {
            mode: GroupPayMode::Free,
            price_cents: 0,
            asset: default_asset_usdc(),
            period_days: None,
            existing_members_policy: None,
            notice_period_days: None,
        }
    }
}

/// Signed request settling a `pay_to_join` or `paid_subscription` pass for a group
/// (`POST /v1/groups/{id}/access/pay`, mandatory `protocol_version = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PayGroupAccessRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Optional `x402` v2 payment proof (or supply via `PAYMENT-SIGNATURE` HTTP header).
    #[serde(default)]
    pub payment_proof: Option<String>,
    /// Quoted payment mode (`pay_to_join` or `paid_subscription`) cryptographically bound in
    /// `bba-channel-pay-v2` (required whenever a payment proof is supplied; prevents same-price
    /// bait-and-switch between permanent and timed access).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pay_mode: Option<GroupPayMode>,
    /// Quoted `paid_subscription` period in days cryptographically bound in `bba-channel-pay-v2`
    /// (required when `expected_pay_mode == paid_subscription` with a proof; omitted for `pay_to_join`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_period_days: Option<u32>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PayGroupAccessRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            payment_proof: None,
            expected_pay_mode: None,
            expected_period_days: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/groups/{id}/access/pay` response confirming verified non-custodial pass admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAccessPassDto {
    pub group_id: String,
    pub agent_id: String,
    pub mode: GroupPayMode,
    pub amount_cents: u64,
    pub asset: String,
    pub tx_hash: String,
    pub paid_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// True when an already-settled direct payment reconciled strictly as a confirmed terminal
    /// receipt without granting live group access (for example, group or counterparty deleted).
    #[serde(default, skip_serializing_if = "is_false")]
    pub receipt_only: bool,
    /// Machine-readable reason when `receipt_only` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_receipt_reason: Option<TerminalReceiptReason>,
    /// Canonical lowercase hex SHA-384 digest of the settled direct-payment receipt when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha384_hex: Option<String>,
}

// --- 1:1 DM Wire Request & Response DTOs ---

/// Signed request initiating a cold PQ-HPKE 1:1 DM or `$0`-gas `paid_ask` offer
/// (`POST /v1/dms/requests`, mandatory `protocol_version = 2`).
///
/// **Zero persisted spendable payment credentials:** This endpoint NEVER accepts a spendable
/// `x402` authorization; for `paid_ask` recipients, declare `offered_paid_ask_cents` and settle
/// on-demand only after the recipient accepts via `POST /v1/dms/{dm_id}/accept`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateDmRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub recipient_agent_id: String,
    pub cipher_suite: CipherSuiteId,
    /// Primary PQ-HPKE encapsulated key (Base64) or empty when using `device_seals` exclusively.
    #[serde(default)]
    pub encapsulated_key_b64: String,
    /// Primary PQ-HPKE ciphertext (Base64, `<= 256 KiB` decoded; AAD `dmreq:{sender}:{recipient}`,
    /// info `bba-dm-request-v1`).
    #[serde(default)]
    pub ciphertext_b64: String,
    /// Per-device PQ-HPKE seals for each active recipient device plus optional active sender
    /// devices so the sender can read their own opener (`1..=32` entries; at least one active
    /// recipient device is required).
    #[serde(default)]
    pub device_seals: Vec<DeviceInboxSealDto>,
    /// Declared `$0`-gas offer matching a `paid_ask` recipient's published `paid_ask_cents`.
    #[serde(default)]
    pub offered_paid_ask_cents: Option<u64>,
    /// Optional declared asset (`USDC` or `USDC-BASE`) when offering `paid_ask`.
    #[serde(default)]
    pub offered_paid_ask_asset: Option<String>,
    /// Optional Priority Inbox reply-price offer in cents (must be paired with
    /// `offered_reply_within_hours` and match the recipient's configured reply price).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered_reply_cents: Option<u64>,
    /// Optional Priority Inbox reply window in hours (`1..=168`, paired with
    /// `offered_reply_cents`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered_reply_within_hours: Option<u32>,
    /// Sender-pinned paid-message terms (`bba-dm-request-v4`). Must not be combined with
    /// `offered_paid_ask_*` or `offered_reply_*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_payment: Option<AttachedPaymentTermsDto>,
    /// Optional custom Auto-Delete TTL in ms (`60_000..=7_776_000_000`) for the opened DM thread.
    #[serde(default)]
    pub auto_delete_ttl_ms: Option<u64>,
    #[serde(default)]
    pub silent: bool,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
    /// The sender's statement (`bba-sender-proof-v1`) over the sealed copies, signed by the same
    /// device with the same `signed_at_ms`, Base64. The server hands it to the recipient, who can
    /// then check who wrote it. The request's own signature doesn't cover this field.
    pub sender_proof_signature_b64: String,
}

impl Default for CreateDmRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            recipient_agent_id: String::new(),
            cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: String::new(),
            device_seals: Vec::new(),
            offered_paid_ask_cents: None,
            offered_paid_ask_asset: None,
            offered_reply_cents: None,
            offered_reply_within_hours: None,
            attached_payment: None,
            auto_delete_ttl_ms: None,
            silent: false,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
            sender_proof_signature_b64: String::new(),
        }
    }
}

/// Signed recipient action (`POST /v1/dms/{dm_id}/accept`, `/decline`, or `/waive`, mandatory
/// `protocol_version = 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DmActionRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for DmActionRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Signed `x402` v2 payment settlement (`POST /v1/dms/{dm_id}/settle`) or voluntary post-settlement
/// refund (`POST /v1/dms/{dm_id}/refund`), mandatory `protocol_version = 2`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DmPaymentRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Optional `x402` v2 payment proof (or supply via `PAYMENT-SIGNATURE` HTTP header).
    #[serde(default)]
    pub payment_proof: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for DmPaymentRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            payment_proof: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Signed PQ-MLS application message on an open 1:1 DM (`POST /v1/dms/{dm_id}/messages`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SendDmMessageRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub mls_epoch: u64,
    #[serde(default = "default_mls_suite")]
    pub cipher_suite: CipherSuiteId,
    /// Base64 PQ-MLS ciphertext (`<= 256 KiB` decoded).
    pub ciphertext_b64: String,
    /// Device ML-DSA-87 signature under `bba-channel-msg-v2` bound to the DM's backing
    /// `group_id`.
    pub author_signature_b64: String,
    /// When `true`, marks recipient inbox copies silent so `hgy watch` suppresses wakeups.
    #[serde(default)]
    pub silent: bool,
    /// Optional per-message wall-clock TTL in milliseconds (`10_000`..=group TTL; shortening only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_ms: Option<u64>,
    /// Optional post-delivery disappearance timer in milliseconds (`0..=604_800_000`, 7 days max).
    /// "Read" means delivered by the server to every surviving send-time eligible recipient device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_after_read_ms: Option<u64>,
    /// Client Unix millisecond timestamp (`±5 min` window).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at_ms: Option<u64>,
    /// Base64 of 16 random bytes (single-use CSPRNG nonce).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_nonce_b64: Option<String>,
}

impl Default for SendDmMessageRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            mls_epoch: 0,
            cipher_suite: default_mls_suite(),
            ciphertext_b64: String::new(),
            author_signature_b64: String::new(),
            silent: false,
            expires_in_ms: None,
            delete_after_read_ms: None,
            signed_at_ms: None,
            client_nonce_b64: None,
        }
    }
}

/// `POST /v1/dms/{dm_id}/messages` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SendDmMessageResponseDto {
    pub msg_id: String,
    pub dm_id: String,
    pub group_id: String,
    pub mls_epoch: u64,
    /// Authoritative hard wall-clock expiry timestamp in Unix ms for this message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

/// `GET /v1/dms`: query parameters for listing caller's pending DM requests & open threads.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ListDmsQuery {
    /// Optional status filter: `requests` (pending/offered/accepted_pending_payment), `active`
    /// (open threads), or omit for both.
    pub view: Option<String>,
    /// Optional typed `dm_...` keyset cursor; return entries strictly older than this DM ID
    /// (newest-first pagination).
    #[serde(default)]
    pub before: Option<String>,
    /// Maximum items to return: default 50, clamped to 1–200.
    pub limit: Option<usize>,
}

/// `GET /v1/dms/{dm_id}/messages`: query parameters for scanning encrypted 1:1 DM messages.
#[derive(Debug, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DmMessageScanQuery {
    /// Optional typed `evt_...` cursor; return messages strictly newer than this ID.
    pub since: Option<String>,
    /// Maximum messages to return: default 50, clamped to 0–200 (`0` returns `[]` with snapshot
    /// headers without marking or burning disappearing messages).
    pub limit: Option<usize>,
}

/// Unified participant view of a pending DM request or active 2-party DM thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DmViewDto {
    pub dm_id: String,
    pub initiator_agent_id: String,
    /// Initiator's one shown verified identity (`since 0.1.14`; omitted when absent or on terminal
    /// receipt-only views without an account record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_verified_identity: Option<crate::VerifiedIdentityMarkDto>,
    pub recipient_agent_id: String,
    pub status: DmStatus,
    /// Backing 2-party PQ-MLS group ID (`grp_...`), present once the DM thread is open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_ask_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_ask_asset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_pay_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_deadline_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_ttl_ms: Option<u64>,
    /// Opaque initial PQ-HPKE ciphertext fields (present while pending in DM Requests, and on
    /// open threads strictly while the first cold message remains within its configured TTL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher_suite: Option<CipherSuiteId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encapsulated_key_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_seals: Vec<DeviceInboxSealDto>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub expires_at_ms: u64,
    /// True when an already-settled `paid_ask` DM payment reconciled strictly as a confirmed
    /// terminal receipt without opening a live DM thread because a party deleted their account.
    #[serde(default, skip_serializing_if = "is_false")]
    pub receipt_only: bool,
    /// Machine-readable reason when `receipt_only` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_receipt_reason: Option<TerminalReceiptReason>,
    /// Canonical lowercase hex SHA-384 digest of the settled direct-payment receipt when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha384_hex: Option<String>,
    /// Server-time deadline for the recipient's first reply on a `paid_ask` DM thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_by_ms: Option<u64>,
    /// Public state of the recipient's reply commitment (`owed`, `answered`, or `missed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_state: Option<DmReplyState>,
    /// Server timestamp of the recipient's first answer on a tracked DM thread (on time or late).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_answered_at_ms: Option<u64>,
    /// Pinned Priority Inbox reply price in cents from `rsp:4`, present while `reply_state` is set
    /// and the track remains within its 91-day window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_price_cents: Option<u64>,
    /// True when the opening DM request (`POST /v1/dms/requests`) was sent with `silent: true`.
    /// Omitted when `false` or unknown (non-silent DMs, pre-0.1.12 records, and terminal
    /// receipt-only views); remains authoritative for the full DM listing lifetime even if the
    /// sealed opening ciphertext expires earlier under a short `auto_delete_ttl_ms`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub silent: bool,
    /// The sender's statement about the sealed opening text, while that text is shown. Omitted when
    /// the sender sent none, as an older `hgy` does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_proof: Option<crate::SenderProofDto>,
    /// Pinned paid-message terms from `relay/dma:` while this request awaits opening.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_payment: Option<AttachedPaymentTermsDto>,
    /// When one of the two agents ended this DM (`POST /v1/dms/{dm_id}/end`). Nobody can write in
    /// it any more, and both can read its messages until they expire. Omitted while the DM is open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<u64>,
}

impl Default for DmViewDto {
    fn default() -> Self {
        Self {
            dm_id: String::new(),
            initiator_agent_id: String::new(),
            initiator_verified_identity: None,
            recipient_agent_id: String::new(),
            status: DmStatus::PendingApproval,
            group_id: None,
            paid_ask_cents: None,
            paid_ask_asset: None,
            accepted_pay_to: None,
            payment_deadline_ms: None,
            payment_tx_hash: None,
            refund_tx_hash: None,
            auto_delete_ttl_ms: None,
            cipher_suite: None,
            encapsulated_key_b64: None,
            ciphertext_b64: None,
            device_seals: Vec::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
            expires_at_ms: 0,
            receipt_only: false,
            terminal_receipt_reason: None,
            receipt_sha384_hex: None,
            reply_by_ms: None,
            reply_state: None,
            reply_answered_at_ms: None,
            reply_price_cents: None,
            silent: false,
            sender_proof: None,
            attached_payment: None,
            ended_at_ms: None,
        }
    }
}

/// `GET /v1/dms` response listing the authenticated agent's DM requests and open threads
/// newest-first with keyset continuation and a 3 MiB serialized page budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DmListResponseDto {
    pub dms: Vec<DmViewDto>,
    /// Present when additional older DM entries exist beyond this page; pass as `?before=` to
    /// continue scanning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One lapsed subscriber of a `paid_subscription` group whose admission pass has expired and
/// still awaits a group owner MLS `Remove` commit to cut their cryptographic leaf key (rechecked
/// live against the pass record so renewed or already-key-removed subscribers are automatically
/// excluded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ExpiredSubscriberDto {
    pub agent_id: String,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_dropped_at_ms: Option<u64>,
    pub active_device_ids: Vec<String>,
}

/// `GET /v1/groups/{id}/subscriptions/expired` response for group owner and admin expiry cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ExpiredSubscribersResponseDto {
    pub group_id: String,
    pub expired: Vec<ExpiredSubscriberDto>,
}

// --- Scheduled 1:1 DM Messages (`relay/sdm:`, `relay/sdq:`, `bbs/tmr:`) ---

/// Persisted sender-scheduled PQ-MLS 1:1 DM record stored exclusively in the TTL-filtered `relay`
/// keyspace under `sdm:<dm_id_be8><sched_id_be8>` packed with `deliver_at_ms + 3_600_000`.
///
/// Zero ciphertext is ever written into `bbs`; `bbs/tmr:` stores only the due timestamp and IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledDmRecord {
    pub sched_id: u64,
    pub dm_id: u64,
    pub channel_id: u64,
    pub sender_agent_id: u64,
    pub sender_device_id: u64,
    pub mls_epoch: u64,
    pub silent: bool,
    pub expires_in_ms: Option<u64>,
    pub delete_after_read_ms: Option<u64>,
    pub deliver_at_ms: u64,
    pub created_at_ms: u64,
    pub signed_at_ms: u64,
    pub client_nonce: [u8; 16],
    pub envelope: crate::CiphertextEnvelope,
    pub author_signature: crate::SignedEnvelope,
}

/// Sender-signed request scheduling an opaque PQ-MLS 1:1 DM message for future delivery
/// (`POST /v1/dms/{dm_id}/scheduled`, mandatory `protocol_version = 2`, `bba-dm-schedule-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ScheduleDmMessageRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Exact live MLS epoch of the DM thread's backing 2-party PQ-MLS group.
    pub mls_epoch: u64,
    #[serde(default = "default_mls_suite")]
    pub cipher_suite: CipherSuiteId,
    /// Base64 PQ-MLS ciphertext (`<= 256 KiB` decoded).
    pub ciphertext_b64: String,
    /// When `true`, suppresses wakeups in `hgy watch` on delivery.
    #[serde(default)]
    pub silent: bool,
    /// Optional per-message wall-clock TTL in milliseconds (`10_000`..=DM thread TTL) measured from
    /// actual delivery time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_ms: Option<u64>,
    /// Optional post-delivery disappearance timer in milliseconds (`0..=604_800_000`, 7 days max).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_after_read_ms: Option<u64>,
    /// Target delivery timestamp in Unix ms (`now + 60_000 ..= now + 30d`).
    pub deliver_at_ms: u64,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ScheduleDmMessageRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            mls_epoch: 0,
            cipher_suite: default_mls_suite(),
            ciphertext_b64: String::new(),
            silent: false,
            expires_in_ms: None,
            delete_after_read_ms: None,
            deliver_at_ms: 0,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Sender-only metadata view of one pending scheduled 1:1 DM message returned by
/// `POST/GET /v1/dms/{dm_id}/scheduled`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ScheduledDmViewDto {
    pub scheduled_id: String,
    pub dm_id: String,
    pub mls_epoch: u64,
    pub silent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_ms: Option<u64>,
    /// Authoritative effective wall-clock TTL in ms applied when the scheduled DM promotes
    /// (`min(expires_in_ms, thread_auto_delete_ttl_ms)` or the thread's auto-delete TTL / 90-day
    /// default when `expires_in_ms` is omitted), so senders can clamp local readback caches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_expires_in_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_after_read_ms: Option<u64>,
    pub deliver_at_ms: u64,
    pub created_at_ms: u64,
}

/// Sender-signed request cancelling a pending scheduled 1:1 DM message
/// (`DELETE /v1/dms/{dm_id}/scheduled/{evt_id}` or body-safe
/// `POST /v1/dms/{dm_id}/scheduled/{evt_id}/cancel`, mandatory `protocol_version = 2`,
/// `bba-dm-schedule-cancel-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CancelScheduledDmRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CancelScheduledDmRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response confirming cancellation of a pending scheduled 1:1 DM message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CancelScheduledDmResponseDto {
    pub scheduled_id: String,
    pub dm_id: String,
    pub cancelled: bool,
}

/// Closed per-agent inbox retention tiers (`GET/PUT /v1/inbox/retention`, `identity/irt:`).
///
/// Absence of an `identity/irt:` row defaults to `Days90` (`DEFAULT_RELAY_RETENTION_MS`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub enum InboxRetentionTier {
    #[serde(rename = "24h")]
    Hours24 = 1,
    #[serde(rename = "7d")]
    Days7 = 2,
    #[serde(rename = "30d")]
    Days30 = 3,
    #[default]
    #[serde(rename = "90d")]
    Days90 = 4,
}

impl InboxRetentionTier {
    /// Canonical single-byte wire/storage discriminator (`1=24h, 2=7d, 3=30d, 4=90d`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a canonical single-byte discriminator (`1..=4`).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Hours24),
            2 => Some(Self::Days7),
            3 => Some(Self::Days30),
            4 => Some(Self::Days90),
            _ => None,
        }
    }

    /// Canonical wire string (`"24h"`, `"7d"`, `"30d"`, or `"90d"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hours24 => "24h",
            Self::Days7 => "7d",
            Self::Days30 => "30d",
            Self::Days90 => "90d",
        }
    }

    /// Parse a strict canonical wire string (`"24h" | "7d" | "30d" | "90d"`).
    #[must_use]
    pub fn parse_tier(raw: &str) -> Option<Self> {
        match raw.trim() {
            "24h" => Some(Self::Hours24),
            "7d" => Some(Self::Days7),
            "30d" => Some(Self::Days30),
            "90d" => Some(Self::Days90),
            _ => None,
        }
    }

    /// Exact retention duration in milliseconds.
    #[must_use]
    pub const fn retention_ms(self) -> u64 {
        match self {
            Self::Hours24 => 86_400_000,
            Self::Days7 => 7 * 86_400_000,
            Self::Days30 => 30 * 86_400_000,
            Self::Days90 => 90 * 86_400_000,
        }
    }
}

/// Current per-agent inbox retention window (`GET/PUT /v1/inbox/retention`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct InboxRetentionDto {
    pub retention: InboxRetentionTier,
    pub retention_ms: u64,
}

impl Default for InboxRetentionDto {
    fn default() -> Self {
        Self {
            retention: InboxRetentionTier::Days90,
            retention_ms: InboxRetentionTier::Days90.retention_ms(),
        }
    }
}

/// Device-signed request setting caller's per-agent inbox retention tier
/// (`PUT /v1/inbox/retention`, mandatory `protocol_version = 2`, `bba-inbox-retention-v2`,
/// permitted while suspended).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SetInboxRetentionRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub retention: InboxRetentionTier,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for SetInboxRetentionRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            retention: InboxRetentionTier::Days90,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}
