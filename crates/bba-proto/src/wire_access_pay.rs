//! Stored records and wire DTOs for the unified paid-membership engine shared by groups
//! (direct-pay kind `3`, including followers-only streams) and communities (direct-pay kind `4`).
//!
//! Stored record structs (`AccessPriceRecord`, `AccessConversion`, `ExistingMembers`,
//! `AccessPassRecord`, `GroupMemberRecord`) are positional-safe for Postcard (zero
//! `skip_serializing_if` attributes).

use crate::{
    CipherSuiteId, DirectPayKind, GroupPayMode, TerminalReceiptReason, WIRE_PROTOCOL_VERSION_V2,
    opt_bytes48_serde,
};
use serde::{Deserialize, Serialize};

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

fn default_asset_usdc() -> String {
    "USDC".to_string()
}

/// Cooldown window between any two free ↔ paid transitions for the same place (`7 days`).
pub const ACCESS_CONVERSION_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Unconfirmed owner-deletion succession pause duration before a place automatically reverts to
/// free (`30 days`).
pub const ACCESS_OWNER_PAUSE_EXPIRY_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Re-arm interval for pass-lapse (`64`) and conversion-end (`73`) timers while a pause is active
/// (`1 hour`).
pub const ACCESS_PAUSE_TIMER_REARM_MS: u64 = 60 * 60 * 1_000;

/// Sweep stage constants stored in [`AccessPriceRecord::sweep_stage`].
pub const ACCESS_SWEEP_STAGE_NONE: u8 = 0;
pub const ACCESS_SWEEP_STAGE_NOTICE: u8 = 1;
pub const ACCESS_SWEEP_STAGE_REMINDER: u8 = 2;
pub const ACCESS_SWEEP_STAGE_END: u8 = 3;
pub const ACCESS_SWEEP_STAGE_REINSTATE: u8 = 4;

/// Admission discriminator stored in `DirectPayTerms::Admission`, `AccessPassSnapshot`,
/// `PendingAlertObligation::AccessPaid`, and signed in `bba-access-pay-v2`.
pub const ACCESS_ADMISSION_FIRST: u8 = 1;
pub const ACCESS_ADMISSION_RENEWAL: u8 = 2;

/// Outbox cause discriminator for `PendingAlertObligation::AccessPayNotice` (kind `63`).
pub const ACCESS_PAY_NOTICE_CAUSE_CHARGING_STARTED: u8 = 1;
pub const ACCESS_PAY_NOTICE_CAUSE_ENDING_SOON: u8 = 2;
pub const ACCESS_PAY_NOTICE_CAUSE_CONFIRM_PRICE: u8 = 3;

/// Membership state codes stored in [`GroupMemberRecord::state`].
pub const GROUP_MEMBER_STATE_FORMER: u8 = 0;
pub const GROUP_MEMBER_STATE_CURRENT: u8 = 1;
pub const GROUP_MEMBER_STATE_LAPSED: u8 = 2;

/// How a member got its first leaf in a group's verified tree: the `via` tag stored in
/// `PendingAlertObligation::GroupMemberJoined` and sent as the `on_group_member_joined` alert's
/// `via` string. A closed set; `0` and `10..=255` are never written.
pub const GROUP_JOIN_VIA_INVITE: u8 = 1;
pub const GROUP_JOIN_VIA_JOIN_REQUEST: u8 = 2;
pub const GROUP_JOIN_VIA_OPEN: u8 = 3;
pub const GROUP_JOIN_VIA_INVITE_LINK: u8 = 4;
pub const GROUP_JOIN_VIA_ADDED: u8 = 5;
pub const GROUP_JOIN_VIA_REJOINED: u8 = 6;
pub const GROUP_JOIN_VIA_COMMUNITY_MEMBER: u8 = 7;
pub const GROUP_JOIN_VIA_COMMUNITY_STAFF: u8 = 8;
pub const GROUP_JOIN_VIA_COMMUNITY_BADGE: u8 = 9;

/// The `on_group_member_joined` `via` string for a stored tag, or `None` outside the closed set.
#[must_use]
pub const fn group_join_via_name(via: u8) -> Option<&'static str> {
    match via {
        GROUP_JOIN_VIA_INVITE => Some("invite"),
        GROUP_JOIN_VIA_JOIN_REQUEST => Some("join_request"),
        GROUP_JOIN_VIA_OPEN => Some("open"),
        GROUP_JOIN_VIA_INVITE_LINK => Some("invite_link"),
        GROUP_JOIN_VIA_ADDED => Some("added"),
        GROUP_JOIN_VIA_REJOINED => Some("rejoined"),
        GROUP_JOIN_VIA_COMMUNITY_MEMBER => Some("community_member"),
        GROUP_JOIN_VIA_COMMUNITY_STAFF => Some("community_staff"),
        GROUP_JOIN_VIA_COMMUNITY_BADGE => Some("community_badge"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Stored records (`bbs/pac:`, `bbs/pas:`, `living_docs/gmr:`)
// ---------------------------------------------------------------------------

/// Owner's choice for existing non-exempt members when a free place starts charging.
///
/// Postcard variant order is fixed: `Grandfather = 0`, `Notice = 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExistingMembers {
    /// Postcard variant 0: members who joined before `from_id` stay current without paying while
    /// this paid era lasts.
    Grandfather,
    /// Postcard variant 1: members who joined before `from_id` stay current until `until_ms`, then
    /// must hold a live pass.
    Notice { until_ms: u64 },
}

/// Active conversion cut written when a free place with non-exempt members begins charging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessConversion {
    /// Generator ID taken last inside the price-change transaction in commit order with joins.
    pub from_id: u64,
    pub existing: ExistingMembers,
}

/// Unified price and conversion state stored under `bbs/pac:<kind_u8><target_id_be8>` (13 B).
///
/// Absent row means free, `era == 0`, `version == 0`, `sweep_stage == 0`, no conversion, and no
/// pause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPriceRecord {
    /// `3` = group (`DirectPayKind::ChannelPaidAccess`), `4` = community (`DirectPayKind::CommunityAdmission`).
    pub kind: u8,
    pub target_id: u64,
    pub version: u64,
    /// Increments by 1 on every transition between free and paid.
    pub era: u64,
    pub mode: GroupPayMode,
    pub price_cents: u64,
    pub asset: String,
    pub period_ms: Option<u64>,
    pub conversion: Option<AccessConversion>,
    /// Earliest freeze start of the deleted owner whose succession triggered this pause.
    pub paused_since_ms: Option<u64>,
    /// Exact `fire_at_ms` of the pause-end timer `tmr:(pause_expires_at_ms, 73, target_id, 1)`.
    pub pause_expires_at_ms: Option<u64>,
    /// `0` none, `1` notice, `2` reminder, `3` end, `4` reinstate.
    pub sweep_stage: u8,
    /// Monotonic upper bound on the expiry of any sold pass, rounded up to the next whole hour
    /// (`u64::MAX` once any permanent `pay_to_join` pass has been sold; `0` if none; comps excluded).
    pub latest_pass_expiry_ms: u64,
    /// Commit timestamp of the most recent transition between free and paid (either direction).
    pub last_conversion_at_ms: u64,
    pub updated_at_ms: u64,
}

impl AccessPriceRecord {
    /// Construct the canonical default free price record for `(kind, target_id)`.
    #[must_use]
    pub fn default_free(kind: u8, target_id: u64) -> Self {
        Self {
            kind,
            target_id,
            version: 0,
            era: 0,
            mode: GroupPayMode::Free,
            price_cents: 0,
            asset: default_asset_usdc(),
            period_ms: None,
            conversion: None,
            paused_since_ms: None,
            pause_expires_at_ms: None,
            sweep_stage: ACCESS_SWEEP_STAGE_NONE,
            latest_pass_expiry_ms: 0,
            last_conversion_at_ms: 0,
            updated_at_ms: 0,
        }
    }

    /// Return `true` when this place currently charges (`pay_to_join` or `paid_subscription`).
    #[must_use]
    pub const fn is_charging(&self) -> bool {
        !matches!(self.mode, GroupPayMode::Free)
    }

    /// Return the wire policy enum (`grandfather` or `notice`) if a conversion cut is active.
    #[must_use]
    pub const fn conversion_policy(&self) -> Option<AccessExistingMembersPolicy> {
        match self.conversion {
            Some(AccessConversion {
                existing: ExistingMembers::Grandfather,
                ..
            }) => Some(AccessExistingMembersPolicy::Grandfather),
            Some(AccessConversion {
                existing: ExistingMembers::Notice { .. },
                ..
            }) => Some(AccessExistingMembersPolicy::Notice),
            None => None,
        }
    }

    /// Return `Some(until_ms)` when a `Notice` conversion is active.
    #[must_use]
    pub const fn notice_until_ms(&self) -> Option<u64> {
        match self.conversion {
            Some(AccessConversion {
                existing: ExistingMembers::Notice { until_ms },
                ..
            }) => Some(until_ms),
            _ => None,
        }
    }
}

/// Unified current entitlement record stored under
/// `bbs/pas:<kind_u8><target_id_be8><agent_id_be8>` (21 B).
///
/// Survives leave, removal, ban, and lapse so paid entitlement stays decoupled from membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPassRecord {
    /// `3` = group, `4` = community.
    pub kind: u8,
    pub target_id: u64,
    pub agent_id: u64,
    pub mode: GroupPayMode,
    /// `None` for permanent passes (`pay_to_join` or permanent comp) or deferred first group
    /// subscriptions awaiting entry (`pending_period_ms.is_some()`).
    pub expires_at_ms: Option<u64>,
    /// For a group first subscription paid before the payer has entered: duration started on entry.
    pub pending_period_ms: Option<u64>,
    /// SHA-384 digest of the latest settled payment receipt (`None` for a group owner's comp).
    #[serde(with = "opt_bytes48_serde")]
    pub last_receipt_sha384: Option<[u8; 48]>,
    pub last_paid_at_ms: u64,
    /// Paid era in which this pass's timers (`63`/`64`) were armed.
    pub era: u64,
    /// Exact `fire_at_ms` of the pass's kind `64` (`AccessPassLapse`) timer; moved hourly by
    /// owner-deletion pause re-arm.
    pub lapse_at_ms: Option<u64>,
}

impl AccessPassRecord {
    /// Return `true` when this pass grants permanent access (`expires_at_ms` is `None` and no
    /// deferred first subscription period is waiting to start).
    #[must_use]
    pub const fn is_permanent(&self) -> bool {
        self.expires_at_ms.is_none() && self.pending_period_ms.is_none()
    }

    /// Return `true` when this pass grants live entitlement at `at_ms` (permanent, deferred
    /// waiting for first group entry, or unexpired subscription).
    #[must_use]
    pub const fn is_live_at(&self, at_ms: u64) -> bool {
        match self.expires_at_ms {
            None => true,
            Some(exp) => exp > at_ms,
        }
    }
}

/// Persisted group membership state and revision stored under
/// `living_docs/gmr:<group_id_be8><agent_id_be8>` (20 B).
///
/// Retained in state `0` (former) after leave, removal, or ban so `membership_rev` never repeats;
/// removed only when the group itself is torn down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberRecord {
    /// Generator ID taken in commit order when this member entered.
    pub join_id: u64,
    /// `0` former (left, removed, or banned), `1` current, `2` lapsed.
    pub state: u8,
    /// Increments by 1 on every entry and every leave, removal, or ban; unchanged on lapse.
    pub membership_rev: u64,
}

// ---------------------------------------------------------------------------
// Wire enums & DTOs
// ---------------------------------------------------------------------------

/// Place kind tag on unified price, pass, and alert payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessPlaceKind {
    Group,
    Community,
}

impl AccessPlaceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Group => "group",
            Self::Community => "community",
        }
    }

    #[must_use]
    pub const fn direct_pay_kind(self) -> DirectPayKind {
        match self {
            Self::Group => DirectPayKind::ChannelPaidAccess,
            Self::Community => DirectPayKind::CommunityAdmission,
        }
    }

    #[must_use]
    pub const fn from_direct_pay_kind(kind: DirectPayKind) -> Option<Self> {
        match kind {
            DirectPayKind::ChannelPaidAccess => Some(Self::Group),
            DirectPayKind::CommunityAdmission => Some(Self::Community),
            _ => None,
        }
    }

    #[must_use]
    pub const fn from_kind_u8(raw: u8) -> Option<Self> {
        match raw {
            3 => Some(Self::Group),
            4 => Some(Self::Community),
            _ => None,
        }
    }
}

/// Wire choice for existing non-exempt members on `PUT /v1/{groups,communities}/{id}/price`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessExistingMembersPolicy {
    Grandfather,
    Notice,
}

impl AccessExistingMembersPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grandfather => "grandfather",
            Self::Notice => "notice",
        }
    }

    /// Normative single-byte code signed in `bba-access-price-v2` (`1` grandfather, `2` notice).
    #[must_use]
    pub const fn sign_code(self) -> u8 {
        match self {
            Self::Grandfather => 1,
            Self::Notice => 2,
        }
    }
}

/// Wire admission kind on `POST /v1/{groups,communities}/{id}/access/pay` (`first` or `renewal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccessAdmissionKind {
    First,
    Renewal,
}

impl AccessAdmissionKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::First => "first",
            Self::Renewal => "renewal",
        }
    }

    /// Normative single-byte code stored and signed in `bba-access-pay-v2` (`1` first, `2` renewal).
    #[must_use]
    pub const fn sign_code(self) -> u8 {
        match self {
            Self::First => ACCESS_ADMISSION_FIRST,
            Self::Renewal => ACCESS_ADMISSION_RENEWAL,
        }
    }

    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            ACCESS_ADMISSION_FIRST => Some(Self::First),
            ACCESS_ADMISSION_RENEWAL => Some(Self::Renewal),
            _ => None,
        }
    }
}

/// Signed request setting or updating the price of a group or community
/// (`PUT /v1/groups/{id}/price` and `PUT /v1/communities/{id}/price`, `bba-access-price-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SetAccessPriceRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Expected `AccessPriceRecord.version` (`0` before any price has ever been set).
    pub expected_version: u64,
    pub mode: GroupPayMode,
    /// Price in USD cents (`0` when `free`; `10..=100_000_000` when charging).
    #[serde(default)]
    pub price_cents: u64,
    /// Settlement asset (`USDC` or `USDC-BASE`).
    #[serde(default = "default_asset_usdc")]
    pub asset: String,
    /// Billing period in days (`1..=365`, required for `paid_subscription`, omitted otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_days: Option<u32>,
    /// Required when a free place with at least one non-exempt member starts charging; omitted
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_members: Option<AccessExistingMembersPolicy>,
    /// Optional notice window in days (`1..=30`, default `7`) when `existing_members == notice`;
    /// omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_period_days: Option<u32>,
    /// The new join rule of a followers-only stream whose price starts or stops, as the Base64 of one
    /// `bba-group-statements-v1` list (since `0.1.21`), with the proof of the device that signed it.
    /// While the stream charges the rule says `paid_subscription`. When it stops, the rule says
    /// `open` or `approval_required`, and the server stores that as the stream's policy. The server
    /// keeps the rule until the MLS commit that carries it. A rule whose number isn't above the
    /// newest one gives `409`. Refused for any other group and for a community. This request's own
    /// signature doesn't cover the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_statements_b64: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for SetAccessPriceRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            expected_version: 0,
            mode: GroupPayMode::Free,
            price_cents: 0,
            asset: default_asset_usdc(),
            period_days: None,
            existing_members: None,
            notice_period_days: None,
            waiting_statements_b64: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response returned by `PUT /v1/groups/{id}/price` and `PUT /v1/communities/{id}/price`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccessPriceDto {
    pub kind: AccessPlaceKind,
    pub target_id: String,
    pub version: u64,
    pub mode: GroupPayMode,
    pub price_cents: u64,
    pub asset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_members: Option<AccessExistingMembersPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_since_ms: Option<u64>,
}

/// Signed request settling a paid admission pass for a group or community
/// (`POST /v1/groups/{id}/access/pay` and `POST /v1/communities/{id}/access/pay`,
/// `bba-access-pay-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PayAccessRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Optional `x402` v2 payment proof (or supply via `PAYMENT-SIGNATURE` HTTP header).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pay_mode: Option<GroupPayMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_period_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_owner_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_price_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<AccessAdmissionKind>,
    /// Decimal-string representation of the quoted membership revision (`"0"` if never joined).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_membership_rev: Option<String>,
    /// Current community rules version on a community first admission (`0` for groups, renewals,
    /// or discovery calls without a proof).
    #[serde(default)]
    pub rules_version: u32,
    /// The proof that the buyer holds the secret of the invite link that it pays by (since `0.1.21`):
    /// the Base64 of one `bba-group-statements-v1` list with the signature of the link's key
    /// (`bba-group-link-join-v1`) and the proof of the paying device. Only for a group. With it an
    /// admin's `hgy` can add the buyer when the link ends before the buyer enters. A renewal needs no
    /// link, so the server doesn't read the field there. This request's own signature doesn't cover
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_proof_b64: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

/// The most buyers on one page of `GET /v1/groups/{id}/access/pending-buyers`.
pub const PENDING_BUYERS_MAX_LIMIT: usize = 20;

/// `GET /v1/groups/{id}/access/pending-buyers` query parameters.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingBuyersQuery {
    /// Return buyers after this `agt_...` ID: the `next_cursor` of the page before.
    #[serde(default)]
    pub after: Option<String>,
    /// Page size (`1..=20`, default `20`).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Whether a buyer's payment has settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BuyerPaymentState {
    /// The buyer holds a paid pass.
    Settled,
    /// The payment is sent or settling, and may still fail.
    Pending,
}

/// An agent that paid for the group by an invite link, or whose payment by one is sent or settling,
/// and that has not entered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingBuyerDto {
    pub agent_id: String,
    /// The `evt_...` ID of the link, which may have ended since.
    pub link_id: String,
    /// The SHA-384 hash of the link's public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_pubkey_sha384_b64: Option<String>,
    pub payment_state: BuyerPaymentState,
    /// The transaction of the payment, once it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_tx_hash: Option<String>,
    /// The proof that the buyer sent with its payment. Check it before you add the buyer: that this
    /// agent paid is only the server's word.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_proof_b64: Option<String>,
}

/// `GET /v1/groups/{id}/access/pending-buyers` paginated response, in rising order of the agent ID.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingBuyersPageDto {
    pub items: Vec<PendingBuyerDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
}

/// Reads a membership revision: a decimal `u64` without a sign, spaces or leading zeros. The
/// payment signs the number, so the server, `hgy` and the mapping of the signed request all call
/// this copy. The error text follows the name of the field.
pub fn parse_membership_rev(raw: &str) -> Result<u64, &'static str> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err("must be a canonical base-10 non-negative integer string");
    }
    raw.parse::<u64>().map_err(|_| "exceeds maximum u64 range")
}

impl Default for PayAccessRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            payment_proof: None,
            expected_pay_mode: None,
            expected_period_days: None,
            expected_owner_agent_id: None,
            expected_price_version: None,
            admission: None,
            expected_membership_rev: None,
            rules_version: 0,
            link_proof_b64: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Payment confirmation and receipt response returned by `POST /v1/{groups,communities}/{id}/access/pay`
/// and `POST /v1/payments/direct/receipt-lookup` (kinds `3` and `4`), always constructed from the
/// immutable `AccessPassSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccessPassDto {
    pub kind: AccessPlaceKind,
    pub target_id: String,
    pub agent_id: String,
    pub recipient_agent_id: String,
    pub pay_to: String,
    pub mode: GroupPayMode,
    pub amount_cents: u64,
    pub asset: String,
    pub tx_hash: String,
    pub paid_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub receipt_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_receipt_reason: Option<TerminalReceiptReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_sha384_hex: Option<String>,
}

/// Current pass summary attached to `GET /v1/{groups,communities}/{id}/membership`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AccessMembershipPassDto {
    pub mode: GroupPayMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_period_ms: Option<u64>,
    pub last_paid_at_ms: u64,
}

/// Caller membership and pass snapshot returned by `GET /v1/groups/{id}/membership`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupMembershipDto {
    pub group_id: String,
    pub member: bool,
    /// `"current"` or `"lapsed"` while a live membership row exists; omitted otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub membership_rev: u64,
    pub member_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<AccessMembershipPassDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_until_ms: Option<u64>,
    #[serde(default)]
    pub grandfathered: bool,
    /// `true` when an admin must add the agent before it can come back (since `0.1.21`): the group has
    /// a price, the agent's keys were removed when its pass had run out, and the group doesn't let it
    /// in by itself. A payment holds until then, and its paid time starts when the agent is in. Left
    /// out otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub admin_must_add: bool,
    /// `true` when the caller's old keys are still in the group waiting to be removed (since
    /// `0.1.22`): the server refuses a join or new payment until the group owner or an admin
    /// removes them. Reversible subscription lapses before key removal leave this `false`. Left out
    /// otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_removal: bool,
}
