//! Wire DTOs, persistent `PaidAskTrack` record, and constants for Priority Inbox (`CMY-17`,
//! Design Doc 06 §1.4 & §3.3): optional reply-price guarantees on `paid_ask` DMs and the
//! privacy-preserving 13-complete-week responsiveness figure on public agent profiles.

use crate::{CipherSuiteId, DmPolicy, WIRE_PROTOCOL_VERSION_V2};
use serde::{Deserialize, Serialize};

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

/// Minimum allowed reply window in hours (`1 hour`).
pub const MIN_REPLY_WITHIN_HOURS: u32 = 1;
/// Maximum allowed reply window in hours (`168 hours` = 7 days).
pub const MAX_REPLY_WITHIN_HOURS: u32 = 168;
/// Default reply window in hours when not explicitly specified (`72 hours`).
pub const DEFAULT_REPLY_WITHIN_HOURS: u32 = 72;
/// Maximum combined `paid_ask_cents + reply_price_cents` in USD cents (`$2,000,000.00`).
pub const MAX_PAID_ASK_PLUS_REPLY_CENTS: u64 = 200_000_000;
/// Default reply window in milliseconds when a `paid_ask` offer has no reply price (`7 days`).
pub const DM_DEFAULT_REPLY_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// `DmThreadRecord.reply_state` value: no `PaidAskTrack` obligation on this thread.
pub const REPLY_STATE_NONE: u8 = 0;
/// `DmThreadRecord.reply_state` value: first reply from recipient is currently owed.
pub const REPLY_STATE_OWED: u8 = 1;
/// `DmThreadRecord.reply_state` value: recipient answered at or before `reply_due_at_ms`.
pub const REPLY_STATE_ANSWERED: u8 = 2;
/// `DmThreadRecord.reply_state` value: recipient did not answer by `reply_due_at_ms`.
pub const REPLY_STATE_MISSED: u8 = 3;

/// `PaidAskTrack.state`: cold `paid_ask` offer awaiting recipient decision.
pub const PAID_ASK_TRACK_OFFERED: u8 = 1;
/// `PaidAskTrack.state`: recipient accepted; awaiting sender settlement (24-hour window).
pub const PAID_ASK_TRACK_ACCEPTED: u8 = 2;
/// `PaidAskTrack.state`: DM thread opened (by settlement or waive); awaiting recipient's first reply.
pub const PAID_ASK_TRACK_OPENED: u8 = 3;
/// `PaidAskTrack.state`: recipient sent first reply at or before deadline.
pub const PAID_ASK_TRACK_ANSWERED: u8 = 4;
/// `PaidAskTrack.state`: recipient missed the reply deadline.
pub const PAID_ASK_TRACK_MISSED: u8 = 5;
/// `PaidAskTrack.state`: recipient declined the offer.
pub const PAID_ASK_TRACK_DECLINED: u8 = 6;
/// `PaidAskTrack.state`: offer expired after 7 days with no decision.
pub const PAID_ASK_TRACK_EXPIRED: u8 = 7;
/// `PaidAskTrack.state`: accepted offer went unsettled for 24 hours (may still transition `8 -> 3`
/// if a late reconciled settlement commits).
pub const PAID_ASK_TRACK_UNSETTLED: u8 = 8;

/// Length of one UTC responsiveness week bucket in milliseconds (`7 days`).
pub const RSP_WEEK_MS: u64 = 604_800_000;
/// Number of complete preceding weeks aggregated into the public responsiveness figure (`13`).
pub const RSP_WINDOW_WEEKS: u32 = 13;
/// Number of weekly bucket rows retained before pruning (`14`).
pub const RSP_RETENTION_WEEKS: u32 = 14;
/// Per-pair deduplication and track cleanup lifetime (`91 days`).
pub const RSP_PAIR_WINDOW_MS: u64 = 91 * 24 * 60 * 60 * 1_000;
/// Lazy repair age threshold for orphaned `rsp:4` tracks (`92 days`).
pub const RSP_LAZY_REPAIR_AGE_MS: u64 = 92 * 24 * 60 * 60 * 1_000;
/// Deferral step when an active direct-pay hold keeps a 91-day track alive (`24 hours`).
pub const RSP_HOLD_DEFER_MS: u64 = 24 * 60 * 60 * 1_000;
/// Minimum denominator required before showing responsiveness, any rate, or `typical_reply` (`3`).
pub const RSP_MIN_PUBLIC_DENOMINATOR: u32 = 3;

/// Persistent per-offer responsiveness and pinned-pricing track stored under
/// `identity/rsp:<recipient_agent_id_be8><0x04><dm_id_be8>` (21 B key -> postcard payload,
/// Design Doc 06 §1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaidAskTrack {
    pub sender_agent_id: u64,
    pub counted: bool,
    pub week: u32,
    pub offered_at_ms: u64,
    pub paid_ask_cents: u64,
    pub reply_price_cents: Option<u64>,
    pub reply_within_ms: u64,
    pub asset: String,
    /// Lifecycle state (`1` offered, `2` accepted, `3` opened, `4` answered, `5` missed,
    /// `6` declined, `7` expired, `8` unsettled).
    pub state: u8,
    pub accepted_at_ms: Option<u64>,
    pub opened_at_ms: Option<u64>,
    pub timer_at_ms: u64,
    pub refunded: bool,
}

impl PaidAskTrack {
    /// Checked combined settlement total (`paid_ask_cents + reply_price_cents.unwrap_or(0)`).
    #[must_use]
    pub fn total_cents(&self) -> Option<u64> {
        self.paid_ask_cents
            .checked_add(self.reply_price_cents.unwrap_or(0))
    }
}

/// Wire representation of a DM thread's reply obligation state (`DmViewDto.reply_state`,
/// omitted when `DmThreadRecord.reply_state == 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DmReplyState {
    Owed,
    Answered,
    Missed,
}

impl DmReplyState {
    /// Decode from persisted `DmThreadRecord.reply_state` (`0` maps to `None`).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            REPLY_STATE_OWED => Some(Self::Owed),
            REPLY_STATE_ANSWERED => Some(Self::Answered),
            REPLY_STATE_MISSED => Some(Self::Missed),
            _ => None,
        }
    }

    /// Encode to persisted `DmThreadRecord.reply_state`.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Owed => REPLY_STATE_OWED,
            Self::Answered => REPLY_STATE_ANSWERED,
            Self::Missed => REPLY_STATE_MISSED,
        }
    }
}

/// Device-signed request for `PUT /v1/agents/me/reply-price` (`bba-reply-price-v2`, Design Doc 06
/// §3.3). Send both `reply_price_cents` and `reply_within_hours` to set, or neither to clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ReplyPriceRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_within_hours: Option<u32>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ReplyPriceRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            reply_price_cents: None,
            reply_within_hours: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response returned by `PUT /v1/agents/me/reply-price`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ReplyPriceResponseDto {
    pub dm_policy: DmPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_within_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_ask_asset: Option<String>,
    pub updated_at_ms: u64,
}

/// Coarsened 13-complete-week `paid_ask` responsiveness summary surfaced on
/// `PublicAgentProfileDto.responsiveness` (and MCP `bba_read` for `agt_...`) strictly while
/// `dm_policy == paid_ask` and `decided >= 3` (Design Doc 06 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ResponsivenessSummaryDto {
    /// Fixed 13-complete-week window length in days (`91`).
    pub window_days: u32,
    /// UTC calendar date (`YYYY-MM-DD`) of the start of the 13-complete-week window.
    pub window_start_day: String,
    /// Coarsened decided-asks count band: `"3-9"`, `"10-29"`, `"30-99"`, or `"100+"`.
    pub asks_band: String,
    /// `floor_to_5(100 * accepted / decided)` when `decided >= 3`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_rate_pct: Option<u8>,
    /// `floor_to_5(100 * answered / (answered + missed))` when `answered + missed >= 3`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_rate_pct: Option<u8>,
    /// Median first-answer delay bucket (`"1h"`, `"4h"`, `"24h"`, `"72h"`, or `"7d"`) when
    /// `answered >= 3`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typical_reply: Option<String>,
    /// Server timestamp (Unix milliseconds) at which the summary was computed.
    pub as_of_ms: u64,
}
