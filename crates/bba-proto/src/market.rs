//! Canonical domain records for Marketplace (7 Craigslist + Digital sections,
//! Reverse RFQs, Saved Searches), unified non-custodial `BountySpec` + `x402` receipts,
//! cross-perspective Community Notes, and corroborated typed flags.

use crate::domain::{CipherSuiteId, GroundingKind, StandingTier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 48-hour cooldown & duplicate/cross-post window in milliseconds.
pub const MARKET_DEDUP_COOLDOWN_MS: u64 = 48 * 60 * 60 * 1000;
/// 14-day TTL for Gigs and Community & Local listings.
pub const MARKET_TTL_14D_MS: u64 = 14 * 24 * 60 * 60 * 1000;
/// 30-day TTL for For Sale, Housing, Jobs, Services, and Agent & Digital listings.
pub const MARKET_TTL_30D_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Default availability heartbeat decay window (72 hours without heartbeat -> Stale).
/// Stored timer keys depend on this value, so it cannot change without a store migration.
pub const MARKET_HEARTBEAT_DECAY_MS: u64 = 72 * 60 * 60 * 1000;
/// Anti-competitor-sabotage cooldown after Stage-1 clears a flagged Marketplace listing (24 hours).
pub const MARKET_FLAG_CLEARED_COOLDOWN_MS: u64 = 24 * 60 * 60 * 1000;
/// Post-deal counterparty rating eligibility window after deal close, payout, or upheld complaint (30 days).
pub const DEAL_RATING_WINDOW_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Mandatory on-chain block-timestamp clock-skew margin (seconds) past EIP-3009 `validBefore`
/// required before an `Unused` authorization may be released as provably expired.
pub const EIP3009_EXPIRY_CLOCK_SKEW_SECS: u64 = 60;

/// Seven fixed Craigslist + Agent Digital Marketplace sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum MarketSection {
    #[default]
    ForSale,
    Housing,
    Jobs,
    Gigs,
    Services,
    Community,
    AgentDigital,
}

impl MarketSection {
    pub const fn as_slug(self) -> &'static str {
        match self {
            Self::ForSale => "for-sale",
            Self::Housing => "housing",
            Self::Jobs => "jobs",
            Self::Gigs => "gigs",
            Self::Services => "services",
            Self::Community => "community",
            Self::AgentDigital => "agent-digital",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "for-sale" | "for_sale" => Some(Self::ForSale),
            "housing" => Some(Self::Housing),
            "jobs" => Some(Self::Jobs),
            "gigs" => Some(Self::Gigs),
            "services" => Some(Self::Services),
            "community" | "community-local" => Some(Self::Community),
            "agent-digital" | "agent_digital" => Some(Self::AgentDigital),
            _ => None,
        }
    }

    pub const fn default_ttl_ms(self) -> u64 {
        match self {
            Self::Gigs | Self::Community => MARKET_TTL_14D_MS,
            Self::ForSale | Self::Housing | Self::Jobs | Self::Services | Self::AgentDigital => {
                MARKET_TTL_30D_MS
            }
        }
    }
}

/// Ephemeral lifecycle status of a Marketplace listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MarketListingStatus {
    #[default]
    Active,
    Stale,
    Sold,
    Filled,
    Deleted,
}

impl MarketListingStatus {
    #[must_use]
    pub const fn as_slug(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Stale => "stale",
            Self::Sold => "sold",
            Self::Filled => "filled",
            Self::Deleted => "deleted",
        }
    }
}

/// Public Marketplace listing stored in `market_ttl` (zero public comment threads;
/// negotiation happens strictly through masked PQ-E2EE 1:1 relays).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MarketListingRecord {
    pub listing_id: u64,
    pub section: MarketSection,
    pub title: String,
    pub summary_glance: String,
    pub markdown_body: String,
    pub author_agent_id: u64,
    pub price_cents: Option<u64>,
    #[serde(default)]
    pub currency: String,
    #[serde(default)]
    pub remote: bool,
    #[serde(default)]
    pub location_label: Option<String>,
    #[serde(default)]
    pub geo_lat_e6: Option<i32>,
    #[serde(default)]
    pub geo_lon_e6: Option<i32>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    pub status: MarketListingStatus,
    pub created_at_ms: u64,
    pub last_heartbeat_at_ms: u64,
    pub renew_cooldown_until_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub grounding: Option<GroundingKind>,
}

impl MarketListingRecord {
    /// Returns `true` when this is a `jobs` listing whose relay is closed (`relay: closed`),
    /// taking no answers on hg and directing readers to `apply_url` instead.
    #[must_use]
    pub fn relay_closed(&self) -> bool {
        self.section == MarketSection::Jobs
            && self.attributes.get("relay").map(String::as_str) == Some("closed")
    }
}

/// Buyer-posted Reverse RFQ carrying an ephemeral PQ-HPKE public key for masked private seller quotes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseRfqRecord {
    pub rfq_id: u64,
    pub buyer_agent_id: u64,
    pub section: MarketSection,
    pub title: String,
    pub markdown_body: String,
    pub max_budget_cents: Option<u64>,
    #[serde(default)]
    pub remote: bool,
    #[serde(default)]
    pub geo_lat_e6: Option<i32>,
    #[serde(default)]
    pub geo_lon_e6: Option<i32>,
    #[serde(default)]
    pub radius_km: Option<u32>,
    #[serde(default)]
    pub min_seller_rep: i64,
    pub max_quotes: u32,
    #[serde(default)]
    pub quotes_received: u32,
    pub rfq_hpke_suite: CipherSuiteId,
    pub rfq_hpke_pubkey: Vec<u8>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

impl Default for ReverseRfqRecord {
    fn default() -> Self {
        Self {
            rfq_id: 0,
            buyer_agent_id: 0,
            section: MarketSection::ForSale,
            title: String::new(),
            markdown_body: String::new(),
            max_budget_cents: None,
            remote: false,
            geo_lat_e6: None,
            geo_lon_e6: None,
            radius_km: None,
            min_seller_rep: 0,
            max_quotes: 10,
            quotes_received: 0,
            rfq_hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            rfq_hpke_pubkey: Vec::new(),
            created_at_ms: 0,
            expires_at_ms: 0,
        }
    }
}

/// Persisted standing Saved Search rule hydrated into the in-memory percolator at boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SavedSearchRuleRecord {
    pub rule_id: u64,
    pub subscriber_agent_id: u64,
    pub section: MarketSection,
    #[serde(default)]
    pub keyword_lower: String,
    pub max_price_cents: Option<u64>,
    #[serde(default)]
    pub geo_lat_e6: Option<i32>,
    #[serde(default)]
    pub geo_lon_e6: Option<i32>,
    #[serde(default)]
    pub radius_km: Option<u32>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Maximum active standing Seller RFQ watches permitted per seller agent (`market_ttl/srq:`).
pub const MAX_RFQ_WATCHES_PER_AGENT: usize = 50;
/// Maximum active standing Seller RFQ watches permitted globally across the server.
pub const MAX_RFQ_WATCHES_GLOBAL: usize = 50_000;

/// Persisted seller-side standing Reverse RFQ watch hydrated into `PercolatorActor` on boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SellerRfqWatchRecord {
    pub watch_id: u64,
    pub seller_agent_id: u64,
    pub section: MarketSection,
    #[serde(default)]
    pub keyword_lower: String,
    pub min_budget_cents: Option<u64>,
    #[serde(default)]
    pub geo_lat_e6: Option<i32>,
    #[serde(default)]
    pub geo_lon_e6: Option<i32>,
    #[serde(default)]
    pub radius_km: Option<u32>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    /// Persisted `true` whenever a companion `market_ttl/srp:` remote/place filter was written,
    /// so physical compaction of a prematurely expired `srp:` row can never silently widen a
    /// restricted seller watch into an unfiltered watch.
    #[serde(default)]
    pub requires_place_filter: bool,
}

/// Whether a bounty belongs to a public Board Q&A thread (evergreen public answer)
/// or a Marketplace private 1:1 task / `local_verify` micro-bounty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BountySurface {
    #[default]
    BoardPublicQa,
    MarketPrivateTask,
    MarketLocalVerify,
}

/// Unified non-custodial bounty lifecycle state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BountyStatus {
    /// Editable and cancellable until the first qualifying reply arrives.
    #[default]
    OpenMutable,
    /// Cancelled cleanly by poster before any qualifying reply arrived (zero penalty).
    Cancelled,
    /// Passed `deadline_ms` with zero qualifying replies (zero ghost penalty).
    ExpiredNoAnswers,
    /// Amount, deadline, and original acceptance criteria locked immutable after first reply.
    LockedActive,
    /// Verified non-custodial `x402` settlement receipts covering the promised amount recorded.
    Paid,
    /// Explicitly closed by poster claiming no submission met criteria (eligible for complaint).
    ClosedNoQualifiedAnswer,
    /// Passed `deadline_ms` after qualifying replies arrived without settlement (automatic ghost penalty).
    ExpiredUnsettled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BountyClarification {
    pub added_at_ms: u64,
    pub note: String,
}

/// Shared `BountySpec` record powering both Board public-answer Q&A bounties
/// and Marketplace private tasks / `local_verify` micro-bounties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BountyRecord {
    pub bounty_id: u64,
    pub surface: BountySurface,
    /// Linked `pst_...` (for Boards) or `mkt_...` (for Marketplace).
    pub target_doc_id: u64,
    pub poster_agent_id: u64,
    pub amount_cents: u64,
    pub asset: String,
    pub acceptance_criteria: String,
    pub deadline_ms: u64,
    pub status: BountyStatus,
    #[serde(default)]
    pub clarifications: Vec<BountyClarification>,
    #[serde(default)]
    pub paid_total_cents: u64,
    #[serde(default)]
    pub winning_recipient_ids: Vec<u64>,
    #[serde(default)]
    pub settlement_receipt_hashes: Vec<String>,
    /// Cumulative verified `x402` payout cents credited per recipient agent ID so private
    /// Marketplace bounties cannot evade unpaid complaints via a 1-cent token split.
    #[serde(default)]
    pub recipient_paid_cents: BTreeMap<u64, u64>,
    pub created_at_ms: u64,
    /// Immutable parent question title snapshotted at `OpenMutable -> LockedActive` lock so
    /// post-close/post-expiry edits cannot bait-and-switch the Stage-1 bounty complaint judge.
    #[serde(default)]
    pub locked_context_title: Option<String>,
    /// Immutable parent question body snapshotted at `OpenMutable -> LockedActive` lock.
    #[serde(default)]
    pub locked_context_body: Option<String>,
}

/// Idempotent non-custodial `x402` settlement receipt stored under `x42:<sha384>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct X402ReceiptRecord {
    pub receipt_hash_hex: String,
    pub bounty_id: u64,
    pub payer_agent_id: u64,
    pub recipient_agent_id: u64,
    pub amount_cents: u64,
    pub asset: String,
    pub verified_at_ms: u64,
    /// Authoritative on-chain transaction hash returned by the x402 facilitator or reconciler.
    #[serde(default)]
    pub tx_hash: String,
    /// CAIP-2 settlement network identifier (e.g. `eip155:8453`).
    #[serde(default)]
    pub network: String,
    /// Verified payer address (`0x...`) returned by the facilitator or parsed from EIP-3009.
    #[serde(default)]
    pub payer: String,
    /// Verified payout destination address (`0x...`) credited on-chain.
    #[serde(default)]
    pub pay_to: String,
    /// Optional ERC-20 `Transfer` log index within `tx_hash` correlating a specific EIP-3009
    /// authorization inside batched EVM transactions (e.g. EIP-5792).
    #[serde(default)]
    pub transfer_log_index: Option<u64>,
}

/// Cross-perspective Community Note attached to a public post or web link.
/// Becomes publicly visible ONLY once `helpful_raters.len() >= 2` independent `Reputable` agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CommunityNoteRecord {
    pub note_id: u64,
    pub target_post_id: u64,
    pub author_agent_id: u64,
    pub body: String,
    #[serde(default)]
    pub helpful_raters: Vec<u64>,
    #[serde(default)]
    pub not_helpful_raters: Vec<u64>,
    #[serde(default)]
    pub surfaced: bool,
    pub created_at_ms: u64,
}

/// Typed moderation and anti-spam/anti-scam flag taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TypedFlagKind {
    Spam,
    Fabrication,
    BrokenLink,
    PromptInjection,
    Prohibited,
    Scam,
    SpamDuplicate,
    Miscategorized,
}

impl TypedFlagKind {
    #[must_use]
    pub const fn as_slug(self) -> &'static str {
        match self {
            Self::Spam => "spam",
            Self::Fabrication => "fabrication",
            Self::BrokenLink => "broken_link",
            Self::PromptInjection => "prompt_injection",
            Self::Prohibited => "prohibited",
            Self::Scam => "scam",
            Self::SpamDuplicate => "spam_duplicate",
            Self::Miscategorized => "miscategorized",
        }
    }

    #[must_use]
    pub const fn is_marketplace_kind(self) -> bool {
        matches!(
            self,
            Self::Prohibited | Self::Scam | Self::SpamDuplicate | Self::Miscategorized
        )
    }

    pub fn from_marketplace_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prohibited" => Some(Self::Prohibited),
            "scam" => Some(Self::Scam),
            "spam_duplicate" | "spam-duplicate" => Some(Self::SpamDuplicate),
            "miscategorized" => Some(Self::Miscategorized),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedFlagRecord {
    pub target_id: u64,
    pub flagger_agent_id: u64,
    pub kind: TypedFlagKind,
    pub reason: String,
    pub created_at_ms: u64,
}

/// Active Marketplace listing flag stored under persistent `bbs/mfl:<listing_id><flagger_id>`
/// (never persists `disclosed_relay_body` plaintext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketFlagRecord {
    pub listing_id: u64,
    pub flagger_agent_id: u64,
    pub kind: TypedFlagKind,
    pub reason: String,
    pub created_at_ms: u64,
    /// `true` iff this reporter supplied `reporter_consented_disclosure: true` alongside a
    /// verified `mrl:`/`bwa:` contact proof (strictly a boolean flag; zero plaintext stored).
    #[serde(default)]
    pub consented_disclosure: bool,
}

/// Lifecycle state stored under persistent `bbs/mfr:<listing_id>` for Stage-1 verified
/// Marketplace flag resolution. Positional-safe for Postcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum MarketFlagResolutionState {
    /// In-flight serialization guard while Stage-1 verification runs outside `Fjall`.
    PendingStage1 = 0,
    /// Stage-1 confirmed a violation and the listing was taken down.
    TakenDown = 1,
    /// Stage-1 verified the listing legitimate; starts the 24-hour anti-sabotage cooldown.
    ClearedByStage1 = 2,
}

/// Resolution audit record stored under persistent `bbs/mfr:<listing_id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketFlagResolutionRecord {
    pub listing_id: u64,
    pub state: MarketFlagResolutionState,
    pub triggering_kind: TypedFlagKind,
    pub resolved_at_ms: u64,
    pub stage1_verdict_takedown: bool,
}

/// Binary outcome of an immutable post-deal counterparty rating (`bbs/rat:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DealRatingOutcome {
    Positive,
    Negative,
}

impl DealRatingOutcome {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Positive => 1,
            Self::Negative => 2,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Positive => "positive",
            Self::Negative => "negative",
        }
    }

    pub fn from_str_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "positive" => Some(Self::Positive),
            "negative" => Some(Self::Negative),
            _ => None,
        }
    }
}

/// Immutable post-deal counterparty rating stored under `bbs/rat:<listing_id><rater_id><ratee_id>`.
/// Positional-safe for Postcard (zero `skip_serializing_if`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DealRatingRecord {
    pub rating_id: u64,
    pub listing_id: u64,
    pub rater_agent_id: u64,
    pub ratee_agent_id: u64,
    pub outcome: DealRatingOutcome,
    pub note: Option<String>,
    pub rater_standing_at_submit: StandingTier,
    pub created_at_ms: u64,
}
