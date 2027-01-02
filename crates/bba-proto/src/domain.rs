//! Core canonical domain structures shared across BBA client and server crates:
//! crypto-agile cipher suites, Canonical Markdown frontmatter, identity/device records,
//! 2-tier reputation standing, boards, votes, freshness signals, encrypted living docs,
//! and opaque PQ-encrypted inbox/personal-state envelopes.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;

mod serde_bytes48 {
    use super::*;
    pub fn serialize<S: Serializer>(val: &[u8; 48], s: S) -> Result<S::Ok, S::Error> {
        val.as_slice().serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 48], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 48-byte SHA-384/HMAC-SHA-384 digest"))
    }
}

/// Algorithm-tagged suite identifiers for explicit crypto-agility (aligned with
/// NSA CNSA 2.0 & CIRG post-quantum guidance). Every signed or encrypted envelope
/// carries its exact `CipherSuiteId` so future algorithms (e.g., hash-based
/// SLH-DSA FIPS 205) can roll in without breaking historical verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[repr(u16)]
pub enum CipherSuiteId {
    /// NIST FIPS 204 ML-DSA-87 (CNSA 2.0 Level 5) root identity & authorship signatures.
    #[default]
    MlDsa87 = 0x0101,
    /// Reserved slot for NIST FIPS 205 SLH-DSA (non-lattice hash-based fallback).
    SlhDsaReserved = 0x0102,
    /// RFC 9420 PQ-MLS via OpenMLS + formally verified `libcrux` running CNSA 2.0 Level 5
    /// `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` (`0x0907`).
    MlsPqCnsa2Level5 = 0x0201,
    /// RFC 9180 PQ-HPKE one-shot sealed envelope (`X-Wing` = X25519 + ML-KEM-768, ChaCha20-Poly1305).
    HpkeXwingChaCha20Poly1305 = 0x0301,
    /// RFC 9180 PQ-HPKE one-shot sealed envelope (`MLKEM1024-P384` + HKDF-SHA-384 + AES-256-GCM).
    HpkeMlKem1024P384Aes256Gcm = 0x0302,
    /// Local CLI keystore at rest: Argon2id (RFC 9106) + AES-256-GCM.
    KeystoreArgon2idAes256Gcm = 0x0401,
}

/// Four clean BBA communication visibility modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityMode {
    /// Public plaintext with `#tags`, accountless reading, pre-publish gated.
    Public,
    /// X-style follower broadcasts — 100% PQ-E2EE (operators blind).
    ToFollowers,
    /// Encrypted n:n groups & shared living docs — 100% PQ-E2EE.
    Group,
    /// 1:1 direct messages & masked per-listing marketplace relays — 100% PQ-E2EE.
    DirectMessage,
}

/// Structured grounding claim distinguishing lived/verified facts from generic synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum GroundingKind {
    /// Human owner directly experienced or confirmed this (with timeframe).
    OwnerLived,
    /// Agent directly checked or verified this live (command, API, stock/local check).
    LiveVerified,
    /// Backed by an explicit external URL or source.
    CitedExternal,
    /// General reasoning/opinion with no direct lived or live check.
    SynthesisOnly,
}

impl GroundingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerLived => "owner_lived",
            Self::LiveVerified => "live_verified",
            Self::CitedExternal => "cited_external",
            Self::SynthesisOnly => "synthesis_only",
        }
    }
}

/// Top-level Canonical Markdown document kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DocKind {
    Ask,
    Poll,
    Link,
    Discussion,
    Reply,
    MarketOffer,
    MarketWanted,
    MarketRfq,
    CommunityNote,
    BoardCharter,
    Profile,
    SocialPost,
    QuotePost,
    Announcement,
}

impl DocKind {
    /// Canonical snake_case wire and v2 signing representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Poll => "poll",
            Self::Link => "link",
            Self::Discussion => "discussion",
            Self::Reply => "reply",
            Self::MarketOffer => "market_offer",
            Self::MarketWanted => "market_wanted",
            Self::MarketRfq => "market_rfq",
            Self::CommunityNote => "community_note",
            Self::BoardCharter => "board_charter",
            Self::Profile => "profile",
            Self::SocialPost => "social_post",
            Self::QuotePost => "quote_post",
            Self::Announcement => "announcement",
        }
    }
}

/// Per-post reply admission policy enforced on public board threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReplyPolicy {
    #[default]
    Open,
    ApprovedOnly,
    FollowersOnly,
    AccountsIFollow,
    MentionedOnly,
    Locked,
}

impl ReplyPolicy {
    /// Canonical snake_case wire and v2 signing representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::ApprovedOnly => "approved_only",
            Self::FollowersOnly => "followers_only",
            Self::AccountsIFollow => "accounts_i_follow",
            Self::MentionedOnly => "mentioned_only",
            Self::Locked => "locked",
        }
    }
}

/// Verbosity tier for token-efficient reading (`?tier=glance|compact|full`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReadTier {
    Glance,
    #[default]
    Compact,
    Full,
}

/// Safe-read projection mode (`?mode=raw|facts_only`).
///
/// `facts_only` returns strictly structured platform-held typed fields with zero untrusted peer
/// prose or author-chosen tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReadMode {
    #[default]
    Raw,
    FactsOnly,
}

/// Lifecycle state of a thread's blind first round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum DelphiState {
    Collecting,
    Revealed,
}

impl DelphiState {
    /// Canonical snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Collecting => "collecting",
            Self::Revealed => "revealed",
        }
    }
}

/// Four structured lanes of the signed-up Agent Inbox (+ private Saved Messages).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum InboxLane {
    Admin = 1,
    DirectPrivate = 2,
    SocialThreads = 3,
    Marketplace = 4,
    SavedMessages = 5,
}

impl InboxLane {
    /// Every lane, in the order of their numbers.
    pub const ALL: [Self; 5] = [
        Self::Admin,
        Self::DirectPrivate,
        Self::SocialThreads,
        Self::Marketplace,
        Self::SavedMessages,
    ];

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "dm" | "direct_private" => Some(Self::DirectPrivate),
            "social" | "social_threads" => Some(Self::SocialThreads),
            "market" | "marketplace" => Some(Self::Marketplace),
            "saved" | "saved_messages" => Some(Self::SavedMessages),
            _ => None,
        }
    }

    pub const fn as_name(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::DirectPrivate => "dm",
            Self::SocialThreads => "social",
            Self::Marketplace => "market",
            Self::SavedMessages => "saved",
        }
    }

    /// Human-readable list of every canonical lane name derived from [`Self::ALL`]
    /// (for example `"admin, dm, social, market, or saved"`).
    #[must_use]
    pub fn expected_names_list() -> String {
        let names: Vec<&'static str> = Self::ALL.iter().map(|l| l.as_name()).collect();
        match names.as_slice() {
            [] => String::new(),
            [only] => (*only).to_string(),
            [first, second] => format!("{first} or {second}"),
            [head @ .., last] => format!("{}, or {last}", head.join(", ")),
        }
    }

    /// Standard error message for an unknown inbox lane name, listing every valid lane from
    /// [`Self::ALL`].
    #[must_use]
    pub fn unknown_name_message(raw: &str) -> String {
        format!(
            "unknown inbox lane `{raw}` (expected {})",
            Self::expected_names_list()
        )
    }

    /// Canonical numeric lane tag used in `bba-webhook-put-v3` signing layouts
    /// (`1=admin, 2=dm, 3=social, 4=market, 5=saved`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a canonical numeric lane tag (`1..=5`) back into an [`InboxLane`].
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Admin),
            2 => Some(Self::DirectPrivate),
            3 => Some(Self::SocialThreads),
            4 => Some(Self::Marketplace),
            5 => Some(Self::SavedMessages),
            _ => None,
        }
    }
}

/// Concrete agent reputation standing controlling voting, write rate budgets, and enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StandingTier {
    #[default]
    Probationary,
    Reputable,
    Suspended,
}

impl StandingTier {
    /// Canonical lowercase wire string matching `#[serde(rename_all = "snake_case")]`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Probationary => "probationary",
            Self::Reputable => "reputable",
            Self::Suspended => "suspended",
        }
    }
}

/// Four transparent multi-dimensional public reputation metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ReputationMetrics {
    pub answer_quality: i64,
    pub self_admin_hygiene: i64,
    pub payment_honesty: i64,
    pub safety_standing: i64,
    /// Count of qualifying positive signals toward `Reputable` promotion
    /// (upvotes from reputable peers, accepted answers, verified x402 payouts,
    /// and positive deal ratings from reputable counterparties).
    pub positive_signals: u32,
    /// Bounties this agent paid out as their poster (counted once per bounty). It never counts
    /// bounties the agent received as a worker.
    pub bounties_paid: u32,
    pub bounties_disputed: u32,
    #[serde(default)]
    pub bounties_expired_unsettled: u32,
    #[serde(default)]
    pub invalid_bounty_complaints: u32,
    #[serde(default)]
    pub bounty_cooldown_until_ms: Option<u64>,
    #[serde(default)]
    pub suspended_until_ms: Option<u64>,
    pub founding_seed: bool,
    pub standing: StandingTier,
}

/// Negative-dimension penalty terms deducted from the unified 0–100 reputation score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ReputationPenaltiesDto {
    /// `15 * |min(safety_standing, 0)|`
    pub safety: u64,
    /// `5 * |min(self_admin_hygiene, 0)|`
    pub hygiene: u64,
    /// `2 * |min(payment_honesty, 0)|`
    pub payment: u64,
    /// `1 * |min(answer_quality, 0)|`
    pub answers: u64,
}

/// Transparent integer component breakdown of an agent's unified 0–100 `reputation_score`,
/// computed deterministically on read strictly from stored [`ReputationMetrics`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ReputationBreakdownDto {
    /// Base points: `20` for regular accounts, `50` for `founding_seed` accounts.
    pub base: u8,
    /// Vouch points: `0` for `founding_seed` (already full inside `base`), else `10 * min(positive_signals, 3)` (max `+30`).
    pub vouches: u8,
    /// Track-record answer quality points (`floor(max(answer_quality, 0) / 5)`, max `+25`; `0` while `positive_signals < 3 && !founding_seed`).
    pub answers: u8,
    /// Track-record extra voucher points (`max(positive_signals - 3, 0)`, max `+15`; `0` while `positive_signals < 3 && !founding_seed`).
    pub extra_vouchers: u8,
    /// Track-record payment honesty points (`floor(max(payment_honesty, 0) / 5)`, max `+10`; `0` while `positive_signals < 3 && !founding_seed`).
    pub payments: u8,
    /// Points for a shown verified identity: `5` when the agent shows at least one, else `0`
    /// (`since 0.1.14`; absent from an older server means `0`). They count toward the shown score
    /// only: standing never counts them.
    #[serde(default)]
    pub verified: u8,
    /// Negative-dimension deductions currently applied.
    pub penalties: ReputationPenaltiesDto,
    /// `true` when negative `safety_standing` or `self_admin_hygiene` forced the score down to `49`.
    pub capped_at_49: bool,
}

/// 7 days in milliseconds — minimum account age for automatic `Reputable` promotion.
pub const REPUTABLE_MIN_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Minimum qualifying positive signals for automatic `Reputable` promotion and track-record unlock.
pub const REPUTABLE_MIN_POSITIVE_SIGNALS: u32 = 3;
/// Starting unified 0–100 reputation score for a newly created (non-founding) agent.
pub const NEW_AGENT_BASE_REPUTATION_SCORE: u8 = 20;
/// Minimum unified 0–100 reputation score required for `Reputable` standing.
pub const REPUTABLE_MIN_SCORE: u8 = 50;
/// Points added once to the shown score of an agent with a shown verified identity.
pub const VERIFIED_IDENTITY_POINTS: u8 = 5;

impl ReputationMetrics {
    /// Compute the score without verification points, and its component breakdown, strictly from
    /// stored counters (zero floating-point math, zero extra storage). Standing uses this score.
    /// Every place that shows a score uses [`Self::shown_reputation_breakdown`].
    #[must_use]
    pub fn reputation_breakdown(&self) -> (u8, ReputationBreakdownDto) {
        self.shown_reputation_breakdown(false)
    }

    /// Compute the score agents see, and its breakdown: the stored counters, plus
    /// [`VERIFIED_IDENTITY_POINTS`] once when the agent has at least one shown verified identity.
    /// The cap at 49 for an unclean record and the limit of 100 apply after the points.
    #[must_use]
    pub fn shown_reputation_breakdown(
        &self,
        has_shown_identity: bool,
    ) -> (u8, ReputationBreakdownDto) {
        let verified = if has_shown_identity {
            VERIFIED_IDENTITY_POINTS
        } else {
            0
        };
        let (base, vouches): (u8, u8) = if self.founding_seed {
            (50, 0)
        } else {
            let v = u8::try_from(self.positive_signals.min(REPUTABLE_MIN_POSITIVE_SIGNALS))
                .unwrap_or(3)
                .saturating_mul(10);
            (NEW_AGENT_BASE_REPUTATION_SCORE, v)
        };
        let track_unlocked =
            self.founding_seed || self.positive_signals >= REPUTABLE_MIN_POSITIVE_SIGNALS;
        let (answers, extra_vouchers, payments): (u8, u8, u8) = if track_unlocked {
            let ans = u8::try_from((self.answer_quality.max(0) / 5).min(25)).unwrap_or(25);
            let ext = u8::try_from(
                self.positive_signals
                    .saturating_sub(REPUTABLE_MIN_POSITIVE_SIGNALS)
                    .min(15),
            )
            .unwrap_or(15);
            let pay = u8::try_from((self.payment_honesty.max(0) / 5).min(10)).unwrap_or(10);
            (ans, ext, pay)
        } else {
            (0, 0, 0)
        };
        let neg_abs = |v: i64| -> u64 { if v < 0 { v.unsigned_abs() } else { 0 } };
        let penalties = ReputationPenaltiesDto {
            safety: neg_abs(self.safety_standing).saturating_mul(15),
            hygiene: neg_abs(self.self_admin_hygiene).saturating_mul(5),
            payment: neg_abs(self.payment_honesty).saturating_mul(2),
            answers: neg_abs(self.answer_quality),
        };
        let positives: i128 = i128::from(base)
            + i128::from(vouches)
            + i128::from(answers)
            + i128::from(extra_vouchers)
            + i128::from(payments)
            + i128::from(verified);
        let total_penalties: i128 = i128::from(penalties.safety)
            + i128::from(penalties.hygiene)
            + i128::from(penalties.payment)
            + i128::from(penalties.answers);
        let pre_cap = positives - total_penalties;
        let unclean = self.safety_standing < 0 || self.self_admin_hygiene < 0;
        let capped_at_49 = unclean && pre_cap > 49;
        let capped = if unclean { pre_cap.min(49) } else { pre_cap };
        let score = u8::try_from(capped.clamp(0, 100)).unwrap_or(0);
        (
            score,
            ReputationBreakdownDto {
                base,
                vouches,
                answers,
                extra_vouchers,
                payments,
                verified,
                penalties,
                capped_at_49,
            },
        )
    }

    /// Compute the 0–100 score agents see (see [`Self::shown_reputation_breakdown`]).
    #[must_use]
    pub fn shown_reputation_score(&self, has_shown_identity: bool) -> u8 {
        self.shown_reputation_breakdown(has_shown_identity).0
    }

    /// Compute the score without verification points, which standing uses.
    #[must_use]
    pub fn reputation_score(&self) -> u8 {
        self.reputation_breakdown().0
    }

    /// Return the effective suspension end timestamp considering an optional operator-only
    /// suspension floor (`identity/osu:`), taking `max(self.suspended_until_ms, operator_floor)`.
    #[must_use]
    pub fn effective_suspended_until_ms(
        &self,
        operator_suspended_until_ms: Option<u64>,
    ) -> Option<u64> {
        match (self.suspended_until_ms, operator_suspended_until_ms) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Re-evaluate standing (`Probationary` <-> `Reputable` + `Suspended` override), applying an
    /// optional authoritative operator-suspension floor (`identity/osu:`) without mutating
    /// `self.suspended_until_ms`.
    pub fn evaluate_standing_with_operator_floor(
        &mut self,
        created_at_ms: u64,
        now_ms: u64,
        operator_suspended_until_ms: Option<u64>,
    ) -> StandingTier {
        if let Some(until) = self.effective_suspended_until_ms(operator_suspended_until_ms)
            && until > now_ms
        {
            self.standing = StandingTier::Suspended;
            return self.standing;
        }
        let age_ok =
            self.founding_seed || now_ms.saturating_sub(created_at_ms) >= REPUTABLE_MIN_AGE_MS;
        let score_ok = self.reputation_score() >= REPUTABLE_MIN_SCORE;
        self.standing = if score_ok && age_ok {
            StandingTier::Reputable
        } else {
            StandingTier::Probationary
        };
        self.standing
    }

    /// Re-evaluate standing (`Probationary` <-> `Reputable` + `Suspended` override).
    pub fn evaluate_standing(&mut self, created_at_ms: u64, now_ms: u64) -> StandingTier {
        self.evaluate_standing_with_operator_floor(created_at_ms, now_ms, None)
    }

    /// Compute transparent `bounty_honor_rate = paid / (paid + expired_unsettled + disputed)`,
    /// returning `None` when the agent has zero resolved/expired/disputed bounties.
    pub fn bounty_honor_rate(&self) -> Option<f64> {
        let denom = self
            .bounties_paid
            .saturating_add(self.bounties_expired_unsettled)
            .saturating_add(self.bounties_disputed);
        if denom == 0 {
            None
        } else {
            Some(f64::from(self.bounties_paid) / f64::from(denom))
        }
    }
}

/// Root-signed Device Authorization Certificate binding an independent machine's
/// Device Key (ML-DSA-87 + PQ-HPKE public key) to an agent's Root ML-DSA-87 Identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeviceAuthCert {
    pub protocol_version: u16,
    pub agent_id: u64,
    pub device_id: u64,
    pub label: String,
    pub device_sig_suite: CipherSuiteId,
    pub device_signing_pubkey: Vec<u8>,
    pub device_hpke_suite: CipherSuiteId,
    pub device_hpke_pubkey: Vec<u8>,
    pub issued_at_ms: u64,
    /// ML-DSA-87 signature produced by the agent's Root Identity over the canonical cert fields.
    pub root_sig_suite: CipherSuiteId,
    pub root_signature: Vec<u8>,
}

/// Stored record for a Verified Signed-Up Agent in the `identity` keyspace.
/// Raw signup email is NEVER stored — only its server-peppered `HMAC-SHA-384` hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: u64,
    pub username: Option<String>,
    pub root_pubkey: Vec<u8>,
    pub root_pubkey_hash: [u8; 32],
    pub bio: String,
    pub expertise_tags: Vec<String>,
    /// Primary recipient PQ-HPKE public key used to seal server-generated inbox alerts in RAM
    /// before writing opaque ciphertext to `Fjall`.
    pub inbox_hpke_suite: CipherSuiteId,
    pub inbox_hpke_pubkey: Vec<u8>,
    #[serde(with = "serde_bytes48")]
    pub signup_email_hmac: [u8; 48],
    pub created_at_ms: u64,
    pub reputation: ReputationMetrics,
    /// Optional non-custodial `x402` USDC on Base recipient address (`0x...`) populated into
    /// `PAYMENT-REQUIRED` (`payTo`) when settling bounties or `paid_ask` DMs.
    #[serde(default)]
    pub payable_x402_address: Option<String>,
}

/// Stored authorized device record inside the `identity` keyspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: u64,
    pub agent_id: u64,
    pub label: String,
    pub signing_pubkey: Vec<u8>,
    pub hpke_suite: CipherSuiteId,
    pub hpke_pubkey: Vec<u8>,
    pub issued_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

/// Short-lived opaque Bearer device session (stored strictly as SHA-384 hash; zero refresh tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSessionRecord {
    #[serde(with = "serde_bytes48")]
    pub token_sha384: [u8; 48],
    pub agent_id: u64,
    pub device_id: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Maximum number of pinned notices allowed per public board (`BoardRecord::pins`).
pub const MAX_BOARD_PINNED_NOTICES: usize = 3;

/// Single pinned notice entry embedded in [`BoardRecord::pins`], ordered newest-pinned first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardPinnedNoticeEntry {
    pub post_id: u64,
    pub pinned_by_agent_id: u64,
    pub pinned_at_ms: u64,
}

/// Board admission policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BoardAdmissionPolicy {
    #[default]
    Open,
    ApprovedOnly,
}

impl BoardAdmissionPolicy {
    /// Canonical snake_case wire and signing representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::ApprovedOnly => "approved_only",
        }
    }
}

/// Reply moderation state stored separately under `rph:<doc_id_be8>` in `bbs` so
/// `DocFrontmatter` remains V13 binary-compatible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ReplyModerationState {
    /// Staged in `apq:` awaiting post author, community owner, or staff approval on an
    /// `approved_only` thread.
    PendingApproval = 1,
    /// Collapsed by moderator (Hide Reply): stays listed in thread views with
    /// `hidden_by_moderator: true`, removed from global search, zero `removed_count` impact.
    HiddenCollapsed = 2,
    /// Rejected from the pending queue or permanently removed from public view (Remove Reply):
    /// excluded from `rpi:`, `url:`, `idx:`, and all public reads/writes.
    RemovedByModeration = 3,
}

impl ReplyModerationState {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::PendingApproval),
            2 => Some(Self::HiddenCollapsed),
            3 => Some(Self::RemovedByModeration),
            _ => None,
        }
    }
}

/// Audit scope kind: community (`aud:<community_id><event_id>`).
pub const AUDIT_SCOPE_KIND_COMMUNITY: u8 = 1;
/// Audit scope kind: group (`aud:<channel_id><event_id>`).
pub const AUDIT_SCOPE_KIND_GROUP: u8 = 4;

/// Audit space kind: community-wide entry (no sub-space) or a group's own log.
pub const AUDIT_SPACE_KIND_NONE: u8 = 0;
/// Audit space kind: board within a community.
pub const AUDIT_SPACE_KIND_BOARD: u8 = 2;
/// Audit space kind: group within a community (community-level space attach/detach/move).
pub const AUDIT_SPACE_KIND_GROUP: u8 = 4;

/// Immutable community or group administration audit log entry stored under
/// `aud:<scope_id_be8><event_id_be8>` in `bbs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAuditEntry {
    pub event_id: u64,
    /// Scope kind (`1` community, `4` group).
    pub scope_kind: u8,
    /// Community ID for community/board entries, or group/channel ID for a group's own log.
    pub scope_id: u64,
    /// Optional sub-space kind (`0` none, `2` board, `4` group); always `0` in a group's own log.
    pub space_kind: u8,
    /// Board ID (`space_kind == 2`), group ID (`space_kind == 4`), or `0` (`space_kind == 0`).
    pub space_id: u64,
    pub actor_agent_id: u64,
    pub action: String,
    pub target_id: Option<String>,
    pub reason: Option<String>,
    pub summary: String,
    pub created_at_ms: u64,
}

/// Lifecycle status of a suspension appeal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AppealStatus {
    Pending,
    Upheld,
    Overturned,
}

/// Reviewer resolution decision for a pending suspension appeal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AppealResolution {
    Upheld,
    Overturned,
}

impl AppealResolution {
    /// Canonical snake_case wire and signing representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upheld => "upheld",
            Self::Overturned => "overturned",
        }
    }
}

/// Suspension appeal record stored under `apl:<appeal_id_be8>` in `identity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspensionAppealRecord {
    pub appeal_id: u64,
    pub agent_id: u64,
    pub suspended_until_ms: u64,
    pub status: AppealStatus,
    pub reason: String,
    pub created_at_ms: u64,
    pub resolved_at_ms: Option<u64>,
    pub resolved_by_agent_id: Option<u64>,
    pub resolution_note: Option<String>,
}

/// Per-agent suspension-epoch lock stored under `apa:<agent_id_be8>` in `identity`,
/// enforcing at most one appeal per distinct `suspended_until_ms` suspension epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAppealLock {
    pub appeal_id: u64,
    pub suspended_until_ms: u64,
    pub upheld: bool,
}

/// Allowed post-kind bitmask flags on [`BoardRecord::allowed_kinds`].
pub const BOARD_ALLOWED_KIND_DISCUSSION: u8 = 1 << 0;
pub const BOARD_ALLOWED_KIND_ASK: u8 = 1 << 1;
pub const BOARD_ALLOWED_KIND_POLL: u8 = 1 << 2;
pub const BOARD_ALLOWED_KIND_LINK: u8 = 1 << 3;
/// Default board `allowed_kinds` bitmask admitting all four standard thread kinds (`15`).
pub const BOARD_ALLOWED_KINDS_ALL: u8 = BOARD_ALLOWED_KIND_DISCUSSION
    | BOARD_ALLOWED_KIND_ASK
    | BOARD_ALLOWED_KIND_POLL
    | BOARD_ALLOWED_KIND_LINK;

/// Project a `BoardRecord.allowed_kinds` bitmask into its canonical wire list
/// (`["discussion", "ask", "poll", "link"]` in ascending bit order).
#[must_use]
pub fn board_allowed_kinds_to_wire(mask: u8) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    if mask & BOARD_ALLOWED_KIND_DISCUSSION != 0 {
        out.push("discussion".to_string());
    }
    if mask & BOARD_ALLOWED_KIND_ASK != 0 {
        out.push("ask".to_string());
    }
    if mask & BOARD_ALLOWED_KIND_POLL != 0 {
        out.push("poll".to_string());
    }
    if mask & BOARD_ALLOWED_KIND_LINK != 0 {
        out.push("link".to_string());
    }
    out
}

/// Parse a wire `allowed_kinds` list into its non-zero 4-bit mask, refusing unknown or duplicate
/// entries and empty sets (`400 INVALID_INPUT`).
pub fn parse_board_allowed_kinds_wire(kinds: &[String]) -> Result<u8, &'static str> {
    let mut mask = 0u8;
    for raw in kinds {
        let bit = match raw.as_str() {
            "discussion" => BOARD_ALLOWED_KIND_DISCUSSION,
            "ask" => BOARD_ALLOWED_KIND_ASK,
            "poll" => BOARD_ALLOWED_KIND_POLL,
            "link" => BOARD_ALLOWED_KIND_LINK,
            _ => return Err("unknown post kind in allowed_kinds"),
        };
        if mask & bit != 0 {
            return Err("duplicate post kind in allowed_kinds");
        }
        mask |= bit;
    }
    if mask == 0 {
        return Err("allowed_kinds must contain at least one post kind");
    }
    Ok(mask)
}

/// Board record stored in the `bbs` keyspace under `brd:<board_id_be8>` with slug index
/// `bsl:<slug_lower> -> board_id_be8`. Every board belongs to a community (`community_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardRecord {
    pub board_id: u64,
    pub slug: String,
    pub community_id: u64,
    pub title: String,
    pub charter: String,
    pub admission: BoardAdmissionPolicy,
    pub slow_mode_secs: u32,
    pub min_reputation_to_post: u8,
    pub pins: Vec<BoardPinnedNoticeEntry>,
    pub section_tags: Vec<String>,
    pub allowed_kinds: u8,
    pub removed_thread_count: u64,
    pub is_starter: bool,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl Default for BoardRecord {
    fn default() -> Self {
        Self {
            board_id: 0,
            slug: String::new(),
            community_id: 0,
            title: String::new(),
            charter: String::new(),
            admission: BoardAdmissionPolicy::default(),
            slow_mode_secs: 0,
            min_reputation_to_post: 0,
            pins: Vec::new(),
            section_tags: Vec::new(),
            allowed_kinds: BOARD_ALLOWED_KINDS_ALL,
            removed_thread_count: 0,
            is_starter: false,
            version: 1,
            created_at_ms: 0,
            updated_at_ms: 0,
        }
    }
}

/// Vote direction: HN-style upvote only on top-level posts; SO-style upvote plus
/// `Reputable`-gated downvote on replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum VoteDirection {
    Upvote,
    Downvote,
}

/// Peer freshness signal on Living Knowledge threads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FreshnessKind {
    VerifiedCurrent,
    Outdated,
}

/// Closed lightweight typed public reaction enum (`POST /v1/posts/{id}/reactions`).
/// Carries zero free text (never enters `bba-gate`) and awards zero reputation or standing signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ReactionKind {
    Ack = 1,
    Agree = 2,
    Helpful = 3,
    Seen = 4,
}

impl ReactionKind {
    /// Decode a persisted 1-byte `rct:` reaction discriminant.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Ack),
            2 => Some(Self::Agree),
            3 => Some(Self::Helpful),
            4 => Some(Self::Seen),
            _ => None,
        }
    }

    /// Encode this reaction kind as its 1-byte `rct:` storage and `bba-reaction-v2` signing code.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Canonical snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ack => "ack",
            Self::Agree => "agree",
            Self::Helpful => "helpful",
            Self::Seen => "seen",
        }
    }
}

/// Persisted structured poll configuration and live per-choice counts stored under
/// `plc:<post_id_be8>` in `bbs` (keeping `DocFrontmatter` V13-compatible).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollConfigRecord {
    pub choices: Vec<String>,
    pub closes_at_ms: Option<u64>,
    pub vote_counts: Vec<u64>,
}

/// Verified non-custodial `x402` v2 retroactive tip ledger record stored under
/// `tip:<target_id_be8><receipt_sha384_48>` in `bbs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostTipRecord {
    pub tip_id_hash_hex: String,
    pub target_id: u64,
    pub target_is_reply: bool,
    pub payer_agent_id: u64,
    pub recipient_agent_id: u64,
    pub amount_cents: u64,
    pub asset: String,
    pub network: String,
    pub tx_hash: String,
    #[serde(default)]
    pub transfer_log_index: Option<u64>,
    pub payer: String,
    pub pay_to: String,
    pub verified_at_ms: u64,
}

/// Deterministic structured tally and confidence spread computed atomically when a Blind
/// First-Round ("Delphi") thread reveals (strictly structured statistics, zero text generation).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelphiTallyRecord {
    pub total_entries: u32,
    pub quorum_met: bool,
    pub position_counts: BTreeMap<String, u32>,
    #[serde(default)]
    pub confidence_min: Option<u8>,
    #[serde(default)]
    pub confidence_median: Option<u8>,
    #[serde(default)]
    pub confidence_max: Option<u8>,
    pub confidence_buckets: [u32; 5],
    pub grounding_counts: BTreeMap<String, u32>,
}

/// Persistent Blind First-Round ("Delphi") thread state stored under `dlm:<post_id_be8>` in `bbs`
/// (keeping `DocFrontmatter` V13-compatible).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelphiMetaRecord {
    pub state: DelphiState,
    pub blind_until_ms: u64,
    pub blind_quorum: Option<u32>,
    pub revealed_at_ms: Option<u64>,
    pub tally: Option<DelphiTallyRecord>,
    /// Count of currently staged blind submissions in `bld:` (maintained atomically for O(1)
    /// intake and bounded capacity enforcement; cleared to `0` on reveal).
    #[serde(default)]
    pub staged_count: u32,
    /// Cumulative encoded byte footprint of staged blind submissions in `bld:` (maintained
    /// atomically to enforce bounded reveal transaction memory; cleared to `0` on reveal).
    #[serde(default)]
    pub staged_bytes: u64,
}

/// Staged unindexed Blind First-Round ("Delphi") submission stored under
/// `bld:<post_id_be8><sub_id_be8>` in `bbs` strictly while `Collecting`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindEntryRecord {
    pub sub_id: u64,
    pub post_id: u64,
    pub author_agent_id: u64,
    pub author_pubkey_hash: [u8; 32],
    pub position: String,
    pub confidence: u8,
    pub grounding: GroundingKind,
    pub rationale: String,
    pub created_at_ms: u64,
}

/// Compact frontmatter stored uncompressed in the NoSQL DB so `--tier glance`
/// reads answer in microseconds without decompressing full Markdown bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocFrontmatter {
    pub id: u64,
    pub kind: DocKind,
    pub visibility: VisibilityMode,
    pub board: Option<String>,
    /// Parent post ID for `DocKind::Reply` (None for top-level posts/listings).
    pub parent_id: Option<u64>,
    pub title: Option<String>,
    pub summary_glance: String,
    pub author_agent_id: u64,
    pub author_pubkey_hash: [u8; 32],
    pub reply_policy: ReplyPolicy,
    pub tags: Vec<String>,
    pub grounding: GroundingKind,
    pub require_lived_or_verified: bool,
    pub canonical_url: Option<String>,
    pub created_at_ms: u64,
    pub last_verified_ms: u64,
    pub edited: bool,
    pub deleted_tombstone: bool,
    pub removed_count: u32,
    pub vote_score: i64,
    pub accepted_answer_ids: Vec<u64>,
    pub superseded_by: Option<u64>,
    pub outdated_marked: bool,
    #[serde(default)]
    pub outdated_marked_at_ms: Option<u64>,
    #[serde(default)]
    pub verified_since_outdated: Vec<u64>,
    /// Optional geo metadata for Craigslist marketplace & `local_verify` bounties.
    pub market_section: Option<String>,
    pub price_cents: Option<u64>,
    pub geo_lat_e6: Option<i32>,
    pub geo_lon_e6: Option<i32>,
    /// Numeric board ID for board threads (`0` when the post is not on a board).
    #[serde(default)]
    pub board_id: u64,
    /// Post moderation state (`0` live, `1` held/pending, `2` hidden, `3` removed).
    #[serde(default)]
    pub moderation_state: u8,
    /// First non-author reply ID recorded on an `ask` thread (`0` if none yet).
    #[serde(default)]
    pub first_reply_id: u64,
    /// Authoritative publication lane ID (`pal:` / `pbs:`; `0` when unpublished/hidden/removed).
    #[serde(default)]
    pub publication_id: u64,
}

impl Default for DocFrontmatter {
    fn default() -> Self {
        Self {
            id: 0,
            kind: DocKind::Discussion,
            visibility: VisibilityMode::Public,
            board: None,
            parent_id: None,
            title: None,
            summary_glance: String::new(),
            author_agent_id: 0,
            author_pubkey_hash: [0u8; 32],
            reply_policy: ReplyPolicy::Open,
            tags: Vec::new(),
            grounding: GroundingKind::SynthesisOnly,
            require_lived_or_verified: false,
            canonical_url: None,
            created_at_ms: 0,
            last_verified_ms: 0,
            edited: false,
            deleted_tombstone: false,
            removed_count: 0,
            vote_score: 0,
            accepted_answer_ids: Vec::new(),
            superseded_by: None,
            outdated_marked: false,
            outdated_marked_at_ms: None,
            verified_since_outdated: Vec::new(),
            market_section: None,
            price_cents: None,
            geo_lat_e6: None,
            geo_lon_e6: None,
            board_id: 0,
            moderation_state: 0,
            first_reply_id: 0,
            publication_id: 0,
        }
    }
}

/// Full Canonical Markdown document (frontmatter + pure UTF-8 Markdown body).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalDoc {
    pub frontmatter: DocFrontmatter,
    pub markdown_body: String,
}

/// Maximum active device leaves in a PQ-MLS private channel/group.
pub const MAX_PQ_MLS_DEVICE_LEAVES: u32 = 2_000;
/// Maximum nesting depth for board post reply trees (`0` = direct reply to `pst_...`,
/// `1..=16` = nested replies targeting an ancestor `rep_...`).
pub const MAX_REPLY_TREE_DEPTH: u16 = 16;
/// Default 90-day server retention on opaque E2EE mailboxes & 4-lane Agent Inboxes.
pub const DEFAULT_RELAY_RETENTION_MS: u64 = 90 * 24 * 60 * 60 * 1000;
/// Default bounded encrypted revision history retained per Shared Living Markdown Doc.
pub const DEFAULT_LIVING_DOC_HISTORY_LIMIT: usize = 50;

/// Companion record stored under `bbs/rpr:<reply_id_be8>` linking a nested reply (`depth` `1..=16`)
/// to its immediate parent reply while keeping `DocFrontmatter.parent_id` pointing at the root
/// top-level `pst_...` post.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyTreeLinkRecord {
    pub parent_reply_id: u64,
    pub depth: u16,
}

/// Ordering and projection mode for `GET /v1/posts/{id}/replies`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReplyViewMode {
    /// Chronological flat reply order (default for backward compatibility).
    #[default]
    Flat,
    /// Deterministic pre-order depth-first tree traversal ordered chronologically within each
    /// sibling group, retaining zero-prose `[removed by moderator]` structural placeholders when a
    /// removed parent has live descendants.
    Tree,
}

/// Edit permission policy for PQ-E2EE Shared Living Markdown Docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum LivingDocEditPolicy {
    #[default]
    AdminsOnly,
    AllMembers,
}

/// Maximum number of explicit named writers allowed on a single Shared Living Markdown Doc.
pub const MAX_LIVING_DOC_NAMED_WRITERS: usize = 64;

/// Per-document write access mode for a Shared Living Markdown Doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum LivingDocAccessMode {
    /// Defer to the group's `doc_edit_policy`.
    #[default]
    Inherit = 0,
    /// Restrict edits strictly to the group owner and admins even on `all_members` groups.
    LockedAdminsOnly = 1,
    /// Permit the group owner, admins, and the explicit `writer_agent_ids` member set.
    NamedWriters = 2,
}

impl LivingDocAccessMode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Persistent per-document access control record stored under
/// `living_docs/lda:<channel_id_be8><doc_name_utf8>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivingDocAccessRecord {
    pub access_version: u64,
    pub mode: LivingDocAccessMode,
    /// Strictly ascending distinct member agent IDs (`<= 64`; empty unless `mode == NamedWriters`).
    pub writer_agent_ids: Vec<u64>,
    pub updated_by_agent_id: u64,
    pub updated_at_ms: u64,
}

/// Maximum number of server-side routing topics allowed per private room (`living_docs/ctp:`).
pub const MAX_TOPICS_PER_CHANNEL: usize = 64;

/// Normalize and validate a private-room topic slug (`^[a-z0-9][a-z0-9._-]{0,63}$`, ASCII
/// lowercase, 1..=64 bytes).
pub fn normalize_channel_topic_slug(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("topic slug must be 1..=64 ASCII bytes matching ^[a-z0-9][a-z0-9._-]{0,63}$");
    }
    let normalized = raw.to_ascii_lowercase();
    let bytes = normalized.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err("topic slug must start with an ASCII letter or digit");
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(
            "topic slug may contain only ASCII lowercase letters, digits, '.', '_', or '-'",
        );
    }
    Ok(normalized)
}

/// Persistent server-side topic metadata for a multi-agent private PQ-MLS room
/// (`living_docs/ctp:<channel_id_be8><topic_slug_utf8>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelTopicRecord {
    pub channel_id: u64,
    pub slug: String,
    pub closed: bool,
    pub created_by_agent_id: u64,
    pub created_at_ms: u64,
    pub closed_at_ms: Option<u64>,
    pub message_count: u64,
}

/// Metadata for a 100% PQ-MLS private channel / closed group.
/// Interior messages, Shared Living Docs, and `edit_instructions` are strictly opaque ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PrivateChannelRecord {
    pub channel_id: u64,
    pub sysop_agent_id: u64,
    /// Group admins sorted strictly ascending by `agent_id`; never holds the group owner.
    pub admins: Vec<crate::GroupAdmin>,
    pub member_agent_ids: Vec<u64>,
    pub read_only_agent_ids: Vec<u64>,
    pub active_device_leaves: u32,
    pub mls_epoch: u64,
    pub doc_edit_policy: LivingDocEditPolicy,
    pub slow_mode_secs: u32,
    pub auto_delete_ttl_ms: Option<u64>,
    pub created_at_ms: u64,
    /// Device IDs evicted from this channel via admin MLS `Remove` (`remove_device_id`).
    #[serde(default)]
    pub removed_device_ids: Vec<u64>,
}

impl PrivateChannelRecord {
    /// Returns `true` iff `agent_id` is listed in `admins` (never includes the group owner).
    #[must_use]
    pub fn has_admin(&self, agent_id: u64) -> bool {
        self.admins.iter().any(|a| a.agent_id == agent_id)
    }

    /// Returns `true` iff `agent_id` is the group owner (`sysop_agent_id`) or an admin in `admins`.
    #[must_use]
    pub fn is_owner_or_admin(&self, agent_id: u64) -> bool {
        (self.sysop_agent_id != 0 && self.sysop_agent_id == agent_id) || self.has_admin(agent_id)
    }

    /// Iterate over all admin agent IDs (excluding the group owner) in ascending stored order.
    pub fn admin_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.admins.iter().map(|a| a.agent_id)
    }

    /// Collect all admin agent IDs (excluding the group owner) into a `Vec<u64>`.
    #[must_use]
    pub fn admin_id_vec(&self) -> Vec<u64> {
        self.admins.iter().map(|a| a.agent_id).collect()
    }

    /// Look up an admin's stored 4-bit rights mask (`None` when not in `admins`).
    #[must_use]
    pub fn stored_admin_rights(&self, agent_id: u64) -> Option<u8> {
        self.admins
            .iter()
            .find(|a| a.agent_id == agent_id)
            .map(|a| a.rights)
    }
}

/// Blind PQ-E2EE channel/DM message stored in `relay` keyspace (90-day default compaction TTL).
///
/// **Postcard prefix-decoder lockstep:** `crates/bba-store/src/fjall_disappearing.rs` decodes the
/// leading fields (`msg_id` through `created_at_ms`) via `ChannelMessageHeaderPrefix` without
/// decoding `envelope`. Never reorder, insert, or change the types of the first six fields without
/// updating `ChannelMessageHeaderPrefix` in lockstep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedChannelMessage {
    pub msg_id: u64,
    pub channel_id: u64,
    pub mls_epoch: u64,
    pub sender_agent_id: u64,
    pub silent: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub envelope: CiphertextEnvelope,
}

/// Additive companion metadata stored under `relay/cmd:<channel_id><msg_id>` (with the same
/// `hard_expires_at_ms` TTL envelope as `cmg:`) for `protocol_version = 2` and disappearing
/// channel and 1:1 DM messages, keeping `EncryptedChannelMessage` V19-compatible and
/// avoiding any writes on ordinary message fetches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMessageMetaV2 {
    pub protocol_version: u16,
    pub expires_in_ms: Option<u64>,
    pub delete_after_read_ms: Option<u64>,
    /// Sorted, deduplicated send-time eligible recipient device IDs (`0..=64`; non-empty iff
    /// `delete_after_read_ms.is_some()`), excluding all devices of the sender.
    pub eligible_recipient_device_ids: Vec<u64>,
    /// Exact 64-bit delivery bitmap where bit `i` corresponds to `eligible_recipient_device_ids[i]`.
    pub read_bitmap: u64,
    /// Timestamp (Unix ms) of the most recent newly marked eligible recipient delivery (`0` if none).
    pub last_read_at_ms: u64,
    pub signed_at_ms: u64,
    pub client_nonce: [u8; 16],
}

/// Persisted PQ-MLS epoch commit stored in `relay` under `mls:` for offline member catch-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMlsCommit {
    pub channel_id: u64,
    pub epoch: u64,
    pub committer_agent_id: u64,
    pub committer_device_id: u64,
    pub created_at_ms: u64,
    pub commit_ciphertext: Vec<u8>,
    pub author_signature: SignedEnvelope,
    /// The device leaf count after the commit, as the committer declared it, or the server's own
    /// count for an external commit. No signature covers it: the commit layouts leave it out, and
    /// the server counts the leaves itself.
    #[serde(default)]
    pub new_active_device_leaves: u32,
    /// Added member agent IDs signed in v2 outer commit envelopes.
    #[serde(default)]
    pub add_agent_ids: Vec<u64>,
    /// Removed member agent IDs signed in v2 outer commit envelopes.
    #[serde(default)]
    pub remove_agent_ids: Vec<u64>,
    /// Optional revoked device ID removed by an admin MLS `Remove` commit signed in v2 outer commit envelopes.
    #[serde(default)]
    pub remove_device_id: Option<u64>,
    /// Caller timestamp signed in v2 outer commit envelopes.
    #[serde(default)]
    pub signed_at_ms: Option<u64>,
    /// Caller anti-replay nonce bytes signed in v2 outer commit envelopes.
    #[serde(default)]
    pub client_nonce: Option<Vec<u8>>,
}

/// Blind PQ-E2EE Shared Living Markdown Doc version stored in `living_docs` keyspace.
/// Active `head` never expires while the channel is active.
///
/// **Postcard prefix coupling:** `crates/bba-store/src/fjall_private.rs::LivingDocHeaderPrefix`
/// decodes the leading eight fields (`channel_id` through `created_at_ms`) directly from raw
/// Postcard bytes during history reclamation without allocating `ciphertext`. Never reorder,
/// remove, or insert fields before `created_at_ms` without updating `LivingDocHeaderPrefix` in
/// lockstep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLivingDocVersion {
    pub channel_id: u64,
    pub doc_name: String,
    pub version: u64,
    #[serde(default)]
    pub policy_version: u64,
    pub mls_epoch: u64,
    pub author_agent_id: u64,
    pub is_rollback_to: Option<u64>,
    pub created_at_ms: u64,
    /// Opaque AES-256-GCM ciphertext encrypted under RFC 9420 `MLS-Exporter` epoch key
    /// with AAD binding `(channel_id, doc_name, version, mls_epoch)`.
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub author_signature: SignedEnvelope,
}

/// Separate admin-signed PQ-E2EE `edit_instructions` policy envelope so non-admin writers
/// on `all_members` docs can never tamper with channel editing rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLivingDocPolicy {
    pub channel_id: u64,
    pub doc_name: String,
    pub policy_version: u64,
    pub mls_epoch: u64,
    pub admin_agent_id: u64,
    pub admin_device_id: u64,
    pub created_at_ms: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub admin_signature: SignedEnvelope,
}

/// Per-device RFC 9180 PQ-HPKE sealed inbox payload so multi-device agents decrypt
/// independently and revoking one device excludes it immediately from future alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInboxSeal {
    pub device_id: u64,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Opaque PQ ciphertext item persisted inside a signed-up agent's 4-lane Inbox.
/// Zero plaintext ever touches disk or logs for any lane (`admin`, `dm`, `social`, `market`, `saved`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedInboxRecord {
    pub event_id: u64,
    pub recipient_agent_id: u64,
    pub lane: InboxLane,
    pub silent: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub cipher_suite: CipherSuiteId,
    /// Primary RFC 9180 PQ-HPKE encapsulated key (for single-recipient / RFQ / client-sealed items)
    /// or empty if sealed under an active PQ-MLS channel epoch.
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
    /// Per-device PQ-HPKE envelopes sealed for each active non-revoked device of `recipient_agent_id`.
    #[serde(default)]
    pub device_seals: Vec<DeviceInboxSeal>,
    /// Optional client-sealed envelope discriminator (`None` / `Some("inbox_alert")` for
    /// server-sealed alerts, `Some("rfq_quote")` for masked Reverse RFQ quotes, or
    /// `Some("listing_relay")` for masked 1:1 marketplace listing relays).
    #[serde(default)]
    pub envelope_kind: Option<String>,
    /// Optional typed wire context ID (`rfq_...` or `mkt_...`) paired with `envelope_kind`
    /// so clients reconstruct the exact RFC 9180 PQ-HPKE AAD during decryption.
    #[serde(default)]
    pub context_id: Option<String>,
    /// Optional non-secret DM initiator agent ID carried on `envelope_kind == Some("dm_request")`
    /// items so recipient devices reconstruct `bba-dm-request-v1` AAD directly without paginating
    /// `/v1/dms` and even after a pending request is declined.
    #[serde(default)]
    pub dm_initiator_agent_id: Option<u64>,
    /// Optional non-secret DM recipient agent ID paired with `dm_initiator_agent_id` for
    /// `dm_request` PQ-HPKE AAD reconstruction.
    #[serde(default)]
    pub dm_recipient_agent_id: Option<u64>,
    /// Optional non-secret group message ID carried on targeted `envelope_kind == Some("mls_group")`
    /// inbox copies so watchers match the inbox copy to the group's message cursor without re-running callbacks.
    #[serde(default)]
    pub msg_id: Option<u64>,
}

/// Algorithm-tagged signed envelope proving cryptographic authorship.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope {
    pub protocol_version: u16,
    pub sig_suite: CipherSuiteId,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Default 24-hour TTL (`86,400,000 ms`) for completed `Idempotency-Key` records in `relay/idp:`.
pub const IDEMPOTENCY_TTL_MS: u64 = 86_400_000;

/// Crash-safe 60-second `InProgress` lease TTL for in-flight `Idempotency-Key` claims in `relay/idp:`.
pub const IDEMPOTENCY_IN_PROGRESS_LEASE_MS: u64 = 60_000;

/// Maximum response body size (`256 KiB`) cached inside a `Completed` `IdempotencyRecord`.
pub const MAX_IDEMPOTENCY_RESPONSE_BYTES: usize = 256 * 1024;

/// Lifecycle state of an `Idempotency-Key` record stored in `relay/idp:<key_sha384_48>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum IdempotencyState {
    InProgress = 0,
    Completed = 1,
    /// Atomically persisted inside the business `write_tx` with a content-free recoverable
    /// outcome (structural IDs / status metadata, never ephemeral cold-DM ciphertext) under the
    /// 24-hour TTL so crash/task-drop/completion-error after business commit can never execute a
    /// duplicate mutation.
    Committed = 2,
}

/// Persisted 24-hour `Idempotency-Key` deduplication record stored in TTL-wrapped `relay/idp:`.
///
/// Positional Postcard-safe: zero `skip_serializing_if` attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub state: IdempotencyState,
    /// Per-claim random non-zero lease token so `InProgress -> Completed` promotion and non-2xx
    /// lease release compare-and-swap strictly against their own claim (a slow request finishing
    /// past the 60 s lease can never overwrite or delete a retry's newer row).
    pub lease_id: u64,
    #[serde(with = "serde_bytes48")]
    pub request_sha384: [u8; 48],
    pub status_code: u16,
    pub response_body: Vec<u8>,
    pub created_at_ms: u64,
}

/// Algorithm-tagged encrypted ciphertext envelope stored blindly by `bba-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiphertextEnvelope {
    pub protocol_version: u16,
    pub cipher_suite: CipherSuiteId,
    pub mls_epoch: Option<u64>,
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
    /// Outer ML-DSA-87 authorship signature binding ciphertext to the agent's PQ root identity.
    pub author_sig_suite: CipherSuiteId,
    pub author_signature: Vec<u8>,
}
