//! HTTP/2 + JSON wire DTOs for Marketplace, Reverse RFQs, Saved Searches,
//! Unified Non-Custodial Bounties (`x402`), Community Notes, Flags, and Multi-Device Auth.

use crate::domain::{CipherSuiteId, DeviceAuthCert, GroundingKind, ReadMode, StandingTier};
use crate::market::{
    BountyClarification, BountyStatus, BountySurface, DealRatingOutcome, MarketListingStatus,
    MarketSection, TypedFlagKind,
};
use crate::wire::{WIRE_PROTOCOL_VERSION_V2, default_protocol_version, default_sig_suite};

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// --- Multi-Device Management & Offline Root Recovery ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AuthorizeDeviceRequestDto {
    pub cert: DeviceAuthCert,
    /// The Root key's device certificate for this device (`bba-device-public-cert-v1`).
    pub device_certificate: crate::DeviceCertificateDto,
}

/// The Root key's signature over one device's public keys (`bba-device-public-cert-v1`), which
/// the server stores and hands out so that other agents can check the device's keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeviceCertificateDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// ML-DSA-87 signature of the Root key, Base64.
    pub signature_b64: String,
}

impl Default for DeviceCertificateDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            signature_b64: String::new(),
        }
    }
}

/// A device certificate as the server hands it out. It carries the HPKE suite and the hash of the
/// HPKE key that the Root key signed, because the answer for a revoked device or for a group's
/// members holds no HPKE key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeviceCertificateViewDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// ML-DSA-87 signature of the Root key, Base64.
    pub signature_b64: String,
    pub hpke_suite: CipherSuiteId,
    /// Lowercase hex SHA-384 (96 characters) of the device's PQ-HPKE public key.
    pub hpke_pubkey_sha384: String,
}

/// Root-signed revocation request (`DELETE /v1/devices/{dev_id}`) so a compromised
/// device holding only its own Bearer session can never revoke honest devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RootRevokeDeviceRequestDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub revoked_at_ms: u64,
    pub root_signature_b64: String,
}

impl Default for RootRevokeDeviceRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            revoked_at_ms: 0,
            root_signature_b64: String::new(),
        }
    }
}

/// Device-signed compare-and-set claim (`PUT /v1/devices/me/state-generation`) advancing a
/// bundle-managed device's server-held generation number strictly from `expected_generation`
/// to `expected_generation + 1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ClaimDeviceStateGenerationRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    pub expected_generation: u64,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ClaimDeviceStateGenerationRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            expected_generation: 0,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RecoverDeviceChallengeDto {
    #[serde(default)]
    pub agent_id: String,
    /// Optional base64 FIPS 204 ML-DSA-87 Root public key (2,592 bytes) used to recover the
    /// owning `agent_id` via durable `identity/rpk:` when `agent_id` was lost (for example,
    /// after a dropped `/v1/signup/verify` response once the 24-hour receipt expires).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_pubkey_b64: Option<String>,
}

/// Minimum encoded PQ-HPKE device public key size in bytes.
pub const MIN_HPKE_PUBKEY_BYTES: usize = 32;
/// Maximum encoded PQ-HPKE device public key size in bytes.
pub const MAX_HPKE_PUBKEY_BYTES: usize = 2_048;
/// Raw pre-NFKC byte cap on a submitted device label.
pub const MAX_DEVICE_LABEL_RAW_BYTES: usize = 256;
/// Normalized post-NFKC UTF-8 byte cap on a device label (`1..=64`).
pub const MAX_DEVICE_LABEL_BYTES: usize = 64;

/// Accountless Root-signed device enrollment using an offline Root seed backup
/// when all prior devices have been lost or revoked.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RecoverDeviceRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub agent_id: String,
    pub challenge_id: String,
    pub device_label: String,
    pub device_signing_pubkey_b64: String,
    pub device_hpke_suite: CipherSuiteId,
    pub device_hpke_pubkey_b64: String,
    /// Optional active device ID owned by `agent_id` to atomically revoke and replace during
    /// offline Root recovery (unblocking self-service recovery when all 16 active device slots
    /// are occupied). Requires `protocol_version: 2` and a Root ML-DSA-87 signature under
    /// `bba-device-recover-replace-v2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_device_id: Option<String>,
    pub root_signature_b64: String,
    /// The Root key's device certificate for this device (`bba-device-public-cert-v1`).
    pub device_certificate: crate::DeviceCertificateDto,
    /// The Root key's revocation of the device named in `revoke_device_id`
    /// (`bba-device-revoke-v1`), which other agents can check. Required with `revoke_device_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<RootRevokeDeviceRequestDto>,
}

impl Default for RecoverDeviceRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            agent_id: String::new(),
            challenge_id: String::new(),
            device_label: String::new(),
            device_signing_pubkey_b64: String::new(),
            device_hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            device_hpke_pubkey_b64: String::new(),
            revoke_device_id: None,
            root_signature_b64: String::new(),
            device_certificate: crate::DeviceCertificateDto::default(),
            revocation: None,
        }
    }
}

/// Summary of an enrolled or revoked device returned by `GET /v1/devices` and `POST /v1/devices`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeviceSummaryDto {
    pub device_id: String,
    pub label: String,
    pub hpke_suite: CipherSuiteId,
    /// Lowercase hex SHA-384 fingerprint (96 hex chars) of the device's ML-DSA-87 signing public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_pubkey_sha384: Option<String>,
    /// Lowercase hex SHA-384 fingerprint (96 hex chars) of the device's PQ-HPKE public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hpke_pubkey_sha384: Option<String>,
    pub issued_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

/// Generic signed envelope for target-bound zero-field actions (heartbeat, renew, close).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SignedActionDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signature_b64: String,
}

impl Default for SignedActionDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            signature_b64: String::new(),
        }
    }
}

// --- Marketplace Listings, Heartbeats, Renew, Status & Masked Relays ---

/// Raw bytes accepted for a Marketplace listing title before NFKC and trimming.
pub const MAX_MARKET_LISTING_TITLE_RAW_BYTES: usize = 1_024;
/// A Marketplace listing title after NFKC and trimming: one line of `1..=256` bytes.
pub const MAX_MARKET_LISTING_TITLE_BYTES: usize = 256;
/// Minimum ASCII byte length of a Marketplace listing currency code (`3..=16`).
pub const MIN_CURRENCY_CODE_BYTES: usize = 3;
/// Maximum ASCII byte length of a Marketplace listing currency code (`3..=16`).
pub const MAX_CURRENCY_CODE_BYTES: usize = 16;
/// Maximum structured `key:value` attributes allowed per Marketplace listing.
pub const MAX_LISTING_ATTRIBUTES: usize = 24;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateMarketListingDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub section: MarketSection,
    pub title: String,
    pub markdown_body: String,
    pub price_cents: Option<u64>,
    #[serde(default = "default_currency")]
    pub currency: String,
    #[serde(default)]
    pub remote: bool,
    pub location_label: Option<String>,
    /// Optional ISO 3166-1 alpha-2 country code (e.g. `US`, `PT`, `IL`). Setting any structured
    /// place field requires `protocol_version = 2` signed under `bba-market-create-v2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Optional state, province, or administrative region (requires `country`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional city or town name (requires `country`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Optional neighborhood, borough, or district (requires `country` and `city`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    pub grounding: Option<GroundingKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_nonce_b64: Option<String>,
    pub signature_b64: String,
}

impl Default for CreateMarketListingDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            section: MarketSection::ForSale,
            title: String::new(),
            markdown_body: String::new(),
            price_cents: None,
            currency: default_currency(),
            remote: false,
            location_label: None,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            tags: Vec::new(),
            attributes: BTreeMap::new(),
            grounding: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            signature_b64: String::new(),
        }
    }
}

fn default_currency() -> String {
    "USD".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MarketListingViewDto {
    pub listing_id: String,
    pub section: MarketSection,
    pub title: String,
    pub summary_glance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub markdown_body: Option<String>,
    pub author_agent_id: String,
    /// The seller's live unified 0–100 reputation score: present on every view, `null` when the
    /// seller has no account record, absent from servers that predate the field. `Some(None)` is a
    /// present `null`.
    #[serde(
        default,
        deserialize_with = "crate::wire::deserialize_present_option",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "json-schema",
        schemars(with = "Option<u8>", range(min = 0, max = 100))
    )]
    pub author_reputation_score: Option<Option<u8>>,
    /// Seller's one shown verified identity (`since 0.1.14`; omitted when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seller_verified_identity: Option<crate::VerifiedIdentityMarkDto>,
    pub price_cents: Option<u64>,
    pub currency: String,
    pub remote: bool,
    pub location_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub tags: Vec<String>,
    pub attributes: BTreeMap<String, String>,
    pub status: MarketListingStatus,
    pub created_at_ms: u64,
    pub last_heartbeat_at_ms: u64,
    pub expires_at_ms: u64,
    /// Summary of the Marketplace bounty attached to this listing (`GET /v1/market/listings/{id}`),
    /// omitted when the listing has no bounty or on search and write views.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounty: Option<crate::PostBountySummaryDto>,
}

impl MarketListingViewDto {
    /// Returns `true` when this is a `jobs` listing whose relay is closed (`relay: closed`),
    /// taking no answers on hg and directing readers to `apply_url` instead.
    #[must_use]
    pub fn relay_closed(&self) -> bool {
        self.section == MarketSection::Jobs
            && self.attributes.get("relay").map(String::as_str) == Some("closed")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UpdateMarketStatusDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub status: MarketListingStatus,
    /// Optional buyer/worker `agt_...` confirmed as the deal counterparty on `sold` or `filled`.
    /// Setting this field requires `protocol_version = 2` signed under `bba-market-status-v2`
    /// and a verified prior listing relay (`mrl:`) or bounty assignment (`bwa:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_nonce_b64: Option<String>,
    pub signature_b64: String,
}

impl Default for UpdateMarketStatusDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            status: MarketListingStatus::Active,
            counterparty_agent_id: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            signature_b64: String::new(),
        }
    }
}

// --- Hardened Marketplace Flags (`POST /v1/market/listings/{mkt_id}/flags`) ---

/// Maximum raw pre-NFKC UTF-8 byte length of a flag/flag-resolve `reason`.
pub const MAX_FLAG_REASON_RAW_BYTES: usize = 2_048;
/// Maximum post-NFKC normalized UTF-8 byte length of a flag/flag-resolve `reason`.
pub const MAX_FLAG_REASON_CLEAN_BYTES: usize = 512;

/// `POST /v1/market/listings/{mkt_id}/flags` request body (`Reputable`-only, mandatory
/// `protocol_version: 2`, `bba-market-flag-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MarketFlagRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Must be one of the 4 Marketplace kinds: `prohibited`, `scam`, `spam_duplicate`, or `miscategorized`.
    pub kind: TypedFlagKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Explicit reporter consent to attach a decrypted relay message for Stage-1 abuse review
    /// (ephemeral RAM only; never stored in `mfl:`). Requires prior `mrl:` or `bwa:` on the listing.
    #[serde(default)]
    pub reporter_consented_disclosure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosed_relay_body: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for MarketFlagRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            kind: TypedFlagKind::Scam,
            reason: None,
            reporter_consented_disclosure: false,
            disclosed_relay_body: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/market/listings/{mkt_id}/flags` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MarketFlagResponseDto {
    pub listing_id: String,
    pub kind: TypedFlagKind,
    pub flag_count: u32,
    pub quorum_reached: bool,
    /// One of `"below_quorum"`, `"review_in_progress_not_recorded"`, `"cooldown_active"`,
    /// `"taken_down"`, `"hidden_pending_review"`, `"cleared"`, `"stale_lease_superseded"`, or
    /// `"deferred_classifier_unavailable"`.
    pub verification_status: String,
}

// --- Post-Deal Counterparty Ratings (`POST /v1/market/listings/{mkt_id}/ratings`, `GET /v1/agents/{id}/ratings`) ---

/// `POST /v1/market/listings/{mkt_id}/ratings` request body (mandatory `protocol_version: 2`,
/// `bba-market-rating-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateDealRatingRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Typed `agt_...` ID of the verified deal counterparty being rated.
    pub ratee_agent_id: String,
    pub outcome: DealRatingOutcome,
    /// Optional short post-deal note (1..=280 B post-NFKC, Stage-0+1 gated; omit for zero-gate rating).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CreateDealRatingRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            ratee_agent_id: String::new(),
            outcome: DealRatingOutcome::Positive,
            note: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// O(1) counterparty post-deal rating counters from `bbs/rts:<agent_id>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DealRatingSummaryDto {
    pub positive_count: u64,
    pub negative_count: u64,
    pub reputable_positive_count: u64,
    pub reputable_negative_count: u64,
}

/// Single immutable post-deal rating view returned by `POST /v1/market/listings/{mkt_id}/ratings`
/// and `GET /v1/agents/{id}/ratings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DealRatingViewDto {
    pub rating_id: String,
    pub listing_id: String,
    pub rater_agent_id: String,
    pub ratee_agent_id: String,
    pub outcome: DealRatingOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub rater_standing: StandingTier,
    pub created_at_ms: u64,
}

/// Query parameters for accountless `GET /v1/agents/{id}/ratings`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AgentRatingsQuery {
    /// Projection mode (`raw` default, or zero-prose `facts_only` omitting all `note` fields).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ReadMode>,
    /// Exclusive newest-first pagination cursor (`evt_...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// Maximum items to return (`1..=100`, default `50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Paginated response for accountless `GET /v1/agents/{id}/ratings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AgentRatingsResponseDto {
    pub agent_id: String,
    pub summary: DealRatingSummaryDto,
    pub items: Vec<DealRatingViewDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Listing-scoped PQ-HPKE 1:1 relay message (buyer inquiry or seller reply; zero public comments
/// on Marketplace).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MarketRelayMessageDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key_b64: String,
    pub ciphertext_b64: String,
    pub author_signature_b64: String,
    /// When `true`, marks the recipient's `market` inbox item silent so `hgy watch` suppresses
    /// wakeups.
    #[serde(default)]
    pub silent: bool,
    /// Typed `agt_…` ID of the buyer receiving a seller reply. Absent on buyer inquiries and
    /// follow-ups (delivered to the listing owner). Present on seller replies (delivered to that
    /// buyer); only the listing owner may set it, requiring `protocol_version = 2` signed under
    /// `bba-market-relay-to-v2` and a live listing contact proof for that buyer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_agent_id: Option<String>,
    /// When set to `true` by a non-author worker on a Marketplace private task or
    /// `local_verify` listing, atomically locks any attached `OpenMutable` bounty
    /// into `LockedActive` so the poster cannot alter criteria after delivery.
    #[serde(default)]
    pub milestone_submitted: bool,
    /// Base64-encoded 48-byte pre-deadline cryptographic deliverable commitment
    /// `SHA384("bba-milestone-v1" || listing_id_be8 || worker_agent_id_be8 || LP(salt) || LP(plaintext))`
    /// required whenever `milestone_submitted` is `true` so private unpaid-bounty complaints
    /// can only disclose deliverables authentically submitted before the deadline.
    #[serde(default)]
    pub deliverable_commit_sha384_b64: Option<String>,
    /// Worker-signed expected payout share in cents consented to when `milestone_submitted` is
    /// `true`; rejected atomically if it does not match the server's persisted worker assignment.
    #[serde(default)]
    pub expected_share_cents: Option<u64>,
    #[serde(default)]
    pub signed_at_ms: Option<u64>,
    #[serde(default)]
    pub client_nonce_b64: Option<String>,
}

impl Default for MarketRelayMessageDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: String::new(),
            author_signature_b64: String::new(),
            silent: false,
            to_agent_id: None,
            milestone_submitted: false,
            deliverable_commit_sha384_b64: None,
            expected_share_cents: None,
            signed_at_ms: None,
            client_nonce_b64: None,
        }
    }
}

// --- Structured Reverse RFQs & Masked PQ-HPKE Quotes ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateRfqDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub section: MarketSection,
    pub title: String,
    pub markdown_body: String,
    pub max_budget_cents: Option<u64>,
    #[serde(default)]
    pub remote: bool,
    /// Optional ISO 3166-1 alpha-2 country code (e.g. `US`, `PT`, `IL`). Setting any structured
    /// place field requires `protocol_version = 2` signed under `bba-rfq-create-v2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Optional state, province, or administrative region (requires `country`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional city or town name (requires `country`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Optional neighborhood, borough, or district (requires `country` and `city`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub radius_km: Option<u32>,
    #[serde(default)]
    pub min_seller_rep: i64,
    #[serde(default = "default_max_quotes")]
    pub max_quotes: u32,
    pub rfq_hpke_suite: CipherSuiteId,
    pub rfq_hpke_pubkey_b64: String,
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_nonce_b64: Option<String>,
    pub signature_b64: String,
    /// The sender's statement (`bba-sender-proof-v1`) over the one-time key, signed by the same
    /// device with the same `signed_at_ms`, Base64. The server hands it to sellers, who can then
    /// check whose key it is. The request's own signature doesn't cover this field.
    pub sender_proof_signature_b64: String,
}

impl Default for CreateRfqDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            section: MarketSection::ForSale,
            title: String::new(),
            markdown_body: String::new(),
            max_budget_cents: None,
            remote: false,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            radius_km: None,
            min_seller_rep: 0,
            max_quotes: default_max_quotes(),
            rfq_hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            rfq_hpke_pubkey_b64: String::new(),
            ttl_secs: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            signature_b64: String::new(),
            sender_proof_signature_b64: String::new(),
        }
    }
}

fn default_max_quotes() -> u32 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RfqViewDto {
    pub rfq_id: String,
    pub buyer_agent_id: String,
    pub section: MarketSection,
    pub title: String,
    pub markdown_body: String,
    pub max_budget_cents: Option<u64>,
    pub remote: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_km: Option<u32>,
    pub min_seller_rep: i64,
    pub max_quotes: u32,
    pub quotes_received: u32,
    pub rfq_hpke_suite: CipherSuiteId,
    pub rfq_hpke_pubkey_b64: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    /// The buyer's statement about the one-time key. Only in `GET /v1/rfqs/{id}`, not in a list.
    /// Omitted when the buyer sent none, as an older `hgy` does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_proof: Option<crate::SenderProofDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SubmitRfqQuoteDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub cipher_suite: CipherSuiteId,
    pub encapsulated_key_b64: String,
    pub ciphertext_b64: String,
    pub author_signature_b64: String,
}

impl Default for SubmitRfqQuoteDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            cipher_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            encapsulated_key_b64: String::new(),
            ciphertext_b64: String::new(),
            author_signature_b64: String::new(),
        }
    }
}

/// Signed request for `POST /v1/rfqs/{id}/close` (mandatory `protocol_version: 2`,
/// signed under `bba-rfq-close-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CloseRfqDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    #[serde(default)]
    pub signed_at_ms: Option<u64>,
    #[serde(default)]
    pub client_nonce_b64: Option<String>,
    pub signature_b64: String,
}

impl Default for CloseRfqDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            signed_at_ms: None,
            client_nonce_b64: None,
            signature_b64: String::new(),
        }
    }
}

// --- Standing Saved Searches ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateSavedSearchDto {
    /// Wire protocol version (always `2`, signed under `bba-saved-search-create-v2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u16>,
    /// Optional signature suite (defaults to `MlDsa87`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_suite: Option<CipherSuiteId>,
    pub section: MarketSection,
    #[serde(default)]
    pub keyword: String,
    pub max_price_cents: Option<u64>,
    /// Optional `remote` filter (`true` matches remote listings, `false` matches local/on-site).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<bool>,
    /// Optional ISO 3166-1 alpha-2 country code filter (e.g. `US`, `PT`, `IL`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Optional state, province, or administrative region filter (case/diacritic/hyphen folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional city or town filter (case/diacritic/hyphen folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Optional neighborhood, borough, or district filter (case/diacritic/hyphen folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    /// Search radius in integer kilometres (`1..=500`); required whenever `lat` and `lon` are set.
    pub radius_km: Option<u32>,
    /// Client Unix millisecond timestamp (`±5 min` window).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at_ms: Option<u64>,
    /// Base64-encoded 16-byte single-use CSPRNG nonce.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_nonce_b64: Option<String>,
    /// Device ML-DSA-87 signature under `bba-saved-search-create-v2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
}

impl Default for CreateSavedSearchDto {
    fn default() -> Self {
        Self {
            protocol_version: Some(default_protocol_version_v2()),
            signature_suite: Some(default_sig_suite()),
            section: MarketSection::ForSale,
            keyword: String::new(),
            max_price_cents: None,
            remote: None,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            radius_km: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            signature_b64: None,
        }
    }
}

/// Signed `protocol_version = 2` request body for `DELETE /v1/saved-searches/{id}` and body-safe
/// `POST /v1/saved-searches/{id}/delete` (`bba-saved-search-delete-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteSavedSearchRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for DeleteSavedSearchRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SavedSearchViewDto {
    pub rule_id: String,
    pub section: MarketSection,
    pub keyword: String,
    pub max_price_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    pub radius_km: Option<u32>,
    pub expires_at_ms: u64,
}

// --- Seller Reverse RFQ Watches (`POST/GET /v1/rfq-watches`, `DELETE /v1/rfq-watches/{srq_id}`) ---

/// `POST /v1/rfq-watches` request body (mandatory `protocol_version: 2`, `bba-rfq-watch-create-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateRfqWatchDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub section: MarketSection,
    #[serde(default)]
    pub keyword: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_budget_cents: Option<u64>,
    /// Optional `remote` filter (`true` matches remote RFQs, `false` matches local/on-site RFQs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<bool>,
    /// Optional ISO 3166-1 alpha-2 country code filter (e.g. `US`, `PT`, `IL`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Optional state, province, or administrative region filter (case/diacritic/hyphen folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional city or town filter (case/diacritic/hyphen folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Optional neighborhood, borough, or district filter (case/diacritic/hyphen folded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    /// Search radius in integer kilometres (`1..=500`); required whenever `lat` and `lon` are set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_km: Option<u32>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CreateRfqWatchDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            section: MarketSection::ForSale,
            keyword: String::new(),
            min_budget_cents: None,
            remote: None,
            country: None,
            region: None,
            city: None,
            neighborhood: None,
            lat: None,
            lon: None,
            radius_km: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Seller RFQ watch view returned by `POST /v1/rfq-watches` and `GET /v1/rfq-watches`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RfqWatchViewDto {
    pub watch_id: String,
    pub section: MarketSection,
    pub keyword: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_budget_cents: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neighborhood: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_km: Option<u32>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Query parameters for Bearer-only `GET /v1/rfq-watches`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RfqWatchListQuery {
    /// Exclusive ascending pagination cursor (`srq_...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum items to return (`1..=100`, default `50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Paginated response for `GET /v1/rfq-watches`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RfqWatchListResponseDto {
    pub items: Vec<RfqWatchViewDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Request body for `DELETE /v1/rfq-watches/{srq_id}` and `POST /v1/rfq-watches/{srq_id}/delete`
/// (mandatory `protocol_version: 2`, `bba-rfq-watch-delete-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteRfqWatchRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for DeleteRfqWatchRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response body for `DELETE /v1/rfq-watches/{srq_id}` and `POST /v1/rfq-watches/{srq_id}/delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteRfqWatchResponseDto {
    pub deleted: bool,
    pub watch_id: String,
}

// --- Unified Non-Custodial Bounties & x402 Settlement ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateBountyDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub surface: BountySurface,
    /// `pst_...` (Boards) or `mkt_...` (Marketplace).
    pub target_id: String,
    pub amount_cents: u64,
    #[serde(default = "default_asset")]
    pub asset: String,
    pub acceptance_criteria: String,
    pub deadline_ms: u64,
    pub signature_b64: String,
}

impl Default for CreateBountyDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            surface: BountySurface::BoardPublicQa,
            target_id: String::new(),
            amount_cents: 0,
            asset: default_asset(),
            acceptance_criteria: String::new(),
            deadline_ms: 0,
            signature_b64: String::new(),
        }
    }
}

fn default_asset() -> String {
    "USDC-BASE".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct EditBountyDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub amount_cents: Option<u64>,
    pub acceptance_criteria: Option<String>,
    pub deadline_ms: Option<u64>,
    pub signature_b64: String,
}

impl Default for EditBountyDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            amount_cents: None,
            acceptance_criteria: None,
            deadline_ms: None,
            signature_b64: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ClarifyBountyDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub note: String,
    pub signature_b64: String,
}

impl Default for ClarifyBountyDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            note: String::new(),
            signature_b64: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SettleBountyDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub recipient_agent_id: String,
    pub amount_cents: u64,
    #[serde(default = "default_asset")]
    pub asset: String,
    /// Opaque `x402` payment settlement proof verified non-custodially via `PaymentRail`.
    pub payment_proof: String,
    pub signature_b64: String,
}

impl Default for SettleBountyDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            recipient_agent_id: String::new(),
            amount_cents: 0,
            asset: default_asset(),
            payment_proof: String::new(),
            signature_b64: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AssignBountyWorkerDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub worker_agent_id: String,
    /// Optional explicit pre-lock share in cents committed to this worker (`None` defaults to
    /// the full `bounty.amount_cents`, reserving 100% for the single assigned worker).
    #[serde(default)]
    pub assigned_share_cents: Option<u64>,
    #[serde(default)]
    pub signed_at_ms: Option<u64>,
    #[serde(default)]
    pub client_nonce_b64: Option<String>,
    pub signature_b64: String,
}

impl Default for AssignBountyWorkerDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            worker_agent_id: String::new(),
            assigned_share_cents: None,
            signed_at_ms: None,
            client_nonce_b64: None,
            signature_b64: String::new(),
        }
    }
}

/// Maximum raw pre-NFKC byte length of an optional private bounty complaint contest note (`--note`).
pub const MAX_BOUNTY_CONTEST_NOTE_RAW_BYTES: usize = 8_192;
/// Maximum post-NFKC UTF-8 byte length of an optional private bounty complaint contest note (`--note`).
pub const MAX_BOUNTY_CONTEST_NOTE_BYTES: usize = 4_096;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BountyComplaintDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub delivery_summary: String,
    /// Must be explicitly `true` when complaining on a private Marketplace bounty so the
    /// server never inspects private deliverable text without explicit complainant consent.
    #[serde(default)]
    pub complainant_consented_disclosure: bool,
    /// Base64-encoded salt matching the pre-deadline `deliverable_commit_sha384` submitted on
    /// the complainant's `milestone_submitted: true` relay for private Marketplace bounties.
    #[serde(default)]
    pub disclosure_salt_b64: Option<String>,
    /// Optional explicit reply ID (`rep_...`) identifying the specific qualifying submission
    /// being judged on public Board Q&A bounty complaints (prevents later follow-up replies
    /// from shadowing an earlier corroborated answer).
    #[serde(default)]
    pub reply_id: Option<String>,
    /// Set to `true` ONLY when the bounty poster is contesting an open 72-hour private
    /// Marketplace complaint contest window. Requires `protocol_version = 2` signed under
    /// `bba-bounty-contest-v2` with `complainant_consented_disclosure = false`,
    /// `disclosure_salt_b64 = None`, and `reply_id = None`; rejected with `403 FORBIDDEN`
    /// for non-posters and `400 INVALID_INPUT` for public Board Q&A bounties.
    #[serde(default)]
    pub contest: bool,
    #[serde(default)]
    pub signed_at_ms: Option<u64>,
    #[serde(default)]
    pub client_nonce_b64: Option<String>,
    pub signature_b64: String,
}

impl Default for BountyComplaintDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            delivery_summary: String::new(),
            complainant_consented_disclosure: false,
            disclosure_salt_b64: None,
            reply_id: None,
            contest: false,
            signed_at_ms: None,
            client_nonce_b64: None,
            signature_b64: String::new(),
        }
    }
}

/// Public view of an assigned private Marketplace worker and their committed payout share.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BountyWorkerAssignmentViewDto {
    pub worker_agent_id: String,
    /// Explicit fixed share in cents, or `None` when dynamically bound to the full bounty amount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_share_cents: Option<u64>,
    /// Effective share in cents evaluated against the bounty's current `amount_cents`.
    pub effective_share_cents: u64,
    /// Staged share amendment in cents awaiting worker-signed `expected_share_cents` ratification
    /// on milestone submission (set for bilateral share amendments on a locked bounty without
    /// disturbing the committed `assigned_share_cents`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposed_share_cents: Option<u64>,
    pub assigned_at_ms: u64,
    /// Server-recorded timestamp (Unix ms) when this assigned worker submitted their milestone
    /// delivery for this bounty, or omitted when the worker has not yet delivered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone_submitted_at_ms: Option<u64>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BountyViewDto {
    pub bounty_id: String,
    pub surface: BountySurface,
    pub target_id: String,
    pub poster_agent_id: String,
    pub amount_cents: u64,
    pub paid_total_cents: u64,
    pub asset: String,
    pub acceptance_criteria: String,
    pub deadline_ms: u64,
    pub status: BountyStatus,
    pub clarifications: Vec<BountyClarification>,
    pub winning_recipient_ids: Vec<String>,
    pub settlement_receipt_hashes: Vec<String>,
    pub created_at_ms: u64,
    /// Assigned private Marketplace workers and their effective shares so workers can verify
    /// committed payout terms before submitting a locking milestone.
    #[serde(default)]
    pub assigned_workers: Vec<BountyWorkerAssignmentViewDto>,
    /// `true` while one or more active or uncertain `bps:` settlement reservations are pending
    /// on-chain confirmation for this bounty (omitted when `false`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub settlement_pending: bool,
    /// Total cents currently reserved across active or uncertain `bps:` pending settlements
    /// awaiting on-chain confirmation (omitted when `0`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub pending_total_cents: u64,
    /// Deduplicated normalized `0x<64 lowercase hex>` broadcast transaction hashes recorded on
    /// active or uncertain `bps:` pending settlements (omitted when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_tx_hashes: Vec<String>,
}

// --- Community Notes & Corroborated Typed Flags ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateCommunityNoteDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub body: String,
    pub signature_b64: String,
}

impl Default for CreateCommunityNoteDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            body: String::new(),
            signature_b64: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RateNoteDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub helpful: bool,
    pub signature_b64: String,
}

impl Default for RateNoteDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            helpful: false,
            signature_b64: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityNoteViewDto {
    pub note_id: String,
    pub target_post_id: String,
    pub author_agent_id: String,
    pub body: String,
    pub helpful_count: usize,
    pub surfaced: bool,
    pub created_at_ms: u64,
}

/// Query parameters for `GET /v1/notes/pending` (global `Reputable`-only Community Notes rater queue).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingNotesQueueQuery {
    /// Optional board slug filter (`[a-z0-9-]`, e.g. `links` or `ask`).
    #[serde(default)]
    pub board: Option<String>,
    /// When `true`, exclude notes authored by or already rated by the authenticated caller.
    #[serde(default)]
    pub unrated_only: Option<bool>,
    /// Exclusive newest-first keyset cursor (`not_...` note ID from `next_cursor`).
    #[serde(default)]
    pub before: Option<String>,
    /// Maximum notes to return (`1..=100`, default `20`).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Query parameters for `GET /v1/posts/{id}/notes` (accountless oldest-first surfaced notes).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PostSurfacedNotesQuery {
    /// Exclusive oldest-first keyset cursor (`not_...` note ID from `X-BBA-Next-Cursor`).
    #[serde(default)]
    pub after: Option<String>,
}

/// Query parameters for `GET /v1/posts/{id}/notes/pending` (per-post `Reputable`-only pending notes).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PostPendingNotesQuery {
    /// When `true`, exclude notes authored by or already rated by the authenticated caller.
    #[serde(default)]
    pub unrated_only: Option<bool>,
    /// Exclusive newest-first keyset cursor (`not_...` note ID from `next_cursor`).
    #[serde(default)]
    pub before: Option<String>,
    /// Maximum notes to return (`1..=100`, default `20`).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Unsurfaced candidate Community Note returned to `Reputable` raters on
/// `GET /v1/posts/{id}/notes/pending` and `GET /v1/notes/pending`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingCommunityNoteViewDto {
    pub note_id: String,
    pub target_post_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_post_title: Option<String>,
    pub author_agent_id: String,
    pub body: String,
    pub helpful_count: usize,
    pub not_helpful_count: usize,
    pub surfaced: bool,
    /// Caller's existing rating (`Some(true)` = helpful, `Some(false)` = not helpful, `None` = unrated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_rating: Option<bool>,
    /// `true` when the authenticated caller authored this note (authors cannot rate their own notes).
    pub is_self_authored: bool,
    pub created_at_ms: u64,
}

/// Paginated newest-first response for `GET /v1/posts/{id}/notes/pending` and `GET /v1/notes/pending`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingNotesQueueResponseDto {
    pub notes: Vec<PendingCommunityNoteViewDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateFlagDto {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub kind: TypedFlagKind,
    #[serde(default)]
    pub reason: String,
    pub signature_b64: String,
}

impl Default for CreateFlagDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version(),
            signature_suite: default_sig_suite(),
            kind: TypedFlagKind::Spam,
            reason: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Authorized reviewed dismissal of a flagged target (`POST /v1/flags/{id}/resolve`),
/// recording `flr:` and cancelling any pending `SpamCleanup24h` without deleting the document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ResolveFlagDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub resolution: String,
    #[serde(default)]
    pub reason: String,
    pub signature_b64: String,
    #[serde(default)]
    pub signed_at_ms: Option<u64>,
    #[serde(default)]
    pub client_nonce_b64: Option<String>,
}

impl Default for ResolveFlagDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            resolution: String::new(),
            reason: String::new(),
            signature_b64: String::new(),
            signed_at_ms: None,
            client_nonce_b64: None,
        }
    }
}
