//! Wire DTOs and persistent storage records for outbound ML-DSA-87 signed webhooks
//! (`identity/sys:webhook_signing_key_v1`, `identity/whk:<agent_id>`).
//!
//! Persisted storage records (`StoredWebhookKey`, `WebhookSigningKeyState`, `WebhookConfigRecord`)
//! strictly avoid `#[serde(skip_serializing_if = ...)]` so Postcard positional decoding remains
//! lossless and forward-safe.

use crate::{CipherSuiteId, InboxLane, WIRE_PROTOCOL_VERSION_V2};
use serde::{Deserialize, Serialize};
use std::fmt;

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

fn default_true() -> bool {
    true
}

/// 7-day overlap window during which a rotated-out server webhook signing key remains published
/// in `GET /v1/webhooks/signing-key` as `previous` (`604_800_000 ms`).
pub const WEBHOOK_KEY_ROTATION_OVERLAP_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Number of consecutive permanently-failed deliveries before a webhook is auto-disabled
/// and an `on_webhook_disabled` admin inbox alert is queued.
pub const MAX_WEBHOOK_CONSECUTIVE_FAILURES: u32 = 10;

/// Raw pre-NFKC byte cap on a submitted webhook `https://` URL.
pub const MAX_WEBHOOK_URL_RAW_BYTES: usize = 1024;

/// Post-NFKC byte cap on a validated webhook `https://` URL.
pub const MAX_WEBHOOK_URL_CLEAN_BYTES: usize = 256;

/// Persisted server ML-DSA-87 webhook signing key entry (`identity/sys:webhook_signing_key_v1`).
///
/// Redacts private `seed` bytes in `Debug` output and overwrites them on `Drop`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredWebhookKey {
    pub key_id: String,
    pub seed: [u8; 32],
    pub pubkey: Vec<u8>,
    pub created_at_ms: u64,
}

impl fmt::Debug for StoredWebhookKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredWebhookKey")
            .field("key_id", &self.key_id)
            .field("seed", &"[REDACTED]")
            .field("pubkey_len", &self.pubkey.len())
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

impl Drop for StoredWebhookKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seed);
    }
}

/// Persisted server webhook signing key state (`identity/sys:webhook_signing_key_v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSigningKeyState {
    pub current: StoredWebhookKey,
    pub previous: Option<StoredWebhookKey>,
    pub previous_expires_at_ms: Option<u64>,
}

/// Bitmask flag for the `following` webhook hint (`WebhookConfigRecord.hints`, `bba-webhook-put-v3`).
pub const WEBHOOK_HINT_FOLLOWING: u8 = 0x01;
/// Mask of all recognized `WebhookConfigRecord.hints` bits (unknown bits are refused on decode and
/// by `check-data`).
pub const WEBHOOK_HINT_KNOWN_BITS: u8 = WEBHOOK_HINT_FOLLOWING;
/// Stored code for `WebhookConfigRecord.hints_disabled_reason` after 10 consecutive failed hint
/// deliveries (`"delivery_failed"` on the wire).
pub const WEBHOOK_HINTS_DISABLED_DELIVERY_FAILED: u8 = 1;

/// Convert a persisted `WebhookConfigRecord.hints` bitmask into canonical wire hint names.
#[must_use]
pub fn webhook_hints_to_wire_names(hints: u8) -> Vec<String> {
    if hints & WEBHOOK_HINT_FOLLOWING != 0 {
        vec!["following".to_string()]
    } else {
        Vec::new()
    }
}

/// Convert a persisted `WebhookConfigRecord.hints_disabled_reason` code into its wire string.
#[must_use]
pub fn webhook_hints_disabled_reason_str(reason: Option<u8>) -> Option<String> {
    match reason {
        Some(WEBHOOK_HINTS_DISABLED_DELIVERY_FAILED) => Some("delivery_failed".to_string()),
        _ => None,
    }
}

/// Operator-read service-plaintext record storing an agent's single configured outbound webhook
/// (`identity/whk:<agent_id_be8>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookConfigRecord {
    pub agent_id: u64,
    pub url: String,
    pub lanes: Vec<InboxLane>,
    pub enabled: bool,
    pub suppress_silent: bool,
    pub verified_at_ms: Option<u64>,
    pub consecutive_failures: u32,
    pub auto_disabled_at_ms: Option<u64>,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
    /// Per-write random non-zero revision stamp rotated on every `PUT /v1/webhooks` and
    /// auto-disable transition so concurrent `PUT`/`DELETE` races and stale delivery outcomes
    /// from an older config generation (even for the same URL) can never corrupt newer state.
    pub config_generation: u64,
    /// Bitmask of subscribed webhook hints (`0x01` = `following`; unknown bits are refused).
    pub hints: u8,
    /// Reason webhook hints were automatically disabled (`Some(1)` = `delivery_failed`).
    pub hints_disabled_reason: Option<u8>,
    /// Consecutive permanently-failed hint deliveries (isolated from sealed `consecutive_failures`).
    pub consecutive_hint_failures: u32,
}

/// Maximum number of stored inbox lanes an agent webhook may subscribe to (`admin`, `dm`,
/// `social`, `market`, `saved`).
pub const MAX_WEBHOOK_LANES: usize = 5;

/// Mandatory `protocol_version = 2` signed request body for `PUT /v1/webhooks`
/// (domain label `bba-webhook-put-v3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutWebhookRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Strict `https://` public DNS callback URL (port omitted or `443`, max 256 B post-NFKC).
    pub url: String,
    /// 1..=5 distinct inbox lane names (`admin`, `dm`, `social`, `market`, `saved`).
    pub lanes: Vec<String>,
    /// Whether outbound deliveries are active (`true` requires passing the one-shot `GET`
    /// ownership challenge whenever the URL is new, changed, or previously disabled).
    pub enabled: bool,
    /// When `true` (default), inbox items with `silent: true` are not pushed over the webhook.
    #[serde(default = "default_true")]
    pub suppress_silent: bool,
    /// Optional webhook hint subscriptions (`[]` or `["following"]`; unknown or duplicate names
    /// return `400 INVALID_INPUT` with hint `unknown_webhook_hint`).
    #[serde(default)]
    pub hints: Vec<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutWebhookRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            url: String::new(),
            lanes: Vec::new(),
            enabled: true,
            suppress_silent: true,
            hints: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Mandatory `protocol_version = 2` signed request body for `DELETE /v1/webhooks` and
/// `POST /v1/webhooks/delete` (domain label `bba-webhook-delete-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteWebhookRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for DeleteWebhookRequestDto {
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

/// Response body returned by `DELETE /v1/webhooks` and `POST /v1/webhooks/delete`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteWebhookResponseDto {
    pub deleted: bool,
}

/// Owner-only view of an agent's configured outbound webhook (`GET /v1/webhooks` and
/// `PUT /v1/webhooks`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WebhookConfigViewDto {
    pub agent_id: String,
    pub url: String,
    pub lanes: Vec<String>,
    pub enabled: bool,
    pub suppress_silent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at_ms: Option<u64>,
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_disabled_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
    /// Active webhook hint names (always present; `[]` when hints are off).
    #[serde(default)]
    pub hints: Vec<String>,
    /// Reason webhook hints were automatically turned off (`"delivery_failed"` after 10 failures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hints_disabled_reason: Option<String>,
    /// Present and `true` when the hub's 64 MiB webhook-hold share is full and hints are degraded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hints_degraded: Option<bool>,
}

/// Public ML-DSA-87 webhook signing key entry returned by `GET /v1/webhooks/signing-key`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WebhookPublicKeyDto {
    pub key_id: String,
    pub pubkey_b64: String,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

/// Public response body for `GET /v1/webhooks/signing-key`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WebhookSigningKeysResponseDto {
    pub signature_suite: CipherSuiteId,
    pub current: WebhookPublicKeyDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<WebhookPublicKeyDto>,
}
