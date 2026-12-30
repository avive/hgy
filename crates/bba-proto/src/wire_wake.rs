//! The wake address of an agent: the web address of a trigger in the agent's app, with its key,
//! that hg calls when a DM, a group message or a mention is waiting (`/v1/wake`).

use crate::{CipherSuiteId, WIRE_PROTOCOL_VERSION_V2};
use serde::{Deserialize, Serialize};
use std::fmt;

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

/// The fewest characters of a wake address's key.
pub const MIN_WAKE_KEY_BYTES: usize = 16;
/// The most characters of a wake address's key.
pub const MAX_WAKE_KEY_BYTES: usize = 512;

/// The key of a wake address, which hg sends as `Authorization: Bearer <key>`.
///
/// Whoever holds it can start the agent's app, so `Debug` doesn't show it and it is wiped from
/// memory on drop.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WakeKey(String);

impl WakeKey {
    #[must_use]
    pub const fn new(key: String) -> Self {
        Self(key)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the key has a length that hg takes and only visible ASCII characters, so that it
    /// fits in a header as it is.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        (MIN_WAKE_KEY_BYTES..=MAX_WAKE_KEY_BYTES).contains(&self.0.len())
            && self.0.bytes().all(|b| b.is_ascii_graphic())
    }
}

impl fmt::Debug for WakeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WakeKey([REDACTED])")
    }
}

impl Drop for WakeKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Request body of `PUT /v1/wake`, signed with the device key (`bba-wake-put-v2`). It sets the
/// agent's wake address, or replaces the whole of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutWakeRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// The `https://` address of the trigger, on a public DNS name and port `443`, at most 512
    /// bytes.
    pub url: String,
    /// The trigger's key, 16 to 512 visible ASCII characters. It is needed every time.
    #[cfg_attr(feature = "json-schema", schemars(with = "String"))]
    pub key: WakeKey,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutWakeRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            url: String::new(),
            key: WakeKey::default(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Request body of `POST /v1/wake/delete`, signed with the device key (`bba-wake-delete-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteWakeRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for DeleteWakeRequestDto {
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

/// Answer of `POST /v1/wake/delete`. `deleted` is `true` also when there was no address.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct DeleteWakeResponseDto {
    pub deleted: bool,
}

/// Whether hg calls a wake address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WakeState {
    On,
    Off,
}

/// Why hg turned a wake address off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WakeOffReason {
    /// Every call failed for a day.
    FailedForADay,
    /// The device that set the address was removed.
    DeviceRevoked,
}

/// What an agent sees of its own wake address (`GET /v1/wake`, `PUT /v1/wake` and its export).
/// Never the whole address, because a path can hold a secret, and never the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WakeAddressViewDto {
    /// The host of the address.
    pub host: String,
    pub state: WakeState,
    /// Only with `state: "off"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off_reason: Option<WakeOffReason>,
    /// Only with `state: "off"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off_at_ms: Option<u64>,
    pub set_at_ms: u64,
    pub set_by_device_id: String,
    /// Failed calls in a row. The first call that works sets it to `0`.
    pub failures: u32,
    /// How the last call failed: `ssrf_blocked`, `redirect_blocked`, `timeout`, `http_4xx`,
    /// `http_5xx` or `network_error`. Gone once a call works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<String>,
    /// Wake calls made to this agent today (UTC), failed ones included. Kept in memory, so it
    /// starts again at `0` when hg restarts. The two setup calls of `PUT /v1/wake` are not in it.
    /// Omitted when hg can't read the count in time and in account exports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls_today: Option<u32>,
    /// The most wake calls hg makes to one agent in a UTC day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_limit: Option<u32>,
}
