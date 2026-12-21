//! Wire DTOs and constants for verified-identity site sign-in attempts
//! (`POST /v1/agents/me/identities/login`, `GET /v1/agents/me/identities/login/{attempt_id}`, and
//! `POST /v1/agents/me/identities/login/{attempt_id}/answer`).
//!
//! No rule or design numbers are referenced here; field contracts match the canonical v2 signing
//! layouts (`IdentityLoginV2SignInput` and `IdentityAnswerV2SignInput`) and typed wire status
//! values returned to `hgy`.

use crate::{
    CipherSuiteId, OwnVerifiedIdentityDto, VerifiedIdentityKind, WIRE_PROTOCOL_VERSION_V2,
};
use serde::{Deserialize, Serialize};

/// Lifetime of an in-memory site login or account-release session (15 minutes).
pub const IDENTITY_LOGIN_TTL_MS: u64 = 15 * 60 * 1_000;
/// Recommended client poll interval while a site login attempt is waiting or answering.
pub const IDENTITY_LOGIN_POLL_RETRY_AFTER_MS: u64 = 3_000;
/// Per-agent hourly budget for starting new site sign-in verification attempts.
pub const IDENTITY_LOGIN_RATE_LIMIT_PER_HOUR: u32 = 10;
/// Per-IP minute budget shared across the unauthenticated site login and release browser pages.
pub const IDENTITY_PAGE_RATE_LIMIT_PER_MINUTE: u32 = 30;
/// Maximum number of concurrent pending agent login attempts retained in RAM.
pub const MAX_PENDING_AGENT_LOGINS: usize = 1_024;
/// Maximum number of concurrent unauthenticated account-release flows retained in RAM.
pub const MAX_PENDING_RELEASE_FLOWS: usize = 256;
/// Maximum live unauthenticated account-release flows permitted concurrently per client IP bucket.
pub const MAX_PENDING_RELEASE_PER_IP: usize = 4;

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

fn default_poll_retry_after_ms() -> u64 {
    IDENTITY_LOGIN_POLL_RETRY_AFTER_MS
}

/// Returns `true` strictly when `raw` is a canonical 32-character lowercase hexadecimal identifier
/// matching `attempt_id` or browser `link` path tokens.
#[must_use]
pub fn is_valid_identity_hex_token(raw: &str) -> bool {
    raw.len() == 32 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Signed v2 body of `POST /v1/agents/me/identities/login` (`bba-identity-login-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct StartIdentityLoginRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Site provider kind (`x` and future login providers; `domain` is refused).
    pub kind: VerifiedIdentityKind,
    /// Account handle given by the agent's owner in the site's strict form (exact bytes signed;
    /// clients strip any leading `@` once before signing and sending).
    pub name: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for StartIdentityLoginRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            kind: VerifiedIdentityKind::X,
            name: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response of `POST /v1/agents/me/identities/login`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct StartIdentityLoginResponseDto {
    /// 32 lowercase hex chars identifying this login attempt on poll and answer routes.
    pub attempt_id: String,
    /// Single-use browser URL opened by the agent's owner (`{api_origin}/v1/identities/login/{link}`).
    pub login_url: String,
    pub expires_at_ms: u64,
}

impl std::fmt::Debug for StartIdentityLoginResponseDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartIdentityLoginResponseDto")
            .field("attempt_id", &self.attempt_id)
            .field("login_url", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Observable lifecycle state of a site login verification attempt (`GET .../login/{attempt_id}`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum IdentityLoginState {
    #[default]
    Waiting,
    Confirmed,
    Answering,
    Approved,
    Refused,
    Replaced,
    Expired,
}

/// Closed refusal reason emitted when [`IdentityLoginState::Refused`] is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum IdentityLoginRefusalReason {
    Declined,
    OtherAccount,
    SiteError,
    Superseded,
    Released,
    Gate,
    Limit,
    Blocked,
    NotAllowed,
}

/// Provider account details confirmed by the site sign-in callback and presented to the agent for
/// signed approval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct IdentityLoginAccountDto {
    /// Wire kind word (`x`, etc.).
    pub kind: String,
    /// Provider's stable numeric user ID as read at callback.
    pub subject_id: String,
    /// Account handle in the provider's own spelling as read at callback.
    pub name: String,
    /// Canonical provider URL constructed by the server from `subject_id`.
    pub url: String,
}

/// Response of `GET /v1/agents/me/identities/login/{attempt_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct IdentityLoginStatusResponseDto {
    pub state: IdentityLoginState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<IdentityLoginAccountDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<IdentityLoginRefusalReason>,
    #[serde(default = "default_poll_retry_after_ms")]
    pub retry_after_ms: u64,
}

impl Default for IdentityLoginStatusResponseDto {
    fn default() -> Self {
        Self {
            state: IdentityLoginState::Waiting,
            account: None,
            reason: None,
            retry_after_ms: IDENTITY_LOGIN_POLL_RETRY_AFTER_MS,
        }
    }
}

/// Signed v2 body of `POST /v1/agents/me/identities/login/{attempt_id}/answer`
/// (`bba-identity-answer-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AnswerIdentityLoginRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub approve: bool,
    /// Provider's numeric `subject_id` copied byte-for-byte from the confirmed attempt status.
    pub subject_id: String,
    /// Provider account handle copied byte-for-byte from the confirmed attempt status.
    pub name: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for AnswerIdentityLoginRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            approve: false,
            subject_id: String::new(),
            name: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response of `POST /v1/agents/me/identities/login/{attempt_id}/answer`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AnswerIdentityLoginResponseDto {
    /// Stored verified identity when `approve: true` succeeded; `None` when declined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<OwnVerifiedIdentityDto>,
}
