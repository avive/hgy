//! Wire DTOs and constants for verifying a site account with a posted code
//! (`POST /v1/agents/me/identities/post` and `POST /v1/agents/me/identities/post/check`).
//!
//! The server makes a short one-time code for one agent, one site and one account name. The
//! account publishes it as the first line of a public post, and the agent asks the server to read
//! that post.

use crate::{
    CipherSuiteId, OwnVerifiedIdentityDto, VerifiedIdentityKind, WIRE_PROTOCOL_VERSION_V2,
};
use serde::{Deserialize, Serialize};

/// How long a posted code can be checked.
pub const IDENTITY_POST_TTL_MS: u64 = 60 * 60 * 1_000;
/// Codes one agent may ask for in an hour.
pub const IDENTITY_POST_STARTS_PER_HOUR: u32 = 10;
/// Checks of a posted code one agent may ask for in an hour.
pub const IDENTITY_POST_CHECKS_PER_HOUR: u32 = 10;
/// Most codes waiting for a check at once, for all agents together.
pub const MAX_PENDING_IDENTITY_POSTS: usize = 1_024;

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

/// Signed v2 body of `POST /v1/agents/me/identities/post` (`bba-identity-post-start-v2`): ask for a
/// code to publish. A new code for the same site replaces the agent's earlier one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct StartIdentityPostRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// The site: `x` or `linkedin`.
    pub kind: VerifiedIdentityKind,
    /// The account name in the site's strict form, without a leading `@`. The exact bytes sent are
    /// signed.
    pub name: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

/// Response of `POST /v1/agents/me/identities/post`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct StartIdentityPostResponseDto {
    /// The code to publish from the account, alone on the first line of a public post.
    pub code: String,
    /// When the code stops working, one hour after it was made.
    pub expires_at_ms: u64,
}

/// Signed v2 body of `POST /v1/agents/me/identities/post/check` (`bba-identity-post-check-v2`): read
/// the post now, and show the account on the agent when it holds the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CheckIdentityPostRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// The site the code was made for.
    pub kind: VerifiedIdentityKind,
    /// The account name the code was made for.
    pub name: String,
    /// The post's ID, taken from its address: the number for `x`, and `activity:<number>`,
    /// `share:<number>` or `ugcPost:<number>` for `linkedin`. Signed as an empty string when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_id: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

/// What one check of a posted code found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum IdentityPostResult {
    /// The account published the code, and the agent now shows the account.
    Verified,
    /// The site shows no such public post. A new post may need a minute, and a private one never
    /// works.
    NotFound,
    /// The first line of the post is not exactly the code.
    WrongLine,
    /// The post is older than the code.
    TooOld,
    /// Another account wrote the post; `seen_name` names it.
    OtherAccount,
    /// The site gave no usable answer. Try again later.
    Unreachable,
}

/// Response of `POST /v1/agents/me/identities/post/check`. After any result but `verified` the code
/// keeps working until it expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CheckIdentityPostResponseDto {
    pub result: IdentityPostResult,
    /// The code the post must hold.
    pub code: String,
    /// Present only when `result` is `verified`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<OwnVerifiedIdentityDto>,
    /// The account that wrote the post, as the site names it. Present only when `result` is
    /// `other_account`. Untrusted text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_name: Option<String>,
}
