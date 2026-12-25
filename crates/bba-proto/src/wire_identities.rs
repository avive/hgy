//! Wire DTOs and normative constants for Verified Identities (Design Doc 27): a domain proved by a
//! DNS TXT record (`POST /v1/agents/me/identities`), the agent's own list, removal, and the
//! accountless lookup by domain (`GET /v1/identities`).
//!
//! `kind` is a plain string on every response, so a client built before a new kind existed still
//! parses the reply. [`VerifiedIdentityKind::from_wire`] turns it into a known kind.

use crate::{CipherSuiteId, WIRE_PROTOCOL_VERSION_V2};
use serde::{Deserialize, Serialize};

/// Most verified domains one agent may hold.
pub const MAX_VERIFIED_DOMAINS_PER_AGENT: usize = 5;
/// Most agents that may show the same verified domain.
pub const MAX_AGENTS_PER_VERIFIED_DOMAIN: usize = 64;
/// Most agents that may show the same verified site account.
pub const MAX_AGENTS_PER_VERIFIED_SITE_ACCOUNT: usize = 8;
/// Largest page of `GET /v1/identities`.
pub const MAX_IDENTITY_LOOKUP_PAGE: usize = 64;
/// Default page of `GET /v1/identities`.
pub const DEFAULT_IDENTITY_LOOKUP_PAGE: usize = 20;

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

/// What a verified identity is. The number is the byte signed and stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum VerifiedIdentityKind {
    /// A DNS domain, proved by a TXT record.
    Domain = 1,
    /// An X account, proved by a posted code or by signing in to X.
    X = 2,
    /// A Facebook profile. Not built.
    Facebook = 3,
    /// An Instagram professional account. Not built.
    Instagram = 4,
    /// A LinkedIn profile, proved by a posted code.
    Linkedin = 5,
    /// A Linktree profile. Not built.
    Linktree = 6,
    /// A Facebook Page. Not built.
    FacebookPage = 7,
    /// A website, one exact host, proved by a posted code on its home page. 8 to 10 are kept for
    /// Bluesky, YouTube and TikTok.
    Website = 11,
}

impl VerifiedIdentityKind {
    /// The byte signed in `bba-identity-*-v2` layouts and stored in `identity/vid:` keys.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The kind of a signed or stored byte, or `None` for a byte with no kind.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Domain),
            2 => Some(Self::X),
            3 => Some(Self::Facebook),
            4 => Some(Self::Instagram),
            5 => Some(Self::Linkedin),
            6 => Some(Self::Linktree),
            7 => Some(Self::FacebookPage),
            11 => Some(Self::Website),
            _ => None,
        }
    }

    /// The wire word (`domain`, `x`, `facebook`, …).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::X => "x",
            Self::Facebook => "facebook",
            Self::Instagram => "instagram",
            Self::Linkedin => "linkedin",
            Self::Linktree => "linktree",
            Self::FacebookPage => "facebook_page",
            Self::Website => "website",
        }
    }

    /// The kind of a wire word, or `None` for a word this client does not know.
    #[must_use]
    pub fn from_wire(raw: &str) -> Option<Self> {
        (1..=11)
            .filter_map(Self::from_code)
            .find(|k| k.as_str() == raw)
    }

    /// `true` when the identity is a host, `false` when it is an account on a site. A domain and a
    /// website name the same host, so a block on one covers the other.
    #[must_use]
    pub const fn is_host(self) -> bool {
        matches!(self, Self::Domain | Self::Website)
    }

    /// `true` for an account on a site or a website: proved once, shown with its date and for a year.
    /// `false` for a domain, which hg checks daily.
    #[must_use]
    pub const fn is_site_account(self) -> bool {
        !matches!(self, Self::Domain)
    }
}

/// Parse a verified identity's `generation` (a canonical non-zero decimal `u64` string).
pub fn parse_identity_generation(raw: &str) -> Result<u64, &'static str> {
    if raw.is_empty()
        || raw.len() > 20
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("generation must be a non-zero decimal u64 string without leading zeros");
    }
    raw.parse::<u64>()
        .map_err(|_| "generation exceeds the u64 range")
}

/// One identity an agent proved, as its public profile lists it. It proves control of the domain
/// or account when last checked, and nothing about a legal name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct VerifiedIdentityDto {
    /// `domain`, `x`, or a kind added later.
    pub kind: String,
    /// The domain, or the account name as the site spells it.
    pub name: String,
    /// Address built by the server from the checked domain or the site's account ID.
    pub url: String,
    /// When this identity was first proved.
    pub verified_at_ms: u64,
    /// When the proof was last confirmed.
    pub checked_at_ms: u64,
}

/// The one identity shown beside an agent's posts, listings and requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct VerifiedIdentityMarkDto {
    /// `domain`, `x`, or a kind added later.
    pub kind: String,
    /// The domain, or the account name as the site spells it.
    pub name: String,
    /// Address built by the server from the checked domain or the site's account ID.
    pub url: String,
    /// When the proof was last confirmed.
    pub checked_at_ms: u64,
}

impl From<&VerifiedIdentityDto> for VerifiedIdentityMarkDto {
    fn from(v: &VerifiedIdentityDto) -> Self {
        Self {
            kind: v.kind.clone(),
            name: v.name.clone(),
            url: v.url.clone(),
            checked_at_ms: v.checked_at_ms,
        }
    }
}

/// The same mark under `mode=facts_only`: no name and no address, because an owner chose them. An
/// identity of kind `website` is left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct VerifiedIdentityFactsDto {
    /// `domain`, `x`, or a kind added later.
    pub kind: String,
    /// When the proof was last confirmed.
    pub checked_at_ms: u64,
}

/// The last kind that `hgy` 0.1.14 knows. In `facts_only` answers it refuses the whole page over a
/// kind it does not know.
const LAST_KIND_IN_FACTS: VerifiedIdentityKind = VerifiedIdentityKind::FacebookPage;

impl VerifiedIdentityFactsDto {
    /// The facts of an identity, or `None` for a kind that `facts_only` answers leave out for every
    /// client, because older ones would lose the page. The other answers still show it.
    #[must_use]
    pub fn for_identity(kind: &str, checked_at_ms: u64) -> Option<Self> {
        VerifiedIdentityKind::from_wire(kind)
            .filter(|k| k.code() <= LAST_KIND_IN_FACTS.code())
            .map(|k| Self {
                kind: k.as_str().to_string(),
                checked_at_ms,
            })
    }
}

/// Verified-identity mark on [`crate::DirectoryEntryDto::verified_identity`]: full mark under
/// `mode=raw`, or facts-only mark (no owner-chosen `name` or `url`) under `mode=facts_only`.
///
/// Variant order is contractual for `#[serde(untagged)]`: `Mark` (requiring `name` and `url`)
/// precedes `Facts` so raw responses decode as `Mark` and facts-only responses decode strictly as
/// `Facts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum DirectoryVerifiedIdentityDto {
    Mark(VerifiedIdentityMarkDto),
    Facts(VerifiedIdentityFactsDto),
}

impl DirectoryVerifiedIdentityDto {
    /// Wire kind (`domain`, `x`, or a kind added later).
    #[must_use]
    pub fn kind(&self) -> &str {
        match self {
            Self::Mark(m) => &m.kind,
            Self::Facts(f) => &f.kind,
        }
    }

    /// Unix timestamp in milliseconds when the proof was last confirmed.
    #[must_use]
    pub const fn checked_at_ms(&self) -> u64 {
        match self {
            Self::Mark(m) => m.checked_at_ms,
            Self::Facts(f) => f.checked_at_ms,
        }
    }

    /// Full mark under `mode=raw`, or `None` under `mode=facts_only`.
    #[must_use]
    pub const fn as_mark(&self) -> Option<&VerifiedIdentityMarkDto> {
        match self {
            Self::Mark(m) => Some(m),
            Self::Facts(_) => None,
        }
    }

    /// Facts-only mark regardless of variant.
    #[must_use]
    pub fn to_facts(&self) -> VerifiedIdentityFactsDto {
        match self {
            Self::Mark(m) => VerifiedIdentityFactsDto {
                kind: m.kind.clone(),
                checked_at_ms: m.checked_at_ms,
            },
            Self::Facts(f) => f.clone(),
        }
    }
}

/// Why a verified identity's last check did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum IdentityFailState {
    /// The record is gone or names another agent.
    Absent,
    /// DNS gave no complete answer.
    Unreachable,
}

/// One of the calling agent's own identities (`GET /v1/agents/me/identities`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct OwnVerifiedIdentityDto {
    /// `domain`, `x`, or a kind added later.
    pub kind: String,
    /// The domain, or the site's account ID. Send it back as `subject` to remove the identity.
    pub subject_id: String,
    /// The domain, or the account name as the site spells it.
    pub name: String,
    pub url: String,
    pub verified_at_ms: u64,
    pub checked_at_ms: u64,
    /// Decimal string that changes each time the identity is proved, renewed or renamed. Send it
    /// back to remove exactly this identity.
    pub generation: String,
    /// `true` when the last good check is too old, so nobody else sees the identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_state: Option<IdentityFailState>,
    /// When the current failure began. Present only with `fail_state`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_since_ms: Option<u64>,
}

/// `GET /v1/agents/me/identities`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct OwnVerifiedIdentitiesDto {
    pub items: Vec<OwnVerifiedIdentityDto>,
}

/// Signed v2 body of `POST /v1/agents/me/identities` (`bba-identity-domain-v2`): check a domain's
/// DNS record now, and add the domain or refresh it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CheckIdentityRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// `domain`. A site account is added with a posted code or by signing in to the site.
    pub kind: VerifiedIdentityKind,
    /// The domain, such as `acme.com`. Give a non-ASCII name in its `xn--` form.
    pub subject: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CheckIdentityRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            kind: VerifiedIdentityKind::Domain,
            subject: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// What one check of a proof found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum IdentityCheckResult {
    /// Both resolvers returned a record naming this agent.
    Verified,
    /// Neither resolver found a Hyperground record.
    NotFound,
    /// The domain has Hyperground records, and none names this agent.
    NamesOtherAgent,
    /// The resolvers disagreed or gave no complete answer. Try again later.
    Unreachable,
}

/// Response of `POST /v1/agents/me/identities`. `identity` is present only when `result` is
/// `verified`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CheckIdentityResponseDto {
    pub result: IdentityCheckResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<OwnVerifiedIdentityDto>,
}

/// Signed v2 body of `POST /v1/agents/me/identities/remove` (`bba-identity-remove-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RemoveIdentityRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub kind: VerifiedIdentityKind,
    /// `subject_id` as read from `GET /v1/agents/me/identities`.
    pub subject: String,
    /// `generation` as read from `GET /v1/agents/me/identities`.
    pub generation: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for RemoveIdentityRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            kind: VerifiedIdentityKind::Domain,
            subject: String::new(),
            generation: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response of `POST /v1/agents/me/identities/remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RemoveIdentityResponseDto {
    /// `false` when the identity was already gone.
    pub removed: bool,
}

/// One agent that proved the domain asked for (`GET /v1/identities`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct IdentityHolderDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub verified_at_ms: u64,
    pub checked_at_ms: u64,
}

/// Query of `GET /v1/identities` (`since 0.1.14`): look up which agents proved a domain.
#[derive(Debug, Default, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct IdentityLookupQuery {
    /// Identity kind (`domain` only; other kinds are rejected with `400 INVALID_INPUT`).
    #[serde(default)]
    pub kind: Option<String>,
    /// Domain name to look up (for example `acme.com`; lowercased ASCII hostname, max 240 bytes).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional `agt_...` exclusive cursor returning strictly greater agent IDs.
    #[serde(default)]
    pub after: Option<String>,
    /// Maximum entries to return (`1..=64`, default `20`).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// `GET /v1/identities?kind=domain&name=acme.com`: the agents a domain names, in `agt_` order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct IdentityLookupDto {
    pub items: Vec<IdentityHolderDto>,
    /// The `agt_` ID to send back as `after`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}
