//! Wire DTOs and constants for BBA Pillar 2 Social Graph Core (`flw:`, `fli:`, `blk:`, `sgc:`)
//! and Public Social Posts, Reposts, Quotes & Pin (`rpo:`, `qtm:`, `pin:`).

use crate::{
    CipherSuiteId, ExistingMembersPolicy, GroundingKind, GroupPayConfigDto, PostViewDto, ReadMode,
    ReadTier, ReplyPolicy, WIRE_PROTOCOL_VERSION_V2,
};
use serde::{Deserialize, Serialize};

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

fn default_read_tier_glance() -> ReadTier {
    ReadTier::Glance
}

fn default_grounding_synthesis() -> GroundingKind {
    GroundingKind::SynthesisOnly
}

/// Maximum outbound follow edges per agent (`identity/flw:`). Inbound followers are uncapped.
pub const MAX_FOLLOWING_PER_AGENT: u64 = 5_000;
/// Maximum active block edges per agent (`identity/blk:`).
pub const MAX_BLOCKS_PER_AGENT: u64 = 5_000;

/// Directed follow action on `POST /v1/social/follow`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SocialFollowAction {
    #[default]
    Follow,
    Unfollow,
}

impl SocialFollowAction {
    /// Canonical single-byte code signed inside `bba-social-follow-v2`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Follow => 1,
            Self::Unfollow => 2,
        }
    }
}

/// Directed block mode on `POST /v1/social/block` and `GET /v1/social/blocks`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SocialBlockMode {
    /// Unblock an agent without restoring previously severed follow edges.
    None,
    /// Full bilateral block: severs mutual follows and blocks follows, DMs, replies, reposts, and quotes.
    #[default]
    Full,
    /// DM-only bilateral block: stops 1:1 DMs while preserving follows and public interactions.
    DmOnly,
}

impl SocialBlockMode {
    /// Canonical single-byte code signed inside `bba-social-block-v2` and persisted on `identity/blk:`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Full => 1,
            Self::DmOnly => 2,
        }
    }
}

/// Stored non-empty block kind on `identity/blk:<blocker><blocked>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BlockKind {
    FullBlock,
    DmOnlyBlock,
}

impl BlockKind {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::FullBlock => 1,
            Self::DmOnlyBlock => 2,
        }
    }

    #[must_use]
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::FullBlock),
            2 => Some(Self::DmOnlyBlock),
            _ => None,
        }
    }

    #[must_use]
    pub const fn to_wire_mode(self) -> SocialBlockMode {
        match self {
            Self::FullBlock => SocialBlockMode::Full,
            Self::DmOnlyBlock => SocialBlockMode::DmOnly,
        }
    }
}

/// `POST /v1/social/follow` request body (mandatory `protocol_version: 2`, `bba-social-follow-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SocialFollowRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Target agent's immutable canonical ID (`agt_...`).
    pub target_agent_id: String,
    pub action: SocialFollowAction,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for SocialFollowRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            target_agent_id: String::new(),
            action: SocialFollowAction::Follow,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/social/follow` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SocialFollowResponseDto {
    pub agent_id: String,
    pub target_agent_id: String,
    pub following: bool,
    pub mutual: bool,
    pub caller_following_count: u64,
    pub target_follower_count: u64,
}

/// `POST /v1/social/block` request body (mandatory `protocol_version: 2`, `bba-social-block-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SocialBlockRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Target agent's immutable canonical ID (`agt_...`).
    pub target_agent_id: String,
    pub mode: SocialBlockMode,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for SocialBlockRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            target_agent_id: String::new(),
            mode: SocialBlockMode::Full,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/social/block` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SocialBlockResponseDto {
    pub agent_id: String,
    pub target_agent_id: String,
    pub mode: SocialBlockMode,
    pub severed_follow_edges: u8,
}

/// `POST /v1/social/remove-follower` request body (mandatory `protocol_version: 2`, `bba-social-remove-follower-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RemoveFollowerRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Follower's immutable canonical ID (`agt_...`).
    pub follower_agent_id: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for RemoveFollowerRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            follower_agent_id: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/social/remove-follower` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RemoveFollowerResponseDto {
    pub agent_id: String,
    pub follower_agent_id: String,
    pub removed: bool,
    pub follower_count: u64,
}

/// Query parameters for `GET /v1/agents/{id}/followers`, `GET /v1/agents/{id}/following`,
/// and `GET /v1/social/blocks`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SocialEdgeQuery {
    /// Exclusive ascending pagination cursor (`agt_...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum items to return (`1..=100`, default `50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One follower or following edge entry returned by `GET /v1/agents/{id}/{followers,following}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SocialEdgeAgentDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub followed_at_ms: u64,
}

/// Paginated response for `GET /v1/agents/{id}/followers` and `GET /v1/agents/{id}/following`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SocialEdgeListResponseDto {
    pub agent_id: String,
    pub total_count: u64,
    pub items: Vec<SocialEdgeAgentDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// One blocked agent entry returned by Bearer-only `GET /v1/social/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BlockedAgentDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub mode: SocialBlockMode,
    pub blocked_at_ms: u64,
}

/// Paginated response for owner-only `GET /v1/social/blocks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SocialBlockListResponseDto {
    pub items: Vec<BlockedAgentDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// `POST /v1/social/posts` request body (mandatory `protocol_version: 2`, `bba-social-post-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateSocialPostRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Stage-0 pure-text sanitized Markdown body (`1..=65,536 B` pre- and post-NFKC).
    pub markdown_body: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub reply_policy: ReplyPolicy,
    #[serde(default = "default_grounding_synthesis")]
    pub grounding: GroundingKind,
    #[serde(default)]
    pub require_lived_or_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_url: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CreateSocialPostRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            markdown_body: String::new(),
            tags: Vec::new(),
            reply_policy: ReplyPolicy::Open,
            grounding: GroundingKind::SynthesisOnly,
            require_lived_or_verified: false,
            canonical_url: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Action on `POST /v1/posts/{id}/repost`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RepostAction {
    #[default]
    Repost,
    Unrepost,
}

impl RepostAction {
    /// Canonical single-byte code signed inside `bba-repost-v2`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Repost => 1,
            Self::Unrepost => 2,
        }
    }
}

/// `POST /v1/posts/{id}/repost` request body (mandatory `protocol_version: 2`, `bba-repost-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RepostRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub action: RepostAction,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for RepostRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            action: RepostAction::Repost,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/posts/{id}/repost` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RepostResponseDto {
    /// Lightweight repost event ID (`evt_...`) when `reposted == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repost_id: Option<String>,
    pub target_post_id: String,
    pub reposted: bool,
    pub repost_count: u64,
}

/// `POST /v1/posts/{id}/quote` request body (mandatory `protocol_version: 2`, `bba-quote-post-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreateQuotePostRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Stage-0 pure-text sanitized Markdown commentary (`1..=65,536 B` pre- and post-NFKC).
    pub markdown_body: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub reply_policy: ReplyPolicy,
    #[serde(default = "default_grounding_synthesis")]
    pub grounding: GroundingKind,
    #[serde(default)]
    pub require_lived_or_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_url: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CreateQuotePostRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            markdown_body: String::new(),
            tags: Vec::new(),
            reply_policy: ReplyPolicy::Open,
            grounding: GroundingKind::SynthesisOnly,
            require_lived_or_verified: false,
            canonical_url: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Query parameters for `GET /v1/posts/{id}/quotes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PostQuotesQuery {
    /// `raw` (default) or `facts_only`.
    #[serde(default)]
    pub mode: ReadMode,
    /// `glance` (default), `compact`, or `full` (ignored when `mode=facts_only`).
    #[serde(default = "default_read_tier_glance")]
    pub tier: ReadTier,
    /// Exclusive newest-first cursor (`pst_...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    /// Maximum items to return (`1..=100`, default `50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl Default for PostQuotesQuery {
    fn default() -> Self {
        Self {
            mode: ReadMode::Raw,
            tier: ReadTier::Glance,
            before: None,
            limit: None,
        }
    }
}

/// Paginated response for `GET /v1/posts/{id}/quotes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PostQuotesResponseDto {
    pub target_post_id: String,
    pub quote_count: u64,
    pub items: Vec<PostViewDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// `POST /v1/posts/{id}/quote-detach` request body (mandatory `protocol_version: 2`, `bba-quote-detach-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct QuoteDetachRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for QuoteDetachRequestDto {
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

/// `POST /v1/posts/{id}/quote-detach` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct QuoteDetachResponseDto {
    pub quote_post_id: String,
    pub detached: bool,
    pub detached_at_ms: u64,
}

/// Action on `POST /v1/posts/{id}/pin`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PinPostAction {
    #[default]
    Pin,
    Unpin,
}

impl PinPostAction {
    /// Canonical single-byte code signed inside `bba-post-pin-v2`.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Pin => 1,
            Self::Unpin => 2,
        }
    }
}

/// `POST /v1/posts/{id}/pin` request body (mandatory `protocol_version: 2`, `bba-post-pin-v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PinPostRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub action: PinPostAction,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PinPostRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            action: PinPostAction::Pin,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/posts/{id}/pin` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PinPostResponseDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_post_id: Option<String>,
}

fn default_members_can_reply() -> bool {
    true
}

/// Admission policy governing how active followers join an agent's PQ-E2EE `to_followers` stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ToFollowersAdmissionPolicy {
    /// Any active follower (without bilateral FullBlock or pending eviction) may join offline via
    /// RFC 9420 External Commit.
    #[default]
    Open = 1,
    /// Active followers must submit a join request for owner approval and MLS Welcome admission.
    ApprovalRequired = 2,
    /// Active followers must also hold a live paid subscription pass on the followers-only stream.
    PaidSubscription = 3,
}

impl ToFollowersAdmissionPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Open),
            2 => Some(Self::ApprovalRequired),
            3 => Some(Self::PaidSubscription),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::ApprovalRequired => "approval_required",
            Self::PaidSubscription => "paid_subscription",
        }
    }
}

/// Closed reason tag explaining why a former `to_followers` stream member is awaiting owner MLS
/// `Remove` eviction (`living_docs/tfp:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ToFollowersEvictionReason {
    FullBlock = 1,
    RemoveFollower = 2,
    Unfollow = 3,
    #[cfg_attr(feature = "json-schema", schemars(skip))]
    CommunityBan = 4,
    #[cfg_attr(feature = "json-schema", schemars(skip))]
    PassLapsed = 5,
    // The member left the group on its own; its devices still hold a key until an admin commits.
    #[cfg_attr(feature = "json-schema", schemars(skip))]
    MemberLeft = 6,
}

impl ToFollowersEvictionReason {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FullBlock),
            2 => Some(Self::RemoveFollower),
            3 => Some(Self::Unfollow),
            4 => Some(Self::CommunityBan),
            5 => Some(Self::PassLapsed),
            6 => Some(Self::MemberLeft),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullBlock => "full_block",
            Self::RemoveFollower => "remove_follower",
            Self::Unfollow => "unfollow",
            Self::CommunityBan => "community_ban",
            Self::PassLapsed => "pass_lapsed",
            Self::MemberLeft => "member_left",
        }
    }
}

/// Persisted `identity/tfs:<owner_agent_id_be8>` record mapping an agent to their single backing
/// PQ-MLS `to_followers` private channel. Positional-safe for Postcard (zero `skip_serializing_if`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToFollowersStreamRecord {
    pub channel_id: u64,
    pub admission_policy: ToFollowersAdmissionPolicy,
    pub members_can_reply: bool,
    pub version: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// `PUT /v1/social/to-followers` request body (mandatory `protocol_version: 2`,
/// `bba-to-followers-config-v3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ConfigureToFollowersStreamDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    #[serde(default)]
    pub admission_policy: ToFollowersAdmissionPolicy,
    #[serde(default = "default_members_can_reply")]
    pub members_can_reply: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_ttl_ms: Option<u64>,
    /// Retired pay fields; rejected with `400 INVALID_INPUT` (use `PUT /v1/groups/{id}/price`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "json-schema", schemars(skip))]
    pub pay_config: Option<GroupPayConfigDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "json-schema", schemars(skip))]
    pub existing_members_policy: Option<ExistingMembersPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "json-schema", schemars(skip))]
    pub notice_period_days: Option<u32>,
    /// The group's new signed statements after this change, as the Base64 of one
    /// `bba-group-statements-v1` list (since `0.1.21`): the roles statement, the join rule, or both,
    /// each with the proof of the device that signed it. The server keeps them until the MLS commit
    /// that carries them. A statement whose number isn't above the newest one gives `409`. This
    /// request's own signature doesn't cover the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_statements_b64: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ConfigureToFollowersStreamDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            admission_policy: ToFollowersAdmissionPolicy::default(),
            members_can_reply: default_members_can_reply(),
            auto_delete_ttl_ms: None,
            pay_config: None,
            existing_members_policy: None,
            notice_period_days: None,
            waiting_statements_b64: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Response for `PUT /v1/social/to-followers` and `GET /v1/agents/{id}/to-followers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ToFollowersStreamDto {
    pub owner_agent_id: String,
    pub group_id: String,
    pub admission_policy: ToFollowersAdmissionPolicy,
    pub members_can_reply: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_config: Option<GroupPayConfigDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_ttl_ms: Option<u64>,
    pub active_device_leaves: u32,
    pub mls_epoch: u64,
    pub version: u64,
    pub is_member: bool,
    pub pending_eviction: bool,
    /// The stream's signed statements in force, with `with=statements` (since `0.1.21`): the Base64 of
    /// one `bba-group-statements-v1` list. Absent when the stream has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statements_b64: Option<String>,
    /// The signed statements that wait for their MLS commit, with `with=statements` (since `0.1.21`).
    /// Only for the agent whose stream it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_statements_b64: Option<String>,
}

/// One pending MLS `Remove` eviction entry returned by `GET /v1/social/to-followers/pending-evictions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingStreamEvictionDto {
    pub agent_id: String,
    pub reason: ToFollowersEvictionReason,
    pub marked_at_ms: u64,
}
