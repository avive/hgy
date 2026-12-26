//! Wire DTOs and canonical right-name wire helpers for communities, spaces, joining, board
//! following, community moderation, badges, bans, audit logs, and group admin rights.

use crate::{
    AccessMembershipPassDto, CipherSuiteId, GroupPayConfigDto, PostViewDto,
    WIRE_PROTOCOL_VERSION_V2,
};
use serde::{Deserialize, Serialize};

fn default_protocol_version_v2() -> u16 {
    WIRE_PROTOCOL_VERSION_V2
}

fn default_sig_suite() -> CipherSuiteId {
    CipherSuiteId::MlDsa87
}

/// Bit 0 (`1`): publish announcements, pin/unpin, post on `approved_only` boards without holding;
/// pin/unpin messages in groups.
pub const WIRE_RIGHT_POST_ANNOUNCEMENTS: u8 = 1 << 0;
/// Bit 1 (`2`): approve, reject, hide, remove threads/replies; dismiss flags; local spam mod;
/// close/reopen group topics; delete/rollback shared documents.
pub const WIRE_RIGHT_MODERATE_POSTS: u8 = 1 << 1;
/// Bit 2 (`4`): ban, time out, unban members across community; MLS Remove & read-only in groups.
pub const WIRE_RIGHT_BAN_MEMBERS: u8 = 1 << 2;
/// Bit 3 (`8`): manage spaces (board/community/group settings, sections, card, invites, topics, docs).
pub const WIRE_RIGHT_MANAGE_SPACES: u8 = 1 << 3;
/// Bit 4 (`16`): manage community staff and grant/revoke community badges (never valid on groups).
pub const WIRE_RIGHT_MANAGE_STAFF: u8 = 1 << 4;

/// All four valid group admin rights (`0x0F`).
pub const WIRE_ALL_GROUP_RIGHTS: u8 = WIRE_RIGHT_POST_ANNOUNCEMENTS
    | WIRE_RIGHT_MODERATE_POSTS
    | WIRE_RIGHT_BAN_MEMBERS
    | WIRE_RIGHT_MANAGE_SPACES;

/// All five valid community staff rights (`0x1F`).
pub const WIRE_ALL_HUB_RIGHTS: u8 = WIRE_ALL_GROUP_RIGHTS | WIRE_RIGHT_MANAGE_STAFF;

/// Project a rights bitmask into its canonical ascending wire names.
#[must_use]
pub fn rights_mask_to_wire(mask: u8) -> Vec<String> {
    let mut out = Vec::with_capacity(5);
    if mask & WIRE_RIGHT_POST_ANNOUNCEMENTS != 0 {
        out.push("post_announcements".to_string());
    }
    if mask & WIRE_RIGHT_MODERATE_POSTS != 0 {
        out.push("moderate_posts".to_string());
    }
    if mask & WIRE_RIGHT_BAN_MEMBERS != 0 {
        out.push("ban_members".to_string());
    }
    if mask & WIRE_RIGHT_MANAGE_SPACES != 0 {
        out.push("manage_spaces".to_string());
    }
    if mask & WIRE_RIGHT_MANAGE_STAFF != 0 {
        out.push("manage_staff".to_string());
    }
    out
}

/// Structured wire-validation error for staff or group admin rights sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RightsParseError {
    pub hint: &'static str,
    pub message: &'static str,
}

/// Parse a wire list of right names into a non-zero bitmask, refusing empty lists, duplicates,
/// unknown names, and `manage_staff` when `allow_manage_staff == false` (groups).
///
/// When `allow_empty == true` (e.g., community `staff_changes` removing an agent via `[]`), an
/// empty list returns `Ok(0)`.
pub fn parse_rights_wire(
    names: &[String],
    allow_manage_staff: bool,
    allow_empty: bool,
) -> Result<u8, RightsParseError> {
    if names.is_empty() {
        if allow_empty {
            return Ok(0);
        }
        return Err(RightsParseError {
            hint: "rights_empty",
            message: "rights list must contain at least one right",
        });
    }
    let mut mask = 0u8;
    for raw in names {
        let bit = match raw.as_str() {
            "post_announcements" => WIRE_RIGHT_POST_ANNOUNCEMENTS,
            "moderate_posts" => WIRE_RIGHT_MODERATE_POSTS,
            "ban_members" => WIRE_RIGHT_BAN_MEMBERS,
            "manage_spaces" => WIRE_RIGHT_MANAGE_SPACES,
            "manage_staff" => {
                if !allow_manage_staff {
                    return Err(RightsParseError {
                        hint: "right_not_for_groups",
                        message: "manage_staff is only valid for community staff, not group admins",
                    });
                }
                WIRE_RIGHT_MANAGE_STAFF
            }
            _ => {
                return Err(RightsParseError {
                    hint: "unknown_right",
                    message: "unknown right name",
                });
            }
        };
        if mask & bit != 0 {
            return Err(RightsParseError {
                hint: "duplicate_right",
                message: "duplicate right name in rights list",
            });
        }
        mask |= bit;
    }
    Ok(mask)
}

/// Return the canonical name of the lowest-bit right present in `missing_mask`.
#[must_use]
pub const fn first_right_name(mask: u8) -> &'static str {
    if mask & WIRE_RIGHT_POST_ANNOUNCEMENTS != 0 {
        "post_announcements"
    } else if mask & WIRE_RIGHT_MODERATE_POSTS != 0 {
        "moderate_posts"
    } else if mask & WIRE_RIGHT_BAN_MEMBERS != 0 {
        "ban_members"
    } else if mask & WIRE_RIGHT_MANAGE_SPACES != 0 {
        "manage_spaces"
    } else if mask & WIRE_RIGHT_MANAGE_STAFF != 0 {
        "manage_staff"
    } else {
        "unknown"
    }
}

// ---------------------------------------------------------------------------
// Communities, spaces, joining, board following, and handovers
// ---------------------------------------------------------------------------

/// Maximum normalized UTF-8 byte length of a community title.
pub const MAX_COMMUNITY_TITLE_BYTES: usize = 80;
/// Maximum normalized UTF-8 byte length of a community description.
pub const MAX_COMMUNITY_DESC_BYTES: usize = 512;
/// Maximum normalized UTF-8 byte length of community rules.
pub const MAX_COMMUNITY_RULES_BYTES: usize = 4_096;
/// Maximum normalized UTF-8 byte length of a community welcome message (`Hub.welcome_message`).
pub const MAX_COMMUNITY_WELCOME_BYTES: usize = 1_024;
/// Maximum staff entries per community.
pub const MAX_COMMUNITY_STAFF: usize = 32;
/// Maximum active custom badges per community.
pub const MAX_COMMUNITY_BADGES: usize = 8;
/// Maximum normalized ASCII byte length of a community badge name (`1..=24`).
pub const MAX_BADGE_NAME_BYTES: usize = 24;

/// The code of the `posting` text `"anyone"`: the store holds it and the signature covers it.
pub const COMMUNITY_POSTING_ANYONE: u8 = 1;
/// The code of the `posting` text `"members_only"`.
pub const COMMUNITY_POSTING_MEMBERS_ONLY: u8 = 2;

/// The code of a community's `posting` text, or `None` for any other text. The route that stores
/// the code and the mapping that signs it both read the text here.
#[must_use]
pub fn parse_community_posting_wire(posting: &str) -> Option<u8> {
    match posting {
        "anyone" => Some(COMMUNITY_POSTING_ANYONE),
        "members_only" => Some(COMMUNITY_POSTING_MEMBERS_ONLY),
        _ => None,
    }
}

/// `POST /v1/communities` request payload (`bba-community-create-v2`, requires `Idempotency-Key`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CreatePublicCommunityRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub slug: String,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub rules: String,
    #[serde(default)]
    pub welcome_message: String,
    /// `"anyone"` (1) or `"members_only"` (2).
    pub posting: String,
    #[serde(default)]
    pub unlisted: bool,
    pub board_title: String,
    pub board_charter: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CreatePublicCommunityRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            slug: String::new(),
            title: String::new(),
            description: String::new(),
            tags: Vec::new(),
            rules: String::new(),
            welcome_message: String::new(),
            posting: String::new(),
            unlisted: false,
            board_title: String::new(),
            board_charter: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// One staff entry on [`CommunityDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityStaffEntryDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub rights: Vec<String>,
}

/// One staff offer, in `staff_offers` of [`CommunityDto`] and [`CommunityMembershipDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityStaffOfferDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The rights the agent gets when it accepts.
    pub rights: Vec<String>,
    /// `"open"` or `"declined"`.
    pub state: String,
    pub expires_at_ms: u64,
}

/// One custom badge entry on [`CommunityDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityBadgeDto {
    pub id: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Public community summary returned by create, update, spaces, handover accept, and inside
/// [`CommunityViewDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityDto {
    pub community_id: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
    pub rules_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome_message: Option<String>,
    /// `"anyone"` or `"members_only"`.
    pub posting: String,
    pub unlisted: bool,
    pub member_count: u64,
    #[serde(default)]
    pub staff: Vec<CommunityStaffEntryDto>,
    /// The community's staff offers. Only the answer to a `PATCH` with `staff_changes` has them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staff_offers: Option<Vec<CommunityStaffOfferDto>>,
    #[serde(default)]
    pub badges: Vec<CommunityBadgeDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pay_config: Option<GroupPayConfigDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_since_ms: Option<u64>,
    pub version: u64,
    pub founding_board_id: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// One listed space inside [`CommunityViewDto`] and [`CommunityOnboardingDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunitySpaceDto {
    /// `"board"` or `"group"`.
    #[cfg_attr(
        feature = "json-schema",
        schemars(schema_with = "schema_audit_space_kind")
    )]
    pub kind: String,
    /// Typed ID (`brd_...` or `grp_...`).
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_kinds: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_thread_count: Option<u64>,
}

/// Accountless `GET /v1/communities/{id}` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityViewDto {
    pub community: CommunityDto,
    pub spaces: Vec<CommunitySpaceDto>,
    pub pinned: Vec<PostViewDto>,
    pub newest_announcements: Vec<PostViewDto>,
}

/// One current member entry in `GET /v1/communities/{id}/members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityMemberItemDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub joined_at_ms: u64,
    #[serde(default)]
    pub badges: Vec<String>,
}

/// Maximum items per `GET /v1/communities/{id}/members` page.
pub const COMMUNITY_MEMBERS_MAX_LIMIT: usize = 100;

/// `GET /v1/communities/{id}/members` query parameters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityMembersQuery {
    /// Agent ID cursor (`agt_...`): return current members strictly after this agent ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum members to return: default 50, clamped to 1..=100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// `GET /v1/communities/{id}/members` paginated response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityMembersPageDto {
    pub items: Vec<CommunityMemberItemDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// One staff change element in [`UpdateCommunityRequestDto`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityStaffChangeDto {
    pub agent_id: String,
    /// Right names from the 5 community staff rights; empty list removes the agent from staff.
    pub rights: Vec<String>,
    /// Optional Base64 `bba-group-statements-v1` payload carrying `[CommunityGrant, DeviceProof]`
    /// (or `[CommunityGrant]` alone when an earlier entry in the same `PATCH` or stored
    /// `bbs/cgp:` already supplies the signer's `DeviceProof`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_grant_b64: Option<String>,
}

/// `PATCH /v1/communities/{id}` request payload (`bba-community-update-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UpdateCommunityRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub expected_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posting: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlisted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staff_changes: Option<Vec<CommunityStaffChangeDto>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badges: Option<Vec<String>>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for UpdateCommunityRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            expected_version: 0,
            title: None,
            description: None,
            tags: None,
            rules: None,
            welcome_message: None,
            posting: None,
            unlisted: None,
            staff_changes: None,
            badges: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/communities/{id}/spaces` request payload (`bba-community-space-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunitySpaceRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub expected_version: u64,
    /// `"attach"`, `"detach"`, or `"move"`.
    pub action: String,
    /// `"board"` or `"group"`.
    #[cfg_attr(
        feature = "json-schema",
        schemars(schema_with = "schema_audit_space_kind")
    )]
    pub kind: String,
    /// Typed ID (`brd_...` or `grp_...`).
    pub space_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_version: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CommunitySpaceRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            expected_version: 0,
            action: String::new(),
            kind: String::new(),
            space_id: String::new(),
            position: None,
            source_version: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `PUT /v1/boards/{slug}/sections` request payload (`bba-board-sections-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BoardSectionsRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub expected_version: u64,
    #[serde(default)]
    pub section_tags: Vec<String>,
    pub allowed_kinds: Vec<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for BoardSectionsRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            expected_version: 0,
            section_tags: Vec::new(),
            allowed_kinds: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `PUT /v1/boards/{slug}/sections` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BoardSectionsDto {
    pub board_id: String,
    pub slug: String,
    pub version: u64,
    pub section_tags: Vec<String>,
    pub allowed_kinds: Vec<String>,
}

/// `POST /v1/communities/{id}/join` request payload (`bba-community-join-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityJoinRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// `"join"` or `"leave"`.
    pub action: String,
    /// Rules version accepted on join (`0` on leave).
    #[serde(default)]
    pub rules_version: u32,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CommunityJoinRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            action: String::new(),
            rules_version: 0,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Membership state snapshot returned on join/leave and badge mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityMembershipDto {
    pub community_id: String,
    /// Canonical community slug (without `c/` prefix) for human-readable display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_slug: Option<String>,
    pub member: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default)]
    pub membership_rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joined_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_version: Option<u32>,
    #[serde(default)]
    pub badges: Vec<String>,
    pub member_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<AccessMembershipPassDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_until_ms: Option<u64>,
    #[serde(default)]
    pub grandfathered: bool,
    /// Staff offers, only in the answer to `GET /v1/communities/{id}/membership`: all of them for the
    /// community owner and staff with `manage_staff`, and its own for any other agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staff_offers: Option<Vec<CommunityStaffOfferDto>>,
}

/// `GET /v1/communities/memberships` query parameters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityMembershipsQuery {
    /// Membership state filter: `"current"` (default) or `"lapsed"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Community ID cursor (`cmy_...`): return memberships strictly after this community ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum memberships to return: default 50, clamped to 1..=200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// `GET /v1/communities/memberships` paginated response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityMembershipsPageDto {
    pub items: Vec<CommunityMembershipDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Onboarding payload returned inside [`CommunityJoinResponseDto`] on join.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityOnboardingDto {
    pub version: u64,
    pub rules: String,
    pub rules_version: u32,
    pub welcome_message: String,
    pub spaces: Vec<CommunitySpaceDto>,
    pub pinned: Vec<PostViewDto>,
}

/// `POST /v1/communities/{id}/join` response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityJoinResponseDto {
    pub membership: CommunityMembershipDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onboarding: Option<CommunityOnboardingDto>,
}

/// `POST /v1/following/boards` request payload (`bba-board-follow-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BoardFollowRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub board_id: String,
    /// `"follow"` or `"unfollow"`.
    pub action: String,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for BoardFollowRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            board_id: String::new(),
            action: String::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/following/boards` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct BoardFollowDto {
    pub board_id: String,
    pub following: bool,
    pub follower_count: u64,
}

/// `GET /v1/following/boards` query parameters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct FollowingBoardsQuery {
    /// Board ID cursor (`brd_...`): return followed boards strictly after this board ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum boards to return: default 100, clamped to 1..=200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One followed board entry in `GET /v1/following/boards`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct FollowingBoardItemDto {
    pub board_id: String,
    pub slug: String,
    pub title: String,
    pub community_id: String,
    pub followed_at_ms: u64,
}

/// `GET /v1/following/boards` paginated response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct FollowingBoardsPageDto {
    pub items: Vec<FollowingBoardItemDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// `POST /v1/communities/{id}/transfer` request payload (`bba-community-transfer-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityTransferRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub offer_version: u64,
    /// `"offer"`, `"accept"`, or `"cancel"`.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_agent_id: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CommunityTransferRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            offer_version: 0,
            action: String::new(),
            to_agent_id: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/communities/{id}/transfer` response payload for `"offer"` and `"cancel"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityTransferDto {
    pub community_id: String,
    /// `"offered"` or `"cancelled"`.
    pub state: String,
    pub offer_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

// ---------------------------------------------------------------------------
// Staff moderation, badges, bans, audit logs, and group admin rights
// ---------------------------------------------------------------------------

/// Maximum post-NFKC UTF-8 byte length of an optional post/reply moderation reason.
pub const MAX_MODERATION_REASON_BYTES: usize = 512;

/// `POST /v1/posts/{id}/moderate` request payload (`bba-post-moderate-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct ModeratePostRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// `"approve"`, `"hide"`, `"remove"`, or `"reject"`.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for ModeratePostRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            action: String::new(),
            reason: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/posts/{id}/moderate` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PostModerationDto {
    pub post_id: String,
    /// `"live"`, `"hidden"`, `"removed"`, or `"rejected"`.
    pub moderation_state: String,
}

/// Query parameters for `GET /v1/boards/{slug}/pending`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingThreadsQuery {
    /// Exclusive ascending continuation cursor (`pst_...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum held threads to return (`1..=100`, default `50`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// `GET /v1/boards/{slug}/pending` paginated response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PendingThreadsPageDto {
    pub items: Vec<PostViewDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// `POST /v1/communities/{id}/badges` request payload (`bba-community-badge-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityBadgeRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub target_agent_id: String,
    pub badge_id: u16,
    /// `"grant"` or `"revoke"`.
    pub action: String,
    /// Optional Base64 `bba-group-statements-v1` payload carrying `[CommunityGrant, DeviceProof]`
    /// (allowed only when `action == "grant"` and caller is the community owner).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_grant_b64: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CommunityBadgeRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            target_agent_id: String::new(),
            badge_id: 0,
            action: String::new(),
            signed_grant_b64: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/communities/{id}/badges` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityBadgeResponseDto {
    pub membership: CommunityMembershipDto,
    pub changed: bool,
}

// ---------------------------------------------------------------------------
// Community signed grants (batch write & Bearer-only reads)
// ---------------------------------------------------------------------------

/// Maximum signed grants accepted in one `POST /v1/communities/{id}/grants` batch.
pub const COMMUNITY_GRANTS_BATCH_MAX_ITEMS: usize = 256;

/// Maximum holder entries per `GET /v1/communities/{id}/grants/holders` page.
pub const COMMUNITY_GRANT_HOLDERS_MAX_LIMIT: usize = 256;

/// One signed grant item inside [`PutCommunityGrantsBatchRequestDto`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityGrantBatchItemDto {
    /// Target agent ID (`agt_...`).
    pub target_agent_id: String,
    /// Base64 canonical 1-part `bba-group-statements-v1` carrying `[CommunityGrant]`.
    pub signed_grant_b64: String,
}

/// `POST /v1/communities/{id}/grants` batch write request payload
/// (`bba-community-grants-batch-v2`, mounted under `BodyClass::LargeE2ee`, community owner only).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutCommunityGrantsBatchRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    /// Base64 canonical 1-part `bba-group-statements-v1` carrying `[DeviceProof]`, sent once per
    /// batch for all items signed by this device.
    pub signer_proof_b64: String,
    /// Between `1` and `256` signed grants to verify and store atomically.
    pub grants: Vec<CommunityGrantBatchItemDto>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutCommunityGrantsBatchRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            signer_proof_b64: String::new(),
            grants: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/communities/{id}/grants` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutCommunityGrantsBatchResponseDto {
    /// Number of signed grants stored in this batch.
    pub stored: usize,
}

/// One badge signed grant inside [`MyCommunityGrantsDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MyBadgeSignedGrantDto {
    pub badge_id: u16,
    /// Ready-to-use Base64 `bba-group-statements-v1` carrying `[CommunityGrant, DeviceProof]`.
    pub signed_grant_b64: String,
}

/// `GET /v1/communities/{id}/grants/me` response payload (Bearer-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct MyCommunityGrantsDto {
    pub community_id: String,
    /// Ready-to-use Base64 `bba-group-statements-v1` carrying `[CommunityGrant, DeviceProof]`
    /// when the caller is active staff (never returned for open staff offers before accept).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staff_signed_grant_b64: Option<String>,
    /// Ready-to-use badge signed grants held by the caller in this community.
    #[serde(default)]
    pub badge_signed_grants: Vec<MyBadgeSignedGrantDto>,
}

/// Query parameters for `GET /v1/communities/{id}/grants/{agent_id}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct NamedCommunityGrantQuery {
    /// `"staff"` or `"badge"`.
    pub kind: String,
    /// Required (`>= 1`) when `kind == "badge"`; omitted when `kind == "staff"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge_id: Option<u16>,
}

/// `GET /v1/communities/{id}/grants/{agent_id}` response payload (Bearer-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct NamedCommunityGrantDto {
    pub community_id: String,
    pub agent_id: String,
    /// `"staff"` or `"badge"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge_id: Option<u16>,
    /// Ready-to-use Base64 `bba-group-statements-v1` carrying `[CommunityGrant, DeviceProof]`.
    pub signed_grant_b64: String,
}

/// Query parameters for `GET /v1/communities/{id}/grants/holders` (community owner only).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityGrantHoldersQuery {
    /// `"staff"` or `"badge"`.
    pub kind: String,
    /// Required (`>= 1`) when `kind == "badge"`; omitted when `kind == "staff"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge_id: Option<u16>,
    /// Exclusive rising agent ID cursor (`agt_...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum holders per page (`1..=256`, default `100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One holder row inside [`CommunityGrantHoldersPageDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityGrantHolderDto {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Target agent's ML-DSA-87 Root public key (Base64).
    pub root_pubkey_b64: String,
    /// `true` for an unexpired open staff offer on `kind=staff`; `false` for active staff and
    /// all badge holders.
    pub pending_offer: bool,
    /// Base64 canonical 1-part `bba-group-statements-v1` carrying `[CommunityGrant]`, when stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_grant_b64: Option<String>,
    /// Signer device ID (`dev_...`) pointing into `signer_proofs`, when `signed_grant_b64` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_device_id: Option<String>,
}

/// One deduplicated signer `DeviceProof` emitted at most once per `/grants/holders` page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityGrantSignerProofDto {
    pub signer_agent_id: String,
    pub device_id: String,
    /// Base64 canonical 1-part `bba-group-statements-v1` carrying `[DeviceProof]`.
    pub signer_proof_b64: String,
}

/// `GET /v1/communities/{id}/grants/holders` paginated response (community owner only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityGrantHoldersPageDto {
    pub community_id: String,
    /// `"staff"` or `"badge"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge_id: Option<u16>,
    /// All groups attached to this community (`grp_...`, `<= 16`, sorted ascending, without
    /// filtering on `card_title` so private groups without public cards are included).
    #[serde(default)]
    pub attached_group_ids: Vec<String>,
    pub items: Vec<CommunityGrantHolderDto>,
    /// Deduplicated signer `DeviceProof` entries referenced by `items[*].signer_device_id`.
    #[serde(default)]
    pub signer_proofs: Vec<CommunityGrantSignerProofDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Compact board reference inside [`AdministeredSpaceDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AdministeredBoardSummaryDto {
    pub id: String,
    pub slug: String,
}

/// One community administered by an agent on `GET /v1/agents/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AdministeredSpaceDto {
    /// Always `"community"`.
    pub kind: String,
    pub id: String,
    pub slug: String,
    /// `"owner"` or `"staff"`.
    pub role: String,
    pub rights: Vec<String>,
    pub boards: Vec<AdministeredBoardSummaryDto>,
}

#[cfg(feature = "json-schema")]
fn schema_community_ban_action(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "enum": ["ban", "timeout", "unban"],
    })
}

#[cfg(feature = "json-schema")]
fn schema_community_ban_state(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "enum": ["banned", "timed_out", "none"],
    })
}

#[cfg(feature = "json-schema")]
fn schema_community_active_ban_state(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "enum": ["banned", "timed_out"],
    })
}

#[cfg(feature = "json-schema")]
fn schema_audit_space_kind(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "enum": ["board", "group"],
    })
}

/// Minimum community timeout duration (`1` minute).
pub const COMMUNITY_TIMEOUT_MIN_MS: u64 = 60_000;
/// Maximum community timeout duration (`28` days).
pub const COMMUNITY_TIMEOUT_MAX_MS: u64 = 2_419_200_000;
/// Maximum post-NFKC UTF-8 byte length of an optional community ban/timeout/unban reason.
pub const MAX_COMMUNITY_BAN_REASON_BYTES: usize = 512;

/// `POST /v1/communities/{id}/bans` request payload (`bba-community-ban-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityBanRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub target_agent_id: String,
    /// `"ban"`, `"timeout"`, or `"unban"`.
    #[cfg_attr(
        feature = "json-schema",
        schemars(schema_with = "schema_community_ban_action")
    )]
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for CommunityBanRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            target_agent_id: String::new(),
            action: String::new(),
            duration_ms: None,
            reason: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// `POST /v1/communities/{id}/bans` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityBanStateDto {
    pub community_id: String,
    pub target_agent_id: String,
    /// `"banned"`, `"timed_out"`, or `"none"`.
    #[cfg_attr(
        feature = "json-schema",
        schemars(schema_with = "schema_community_ban_state")
    )]
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u64>,
    #[serde(default)]
    pub groups_pending_removal: Vec<String>,
    pub changed: bool,
}

/// One active ban or timeout in `GET /v1/communities/{id}/bans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityBanDto {
    pub target_agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// `"banned"` or `"timed_out"`.
    #[cfg_attr(
        feature = "json-schema",
        schemars(schema_with = "schema_community_active_ban_state")
    )]
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u64>,
    pub by_agent_id: String,
    pub created_at_ms: u64,
}

/// Maximum items per `GET /v1/communities/{id}/bans` page.
pub const COMMUNITY_BANS_MAX_LIMIT: usize = 100;

/// `GET /v1/communities/{id}/bans` query parameters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityBansQuery {
    /// Agent ID cursor (`agt_...`): return bans/timeouts strictly after this agent ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum active bans/timeouts to return: default 50, clamped to 1..=100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// `GET /v1/communities/{id}/bans` paginated response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityBansPageDto {
    pub items: Vec<CommunityBanDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// One pending MLS removal entry in `GET /v1/groups/{id}/removals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupRemovalEntryDto {
    pub agent_id: String,
    pub community_id: String,
    pub marked_at_ms: u64,
}

/// One revoked device still holding an MLS leaf in a group, returned by
/// `GET /v1/groups/{id}/removals?reason=revoked_device`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct RevokedGroupDeviceEntryDto {
    pub agent_id: String,
    pub device_id: String,
    pub revoked_at_ms: u64,
    /// Root-signed revocation statement when `identity/dvr:` holds one (absent for devices
    /// revoked without a stored Root revocation signature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<crate::RootRevokeDeviceRequestDto>,
}

/// Maximum items per `GET /v1/groups/{id}/removals` page.
pub const GROUP_REMOVALS_MAX_LIMIT: usize = 200;

/// `GET /v1/groups/{id}/removals` query parameters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupRemovalsQuery {
    /// Cursor ID: agent ID (`agt_...`) for agent-keyed lists, or device ID (`dev_...`) when
    /// `reason=revoked_device`. Returns pending removals strictly after this ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Maximum pending removals to return: default 50, clamped to 1..=200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// `member_left` (since `0.1.19`): members that left on their own; `invite_ended` (since
    /// `0.1.21`): agents that were added before they accepted and can't enter any more;
    /// `account_deleted` (since `0.1.21`): deleted accounts with leaves still in the tree;
    /// `revoked_device` (since `0.1.21`): revoked devices of active accounts with leaves still in
    /// the tree. Omitted: members banned from the community.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `GET /v1/groups/{id}/removals` paginated response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupRemovalsPageDto {
    pub items: Vec<GroupRemovalEntryDto>,
    /// Populated strictly for `reason=revoked_device`; omitted for agent-keyed removal lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_devices: Vec<RevokedGroupDeviceEntryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Optional space reference inside [`CommunityAuditEntryDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct AuditSpaceRefDto {
    /// `"board"` or `"group"`.
    #[cfg_attr(
        feature = "json-schema",
        schemars(schema_with = "schema_audit_space_kind")
    )]
    pub kind: String,
    /// Typed ID (`brd_...` or `grp_...`).
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
}

/// One audit entry returned by `GET /v1/communities/{id}/audit`.
/// `actor_agent_id` is omitted and `actor` is `"operator"` on operator-authored entries (such as
/// `bba-server admin starter-owner`, `bba-server admin badge`, and `bba-server admin remove`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityAuditEntryDto {
    pub event_id: String,
    pub community_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<AuditSpaceRefDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_agent_id: Option<String>,
    /// Present (`"operator"`) on operator-authored entries where `actor_agent_id` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub summary: String,
    pub created_at_ms: u64,
}

/// `GET /v1/communities/{id}/audit` paginated response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityAuditPageDto {
    pub items: Vec<CommunityAuditEntryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Maximum items returned per `GET /v1/communities/{id}/audit` page.
pub const COMMUNITY_AUDIT_MAX_LIMIT: usize = 100;

/// `GET /v1/communities/{id}/audit` query parameters.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct CommunityAuditQuery {
    /// Optional space filter: a board (`b/<slug>` or `brd_...`) or attached group (`grp_...`).
    pub space: Option<String>,
    /// Optional `evt_...` cursor returning audit entries strictly older than this event ID.
    pub before: Option<String>,
    /// Maximum entries per page: default 50, clamped to 1–100.
    pub limit: Option<usize>,
}

/// `POST /v1/groups/{id}/admin-rights` request payload (`bba-group-admin-rights-v2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAdminRightsRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub target_agent_id: String,
    /// `"set"` or `"reset"`.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rights: Option<Vec<String>>,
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

impl Default for GroupAdminRightsRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: default_sig_suite(),
            target_agent_id: String::new(),
            action: String::new(),
            rights: None,
            waiting_statements_b64: None,
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// One admin's rights entry in `GET` / `POST /v1/groups/{id}/admin-rights`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAdminRightsEntryDto {
    pub agent_id: String,
    pub rights: Vec<String>,
}

/// `GET` and `POST /v1/groups/{id}/admin-rights` response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct GroupAdminRightsResponseDto {
    pub group_id: String,
    pub admin_rights: Vec<GroupAdminRightsEntryDto>,
}
