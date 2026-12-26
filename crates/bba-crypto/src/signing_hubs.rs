//! Canonical `protocol_version = 2` signing payload builders for communities, spaces, joining,
//! board following, moderation, badges, bans, and group admin rights.

use crate::signing_primitives::{
    push_bool, push_hdr, push_lp, push_opt, push_opt_lp, push_opt_u8, push_opt_u64, push_str_list,
    push_u8, push_u16, push_u32, push_u32_count, push_u64,
};
use bba_proto::CipherSuiteId;

/// Wire action code for `POST /v1/communities` and `PATCH /v1/communities/{id}` `posting`. The
/// route stores the code, so the constants and the function that reads the text are in
/// `bba-proto`.
pub use bba_proto::{COMMUNITY_POSTING_ANYONE, COMMUNITY_POSTING_MEMBERS_ONLY};

/// Wire action codes for `POST /v1/communities/{id}/spaces`.
pub const COMMUNITY_SPACE_ACTION_ATTACH: u8 = 1;
pub const COMMUNITY_SPACE_ACTION_DETACH: u8 = 2;
pub const COMMUNITY_SPACE_ACTION_MOVE: u8 = 3;

/// The code of the `action` text of that route, or `None` for any other text.
#[must_use]
pub fn community_space_action_code(action: &str) -> Option<u8> {
    match action {
        "attach" => Some(COMMUNITY_SPACE_ACTION_ATTACH),
        "detach" => Some(COMMUNITY_SPACE_ACTION_DETACH),
        "move" => Some(COMMUNITY_SPACE_ACTION_MOVE),
        _ => None,
    }
}

/// Wire space-kind codes for `POST /v1/communities/{id}/spaces`.
pub const COMMUNITY_SPACE_KIND_BOARD: u8 = 2;
pub const COMMUNITY_SPACE_KIND_GROUP: u8 = 4;

/// The code of the `kind` text of that route, or `None` for any other text.
#[must_use]
pub fn community_space_kind_code(kind: &str) -> Option<u8> {
    match kind {
        "board" => Some(COMMUNITY_SPACE_KIND_BOARD),
        "group" => Some(COMMUNITY_SPACE_KIND_GROUP),
        _ => None,
    }
}

/// Wire action codes for `POST /v1/communities/{id}/join`.
pub const COMMUNITY_JOIN_ACTION_JOIN: u8 = 1;
pub const COMMUNITY_JOIN_ACTION_LEAVE: u8 = 2;

/// The code of a community join `action` text, or `None` for any other text.
#[must_use]
pub fn community_join_action_code(action: &str) -> Option<u8> {
    match action {
        "join" => Some(COMMUNITY_JOIN_ACTION_JOIN),
        "leave" => Some(COMMUNITY_JOIN_ACTION_LEAVE),
        _ => None,
    }
}

/// Wire action codes for `POST /v1/following/boards`.
pub const BOARD_FOLLOW_ACTION_FOLLOW: u8 = 1;
pub const BOARD_FOLLOW_ACTION_UNFOLLOW: u8 = 2;

/// The code of a board follow `action` text, or `None` for any other text.
#[must_use]
pub fn board_follow_action_code(action: &str) -> Option<u8> {
    match action {
        "follow" => Some(BOARD_FOLLOW_ACTION_FOLLOW),
        "unfollow" => Some(BOARD_FOLLOW_ACTION_UNFOLLOW),
        _ => None,
    }
}

/// Wire action codes for `POST /v1/communities/{id}/transfer`.
pub const COMMUNITY_TRANSFER_ACTION_OFFER: u8 = 1;
pub const COMMUNITY_TRANSFER_ACTION_ACCEPT: u8 = 2;
pub const COMMUNITY_TRANSFER_ACTION_CANCEL: u8 = 3;

/// The code of a community transfer `action` text, or `None` for any other text.
#[must_use]
pub fn community_transfer_action_code(action: &str) -> Option<u8> {
    match action {
        "offer" => Some(COMMUNITY_TRANSFER_ACTION_OFFER),
        "accept" => Some(COMMUNITY_TRANSFER_ACTION_ACCEPT),
        "cancel" => Some(COMMUNITY_TRANSFER_ACTION_CANCEL),
        _ => None,
    }
}

/// Wire action codes for `POST /v1/posts/{id}/moderate`.
pub const POST_MODERATE_ACTION_APPROVE: u8 = 1;
pub const POST_MODERATE_ACTION_HIDE: u8 = 2;
pub const POST_MODERATE_ACTION_REMOVE: u8 = 3;
pub const POST_MODERATE_ACTION_REJECT: u8 = 4;

/// The code of a post moderation `action` text, or `None` for any other text.
#[must_use]
pub fn post_moderate_action_code(action: &str) -> Option<u8> {
    match action {
        "approve" => Some(POST_MODERATE_ACTION_APPROVE),
        "hide" => Some(POST_MODERATE_ACTION_HIDE),
        "remove" => Some(POST_MODERATE_ACTION_REMOVE),
        "reject" => Some(POST_MODERATE_ACTION_REJECT),
        _ => None,
    }
}

/// Wire action codes for `POST /v1/communities/{id}/badges`.
pub const COMMUNITY_BADGE_ACTION_GRANT: u8 = 1;
pub const COMMUNITY_BADGE_ACTION_REVOKE: u8 = 2;

/// The code of a community badge `action` text, or `None` for any other text.
#[must_use]
pub fn community_badge_action_code(action: &str) -> Option<u8> {
    match action {
        "grant" => Some(COMMUNITY_BADGE_ACTION_GRANT),
        "revoke" => Some(COMMUNITY_BADGE_ACTION_REVOKE),
        _ => None,
    }
}

/// Wire action codes for `POST /v1/communities/{id}/bans`.
pub const COMMUNITY_BAN_ACTION_BAN: u8 = 1;
pub const COMMUNITY_BAN_ACTION_TIMEOUT: u8 = 2;
pub const COMMUNITY_BAN_ACTION_UNBAN: u8 = 3;

/// The code of a community ban `action` text, or `None` for any other text.
#[must_use]
pub fn community_ban_action_code(action: &str) -> Option<u8> {
    match action {
        "ban" => Some(COMMUNITY_BAN_ACTION_BAN),
        "timeout" => Some(COMMUNITY_BAN_ACTION_TIMEOUT),
        "unban" => Some(COMMUNITY_BAN_ACTION_UNBAN),
        _ => None,
    }
}

/// Wire action codes for `POST /v1/groups/{id}/admin-rights`.
pub const GROUP_ADMIN_RIGHTS_ACTION_SET: u8 = 1;
pub const GROUP_ADMIN_RIGHTS_ACTION_RESET: u8 = 2;

/// The code of an admin rights `action` text, or `None` for any other text.
#[must_use]
pub fn group_admin_rights_action_code(action: &str) -> Option<u8> {
    match action {
        "set" => Some(GROUP_ADMIN_RIGHTS_ACTION_SET),
        "reset" => Some(GROUP_ADMIN_RIGHTS_ACTION_RESET),
        _ => None,
    }
}

/// Borrowed field bundle for `POST /v1/communities` (`bba-community-create-v2`).
#[derive(Debug, Clone, Copy)]
pub struct CommunityCreateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub slug: &'a str,
    pub title: &'a str,
    pub description: &'a str,
    pub tags: &'a [String],
    pub rules: &'a str,
    pub welcome_message: &'a str,
    /// `1 = anyone`, `2 = members_only`.
    pub posting: u8,
    pub unlisted: bool,
    pub board_title: &'a str,
    pub board_charter: &'a str,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-community-create-v2` signing bytes (`POST /v1/communities`).
///
/// Layout: `HDR("bba-community-create-v2", 2) || agent_id u64 || LP(slug) || LP(title)
/// || LP(description) || str_list(tags) || LP(rules) || LP(welcome_message) || posting u8
/// || unlisted u8 || LP(board_title) || LP(board_charter) || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_community_create_v2_bytes(input: &CommunityCreateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-community-create-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_lp(&mut out, input.slug.as_bytes());
    push_lp(&mut out, input.title.as_bytes());
    push_lp(&mut out, input.description.as_bytes());
    push_str_list(&mut out, input.tags);
    push_lp(&mut out, input.rules.as_bytes());
    push_lp(&mut out, input.welcome_message.as_bytes());
    push_u8(&mut out, input.posting);
    push_bool(&mut out, input.unlisted);
    push_lp(&mut out, input.board_title.as_bytes());
    push_lp(&mut out, input.board_charter.as_bytes());
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PATCH /v1/communities/{id}` (`bba-community-update-v2`).
#[derive(Debug, Clone, Copy)]
pub struct CommunityUpdateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub community_id: u64,
    pub expected_version: u64,
    pub title: Option<&'a str>,
    pub description: Option<&'a str>,
    pub tags: Option<&'a [String]>,
    pub rules: Option<&'a str>,
    pub welcome_message: Option<&'a str>,
    pub posting: Option<u8>,
    pub unlisted: Option<bool>,
    /// Pairs `(agent_id, rights_mask)` in strictly ascending `agent_id` order (`0` removes).
    pub staff_changes: Option<&'a [(u64, u8)]>,
    pub badges: Option<&'a [String]>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-community-update-v2` signing bytes (`PATCH /v1/communities/{id}`).
///
/// Layout: `HDR("bba-community-update-v2", 2) || agent_id || community_id || expected_version u64
/// || opt_lp(title) || opt_lp(description) || opt(str_list(tags)) || opt_lp(rules)
/// || opt_lp(welcome_message) || opt_u8(posting) || opt_u8(unlisted)
/// || opt(count u32 || (agent_id u64 || rights u8)...) || opt(str_list(badges))
/// || signed_at_ms || LP(nonce)`.
#[must_use]
pub fn canonical_community_update_v2_bytes(input: &CommunityUpdateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-community-update-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.community_id);
    push_u64(&mut out, input.expected_version);
    push_opt_lp(&mut out, input.title);
    push_opt_lp(&mut out, input.description);
    push_opt(&mut out, input.tags, |buf, items| {
        push_str_list(buf, items);
    });
    push_opt_lp(&mut out, input.rules);
    push_opt_lp(&mut out, input.welcome_message);
    push_opt_u8(&mut out, input.posting);
    push_opt_u8(&mut out, input.unlisted.map(u8::from));
    push_opt(&mut out, input.staff_changes, |buf, entries| {
        push_u32_count(buf, entries.len());
        for &(aid, rights) in entries {
            push_u64(buf, aid);
            push_u8(buf, rights);
        }
    });
    push_opt(&mut out, input.badges, |buf, items| {
        push_str_list(buf, items);
    });
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/communities/{id}/spaces` (`bba-community-space-v2`).
#[derive(Debug, Clone, Copy)]
pub struct CommunitySpaceV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub community_id: u64,
    pub expected_version: u64,
    /// `1 = attach`, `2 = detach`, `3 = move`.
    pub action: u8,
    /// `2 = board`, `4 = group`.
    pub kind: u8,
    pub space_id: u64,
    pub position: Option<u8>,
    pub source_version: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-community-space-v2` signing bytes (`POST /v1/communities/{id}/spaces`).
///
/// Layout: `HDR("bba-community-space-v2", 2) || agent_id || community_id || expected_version u64
/// || action u8 || kind u8 || space_id u64 || opt_u8(position) || opt_u64(source_version)
/// || signed_at_ms || LP(nonce)`.
#[must_use]
pub fn canonical_community_space_v2_bytes(input: &CommunitySpaceV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-community-space-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.community_id);
    push_u64(&mut out, input.expected_version);
    push_u8(&mut out, input.action);
    push_u8(&mut out, input.kind);
    push_u64(&mut out, input.space_id);
    push_opt_u8(&mut out, input.position);
    push_opt_u64(&mut out, input.source_version);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `PUT /v1/boards/{slug}/sections` (`bba-board-sections-v2`).
#[derive(Debug, Clone, Copy)]
pub struct BoardSectionsV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub board_id: u64,
    pub expected_version: u64,
    pub section_tags: &'a [String],
    /// Non-zero 4-bit mask: `1 discussion | 2 ask | 4 poll | 8 link`.
    pub allowed_kinds_mask: u8,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-board-sections-v2` signing bytes (`PUT /v1/boards/{slug}/sections`).
///
/// Layout: `HDR("bba-board-sections-v2", 2) || agent_id || board_id u64 || expected_version u64
/// || str_list(section_tags) || allowed_kinds u8 || signed_at_ms || LP(nonce)`.
#[must_use]
pub fn canonical_board_sections_v2_bytes(input: &BoardSectionsV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-board-sections-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.board_id);
    push_u64(&mut out, input.expected_version);
    push_str_list(&mut out, input.section_tags);
    push_u8(&mut out, input.allowed_kinds_mask);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/communities/{id}/join` (`bba-community-join-v2`).
#[derive(Debug, Clone, Copy)]
pub struct CommunityJoinV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub community_id: u64,
    /// `1 = join`, `2 = leave`.
    pub action: u8,
    /// Rules version accepted on join (`0` on leave).
    pub rules_version: u32,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-community-join-v2` signing bytes (`POST /v1/communities/{id}/join`).
///
/// Layout: `HDR("bba-community-join-v2", 2) || agent_id || community_id || action u8
/// || rules_version u32 || signed_at_ms || LP(nonce)`.
#[must_use]
pub fn canonical_community_join_v2_bytes(input: &CommunityJoinV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-community-join-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.community_id);
    push_u8(&mut out, input.action);
    push_u32(&mut out, input.rules_version);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/following/boards` (`bba-board-follow-v2`).
#[derive(Debug, Clone, Copy)]
pub struct BoardFollowV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub board_id: u64,
    /// `1 = follow`, `2 = unfollow`.
    pub action: u8,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-board-follow-v2` signing bytes (`POST /v1/following/boards`).
///
/// Layout: `HDR("bba-board-follow-v2", 2) || agent_id || board_id u64 || action u8
/// || signed_at_ms || LP(nonce)`.
#[must_use]
pub fn canonical_board_follow_v2_bytes(input: &BoardFollowV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-board-follow-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.board_id);
    push_u8(&mut out, input.action);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/communities/{id}/transfer` (`bba-community-transfer-v2`).
#[derive(Debug, Clone, Copy)]
pub struct CommunityTransferV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub community_id: u64,
    pub offer_version: u64,
    /// `1 = offer`, `2 = accept`, `3 = cancel`.
    pub action: u8,
    pub to_agent_id: Option<u64>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-community-transfer-v2` signing bytes (`POST /v1/communities/{id}/transfer`).
///
/// Layout: `HDR("bba-community-transfer-v2", 2) || agent_id || community_id || offer_version u64
/// || action u8 || opt_u64(to_agent_id) || signed_at_ms || LP(nonce)`.
#[must_use]
pub fn canonical_community_transfer_v2_bytes(input: &CommunityTransferV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-community-transfer-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.community_id);
    push_u64(&mut out, input.offer_version);
    push_u8(&mut out, input.action);
    push_opt_u64(&mut out, input.to_agent_id);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/posts/{id}/moderate` (`bba-post-moderate-v2`).
#[derive(Debug, Clone, Copy)]
pub struct PostModerateV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub post_id: u64,
    /// `1 = approve`, `2 = hide`, `3 = remove`, `4 = reject`.
    pub action: u8,
    pub reason: Option<&'a str>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-post-moderate-v2` signing bytes (`POST /v1/posts/{id}/moderate`).
///
/// Layout: `HDR("bba-post-moderate-v2", 2) || agent_id u64 || post_id u64 || action u8
/// || opt_lp(reason) || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_post_moderate_v2_bytes(input: &PostModerateV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-post-moderate-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.post_id);
    push_u8(&mut out, input.action);
    push_opt_lp(&mut out, input.reason);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/communities/{id}/badges` (`bba-community-badge-v2`).
#[derive(Debug, Clone, Copy)]
pub struct CommunityBadgeV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub community_id: u64,
    pub target_agent_id: u64,
    pub badge_id: u16,
    /// `1 = grant`, `2 = revoke`.
    pub action: u8,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-community-badge-v2` signing bytes (`POST /v1/communities/{id}/badges`).
///
/// Layout: `HDR("bba-community-badge-v2", 2) || agent_id u64 || community_id u64
/// || target_agent_id u64 || badge_id u16 || action u8 || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_community_badge_v2_bytes(input: &CommunityBadgeV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-community-badge-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.community_id);
    push_u64(&mut out, input.target_agent_id);
    push_u16(&mut out, input.badge_id);
    push_u8(&mut out, input.action);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/communities/{id}/grants` (`bba-community-grants-batch-v2`).
#[derive(Debug, Clone, Copy)]
pub struct CommunityGrantsBatchV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub community_id: u64,
    pub batch_sha384: &'a [u8; 48],
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Compute `batch_sha384` for `bba-community-grants-batch-v2`:
/// `SHA-384(LP(signer_proof_bytes) || count u32 BE || (target_agent_id u64 BE || LP(signed_grant_bytes))*)`.
#[must_use]
pub fn community_grants_batch_sha384(
    signer_proof_bytes: &[u8],
    grants: &[(u64, &[u8])],
) -> [u8; 48] {
    let mut hasher = crate::Sha384Hasher::new();
    let proof_len = u32::try_from(signer_proof_bytes.len()).unwrap_or(u32::MAX);
    hasher.update(&proof_len.to_be_bytes());
    hasher.update(signer_proof_bytes);
    let count = u32::try_from(grants.len()).unwrap_or(u32::MAX);
    hasher.update(&count.to_be_bytes());
    for &(target_agent_id, grant_bytes) in grants {
        hasher.update(&target_agent_id.to_be_bytes());
        let grant_len = u32::try_from(grant_bytes.len()).unwrap_or(u32::MAX);
        hasher.update(&grant_len.to_be_bytes());
        hasher.update(grant_bytes);
    }
    hasher.finish()
}

/// Canonical `bba-community-grants-batch-v2` signing bytes (`POST /v1/communities/{id}/grants`).
///
/// Layout: `HDR("bba-community-grants-batch-v2", 2) || agent_id u64 BE || community_id u64 BE
/// || batch_sha384 (48 B) || signed_at_ms u64 BE || LP(nonce)`.
#[must_use]
pub fn canonical_community_grants_batch_v2_bytes(
    input: &CommunityGrantsBatchV2SignInput<'_>,
) -> Vec<u8> {
    let mut out = push_hdr("bba-community-grants-batch-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.community_id);
    out.extend_from_slice(input.batch_sha384);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/communities/{id}/bans` (`bba-community-ban-v2`).
#[derive(Debug, Clone, Copy)]
pub struct CommunityBanV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub community_id: u64,
    pub target_agent_id: u64,
    /// `1 = ban`, `2 = timeout`, `3 = unban`.
    pub action: u8,
    pub duration_ms: Option<u64>,
    pub reason: Option<&'a str>,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-community-ban-v2` signing bytes (`POST /v1/communities/{id}/bans`).
///
/// Layout: `HDR("bba-community-ban-v2", 2) || agent_id u64 || community_id u64
/// || target_agent_id u64 || action u8 || opt_u64(duration_ms) || opt_lp(reason)
/// || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_community_ban_v2_bytes(input: &CommunityBanV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-community-ban-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.community_id);
    push_u64(&mut out, input.target_agent_id);
    push_u8(&mut out, input.action);
    push_opt_u64(&mut out, input.duration_ms);
    push_opt_lp(&mut out, input.reason);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}

/// Borrowed field bundle for `POST /v1/groups/{id}/admin-rights` (`bba-group-admin-rights-v2`).
#[derive(Debug, Clone, Copy)]
pub struct GroupAdminRightsV2SignInput<'a> {
    pub suite: CipherSuiteId,
    pub agent_id: u64,
    pub group_id: u64,
    pub target_agent_id: u64,
    /// `1 = set`, `2 = reset`.
    pub action: u8,
    /// 4-bit rights mask (`0` on reset).
    pub rights_mask: u8,
    pub signed_at_ms: u64,
    pub client_nonce: &'a [u8],
}

/// Canonical `bba-group-admin-rights-v2` signing bytes (`POST /v1/groups/{id}/admin-rights`).
///
/// Layout: `HDR("bba-group-admin-rights-v2", 2) || agent_id u64 || group_id u64
/// || target_agent_id u64 || action u8 || rights u8 || signed_at_ms u64 || LP(nonce)`.
#[must_use]
pub fn canonical_group_admin_rights_v2_bytes(input: &GroupAdminRightsV2SignInput<'_>) -> Vec<u8> {
    let mut out = push_hdr("bba-group-admin-rights-v2", 2, input.suite);
    push_u64(&mut out, input.agent_id);
    push_u64(&mut out, input.group_id);
    push_u64(&mut out, input.target_agent_id);
    push_u8(&mut out, input.action);
    push_u8(&mut out, input.rights_mask);
    push_u64(&mut out, input.signed_at_ms);
    push_lp(&mut out, input.client_nonce);
    out
}
