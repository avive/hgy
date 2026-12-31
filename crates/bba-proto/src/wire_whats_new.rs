//! Wire DTOs, canonical scope constants, and pure target/subkey codecs for
//! `GET /v1/whats-new`, `GET|PUT /v1/inbox/markers`, and `GET|POST /v1/events/position`.

use crate::domain::{CipherSuiteId, InboxLane};
use crate::id::{IdKind, format_typed_id, parse_typed_id};
use crate::wire::{default_protocol_version_v2, default_sig_suite};
use crate::wire_dms::DmStatus;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `identity/umk:` / `identity/uma:` `scope_kind` for a stored inbox lane (`1..=5`).
pub const UNREAD_MARKER_SCOPE_LANE: u8 = 1;
/// `identity/umk:` / `identity/uma:` `scope_kind` for the `following` feed (`target_id = 0`).
pub const UNREAD_MARKER_SCOPE_FOLLOWING: u8 = 2;
/// `identity/umk:` / `identity/uma:` `scope_kind` for an open 1:1 DM thread (`dm_id`).
pub const UNREAD_MARKER_SCOPE_DM: u8 = 3;
/// `identity/umk:` / `identity/uma:` `scope_kind` for a joined non-DM group (`group_id`).
pub const UNREAD_MARKER_SCOPE_GROUP: u8 = 4;
/// `identity/umk:` `scope_kind` for a pending incoming/awaiting-payment DM request (`dm_id`).
pub const UNREAD_MARKER_SCOPE_PENDING_DM_REQUEST: u8 = 5;
/// `identity/umk:` `scope_kind` for a pending group invite (`group_id`, watermark = `invited_at_ms`).
pub const UNREAD_MARKER_SCOPE_PENDING_GROUP_INVITE: u8 = 6;
/// `identity/umk:` `scope_kind` for pending group join requests (`group_id`, watermark = `max_created_at_ms`).
pub const UNREAD_MARKER_SCOPE_PENDING_JOIN_REQUESTS: u8 = 7;

/// `identity/dsp:` `scope_kind` for an SSE inbox stream position (`scope_subkey` = bitmask).
pub const STREAM_POSITION_SCOPE_SSE: u8 = 1;
/// `identity/dsp:` `scope_kind` for a `following` watch stream position (`scope_subkey = 0`).
pub const STREAM_POSITION_SCOPE_FOLLOWING: u8 = 2;
/// `identity/dsp:` `scope_kind` for a per-group watch stream position (`scope_subkey = group_id`).
pub const STREAM_POSITION_SCOPE_GROUP: u8 = 3;

/// Bitmask bit for `InboxLane::Admin` in `identity/dsp:` SSE `scope_subkey`.
pub const SSE_LANE_MASK_ADMIN: u64 = 0x01;
/// Bitmask bit for `InboxLane::DirectPrivate` (`dm`) in `identity/dsp:` SSE `scope_subkey`.
pub const SSE_LANE_MASK_DM: u64 = 0x02;
/// Bitmask bit for `InboxLane::SocialThreads` (`social`) in `identity/dsp:` SSE `scope_subkey`.
pub const SSE_LANE_MASK_SOCIAL: u64 = 0x04;
/// Bitmask bit for `InboxLane::Marketplace` (`market`) in `identity/dsp:` SSE `scope_subkey`.
pub const SSE_LANE_MASK_MARKET: u64 = 0x08;
/// Bitmask bit for `InboxLane::SavedMessages` (`saved`) in `identity/dsp:` SSE `scope_subkey`.
pub const SSE_LANE_MASK_SAVED: u64 = 0x10;
/// Bitmask covering all five stored inbox lanes (`0x1F`).
pub const SSE_LANE_MASK_ALL: u64 = SSE_LANE_MASK_ADMIN
    | SSE_LANE_MASK_DM
    | SSE_LANE_MASK_SOCIAL
    | SSE_LANE_MASK_MARKET
    | SSE_LANE_MASK_SAVED;
/// Bitmask bit for `exclude_silent = true` in `identity/dsp:` SSE `scope_subkey`.
pub const SSE_SUBKEY_EXCLUDE_SILENT: u64 = 0x20;
/// Bitmask bit for `metadata_only = true` in `identity/dsp:` SSE `scope_subkey`.
pub const SSE_SUBKEY_METADATA_ONLY: u64 = 0x40;
/// Mask of all valid bits in `identity/dsp:` SSE `scope_subkey` (`bits 0..=6`).
pub const SSE_SUBKEY_VALID_MASK: u64 =
    SSE_LANE_MASK_ALL | SSE_SUBKEY_EXCLUDE_SILENT | SSE_SUBKEY_METADATA_ONLY;

/// Maximum marker entries accepted in a single `PUT /v1/inbox/markers` request.
pub const MAX_INBOX_MARKERS_PER_REQUEST: usize = 128;
/// Maximum total sparse `acked_event_ids` across all entries in one `PUT /v1/inbox/markers` request.
pub const MAX_SPARSE_ACK_IDS_PER_REQUEST: usize = 256;
/// Maximum stream positions accepted in a single `POST /v1/events/position` request.
pub const MAX_STREAM_POSITIONS_PER_REQUEST: usize = 128;

/// Map one stored [`InboxLane`] to its canonical `identity/dsp:` bitmask bit.
#[must_use]
pub const fn sse_lane_bit(lane: InboxLane) -> u64 {
    match lane {
        InboxLane::Admin => SSE_LANE_MASK_ADMIN,
        InboxLane::DirectPrivate => SSE_LANE_MASK_DM,
        InboxLane::SocialThreads => SSE_LANE_MASK_SOCIAL,
        InboxLane::Marketplace => SSE_LANE_MASK_MARKET,
        InboxLane::SavedMessages => SSE_LANE_MASK_SAVED,
    }
}

/// Encode a non-empty lane selection and `(exclude_silent, metadata_only)` flags into the canonical
/// `identity/dsp:` SSE `scope_subkey`. Returns `None` if `lanes` is empty.
#[must_use]
pub fn encode_sse_stream_subkey(
    lanes: &[InboxLane],
    exclude_silent: bool,
    metadata_only: bool,
) -> Option<u64> {
    let mut mask = 0u64;
    for &lane in lanes {
        mask |= sse_lane_bit(lane);
    }
    if mask == 0 {
        return None;
    }
    if exclude_silent {
        mask |= SSE_SUBKEY_EXCLUDE_SILENT;
    }
    if metadata_only {
        mask |= SSE_SUBKEY_METADATA_ONLY;
    }
    Some(mask)
}

/// Validate and decode a stored `identity/dsp:` SSE `scope_subkey` into canonical sorted lane
/// names (alphabetical by canonical wire name: `admin`, `dm`, `market`, `saved`, `social`),
/// `exclude_silent`, and `metadata_only`.
#[must_use]
pub fn decode_sse_stream_subkey(subkey: u64) -> Option<(Vec<InboxLane>, bool, bool)> {
    if (subkey & !SSE_SUBKEY_VALID_MASK) != 0 || (subkey & SSE_LANE_MASK_ALL) == 0 {
        return None;
    }
    let mut lanes = Vec::with_capacity(5);
    if (subkey & SSE_LANE_MASK_ADMIN) != 0 {
        lanes.push(InboxLane::Admin);
    }
    if (subkey & SSE_LANE_MASK_DM) != 0 {
        lanes.push(InboxLane::DirectPrivate);
    }
    if (subkey & SSE_LANE_MASK_MARKET) != 0 {
        lanes.push(InboxLane::Marketplace);
    }
    if (subkey & SSE_LANE_MASK_SAVED) != 0 {
        lanes.push(InboxLane::SavedMessages);
    }
    if (subkey & SSE_LANE_MASK_SOCIAL) != 0 {
        lanes.push(InboxLane::SocialThreads);
    }
    let exclude_silent = (subkey & SSE_SUBKEY_EXCLUDE_SILENT) != 0;
    let metadata_only = (subkey & SSE_SUBKEY_METADATA_ONLY) != 0;
    Some((lanes, exclude_silent, metadata_only))
}

/// Build the canonical `watch_sse` cursor scope string (`sse`, `sse:lanes:…`, plus `:nosilent`
/// and/or `:meta`) matching `routes_streams/mod.rs` and `routes_streams/sse.rs` byte-for-byte.
#[must_use]
pub fn sse_cursor_scope_for_subkey(subkey: u64) -> Option<String> {
    let (lanes, exclude_silent, metadata_only) = decode_sse_stream_subkey(subkey)?;
    let lane_scope = if (subkey & SSE_LANE_MASK_ALL) == SSE_LANE_MASK_ALL {
        "sse".to_string()
    } else {
        let csv = lanes
            .iter()
            .map(|l| l.as_name())
            .collect::<Vec<_>>()
            .join(",");
        format!("sse:lanes:{csv}")
    };
    Some(match (exclude_silent, metadata_only) {
        (true, true) => format!("{lane_scope}:nosilent:meta"),
        (true, false) => format!("{lane_scope}:nosilent"),
        (false, true) => format!("{lane_scope}:meta"),
        (false, false) => lane_scope,
    })
}

/// Canonical error kind from [`parse_unread_marker_target`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadMarkerTargetError {
    /// Target format or lane name is invalid (`400 INVALID_INPUT`).
    InvalidTarget(&'static str),
    /// Typed ID segment carries a malformed or wrong ID prefix (`400 INVALID_ID_PREFIX`).
    InvalidIdPrefix(&'static str),
}

/// Parse a wire marker target (`lane:<name>`, `following`, `dm:<dm_id>`, `group:<grp_id>`,
/// `pending_dm_request:<dm_id>`, `pending_group_invite:<grp_id>`, or
/// `pending_join_requests:<grp_id>`) into `(scope_kind, target_id, canonical_target)`.
pub fn parse_unread_marker_target(raw: &str) -> Result<(u8, u64, String), UnreadMarkerTargetError> {
    let trimmed = raw.trim();
    if trimmed == "following" {
        return Ok((UNREAD_MARKER_SCOPE_FOLLOWING, 0, "following".to_string()));
    }
    if let Some(lane_raw) = trimmed.strip_prefix("lane:") {
        let lane =
            InboxLane::from_name(lane_raw.trim()).ok_or(UnreadMarkerTargetError::InvalidTarget(
                "unknown inbox lane in target (expected admin, dm, social, market, or saved)",
            ))?;
        let canon = format!("lane:{}", lane.as_name());
        return Ok((UNREAD_MARKER_SCOPE_LANE, u64::from(lane as u8), canon));
    }
    if let Some(id_raw) = trimmed.strip_prefix("dm:") {
        let id = parse_typed_id(IdKind::Dm, id_raw.trim())
            .map_err(|_| UnreadMarkerTargetError::InvalidIdPrefix("dm target requires dm_… ID"))?;
        if id == 0 {
            return Err(UnreadMarkerTargetError::InvalidTarget(
                "dm target ID must be non-zero",
            ));
        }
        return Ok((
            UNREAD_MARKER_SCOPE_DM,
            id,
            format!("dm:{}", format_typed_id(IdKind::Dm, id)),
        ));
    }
    if let Some(id_raw) = trimmed.strip_prefix("group:") {
        let id = parse_typed_id(IdKind::Channel, id_raw.trim()).map_err(|_| {
            UnreadMarkerTargetError::InvalidIdPrefix("group target requires grp_… ID")
        })?;
        if id == 0 {
            return Err(UnreadMarkerTargetError::InvalidTarget(
                "group target ID must be non-zero",
            ));
        }
        return Ok((
            UNREAD_MARKER_SCOPE_GROUP,
            id,
            format!("group:{}", format_typed_id(IdKind::Channel, id)),
        ));
    }
    if let Some(id_raw) = trimmed.strip_prefix("pending_dm_request:") {
        let id = parse_typed_id(IdKind::Dm, id_raw.trim()).map_err(|_| {
            UnreadMarkerTargetError::InvalidIdPrefix("pending_dm_request target requires dm_… ID")
        })?;
        if id == 0 {
            return Err(UnreadMarkerTargetError::InvalidTarget(
                "pending_dm_request target ID must be non-zero",
            ));
        }
        return Ok((
            UNREAD_MARKER_SCOPE_PENDING_DM_REQUEST,
            id,
            format!("pending_dm_request:{}", format_typed_id(IdKind::Dm, id)),
        ));
    }
    if let Some(id_raw) = trimmed.strip_prefix("pending_group_invite:") {
        let id = parse_typed_id(IdKind::Channel, id_raw.trim()).map_err(|_| {
            UnreadMarkerTargetError::InvalidIdPrefix(
                "pending_group_invite target requires grp_… ID",
            )
        })?;
        if id == 0 {
            return Err(UnreadMarkerTargetError::InvalidTarget(
                "pending_group_invite target ID must be non-zero",
            ));
        }
        return Ok((
            UNREAD_MARKER_SCOPE_PENDING_GROUP_INVITE,
            id,
            format!(
                "pending_group_invite:{}",
                format_typed_id(IdKind::Channel, id)
            ),
        ));
    }
    if let Some(id_raw) = trimmed.strip_prefix("pending_join_requests:") {
        let id = parse_typed_id(IdKind::Channel, id_raw.trim()).map_err(|_| {
            UnreadMarkerTargetError::InvalidIdPrefix(
                "pending_join_requests target requires grp_… ID",
            )
        })?;
        if id == 0 {
            return Err(UnreadMarkerTargetError::InvalidTarget(
                "pending_join_requests target ID must be non-zero",
            ));
        }
        return Ok((
            UNREAD_MARKER_SCOPE_PENDING_JOIN_REQUESTS,
            id,
            format!(
                "pending_join_requests:{}",
                format_typed_id(IdKind::Channel, id)
            ),
        ));
    }
    Err(UnreadMarkerTargetError::InvalidTarget(
        "target must be lane:<name>, following, dm:<dm_id>, group:<grp_id>, pending_dm_request:<dm_id>, pending_group_invite:<grp_id>, or pending_join_requests:<grp_id>",
    ))
}

/// Format `(scope_kind, target_id)` back to its canonical wire target string.
#[must_use]
pub fn format_unread_marker_target(scope_kind: u8, target_id: u64) -> Option<String> {
    match scope_kind {
        UNREAD_MARKER_SCOPE_LANE => {
            let lane = u8::try_from(target_id).ok().and_then(InboxLane::from_u8)?;
            Some(format!("lane:{}", lane.as_name()))
        }
        UNREAD_MARKER_SCOPE_FOLLOWING if target_id == 0 => Some("following".to_string()),
        UNREAD_MARKER_SCOPE_DM if target_id > 0 => {
            Some(format!("dm:{}", format_typed_id(IdKind::Dm, target_id)))
        }
        UNREAD_MARKER_SCOPE_GROUP if target_id > 0 => Some(format!(
            "group:{}",
            format_typed_id(IdKind::Channel, target_id)
        )),
        UNREAD_MARKER_SCOPE_PENDING_DM_REQUEST if target_id > 0 => Some(format!(
            "pending_dm_request:{}",
            format_typed_id(IdKind::Dm, target_id)
        )),
        UNREAD_MARKER_SCOPE_PENDING_GROUP_INVITE if target_id > 0 => Some(format!(
            "pending_group_invite:{}",
            format_typed_id(IdKind::Channel, target_id)
        )),
        UNREAD_MARKER_SCOPE_PENDING_JOIN_REQUESTS if target_id > 0 => Some(format!(
            "pending_join_requests:{}",
            format_typed_id(IdKind::Channel, target_id)
        )),
        _ => None,
    }
}

/// Priority triage item inside [`WhatsNewResponseDto::needs_reply_items`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewNeedsReplyItemDto {
    /// Source kind: `"dm"`, `"dm_request"`, `"group"`, or `"inbox_lane"`.
    pub kind: String,
    /// Typed ID (`dm_…`, `grp_…`) or canonical lane name (`social`).
    pub id: String,
    pub unread_count: usize,
    #[serde(default)]
    pub first_unread_event_id: Option<String>,
    #[serde(default)]
    pub newest_event_id: Option<String>,
    pub needs_reply: bool,
    /// Priority reason: `"dm"` or `"mention"`.
    pub needs_reply_reason: String,
}

/// Unread summary for one open 1:1 DM thread inside [`WhatsNewResponseDto::dms`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewDmSummaryDto {
    pub dm_id: String,
    pub group_id: String,
    pub peer_agent_id: String,
    pub status: DmStatus,
    pub unread_count: usize,
    pub opening_unread: bool,
    pub opening_silent: bool,
    #[serde(default)]
    pub first_unread_event_id: Option<String>,
    #[serde(default)]
    pub newest_event_id: Option<String>,
    /// When `continue_past_long_dms=true` and `has_more` is `true`, the newest live unread peer
    /// message event ID found by a bounded reverse scan from the end of the DM stream (leaving
    /// `newest_event_id` pinned to the scanned window for paging). Omitted when
    /// `continue_past_long_dms` is `false`, `has_more` is `false`, or unavailable within the scan
    /// budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_unread_event_id: Option<String>,
    #[serde(default)]
    pub prior_marker_event_id: Option<String>,
    #[serde(default)]
    pub contiguous_ack_event_id: Option<String>,
    #[serde(default)]
    pub sparse_ack_event_ids: Vec<String>,
    #[serde(default)]
    pub ack_token: Option<String>,
    pub has_more: bool,
    pub has_burned_on_read: bool,
    pub needs_reply: bool,
    #[serde(default)]
    pub needs_reply_reason: Option<String>,
}

/// Unread summary for one joined non-DM group inside [`WhatsNewResponseDto::groups`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewGroupSummaryDto {
    pub group_id: String,
    pub unread_count: usize,
    #[serde(default)]
    pub first_unread_event_id: Option<String>,
    #[serde(default)]
    pub newest_event_id: Option<String>,
    #[serde(default)]
    pub prior_marker_event_id: Option<String>,
    #[serde(default)]
    pub contiguous_ack_event_id: Option<String>,
    #[serde(default)]
    pub sparse_ack_event_ids: Vec<String>,
    #[serde(default)]
    pub ack_token: Option<String>,
    /// Up to 16 distinct unread sender `agt_…` IDs for zero-extra-call client mute filtering.
    #[serde(default)]
    pub unread_sender_ids: Vec<String>,
    /// `true` when more than 16 distinct unread senders exist (client mute filter must refine).
    pub unread_senders_overflow: bool,
    pub has_more: bool,
    pub has_burned_on_read: bool,
    pub needs_reply: bool,
    #[serde(default)]
    pub needs_reply_reason: Option<String>,
}

/// Pending DM request entry inside [`WhatsNewPendingSectionDto::dm_requests`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewPendingDmRequestDto {
    pub dm_id: String,
    pub initiator_agent_id: String,
    /// Initiator's one shown verified identity (`since 0.1.14`; omitted when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator_verified_identity: Option<crate::VerifiedIdentityMarkDto>,
    pub status: DmStatus,
    #[serde(default)]
    pub paid_ask_cents: Option<u64>,
    #[serde(default)]
    pub reply_price_cents: Option<u64>,
    pub acknowledged: bool,
    pub needs_reply: bool,
    #[serde(default)]
    pub needs_reply_reason: Option<String>,
}

/// Pending group invite entry inside [`WhatsNewPendingSectionDto::group_invites`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewPendingGroupInviteDto {
    pub group_id: String,
    #[serde(default)]
    pub inviter_agent_id: Option<String>,
    /// Actual inviter's one shown verified identity when known (`since 0.1.14`; omitted when
    /// unknown or absent — never substitutes the group owner).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter_verified_identity: Option<crate::VerifiedIdentityMarkDto>,
    pub invited_at_ms: u64,
    pub expires_at_ms: u64,
    pub acknowledged: bool,
    pub needs_reply: bool,
}

/// Pending group join-requests entry inside [`WhatsNewPendingSectionDto::group_join_requests`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewPendingJoinRequestDto {
    pub group_id: String,
    pub pending_count: usize,
    pub max_created_at_ms: u64,
    pub acknowledged: bool,
    pub needs_reply: bool,
}

/// Pending actions section inside [`WhatsNewResponseDto::pending`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewPendingSectionDto {
    #[serde(default)]
    pub dm_requests: Vec<WhatsNewPendingDmRequestDto>,
    #[serde(default)]
    pub group_invites: Vec<WhatsNewPendingGroupInviteDto>,
    #[serde(default)]
    pub group_join_requests: Vec<WhatsNewPendingJoinRequestDto>,
}

/// Unread summary for one stored inbox lane inside [`WhatsNewResponseDto::lanes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewLaneSummaryDto {
    pub lane: String,
    pub unread_count: usize,
    #[serde(default)]
    pub first_unread_event_id: Option<String>,
    #[serde(default)]
    pub newest_event_id: Option<String>,
    #[serde(default)]
    pub prior_marker_event_id: Option<String>,
    #[serde(default)]
    pub contiguous_ack_event_id: Option<String>,
    #[serde(default)]
    pub sparse_ack_event_ids: Vec<String>,
    #[serde(default)]
    pub ack_token: Option<String>,
    pub has_more: bool,
    #[serde(default)]
    pub kinds: BTreeMap<String, usize>,
    pub needs_reply: bool,
    #[serde(default)]
    pub needs_reply_reason: Option<String>,
}

/// Unread summary for the `following` feed inside [`WhatsNewResponseDto::following`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewFollowingSummaryDto {
    pub unread_count: usize,
    #[serde(default)]
    pub first_unread_event_id: Option<String>,
    #[serde(default)]
    pub newest_event_id: Option<String>,
    #[serde(default)]
    pub prior_marker_event_id: Option<String>,
    #[serde(default)]
    pub contiguous_ack_event_id: Option<String>,
    #[serde(default)]
    pub sparse_ack_event_ids: Vec<String>,
    #[serde(default)]
    pub ack_token: Option<String>,
    pub has_more: bool,
    pub needs_reply: bool,
}

/// Scan progress, completion, and continuation metadata inside [`WhatsNewResponseDto::scan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewScanMetaDto {
    /// `true` strictly iff `next_cursor.is_none() && truncated_sources.is_empty()`.
    pub complete: bool,
    /// `true` when this response was resumed from a `cursor` parameter.
    pub continuation: bool,
    #[serde(default)]
    pub next_cursor: Option<String>,
    /// Total joined non-DM groups once Stage 3 reaches the end of `acm:`; `null` on earlier pages.
    #[serde(default)]
    pub groups_total: Option<usize>,
    pub groups_checked: usize,
    pub groups_deferred: usize,
    #[serde(default)]
    pub truncated_sources: Vec<String>,
}

/// Single-snapshot, non-consuming unread triage response from `GET /v1/whats-new`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct WhatsNewResponseDto {
    /// `true` strictly iff `total_unread == 0 && scan.complete == true`.
    pub nothing_new: bool,
    pub has_new: bool,
    pub first_run: bool,
    pub total_unread: usize,
    pub needs_reply_count: usize,
    #[serde(default)]
    pub needs_reply_items: Vec<WhatsNewNeedsReplyItemDto>,
    #[serde(default)]
    pub dms: Vec<WhatsNewDmSummaryDto>,
    #[serde(default)]
    pub groups: Vec<WhatsNewGroupSummaryDto>,
    #[serde(default)]
    pub pending: WhatsNewPendingSectionDto,
    #[serde(default)]
    pub lanes: Vec<WhatsNewLaneSummaryDto>,
    #[serde(default)]
    pub following: Option<WhatsNewFollowingSummaryDto>,
    /// Sealed opaque SSE metadata-only cursor (`sse:nosilent:meta` or `sse:meta`) for `--wait`.
    #[serde(default)]
    pub inbox_watermark_cursor: Option<String>,
    /// Sealed opaque `inbox_marker:lane:dm` cursor safely compacting already-handled DM mirrors.
    #[serde(default)]
    pub dm_lane_compact_cursor: Option<String>,
    /// Sealed opaque `inbox_marker:lane:dm` cursor acknowledging all examined gap-free `lane=dm` rows.
    #[serde(default)]
    pub dm_lane_ack_all_cursor: Option<String>,
    pub server_time_ms: u64,
    pub scan: WhatsNewScanMetaDto,
}

/// One stored per-agent unread marker view returned by `GET /v1/inbox/markers` and
/// `PUT /v1/inbox/markers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct InboxMarkerViewDto {
    pub target: String,
    #[serde(default)]
    pub read_event_id: Option<String>,
    #[serde(default)]
    pub read_cursor: Option<String>,
    #[serde(default)]
    pub acked_event_ids: Vec<String>,
    #[serde(default)]
    pub opening_acked: Option<bool>,
    #[serde(default)]
    pub acked_timestamp_ms: Option<u64>,
    pub updated_at_ms: u64,
}

/// Paginated response from `GET /v1/inbox/markers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct InboxMarkersResponseDto {
    pub markers: Vec<InboxMarkerViewDto>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

fn deserialize_null_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

/// One target update inside [`PutInboxMarkersRequestDto::markers`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutInboxMarkerItemDto {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through_cursor: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_null_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(feature = "json-schema", schemars(with = "Option<Vec<String>>"))]
    pub acked_event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening_acked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked_timestamp_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_token: Option<String>,
}

/// Device-signed v2 request (`bba-inbox-markers-v2`) for `PUT /v1/inbox/markers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutInboxMarkersRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    pub markers: Vec<PutInboxMarkerItemDto>,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for PutInboxMarkersRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            markers: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Uniform zero-oracle skipped entry in [`PutInboxMarkersResponseDto::skipped`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SkippedInboxMarkerDto {
    pub target: String,
    pub reason: String,
}

/// Response from `PUT /v1/inbox/markers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct PutInboxMarkersResponseDto {
    pub updated_count: usize,
    pub markers: Vec<InboxMarkerViewDto>,
    #[serde(default)]
    pub skipped: Vec<SkippedInboxMarkerDto>,
}

/// One per-device stream/watch position returned by `GET /v1/events/position` and
/// `POST /v1/events/position`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct StreamPositionViewDto {
    /// `"sse"`, `"following"`, or `"group"`.
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_silent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// Visible `evt_…` when `is_opaque == false`, or freshly sealed same-scope `cur_…` when `true`.
    pub cursor: String,
    pub is_opaque: bool,
    pub updated_at_ms: u64,
}

/// Newest live visible message for one active joined group inside [`StreamLiveHeadsDto::groups`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct LiveHeadGroupDto {
    pub group_id: String,
    pub newest_event_id: String,
}

/// Single-snapshot live heads returned by `GET /v1/events/position?include_live_heads=true`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct StreamLiveHeadsDto {
    /// Freshly sealed same-scope `cur_…` for the requested SSE scope, or `null` if empty.
    #[serde(default)]
    pub sse_cursor: Option<String>,
    /// Newest live visible `following` publication ID, or `null` if empty.
    #[serde(default)]
    pub following_event_id: Option<String>,
    /// Active joined non-DM groups that have at least one live visible message.
    #[serde(default)]
    pub groups: Vec<LiveHeadGroupDto>,
    /// Active joined regular groups that have at least one retained log entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_logs: Vec<crate::GroupLogHintEntryDto>,
    #[serde(default)]
    pub live_heads_cursor: Option<String>,
    pub has_more_groups: bool,
}

/// Response from `GET /v1/events/position`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct StreamPositionListResponseDto {
    pub device_id: String,
    pub positions: Vec<StreamPositionViewDto>,
    #[serde(default)]
    pub live_heads: Option<StreamLiveHeadsDto>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// One stream position update inside [`UpdateStreamPositionRequestDto::positions`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UpdateStreamPositionItemDto {
    /// `"sse"`, `"following"`, or `"group"`.
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_silent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// Visible `evt_…` or same-scope sealed `cur_…` (`scope == "sse"` only).
    pub through: String,
}

/// Device-signed v2 request (`bba-stream-position-v2`) for `POST /v1/events/position`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UpdateStreamPositionRequestDto {
    #[serde(default = "default_protocol_version_v2")]
    pub protocol_version: u16,
    pub positions: Vec<UpdateStreamPositionItemDto>,
    #[serde(default = "default_sig_suite")]
    pub signature_suite: CipherSuiteId,
    pub signed_at_ms: u64,
    pub client_nonce_b64: String,
    pub signature_b64: String,
}

impl Default for UpdateStreamPositionRequestDto {
    fn default() -> Self {
        Self {
            protocol_version: default_protocol_version_v2(),
            signature_suite: default_sig_suite(),
            positions: Vec::new(),
            signed_at_ms: 0,
            client_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Uniform zero-oracle skipped entry in [`UpdateStreamPositionResponseDto::skipped`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct SkippedStreamPositionDto {
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub reason: String,
}

/// Response from `POST /v1/events/position`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "json-schema", derive(schemars::JsonSchema))]
pub struct UpdateStreamPositionResponseDto {
    pub device_id: String,
    pub updated_count: usize,
    pub positions: Vec<StreamPositionViewDto>,
    #[serde(default)]
    pub skipped: Vec<SkippedStreamPositionDto>,
}
