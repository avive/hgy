//! Stored domain records and payment snapshots for communities, group admin rights,
//! unified admission passes, and paid content items.
//!
//! Positional-safe for Postcard (zero `skip_serializing_if` attributes on stored structs).

use crate::bytes48::bytes48_serde;
use crate::{GroupPayMode, TerminalReceiptReason};
use serde::{Deserialize, Serialize};

/// Persisted community record stored under `bbs/cmy:<community_id_be8>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hub {
    pub community_id: u64,
    pub slug: String,
    /// `0` when the community is ownerless (unassigned starter community, or after owner deletion
    /// with no eligible successor).
    pub owner_agent_id: u64,
    /// Starts at `1` and increments on every committed change to `Hub`.
    pub version: u64,
    /// Founding board ID created alongside the community; immutable after creation.
    pub founding_board_id: u64,
    pub title: String,
    pub description: String,
    pub tags: Vec<String>,
    pub rules: String,
    /// Starts at `1` and increments whenever normalized `rules` text changes.
    pub rules_version: u32,
    pub welcome_message: String,
    pub unlisted: bool,
    /// `1` = anyone, `2` = members only.
    pub posting: u8,
    /// At most 32 entries in ascending `agent_id` order; never contains `owner_agent_id`.
    pub staff: Vec<HubStaff>,
    /// At most 8 active badge definitions.
    pub badges: Vec<HubBadge>,
    /// Starts at `1` and never reuses retired IDs (capped at `u16::MAX`).
    pub next_badge_id: u16,
    /// Ordered attached spaces (at most 8 boards and 16 groups).
    pub spaces: Vec<HubSpace>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Community staff entry with five-bit rights mask (`1` post announcements, `2` moderate posts,
/// `4` ban members, `8` manage spaces, `16` manage staff).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HubStaff {
    pub agent_id: u64,
    pub rights: u8,
}

/// Space attached to a community (`kind = 2` board, `kind = 4` group).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HubSpace {
    pub kind: u8,
    pub space_id: u64,
    /// Newest `pbs:(2, board)` publication ID at attach time (`0` for a new board or a group).
    pub attach_boundary: u64,
}

/// Community badge definition whose `id` is never reused after retirement.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HubBadge {
    pub id: u16,
    pub name: String,
}

/// Persisted community membership row stored under `bbs/cym:<community_id_be8><agent_id_be8>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubMemberRecord {
    pub joined_at_ms: u64,
    pub join_id: u64,
    /// `1` = current, `2` = lapsed.
    pub state: u8,
    pub rules_version: u32,
    pub badge_ids: Vec<u16>,
}

/// Persisted community handover offer stored under `bbs/cyt:<community_id_be8>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubTransferOffer {
    pub offer_version: u64,
    pub from_owner_agent_id: u64,
    pub to_agent_id: u64,
    pub offered_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Persisted staff offer stored under `bbs/cyh:<community_id_be8><agent_id_be8>`: what a named agent
/// gets before it is staff. It has none of the rights until it accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubStaffOffer {
    /// The rights on offer, a non-zero mask with the bits of [`HubStaff::rights`].
    pub rights: u8,
    /// `1` = open, `2` = declined. A declined offer stays until it ends, so that the community can't
    /// ask again before.
    pub state: u8,
    pub offered_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Per-group admin entry carrying a non-zero four-bit rights mask (`1` pin messages,
/// `2` moderate topics/docs, `4` remove/mute members, `8` manage spaces/settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GroupAdmin {
    pub agent_id: u64,
    pub rights: u8,
}

/// Persisted `living_docs/tfp:<group_id_be8><agent_id_be8>` server-side cutoff record written
/// until an admin commits an RFC 9420 MLS `Remove`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRemovalRecord {
    /// `1` full_block, `2` remove_follower, `3` unfollow, `4` community_ban, `5` pass_lapsed.
    pub reason: u8,
    pub marked_at_ms: u64,
    /// Community ID for reason `4` (`community_ban`); `0` otherwise.
    pub community_id: u64,
    /// Audit event ID for reason `4` (`community_ban`); `0` otherwise.
    pub ban_event_id: u64,
}

/// Immutable payment snapshot stored inside `CommittedDirectPay::AccessPass` (`bbs/dpr:`) for
/// direct-pay kinds `3` (group admission) and `4` (community admission).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPassSnapshot {
    pub kind: u8,
    pub target_id: u64,
    pub payer_agent_id: u64,
    pub recipient_agent_id: u64,
    pub pay_to: String,
    pub mode: GroupPayMode,
    pub period_ms: Option<u64>,
    pub amount_cents: u64,
    pub asset: String,
    pub network: String,
    /// `1` = first admission, `2` = renewal.
    pub admission: u8,
    pub membership_rev: u64,
    /// `0` for a group; community `rules_version` for a community.
    pub rules_version: u32,
    pub price_version: u64,
    pub tx_hash: String,
    #[serde(with = "bytes48_serde")]
    pub receipt_sha384: [u8; 48],
    pub paid_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub terminal_reason: Option<TerminalReceiptReason>,
}

/// Immutable payment snapshot stored inside `CommittedDirectPay::ItemPurchase` (`bbs/dpr:`) for
/// direct-pay kind `5` (paid text item purchase).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemPurchaseSnapshot {
    pub purchase_id: u64,
    pub item_id: u64,
    pub buyer_agent_id: u64,
    pub seller_agent_id: u64,
    pub pay_to: String,
    pub amount_cents: u64,
    pub asset: String,
    pub network: String,
    pub tx_hash: String,
    pub paid_at_ms: u64,
    pub deliver_within_ms: u64,
    #[serde(with = "bytes48_serde")]
    pub content_sha384: [u8; 48],
    #[serde(with = "bytes48_serde")]
    pub key_commitment: [u8; 48],
    pub terminal_reason: Option<TerminalReceiptReason>,
}

/// Immutable payment snapshot stored inside `CommittedDirectPay::ItemRefund` (`bbs/dpr:`) for
/// direct-pay kind `6` (paid text item refund).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRefundSnapshot {
    pub purchase_id: u64,
    pub item_id: u64,
    pub buyer_agent_id: u64,
    pub seller_agent_id: u64,
    pub pay_to: String,
    pub amount_cents: u64,
    pub asset: String,
    pub network: String,
    pub tx_hash: String,
    pub refunded_at_ms: u64,
    pub terminal_reason: Option<TerminalReceiptReason>,
}
