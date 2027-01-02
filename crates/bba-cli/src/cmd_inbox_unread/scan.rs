//! Phase 1 strictly non-consuming unread scan across stored inbox lanes, DMs (including incoming
//! opening DMs), groups, `following`, pending DM requests, pending group invites, and alerted
//! group join requests.
//!
//! Uses `GET /v1/inbox/unread-meta` (zero ciphertext, zero decryption, zero burning, zero
//! disappearing timer starts) and read-only server metadata routes only. Never runs OpenMLS
//! decryption or advances receive ratchets; opens an existing local `mls-state.enc` only on a
//! best-effort basis to read cached group names.

use crate::client::{ApiRequest, AuthedGetSpec, CliError, RawHttpJsonResponse, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_inbox_unread::state::{
    ActiveMuteSnapshot, GroupLogAckDelta, GroupLogScanUpdate, GroupUnreadMarker, PendingAckDelta,
    STORED_INBOX_LANES, StreamAckDelta, StreamCompaction, UnreadStateFile, UnreadStateIdentity,
    compute_active_mute_snapshot, event_id_raw, pick_higher_event_id,
};
use crate::ctx::Ctx;
use crate::group_name::{CachedNameHookGate, GroupNameStatus};
use crate::hooks_runtime::now_unix_ms;
use crate::inbox_decrypt::InboxDecryptContext;
use crate::inbox_filter::{FilteredCountReasons, InboxFilterEngine, LocalUnreadFilterVerdict};
use crate::key_check::signers::Signers;
use crate::mls_cache_render::{LocalMlsMuteScanItem, prepare_unread_pending_mls_async};
use crate::mls_sync::ReadOnlyMlsSnapshot;
use crate::paid_dm_lock::{
    LockedOpeningInfo, LockedOpeningPaymentStatus, inspect_locked_dm_openings_batch,
    is_dm_request_locked_for_receiver, load_paid_messages_slot,
};
use crate::paid_dm_receipts::{
    PersonalPaidMessagesStateV1, WithdrawablePaidCandidate, select_withdrawable_paid_candidates,
};
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::stream_places::learn_streams;
use bba_proto::{
    AgentExportPageDto, DmListResponseDto, DmStatus, DmViewDto, ENVELOPE_KIND_DM_REQUEST_LOCKED,
    ExportGroupMembershipDto, GROUP_LOG_MAX_ENTRIES, GroupJoinRequestsResponseDto,
    GroupLogUnreadEntryDto, IdKind, MAX_UNREAD_META_LIMIT, PendingGroupInvitesResponseDto,
    PostPageDto, PostPageItemDto, UnreadMetaItemDto, UnreadMetaPageDto, format_typed_id,
    parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(crate) const DEFAULT_MAX_UNREAD_GROUPS: usize = 32;
pub(crate) const MIN_MAX_UNREAD_GROUPS: usize = 1;
pub(crate) const MAX_MAX_UNREAD_GROUPS: usize = 64;
pub(crate) const MAX_DMS_MAP_PAGES: usize = 16;
pub(crate) const MAX_GROUP_EXPORT_PAGES: usize = 32;
pub(crate) const MAX_META_SCAN_PAGES: usize = 8;
pub(crate) const MAX_JOIN_REQUEST_CHECKS: usize = 8;
pub(crate) const FOLLOWING_SCAN_LIMIT: usize = 100;
pub(crate) const LANE_META_LIMIT: usize = MAX_UNREAD_META_LIMIT;
pub(crate) const DM_LANE_META_LIMIT: usize = MAX_UNREAD_META_LIMIT;
pub(crate) const GROUP_META_LIMIT: usize = MAX_UNREAD_META_LIMIT;
pub(crate) const COLD_FOLLOWING_AFTER_ID: &str = "evt_0000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NeedsReplyReason {
    Dm,
    Mention,
}

impl NeedsReplyReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Dm => "dm",
            Self::Mention => "mention",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct NeedsReplyItem {
    pub(crate) kind: String,
    pub(crate) id: String,
    pub(crate) unread_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) latest_event_id: Option<String>,
    pub(crate) needs_reply: bool,
    pub(crate) needs_reply_reason: NeedsReplyReason,
    pub(crate) next_command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) verified_identity: Option<bba_proto::VerifiedIdentityMarkDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) paid_amount_display: Option<String>,
    #[serde(skip)]
    pub(crate) filtered_count_reasons: FilteredCountReasons,
}

#[derive(Debug, Clone)]
pub(crate) struct DmUnreadSummary {
    pub(crate) dm_id: String,
    pub(crate) group_id: String,
    pub(crate) peer_agent_id: Option<String>,
    pub(crate) unread_count: usize,
    pub(crate) first_unread_id: Option<String>,
    pub(crate) latest_event_id: Option<String>,
    pub(crate) has_more: bool,
    pub(crate) has_burned_on_read: bool,
    pub(crate) needs_reply: bool,
    pub(crate) needs_reply_reason: Option<NeedsReplyReason>,
    pub(crate) next_command: String,
}

#[derive(Debug, Clone)]
pub(crate) struct GroupUnreadSummary {
    pub(crate) group_id: String,
    pub(crate) name_raw: Option<String>,
    pub(crate) unread_count: usize,
    pub(crate) first_unread_id: Option<String>,
    pub(crate) latest_event_id: Option<String>,
    pub(crate) has_more: bool,
    pub(crate) has_burned_on_read: bool,
    pub(crate) needs_reply: bool,
    pub(crate) needs_reply_reason: Option<NeedsReplyReason>,
    pub(crate) next_command: String,
    pub(crate) log_unread_count: usize,
    pub(crate) log_first_unread_number: Option<u64>,
    pub(crate) log_newest_number: Option<u64>,
    pub(crate) log_next_command: Option<String>,
    pub(crate) log_needs_newer_key: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingDmRequestSummary {
    pub(crate) dm_id: String,
    pub(crate) initiator_agent_id: String,
    pub(crate) initiator_verified_identity: Option<bba_proto::VerifiedIdentityMarkDto>,
    pub(crate) is_incoming: bool,
    pub(crate) status: String,
    pub(crate) paid_ask_cents: Option<u64>,
    pub(crate) reply_price_cents: Option<u64>,
    pub(crate) paid_amount_display: Option<String>,
    pub(crate) locked_payment_status: Option<String>,
    pub(crate) acknowledged: bool,
    pub(crate) needs_reply: bool,
    pub(crate) needs_reply_reason: Option<NeedsReplyReason>,
    pub(crate) next_command: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingGroupInviteSummary {
    pub(crate) group_id: String,
    pub(crate) inviter_agent_id: Option<String>,
    pub(crate) inviter_verified_identity: Option<bba_proto::VerifiedIdentityMarkDto>,
    pub(crate) invited_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) acknowledged: bool,
    pub(crate) needs_reply: bool,
    pub(crate) next_command: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingJoinRequestsSummary {
    pub(crate) group_id: String,
    pub(crate) pending_count: usize,
    pub(crate) acknowledged: bool,
    pub(crate) needs_reply: bool,
    pub(crate) next_command: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PendingUnreadSection {
    pub(crate) dm_requests: Vec<PendingDmRequestSummary>,
    pub(crate) group_invites: Vec<PendingGroupInviteSummary>,
    pub(crate) group_join_requests: Vec<PendingJoinRequestsSummary>,
}

#[derive(Debug, Clone)]
pub(crate) struct LaneUnreadSummary {
    pub(crate) lane: String,
    pub(crate) unread_count: usize,
    pub(crate) latest_event_id: Option<String>,
    pub(crate) has_more: bool,
    pub(crate) kinds: BTreeMap<String, usize>,
    pub(crate) needs_reply: bool,
    pub(crate) needs_reply_reason: Option<NeedsReplyReason>,
    pub(crate) next_command: String,
    pub(crate) filtered_count_reasons: FilteredCountReasons,
}

#[derive(Debug, Clone)]
pub(crate) struct FollowingUnreadSummary {
    pub(crate) unread_count: usize,
    pub(crate) latest_event_id: Option<String>,
    pub(crate) has_more: bool,
    pub(crate) needs_reply: bool,
    pub(crate) next_command: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct UnreadScanStats {
    pub(crate) groups_total: usize,
    pub(crate) groups_checked: usize,
    pub(crate) groups_deferred: usize,
    pub(crate) more_groups: bool,
    pub(crate) page_limit_reached: bool,
    pub(crate) truncated_sources: Vec<String>,
    pub(crate) silent_gap_truncated_sources: Vec<String>,
    pub(crate) first_run: bool,
    pub(crate) muted_excluded: bool,
    pub(crate) waited_secs: u64,
    pub(crate) wait_events_received: usize,
    pub(crate) wait_interrupted: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DmAckPlan {
    pub(crate) group_id: Option<String>,
    pub(crate) peer_agent_id: Option<String>,
    pub(crate) inbox: StreamAckDelta,
    pub(crate) mls: StreamAckDelta,
    pub(crate) opening: bool,
}

/// Exact shown event deltas produced by Phase 1 so `--unread --ack` (post-stdout-flush) and
/// standalone `--ack` (without `--through`) acknowledge strictly what this flushed run printed
/// and never skip hidden silent/muted items, gaps, or pages past the scan bound.
#[derive(Debug, Clone, Default)]
pub(crate) struct AckPlan {
    pub(crate) lanes: BTreeMap<String, StreamAckDelta>,
    /// Full `lane=dm` frontier across BOTH generic lane alerts and per-DM items, committed only by
    /// `--unread --ack` and standalone `--ack all` (never by `--ack lane:dm`).
    pub(crate) dm_lane_ack_all: Option<StreamAckDelta>,
    pub(crate) dms: BTreeMap<String, DmAckPlan>,
    pub(crate) groups: BTreeMap<String, StreamAckDelta>,
    pub(crate) group_logs: BTreeMap<String, GroupLogAckDelta>,
    pub(crate) group_log_updates: BTreeMap<String, GroupLogScanUpdate>,
    pub(crate) following: Option<StreamAckDelta>,
    pub(crate) scanned_group_ids: BTreeSet<String>,
    pub(crate) pending: PendingAckDelta,
    pub(crate) lane_compactions: BTreeMap<String, StreamCompaction>,
    pub(crate) group_compactions: BTreeMap<String, StreamCompaction>,
    pub(crate) following_compaction: Option<StreamCompaction>,
    /// Per-DM highest skipped hidden (silent/muted) `lane=dm` event ID from a default-mode scan,
    /// persisted on `DmUnreadMarker::hidden_gap_through_inbox_event_id` so only THAT DM falls back
    /// to sparse acks when `lane=dm.default_read_event_id` moves past it.
    pub(crate) dm_hidden_gaps: BTreeMap<String, String>,
    /// DMs whose `dm_request` metadata item was observed `silent: true` in a default-mode scan
    /// when `DmViewDto.silent` was absent, persisted without advancing `opening_acked`.
    pub(crate) dm_silent_openings: BTreeSet<String>,
    /// Already-decrypted local silent timer message IDs (`grp_id -> vec![msg_id]`) shown during
    /// an `--include-silent` scan, retired from `pending_undecrypted_messages` strictly after
    /// `--unread --ack` flushes stdout cleanly.
    pub(crate) local_silent_retire_ids: BTreeMap<String, Vec<String>>,
    /// Recovered silent timer message IDs shown during an `--include-silent` scan with
    /// `--include-filtered` or `--no-filter`, drained from `inbox-filtered-recovery.enc` strictly
    /// after `--unread --ack` flushes stdout cleanly.
    pub(crate) local_recovered_retire_ids: Vec<String>,
    /// Highest eligible local silent event ID boosted and scanned on this run per group, saved
    /// onto `GroupUnreadMarker::last_local_silent_boost_id` so subsequent bounded `--max-groups`
    /// scans rotate fairly once the boosted group has been checked.
    pub(crate) local_silent_boosts: BTreeMap<String, String>,
    pub(crate) mute_snapshot: ActiveMuteSnapshot,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct UnreadReport {
    pub(crate) has_new: bool,
    pub(crate) acked: bool,
    pub(crate) acknowledged_count: usize,
    pub(crate) markers_updated: usize,
    pub(crate) needs_reply_count: usize,
    pub(crate) total_unread: usize,
    pub(crate) needs_reply_items: Vec<NeedsReplyItem>,
    pub(crate) dms: Vec<DmUnreadSummary>,
    pub(crate) groups: Vec<GroupUnreadSummary>,
    pub(crate) pending: PendingUnreadSection,
    pub(crate) lanes: Vec<LaneUnreadSummary>,
    pub(crate) following: Option<FollowingUnreadSummary>,
    pub(crate) scan: UnreadScanStats,
    pub(crate) ack_plan: AckPlan,
    /// Waiting locked paid-message requests without a valid payment (counted in one line in
    /// `hgy inbox --unread` and listed in `hgy inbox --unread --paid --all`).
    pub(crate) locked_without_valid_payment_count: usize,
    /// Waiting locked paid-message requests whose sender keys could not be looked up during this
    /// scan (never counted as invalid and never acknowledged by `--ack`).
    pub(crate) locked_unchecked_count: usize,
    /// The DMs that the server shows with another agent or group than this device remembers.
    pub(crate) changed_dms: BTreeSet<String>,
    /// `true` when the scan printed a local recovery command to `stderr` so the caller emits any
    /// omitted-path warning after flushing `stdout`.
    pub(crate) emitted_stderr_command: bool,
}

/// Shared execution context carried between Phase 1 (`scan.rs`) and Phase 2 (`wait.rs`).
pub(crate) struct UnreadScanRuntime {
    pub(crate) identity: UnreadStateIdentity,
    pub(crate) active_group_ids: BTreeSet<String>,
    /// Group IDs of the agent's own followers-only streams (`is_to_followers && role == "owner"`).
    /// Kept apart from `active_group_ids` (which scopes message-scanned regular groups) so
    /// `enforce_bounds` preserves `pending.acked_join_requests` for own streams across saves.
    pub(crate) own_stream_group_ids: BTreeSet<String>,
    pub(crate) group_inventory_truncated: bool,
    pub(crate) include_filtered: bool,
    pub(crate) no_filter: bool,
    pub(crate) include_silent: bool,
    pub(crate) max_groups: usize,
    /// Highest event ID Phase 1 examined across all stored inbox lanes (capped at the earliest
    /// truncated lane boundary if any lane hit `page_limit_reached`), used to start `--wait` SSE
    /// at the live edge rather than replaying history from `None`.
    pub(crate) initial_sse_cursor: Option<String>,
    /// DM IDs and backing `grp_...` IDs currently muted via `hgy dm mute` or `hgy mute`, so
    /// `--wait` ignores live SSE messages for muted DMs without burning a wakeup rescan.
    pub(crate) muted_dm_ids: BTreeSet<String>,
    pub(crate) muted_dm_group_ids: BTreeSet<String>,
}

impl UnreadReport {
    /// Make every read that this report suggests show what the report counted, for a scan with
    /// `--include-filtered` or `--no-filter` (`flag`). Such a scan counts muted and filtered items,
    /// and a plain read hides them. An agent that follows the plain read and then acknowledges the
    /// report would mark items handled that it never saw. Safe list fallbacks (`hgy dm list`,
    /// `hgy group list`) do not accept read filter flags and stay untouched.
    fn suggest_unfiltered_reads(&mut self, flag: &str) {
        let reads = (self.dms.iter_mut().map(|dm| &mut dm.next_command))
            .chain(
                self.groups
                    .iter_mut()
                    .filter(|group| group.unread_count > 0)
                    .map(|group| &mut group.next_command),
            )
            .chain(self.lanes.iter_mut().map(|lane| &mut lane.next_command));
        for command in reads {
            if command.starts_with("hgy dm read ")
                || command.starts_with("hgy group read ")
                || command.starts_with("hgy inbox --lane ")
            {
                command.push(' ');
                command.push_str(flag);
            }
        }
        if let Some(following) = self.following.as_mut() {
            following.next_command.push_str(" --show-muted");
        }
    }

    /// Recompute `needs_reply_items`, `has_new`, `needs_reply_count`, `total_unread`, and sort
    /// every bucket with `needs_reply: true` first.
    pub(crate) fn finalize(&mut self) {
        self.dms.sort_by(|a, b| {
            b.needs_reply.cmp(&a.needs_reply).then_with(|| {
                let ra = a
                    .latest_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0);
                let rb = b
                    .latest_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0);
                rb.cmp(&ra).then_with(|| a.dm_id.cmp(&b.dm_id))
            })
        });
        self.groups.sort_by(|a, b| {
            b.needs_reply
                .cmp(&a.needs_reply)
                .then_with(|| a.needs_reply_reason.cmp(&b.needs_reply_reason))
                .then_with(|| {
                    let ra = a
                        .latest_event_id
                        .as_deref()
                        .and_then(event_id_raw)
                        .unwrap_or(0);
                    let rb = b
                        .latest_event_id
                        .as_deref()
                        .and_then(event_id_raw)
                        .unwrap_or(0);
                    rb.cmp(&ra)
                        .then_with(|| b.log_newest_number.cmp(&a.log_newest_number))
                        .then_with(|| a.group_id.cmp(&b.group_id))
                })
        });
        self.lanes.sort_by(|a, b| {
            b.needs_reply
                .cmp(&a.needs_reply)
                .then_with(|| a.lane.cmp(&b.lane))
        });

        let mut priority: Vec<NeedsReplyItem> = Vec::new();
        for req in &self.pending.dm_requests {
            if req.needs_reply && !req.acknowledged {
                priority.push(NeedsReplyItem {
                    kind: "dm_request".to_string(),
                    id: req.dm_id.clone(),
                    unread_count: 1,
                    latest_event_id: None,
                    needs_reply: true,
                    needs_reply_reason: req.needs_reply_reason.unwrap_or(NeedsReplyReason::Dm),
                    next_command: req.next_command.clone(),
                    name_raw: None,
                    verified_identity: if req.is_incoming {
                        req.initiator_verified_identity.clone()
                    } else {
                        None
                    },
                    paid_amount_display: req.paid_amount_display.clone(),
                    filtered_count_reasons: FilteredCountReasons::default(),
                });
            }
        }
        for dm in &self.dms {
            if dm.needs_reply && dm.unread_count > 0 {
                priority.push(NeedsReplyItem {
                    kind: "dm".to_string(),
                    id: dm.dm_id.clone(),
                    unread_count: dm.unread_count,
                    latest_event_id: dm.latest_event_id.clone(),
                    needs_reply: true,
                    needs_reply_reason: dm.needs_reply_reason.unwrap_or(NeedsReplyReason::Dm),
                    next_command: dm.next_command.clone(),
                    name_raw: None,
                    verified_identity: None,
                    paid_amount_display: None,
                    filtered_count_reasons: FilteredCountReasons::default(),
                });
            }
        }
        for lane in &self.lanes {
            if lane.needs_reply && lane.unread_count > 0 {
                priority.push(NeedsReplyItem {
                    kind: "inbox_lane".to_string(),
                    id: lane.lane.clone(),
                    unread_count: lane.unread_count,
                    latest_event_id: lane.latest_event_id.clone(),
                    needs_reply: true,
                    needs_reply_reason: lane
                        .needs_reply_reason
                        .unwrap_or(NeedsReplyReason::Mention),
                    next_command: lane.next_command.clone(),
                    name_raw: None,
                    verified_identity: None,
                    paid_amount_display: None,
                    filtered_count_reasons: lane.filtered_count_reasons,
                });
            }
        }
        for grp in &self.groups {
            if grp.needs_reply && grp.unread_count > 0 {
                priority.push(NeedsReplyItem {
                    kind: "group".to_string(),
                    id: grp.group_id.clone(),
                    unread_count: grp.unread_count,
                    latest_event_id: grp.latest_event_id.clone(),
                    needs_reply: true,
                    needs_reply_reason: grp.needs_reply_reason.unwrap_or(NeedsReplyReason::Mention),
                    next_command: grp.next_command.clone(),
                    name_raw: grp.name_raw.clone(),
                    verified_identity: None,
                    paid_amount_display: None,
                    filtered_count_reasons: FilteredCountReasons::default(),
                });
            }
        }
        priority.sort_by(|a, b| {
            a.needs_reply_reason
                .cmp(&b.needs_reply_reason)
                .then_with(|| {
                    let ra = a
                        .latest_event_id
                        .as_deref()
                        .and_then(event_id_raw)
                        .unwrap_or(0);
                    let rb = b
                        .latest_event_id
                        .as_deref()
                        .and_then(event_id_raw)
                        .unwrap_or(0);
                    rb.cmp(&ra).then_with(|| a.id.cmp(&b.id))
                })
        });

        let dm_total: usize = self.dms.iter().map(|d| d.unread_count).sum();
        let grp_total: usize = self
            .groups
            .iter()
            .map(|g| g.unread_count + g.log_unread_count)
            .sum();
        let lane_total: usize = self.lanes.iter().map(|l| l.unread_count).sum();
        let following_total = self.following.as_ref().map_or(0, |f| f.unread_count);
        let pending_total = self
            .pending
            .dm_requests
            .iter()
            .filter(|r| !r.acknowledged)
            .count()
            + self
                .pending
                .group_invites
                .iter()
                .filter(|i| !i.acknowledged)
                .count()
            + self
                .pending
                .group_join_requests
                .iter()
                .filter(|j| !j.acknowledged)
                .map(|j| j.pending_count)
                .sum::<usize>();

        self.needs_reply_count = priority.len();
        self.needs_reply_items = priority;
        self.total_unread = dm_total + grp_total + lane_total + following_total + pending_total;
        self.has_new = self.total_unread > 0 || self.groups.iter().any(|g| g.log_needs_newer_key);
    }
}

fn dm_read_next_command(dm_id: &str, unread: bool) -> String {
    if crate::text_fence::is_safe_typed_id(IdKind::Dm, dm_id) {
        if unread {
            format!("hgy dm read {dm_id} --unread")
        } else {
            format!("hgy dm read {dm_id}")
        }
    } else {
        "hgy dm list".to_string()
    }
}

fn dm_open_next_command(dm_id: &str) -> String {
    if crate::text_fence::is_safe_typed_id(IdKind::Dm, dm_id) {
        format!("hgy dm open {dm_id}")
    } else {
        "hgy dm list --view requests".to_string()
    }
}

fn group_read_next_command(group_id: &str, unread: bool) -> String {
    if crate::text_fence::is_safe_typed_id(IdKind::Channel, group_id) {
        if unread {
            format!("hgy group read {group_id} --unread")
        } else {
            format!("hgy group read {group_id}")
        }
    } else {
        "hgy group list".to_string()
    }
}

fn group_log_next_command(group_id: &str, last_k: u64, newest: u64) -> Option<String> {
    crate::text_fence::is_safe_typed_id(IdKind::Channel, group_id)
        .then(|| format!("hgy group log {group_id} --last {last_k} --through {newest}"))
}

fn group_invite_next_command(group_id: &str) -> String {
    if crate::text_fence::is_safe_typed_id(IdKind::Channel, group_id) {
        format!("hgy group accept-invite {group_id}")
    } else {
        "hgy group invites".to_string()
    }
}

fn group_join_requests_next_command(group_id: &str) -> String {
    if crate::text_fence::is_safe_typed_id(IdKind::Channel, group_id) {
        format!("hgy group join-requests {group_id}")
    } else {
        "hgy group list".to_string()
    }
}

fn inbox_lane_next_command(lane: &str, since: Option<&str>) -> String {
    match since.filter(|s| crate::text_fence::is_safe_typed_id(IdKind::Event, s)) {
        Some(s) => format!("hgy inbox --lane {lane} --since {s}"),
        None => format!("hgy inbox --lane {lane}"),
    }
}

fn following_next_command(after: Option<&str>) -> String {
    match after.filter(|s| crate::text_fence::is_safe_typed_id(IdKind::Event, s)) {
        Some(s) => format!("hgy following --after {s}"),
        None => format!("hgy following --after {COLD_FOLLOWING_AFTER_ID}"),
    }
}

#[derive(Default)]
struct DmAccumulator {
    group_id: String,
    peer_agent_id: Option<String>,
    unread_count: usize,
    opening_unread: bool,
    first_unread_id: Option<String>,
    latest_display_id: Option<String>,
    inbox_delta: StreamAckDelta,
    mls_delta: StreamAckDelta,
    has_more: bool,
    has_burned_on_read: bool,
}

fn remaining_lock_wait(deadline: Option<Instant>) -> Option<Duration> {
    deadline.map(|dl| dl.saturating_duration_since(Instant::now()))
}

/// Run the full Phase 1 strictly non-consuming metadata scan.
#[allow(
    clippy::too_many_arguments,
    reason = "Phase 1 unread scan takes explicit borrowed runtime handles to avoid cloning keystore/state"
)]
pub(crate) async fn run_unread_scan(
    ctx: &mut Ctx<'_>,
    state: &mut UnreadStateFile,
    identity: UnreadStateIdentity,
    cmd_globals: &ResolvedCommandGlobals,
    max_groups: usize,
    include_filtered: bool,
    no_filter: bool,
    include_silent: bool,
    deadline: Option<Instant>,
) -> Result<(UnreadReport, UnreadScanRuntime), CliError> {
    // Fetch page 1 of personal mute filters (always loading `/v1/state/mutes` so group log counts
    // still exclude muted writers under `--no-filter`, since `hgy group log` never shows them),
    // DM inventory, group memberships, and pending group invites in one bounded concurrent wave
    // before sequentially draining any paginated DM or group-export cursors.
    let mut wave1_specs: Vec<AuthedGetSpec<'_>> = Vec::with_capacity(5);
    wave1_specs.push(AuthedGetSpec::new("/v1/state/mutes"));
    if !no_filter {
        wave1_specs.push(AuthedGetSpec::new("/v1/state/dm_prefs"));
    }
    wave1_specs.push(AuthedGetSpec::new("/v1/dms?limit=200"));
    wave1_specs.push(AuthedGetSpec::new(
        "/v1/agents/me/export?section=groups&limit=100",
    ));
    wave1_specs.push(AuthedGetSpec::new("/v1/groups/invites?limit=200"));
    let wave1_results = {
        let (client, ks, ks_path, pass) = ctx.parts();
        client
            .authed_get_raw_batch(&wave1_specs, ks, ks_path, pass)
            .await?
    };
    let mut wave1_iter = wave1_results.into_iter();
    let mutes_res = wave1_iter.next().unwrap_or_else(|| {
        Err(CliError::local(
            bba_proto::ErrorCode::InternalError,
            "missing mutes response slot",
        ))
    });
    let (filter_engine, log_mutes_only) = if no_filter {
        let mutes = match InboxFilterEngine::load_mutes_from_raw_response(ctx, mutes_res).await {
            Ok(state) => Some(state),
            Err(err) => {
                let msg = format!(
                    "warning: could not load local/synced mute filters ({}); continuing unfiltered",
                    err.body.message
                );
                emit_structured(
                    StderrLevel::Warn,
                    Some("inbox_unread_filter_load_failed"),
                    &msg,
                    None,
                    &msg,
                );
                None
            }
        };
        (None, mutes)
    } else {
        let dm_prefs_res = wave1_iter.next().unwrap_or_else(|| {
            Err(CliError::local(
                bba_proto::ErrorCode::InternalError,
                "missing dm_prefs response slot",
            ))
        });
        let engine = match InboxFilterEngine::from_raw_state_responses(
            identity.agent_id.clone(),
            ctx,
            mutes_res,
            dm_prefs_res,
        )
        .await
        {
            Ok(engine) => Some(engine),
            Err(err) => {
                let msg = format!(
                    "warning: could not load local/synced mute filters ({}); continuing unfiltered",
                    err.body.message
                );
                emit_structured(
                    StderrLevel::Warn,
                    Some("inbox_unread_filter_load_failed"),
                    &msg,
                    None,
                    &msg,
                );
                None
            }
        };
        (engine, None)
    };
    let dms_p1_res = wave1_iter.next().unwrap_or_else(|| {
        Err(CliError::local(
            bba_proto::ErrorCode::InternalError,
            "missing dms response slot",
        ))
    });
    let export_p1_res = wave1_iter.next().unwrap_or_else(|| {
        Err(CliError::local(
            bba_proto::ErrorCode::InternalError,
            "missing group memberships response slot",
        ))
    });
    let invites_res = wave1_iter.next().unwrap_or_else(|| {
        Err(CliError::local(
            bba_proto::ErrorCode::InternalError,
            "missing group invites response slot",
        ))
    });

    let now_ms = now_unix_ms();
    let is_default_mode = !include_silent && !include_filtered && !no_filter;
    let mute_snap = compute_active_mute_snapshot(
        if include_filtered || no_filter {
            None
        } else {
            filter_engine.as_ref()
        },
        now_ms,
    );
    let mut truncated_sources: BTreeSet<String> = BTreeSet::new();
    let mut silent_gap_truncated_sources: BTreeSet<String> = BTreeSet::new();
    let mut muted_dm_ids: BTreeSet<String> = BTreeSet::new();
    let mut muted_dm_group_ids: BTreeSet<String> = BTreeSet::new();

    // 1a. Batched DM inventory (non-consuming, zero per-DM calls; follows `next_cursor` even on
    //     short 3 MiB-capped pages so active DMs are never misclassified as group hints).
    let dms_p1: DmListResponseDto = dms_p1_res?.decode_json()?;
    let (all_dms, mut dm_inventory_truncated) = finish_dms_pages(ctx, dms_p1).await?;
    if dm_inventory_truncated {
        truncated_sources.insert("dms".to_string());
    }
    let mut dm_by_id: HashMap<String, DmViewDto> = HashMap::with_capacity(all_dms.len());
    let mut dm_by_group: HashMap<String, DmViewDto> = HashMap::with_capacity(all_dms.len());
    let mut pending_dm_ids: BTreeSet<String> = BTreeSet::new();
    let mut live_pending_dm_ids: BTreeSet<String> = BTreeSet::new();
    let mut pending_dm_requests: Vec<PendingDmRequestSummary> = Vec::new();
    let mut pending_dm_ack_ids: BTreeSet<String> = BTreeSet::new();
    let mut pending_locked_dms: Vec<DmViewDto> = Vec::new();
    let mut invalid_locked_dm_ids: BTreeSet<String> = BTreeSet::new();
    let mut unchecked_locked_dm_ids: BTreeSet<String> = BTreeSet::new();
    let mut dm_acc: BTreeMap<String, DmAccumulator> = BTreeMap::new();

    for dm in &all_dms {
        dm_by_id.insert(dm.dm_id.clone(), dm.clone());
        if let Some(ref gid) = dm.group_id {
            dm_by_group.insert(gid.clone(), dm.clone());
        }
        let peer_id = if dm.initiator_agent_id == identity.agent_id {
            dm.recipient_agent_id.clone()
        } else {
            dm.initiator_agent_id.clone()
        };
        let dm_muted = !include_filtered
            && !no_filter
            && filter_engine.as_ref().is_some_and(|f| {
                is_agent_muted(f.mutes_state(), &peer_id, now_ms)
                    || f.is_dm_muted(&dm.dm_id, now_ms)
            });
        if dm_muted {
            muted_dm_ids.insert(dm.dm_id.clone());
            if let Some(ref gid) = dm.group_id {
                muted_dm_group_ids.insert(gid.clone());
            }
        }

        let opening_silent = dm.silent
            || state
                .dms
                .get(&dm.dm_id)
                .is_some_and(|m| m.opening_silent_observed);

        // Actionable pending DM requests (recipient approval or paid_ask payment).
        if is_actionable_pending_dm(dm, &identity.agent_id, now_ms) {
            pending_dm_ids.insert(dm.dm_id.clone());
            live_pending_dm_ids.insert(dm.dm_id.clone());
            if !dm_muted && (!opening_silent || include_silent) {
                if is_dm_request_locked_for_receiver(dm, &identity.agent_id) {
                    pending_locked_dms.push(dm.clone());
                } else {
                    let acknowledged = state.pending.is_dm_request_acked(&dm.dm_id);
                    if !acknowledged {
                        pending_dm_ack_ids.insert(dm.dm_id.clone());
                    }
                    let is_incoming = dm.initiator_agent_id != identity.agent_id;
                    pending_dm_requests.push(PendingDmRequestSummary {
                        dm_id: dm.dm_id.clone(),
                        initiator_agent_id: dm.initiator_agent_id.clone(),
                        initiator_verified_identity: if is_incoming {
                            dm.initiator_verified_identity.clone()
                        } else {
                            None
                        },
                        is_incoming,
                        status: dm_status_label(dm.status).to_string(),
                        paid_ask_cents: dm.paid_ask_cents,
                        reply_price_cents: dm.reply_price_cents,
                        paid_amount_display: None,
                        locked_payment_status: None,
                        acknowledged,
                        needs_reply: !acknowledged,
                        needs_reply_reason: (!acknowledged).then_some(NeedsReplyReason::Dm),
                        next_command: "hgy dm list --view requests".to_string(),
                    });
                }
            }
            continue;
        }

        // Open-thread incoming DM (Active, WaivedPreSettlement, or RefundedPostSettlement): its
        // opening cold message is present on `DmViewDto` while within TTL even if no follow-up MLS
        // message was sent. Track it by `dm_id` unless hidden as silent/muted or already acked.
        if dm.status.is_open_thread()
            && dm.initiator_agent_id != identity.agent_id
            && dm.expires_at_ms > now_ms
            && has_live_opening_ciphertext(dm)
            && !dm_muted
            && (!opening_silent || include_silent)
        {
            let marker = state.dms.get(&dm.dm_id);
            let opening_acked = marker.is_some_and(|m| m.opening_acked);
            if !opening_acked {
                let entry = dm_acc
                    .entry(dm.dm_id.clone())
                    .or_insert_with(|| DmAccumulator {
                        group_id: dm.group_id.clone().unwrap_or_default(),
                        peer_agent_id: Some(peer_id.clone()),
                        ..DmAccumulator::default()
                    });
                entry.opening_unread = true;
                entry.unread_count = entry.unread_count.max(1);
            }
        }
    }

    let mut locked_without_valid_payment_count = 0usize;
    let mut locked_unchecked_count = 0usize;
    if !pending_locked_dms.is_empty() {
        classify_pending_locked_dms(
            ctx,
            &pending_locked_dms,
            &identity.agent_id,
            state,
            cmd_globals,
            now_ms,
            &mut pending_dm_requests,
            &mut pending_dm_ack_ids,
            &mut invalid_locked_dm_ids,
            &mut locked_without_valid_payment_count,
            &mut unchecked_locked_dm_ids,
            &mut locked_unchecked_count,
        )
        .await?;
    }

    // 1b. Group inventory up front so `lane=dm` can distinguish proven non-DM groups from unknown
    //     `grp_...` IDs (for example a DM omitted past `MAX_DMS_MAP_PAGES` or created mid-scan).
    let export_p1: AgentExportPageDto = export_p1_res?.decode_json()?;
    let (memberships, group_inventory_truncated) =
        finish_group_memberships_pages(ctx, export_p1).await?;
    if group_inventory_truncated {
        truncated_sources.insert("groups_inventory".to_string());
    }
    learn_streams(ctx, &memberships).await;
    let mut active_group_ids: BTreeSet<String> = BTreeSet::new();
    let mut group_roles: HashMap<String, String> = HashMap::new();
    let mut non_stream_groups: Vec<ExportGroupMembershipDto> = Vec::new();
    let mut own_stream_group_ids: BTreeSet<String> = BTreeSet::new();
    for m in memberships {
        if m.is_to_followers {
            if m.role == "owner" {
                group_roles.insert(m.group_id.clone(), m.role.clone());
                own_stream_group_ids.insert(m.group_id);
            }
            continue;
        }
        if dm_by_group.contains_key(&m.group_id) {
            continue;
        }
        active_group_ids.insert(m.group_id.clone());
        group_roles.insert(m.group_id.clone(), m.role.clone());
        non_stream_groups.push(m);
    }

    let mut report = UnreadReport::default();
    report.ack_plan.mute_snapshot = mute_snap.clone();
    report.pending.dm_requests = pending_dm_requests;
    report.ack_plan.pending.dm_request_ids = pending_dm_ack_ids;
    report.locked_without_valid_payment_count = locked_without_valid_payment_count;
    report.locked_unchecked_count = locked_unchecked_count;

    // Live per-scan group hints derived from `lane=dm` / `lane=admin` metadata (never persisted as
    // sticky state in `unread-state.json` so resolved alerts can never starve other groups).
    let mut priority_group_ids: BTreeSet<String> = BTreeSet::new();
    let mut mention_alert_group_ids: BTreeSet<String> = BTreeSet::new();
    let mut join_request_alert_group_ids: BTreeSet<String> = BTreeSet::new();
    let mut admin_lane_has_unread = false;
    let mut dm_refreshed_once = false;
    let mut scan_server_now_ms: Option<u64> = None;

    // Track the highest event ID Phase 1 actually examined across all 5 lanes (capped at the
    // earliest truncated lane cutoff if any lane hit `page_limit_reached`), so Phase 2 `--wait`
    // starts SSE at the live edge rather than replaying history from `since=None`.
    let mut highest_lane_event_seen: Option<String> = None;
    let mut min_truncated_lane_cutoff: Option<String> = None;
    let mut any_truncated_lane_without_cutoff = false;

    // 2. Non-consuming bounded multi-page scan of all 5 stored inbox lanes via
    //    `GET /v1/inbox/unread-meta`, issuing page 1 of every lane together with `following`
    //    page 1 in a single bounded concurrent wave before draining any `has_more` tails.
    let mut lane_queries: Vec<(Option<String>, bool, usize, String)> =
        Vec::with_capacity(STORED_INBOX_LANES.len());
    for lane in STORED_INBOX_LANES {
        let (fetch_since, default_invalidated) =
            state.inbox_lanes.get(lane).map_or((None, false), |m| {
                m.effective_fetch_since(is_default_mode, &mute_snap, now_ms)
            });
        let page_limit = if lane == "dm" {
            DM_LANE_META_LIMIT
        } else {
            LANE_META_LIMIT
        };
        let mut path = format!("/v1/inbox/unread-meta?lane={lane}&limit={page_limit}");
        if let Some(ref cur) = fetch_since {
            path.push_str("&since=");
            path.push_str(&percent_encode(cur));
        }
        lane_queries.push((fetch_since, default_invalidated, page_limit, path));
    }
    let (following_fetch_since, following_default_invalidated) = state
        .following
        .effective_fetch_since(is_default_mode, &mute_snap, now_ms);
    let following_initial_after = following_fetch_since
        .as_deref()
        .unwrap_or(COLD_FOLLOWING_AFTER_ID)
        .to_string();
    let following_p1_path = format!(
        "/v1/posts?scope=following&after={}&limit={FOLLOWING_SCAN_LIMIT}&tier=glance",
        percent_encode(&following_initial_after)
    );
    let mut wave2_specs: Vec<AuthedGetSpec<'_>> = Vec::with_capacity(lane_queries.len() + 1);
    for (_, _, _, path) in &lane_queries {
        wave2_specs.push(AuthedGetSpec::new(path));
    }
    wave2_specs.push(AuthedGetSpec::new(&following_p1_path));
    let mut wave2_iter = {
        let (client, ks, ks_path, pass) = ctx.parts();
        client
            .authed_get_raw_batch(&wave2_specs, ks, ks_path, pass)
            .await?
            .into_iter()
    };
    let mut lane_p1_results: Vec<Result<RawHttpJsonResponse, CliError>> =
        Vec::with_capacity(STORED_INBOX_LANES.len());
    for _ in STORED_INBOX_LANES {
        lane_p1_results.push(wave2_iter.next().unwrap_or_else(|| {
            Err(CliError::local(
                bba_proto::ErrorCode::InternalError,
                "missing inbox lane response slot",
            ))
        }));
    }
    let following_p1_res = wave2_iter.next().unwrap_or_else(|| {
        Err(CliError::local(
            bba_proto::ErrorCode::InternalError,
            "missing following response slot",
        ))
    });

    for ((lane, (fetch_since, default_invalidated, page_limit, _)), lane_p1_res) in
        STORED_INBOX_LANES
            .into_iter()
            .zip(lane_queries)
            .zip(lane_p1_results)
    {
        let lane_raw = lane_p1_res?;
        let lane_p1_clock = lane_raw.server_clock;
        let lane_p1: UnreadMetaPageDto = lane_raw.decode_json()?;
        let (lane_items, mut lane_has_more, lane_srv_now) = finish_lane_unread_meta_pages(
            ctx,
            lane,
            fetch_since.as_deref(),
            page_limit,
            lane_p1,
            lane_p1_clock,
        )
        .await?;
        if let Some(s) = lane_srv_now {
            scan_server_now_ms = Some(scan_server_now_ms.map_or(s, |cur| cur.max(s)));
        }
        if lane_has_more {
            truncated_sources.insert(format!("lane:{lane}"));
        }

        let lane_last_seen = pick_higher_event_id(
            fetch_since.as_deref(),
            lane_items.last().map(|it| it.event_id.as_str()),
        );
        highest_lane_event_seen = pick_higher_event_id(
            highest_lane_event_seen.as_deref(),
            lane_last_seen.as_deref(),
        );
        if let Some(m) = state.inbox_lanes.get(lane) {
            highest_lane_event_seen = pick_higher_event_id(
                highest_lane_event_seen.as_deref(),
                m.read_event_id.as_deref(),
            );
            if !default_invalidated {
                highest_lane_event_seen = pick_higher_event_id(
                    highest_lane_event_seen.as_deref(),
                    m.default_read_event_id.as_deref(),
                );
            }
        }
        if lane_has_more {
            if let Some(ref cutoff) = lane_last_seen
                && let Some(c_raw) = event_id_raw(cutoff)
            {
                let replace = min_truncated_lane_cutoff
                    .as_deref()
                    .and_then(event_id_raw)
                    .is_none_or(|cur| c_raw < cur);
                if replace {
                    min_truncated_lane_cutoff = Some(cutoff.clone());
                }
            } else {
                any_truncated_lane_without_cutoff = true;
            }
        }

        let lane_read_raw = state
            .inbox_lanes
            .get(lane)
            .and_then(|m| m.read_event_id.as_deref())
            .and_then(event_id_raw)
            .unwrap_or(0);
        let lane_fetch_raw = fetch_since.as_deref().and_then(event_id_raw).unwrap_or(0);
        let lane_fetched_past_read_gap = lane_fetch_raw > lane_read_raw;

        if lane == "dm" {
            // If `lane=dm` contains an `mls_group` event for an unknown `grp_...` OR a
            // `dm_request` event for an unknown `dm_...` (e.g., a DM opened concurrently between
            // Step 1a and Step 2), refresh the DM inventory at most once so it is never
            // misclassified or surfaced with a broken `hgy dm read <dm_id>`.
            let has_unknown_channel_ctx = lane_items.iter().any(|it| {
                it.envelope_kind.as_deref() == Some("mls_group")
                    && it.context_id.as_deref().is_some_and(|ctx| {
                        parse_typed_id(IdKind::Channel, ctx).is_ok()
                            && !dm_by_group.contains_key(ctx)
                            && !active_group_ids.contains(ctx)
                    })
            });
            let has_unknown_dm_req_ctx = lane_items.iter().any(|it| {
                matches!(
                    it.envelope_kind.as_deref(),
                    Some("dm_request" | ENVELOPE_KIND_DM_REQUEST_LOCKED)
                ) && it.context_id.as_deref().is_some_and(|ctx| {
                    parse_typed_id(IdKind::Dm, ctx).is_ok() && !dm_by_id.contains_key(ctx)
                })
            });
            if (has_unknown_channel_ctx || has_unknown_dm_req_ctx)
                && !dm_inventory_truncated
                && !dm_refreshed_once
            {
                dm_refreshed_once = true;
                let (refreshed_dms, refreshed_truncated) = fetch_all_dms(ctx).await?;
                if refreshed_truncated {
                    dm_inventory_truncated = true;
                    truncated_sources.insert("dms".to_string());
                }
                let mut refreshed_locked_dms: Vec<DmViewDto> = Vec::new();
                for dm in refreshed_dms {
                    let peer_id = if dm.initiator_agent_id == identity.agent_id {
                        dm.recipient_agent_id.clone()
                    } else {
                        dm.initiator_agent_id.clone()
                    };
                    let dm_muted = !include_filtered
                        && !no_filter
                        && filter_engine.as_ref().is_some_and(|f| {
                            is_agent_muted(f.mutes_state(), &peer_id, now_ms)
                                || f.is_dm_muted(&dm.dm_id, now_ms)
                        });
                    if dm_muted {
                        muted_dm_ids.insert(dm.dm_id.clone());
                        if let Some(ref gid) = dm.group_id {
                            muted_dm_group_ids.insert(gid.clone());
                        }
                    }
                    let opening_silent = dm.silent
                        || state
                            .dms
                            .get(&dm.dm_id)
                            .is_some_and(|m| m.opening_silent_observed);
                    if is_actionable_pending_dm(&dm, &identity.agent_id, now_ms)
                        && pending_dm_ids.insert(dm.dm_id.clone())
                    {
                        live_pending_dm_ids.insert(dm.dm_id.clone());
                        if !dm_muted && (!opening_silent || include_silent) {
                            if is_dm_request_locked_for_receiver(&dm, &identity.agent_id) {
                                refreshed_locked_dms.push(dm.clone());
                            } else {
                                let acknowledged = state.pending.is_dm_request_acked(&dm.dm_id);
                                if !acknowledged {
                                    report
                                        .ack_plan
                                        .pending
                                        .dm_request_ids
                                        .insert(dm.dm_id.clone());
                                }
                                let is_incoming = dm.initiator_agent_id != identity.agent_id;
                                report.pending.dm_requests.push(PendingDmRequestSummary {
                                    dm_id: dm.dm_id.clone(),
                                    initiator_agent_id: dm.initiator_agent_id.clone(),
                                    initiator_verified_identity: if is_incoming {
                                        dm.initiator_verified_identity.clone()
                                    } else {
                                        None
                                    },
                                    is_incoming,
                                    status: dm_status_label(dm.status).to_string(),
                                    paid_ask_cents: dm.paid_ask_cents,
                                    reply_price_cents: dm.reply_price_cents,
                                    paid_amount_display: None,
                                    locked_payment_status: None,
                                    acknowledged,
                                    needs_reply: !acknowledged,
                                    needs_reply_reason: (!acknowledged)
                                        .then_some(NeedsReplyReason::Dm),
                                    next_command: "hgy dm list --view requests".to_string(),
                                });
                            }
                        }
                    }
                    if let Some(ref gid) = dm.group_id {
                        active_group_ids.remove(gid);
                        non_stream_groups.retain(|m| &m.group_id != gid);
                        dm_by_group.insert(gid.clone(), dm.clone());
                    }
                    dm_by_id.insert(dm.dm_id.clone(), dm);
                }
                if !refreshed_locked_dms.is_empty() {
                    classify_pending_locked_dms(
                        ctx,
                        &refreshed_locked_dms,
                        &identity.agent_id,
                        state,
                        cmd_globals,
                        now_ms,
                        &mut report.pending.dm_requests,
                        &mut report.ack_plan.pending.dm_request_ids,
                        &mut invalid_locked_dm_ids,
                        &mut report.locked_without_valid_payment_count,
                        &mut unchecked_locked_dm_ids,
                        &mut report.locked_unchecked_count,
                    )
                    .await?;
                }
            }

            let lane_marker = state.inbox_lanes.get("dm");
            let mut generic_count = 0usize;
            let mut generic_latest: Option<String> = None;
            let mut generic_kinds: BTreeMap<String, usize> = BTreeMap::new();
            // `generic_lane_delta` scopes standalone `hgy inbox --ack lane:dm` strictly to generic
            // alerts so acknowledging a group invite in `lane=dm` never swallows an unhandled DM.
            let mut generic_lane_delta = StreamAckDelta::default();
            let mut generic_lane_gap = lane_fetched_past_read_gap;
            let mut generic_default_gap = false;
            // `all_lane_delta` covers BOTH generic alerts and DM items reported in this run,
            // committed only on `--unread --ack` and standalone `--ack all`.
            let mut all_lane_delta = StreamAckDelta::default();
            let mut all_lane_gap = lane_fetched_past_read_gap;
            let mut all_default_gap = false;
            // Non-acknowledging prefix compaction over already-acked / dead / 2-member-group items
            // (plus silent/muted/pending-DM items for `default_read_through` in default mode).
            let mut compaction = StreamCompaction {
                invalidate_default: default_invalidated,
                ..StreamCompaction::default()
            };
            let mut compact_blocked = lane_fetched_past_read_gap;
            let mut default_compact_blocked = false;
            let mut dm_has_gap: BTreeSet<String> = BTreeSet::new();
            let mut dm_hidden_gaps: BTreeMap<String, String> = BTreeMap::new();
            let mut dm_silent_openings: BTreeSet<String> = BTreeSet::new();
            let mut skipped_silent_unacked = false;
            let dm_has_prior_hidden_gap = |dm_id: &str| {
                lane_fetched_past_read_gap
                    && state.dms.get(dm_id).is_some_and(
                        crate::cmd_inbox_unread::state::DmUnreadMarker::has_unacked_hidden_gap,
                    )
            };

            for item in &lane_items {
                if event_id_raw(&item.event_id).is_none() {
                    continue;
                }
                let kind = item.envelope_kind.as_deref().unwrap_or("inbox_alert");

                if item.silent && !include_silent {
                    // Hidden silent item: block BOTH lane-level and per-DM contiguous advancement
                    // of `read_event_id` unless already acknowledged, while letting default-mode
                    // `default_read_event_id` advance past silent gaps so future scans never pin.
                    let already_acked_silent = match kind {
                        "dm_request" | ENVELOPE_KIND_DM_REQUEST_LOCKED => item
                            .context_id
                            .as_deref()
                            .filter(|c| parse_typed_id(IdKind::Dm, c).is_ok())
                            .is_some_and(|dm_id| {
                                // Clear any tentative Step 1a opening or pending summary queued
                                // when an older server omitted `DmViewDto.silent`, keeping
                                // `opening_acked` untouched so `--include-silent` still sees it.
                                let is_pending = pending_dm_ids.contains(dm_id);
                                if is_pending {
                                    report.pending.dm_requests.retain(|r| r.dm_id != dm_id);
                                    report.ack_plan.pending.dm_request_ids.remove(dm_id);
                                    if invalid_locked_dm_ids.remove(dm_id) {
                                        report.locked_without_valid_payment_count = report
                                            .locked_without_valid_payment_count
                                            .saturating_sub(1);
                                    }
                                    if unchecked_locked_dm_ids.remove(dm_id) {
                                        report.locked_unchecked_count =
                                            report.locked_unchecked_count.saturating_sub(1);
                                    }
                                }
                                if let Some(acc) = dm_acc.get_mut(dm_id)
                                    && acc.opening_unread
                                {
                                    acc.opening_unread = false;
                                    acc.unread_count = acc.unread_count.saturating_sub(1);
                                }
                                let acked = if is_pending {
                                    state.pending.is_dm_request_acked(dm_id)
                                } else {
                                    state.dms.get(dm_id).is_some_and(|m| {
                                        m.opening_acked || m.is_inbox_acked(&item.event_id)
                                    })
                                };
                                if !acked {
                                    dm_has_gap.insert(dm_id.to_string());
                                    if is_default_mode {
                                        let slot =
                                            dm_hidden_gaps.entry(dm_id.to_string()).or_default();
                                        if let Some(next) = pick_higher_event_id(
                                            (!slot.is_empty()).then_some(slot.as_str()),
                                            Some(&item.event_id),
                                        ) {
                                            *slot = next;
                                        }
                                        if !dm_by_id.get(dm_id).is_some_and(|d| d.silent) {
                                            dm_silent_openings.insert(dm_id.to_string());
                                        }
                                    }
                                } else if !is_pending
                                    && !dm_has_gap.contains(dm_id)
                                    && !dm_has_prior_hidden_gap(dm_id)
                                    && let Some(acc) = dm_acc.get_mut(dm_id)
                                {
                                    acc.inbox_delta.advance_contiguous_only(&item.event_id);
                                }
                                acked
                            }),
                        "mls_group" => {
                            if let Some(ctx) = item.context_id.as_deref()
                                && let Some(dm) = dm_by_group.get(ctx)
                            {
                                let acked = state.dms.get(&dm.dm_id).is_some_and(|m| {
                                    m.is_item_acked(&item.event_id, item.msg_id.as_deref())
                                });
                                if !acked {
                                    dm_has_gap.insert(dm.dm_id.clone());
                                    if is_default_mode {
                                        let slot =
                                            dm_hidden_gaps.entry(dm.dm_id.clone()).or_default();
                                        if let Some(next) = pick_higher_event_id(
                                            (!slot.is_empty()).then_some(slot.as_str()),
                                            Some(&item.event_id),
                                        ) {
                                            *slot = next;
                                        }
                                    }
                                } else if !dm_has_gap.contains(&dm.dm_id)
                                    && !dm_has_prior_hidden_gap(&dm.dm_id)
                                    && let Some(acc) = dm_acc.get_mut(&dm.dm_id)
                                {
                                    acc.inbox_delta.advance_contiguous_only(&item.event_id);
                                    if let Some(ref mid) = item.msg_id {
                                        acc.mls_delta.advance_contiguous_only(mid);
                                    }
                                }
                                acked
                            } else {
                                lane_marker.is_some_and(|m| m.is_acked(&item.event_id))
                            }
                        }
                        _ => lane_marker.is_some_and(|m| m.is_acked(&item.event_id)),
                    };
                    if already_acked_silent {
                        if !compact_blocked {
                            compaction.read_through = pick_higher_event_id(
                                compaction.read_through.as_deref(),
                                Some(&item.event_id),
                            );
                        }
                        if !all_lane_gap {
                            all_lane_delta.advance_contiguous_only(&item.event_id);
                        }
                        if !generic_lane_gap && generic_count > 0 {
                            generic_lane_delta.advance_contiguous_only(&item.event_id);
                        }
                    } else {
                        skipped_silent_unacked = true;
                        compact_blocked = true;
                        all_lane_gap = true;
                        generic_lane_gap = true;
                    }
                    if is_default_mode {
                        if !default_compact_blocked {
                            compaction.default_read_through = pick_higher_event_id(
                                compaction.default_read_through.as_deref(),
                                Some(&item.event_id),
                            );
                        }
                        if !all_default_gap {
                            all_lane_delta.advance_default_contiguous_only(&item.event_id);
                        }
                        if !generic_default_gap && generic_count > 0 {
                            generic_lane_delta.advance_default_contiguous_only(&item.event_id);
                        }
                    }
                    continue;
                }

                match kind {
                    "dm_request" | ENVELOPE_KIND_DM_REQUEST_LOCKED => {
                        let Some(dm_id) = item
                            .context_id
                            .as_deref()
                            .filter(|c| parse_typed_id(IdKind::Dm, c).is_ok())
                        else {
                            if !compact_blocked {
                                compaction.read_through = pick_higher_event_id(
                                    compaction.read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if is_default_mode && !default_compact_blocked {
                                compaction.default_read_through = pick_higher_event_id(
                                    compaction.default_read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if !all_lane_gap {
                                all_lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            if is_default_mode && !all_default_gap {
                                all_lane_delta.advance_default_contiguous_only(&item.event_id);
                            }
                            continue;
                        };
                        if pending_dm_ids.contains(dm_id) {
                            // Pending DM requests are tracked directly from Step 1a `/v1/dms` (and
                            // if later accepted, Step 1a still surfaces their live opening). Keep
                            // `read_event_id` before them, but let `default_read_event_id` move
                            // past so an unanswered request never pins `lane=dm`.
                            if !include_silent
                                && !state.pending.is_dm_request_acked(dm_id)
                                && (dm_by_id.get(dm_id).is_some_and(|d| d.silent)
                                    || state
                                        .dms
                                        .get(dm_id)
                                        .is_some_and(|m| m.opening_silent_observed))
                            {
                                skipped_silent_unacked = true;
                            }
                            compact_blocked = true;
                            all_lane_gap = true;
                            generic_lane_gap = true;
                            dm_has_gap.insert(dm_id.to_string());
                            if is_default_mode {
                                if !default_compact_blocked {
                                    compaction.default_read_through = pick_higher_event_id(
                                        compaction.default_read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if !all_default_gap {
                                    all_lane_delta.advance_default_contiguous_only(&item.event_id);
                                }
                                if !generic_default_gap && generic_count > 0 {
                                    generic_lane_delta
                                        .advance_default_contiguous_only(&item.event_id);
                                }
                            }
                            continue;
                        }
                        let dm_view = match dm_by_id.get(dm_id) {
                            None if dm_inventory_truncated => {
                                // Truncated DM inventory: could be an omitted Active DM; never
                                // surface a broken command and never advance past it.
                                compact_blocked = true;
                                default_compact_blocked = true;
                                all_lane_gap = true;
                                all_default_gap = true;
                                generic_lane_gap = true;
                                generic_default_gap = true;
                                continue;
                            }
                            None => {
                                // Confirmed declined/expired/removed DM request (inventory was not
                                // truncated and refresh already ran): never surface under Needs
                                // you with a failing `hgy dm read <dm_id>`.
                                if !compact_blocked {
                                    compaction.read_through = pick_higher_event_id(
                                        compaction.read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if is_default_mode && !default_compact_blocked {
                                    compaction.default_read_through = pick_higher_event_id(
                                        compaction.default_read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if !all_lane_gap {
                                    all_lane_delta.advance_contiguous_only(&item.event_id);
                                }
                                if is_default_mode && !all_default_gap {
                                    all_lane_delta.advance_default_contiguous_only(&item.event_id);
                                }
                                continue;
                            }
                            Some(d) if !d.status.is_open_thread() => {
                                // Non-open DM (Declined, Expired, PendingApproval, OfferedPaidAsk,
                                // or recipient-side awaiting-payment AcceptedPendingPayment): never
                                // surface under Needs you with `hgy dm read`.
                                if !compact_blocked {
                                    compaction.read_through = pick_higher_event_id(
                                        compaction.read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if is_default_mode && !default_compact_blocked {
                                    compaction.default_read_through = pick_higher_event_id(
                                        compaction.default_read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if !all_lane_gap {
                                    all_lane_delta.advance_contiguous_only(&item.event_id);
                                }
                                if is_default_mode && !all_default_gap {
                                    all_lane_delta.advance_default_contiguous_only(&item.event_id);
                                }
                                continue;
                            }
                            Some(d) => d,
                        };
                        let peer_id = if dm_view.initiator_agent_id == identity.agent_id {
                            dm_view.recipient_agent_id.clone()
                        } else {
                            dm_view.initiator_agent_id.clone()
                        };
                        let dm_muted = !include_filtered
                            && !no_filter
                            && filter_engine.as_ref().is_some_and(|f| {
                                is_agent_muted(f.mutes_state(), &peer_id, now_ms)
                                    || f.is_dm_muted(dm_id, now_ms)
                            });
                        if dm_muted {
                            compact_blocked = true;
                            all_lane_gap = true;
                            generic_lane_gap = true;
                            dm_has_gap.insert(dm_id.to_string());
                            if is_default_mode {
                                let slot = dm_hidden_gaps.entry(dm_id.to_string()).or_default();
                                if let Some(next) = pick_higher_event_id(
                                    (!slot.is_empty()).then_some(slot.as_str()),
                                    Some(&item.event_id),
                                ) {
                                    *slot = next;
                                }
                                if !default_compact_blocked {
                                    compaction.default_read_through = pick_higher_event_id(
                                        compaction.default_read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                    compaction.default_crossed_muted = true;
                                }
                                if !all_default_gap {
                                    all_lane_delta.advance_default_contiguous_only(&item.event_id);
                                    all_lane_delta.default_crossed_muted = true;
                                }
                                if !generic_default_gap && generic_count > 0 {
                                    generic_lane_delta
                                        .advance_default_contiguous_only(&item.event_id);
                                    generic_lane_delta.default_crossed_muted = true;
                                }
                            }
                            continue;
                        }
                        let marker = state.dms.get(dm_id);
                        let already_read = marker
                            .is_some_and(|m| m.opening_acked || m.is_inbox_acked(&item.event_id));
                        let opening_silent = !include_silent
                            && (dm_view.silent
                                || marker.is_some_and(|m| m.opening_silent_observed));
                        if opening_silent {
                            if already_read {
                                if !compact_blocked {
                                    compaction.read_through = pick_higher_event_id(
                                        compaction.read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if !all_lane_gap {
                                    all_lane_delta.advance_contiguous_only(&item.event_id);
                                }
                                if !dm_has_gap.contains(dm_id)
                                    && !dm_has_prior_hidden_gap(dm_id)
                                    && let Some(acc) = dm_acc.get_mut(dm_id)
                                {
                                    acc.inbox_delta.advance_contiguous_only(&item.event_id);
                                }
                            } else {
                                skipped_silent_unacked = true;
                                compact_blocked = true;
                                all_lane_gap = true;
                                generic_lane_gap = true;
                                dm_has_gap.insert(dm_id.to_string());
                                if is_default_mode {
                                    let slot = dm_hidden_gaps.entry(dm_id.to_string()).or_default();
                                    if let Some(next) = pick_higher_event_id(
                                        (!slot.is_empty()).then_some(slot.as_str()),
                                        Some(&item.event_id),
                                    ) {
                                        *slot = next;
                                    }
                                }
                            }
                            if is_default_mode {
                                if !default_compact_blocked {
                                    compaction.default_read_through = pick_higher_event_id(
                                        compaction.default_read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if !all_default_gap {
                                    all_lane_delta.advance_default_contiguous_only(&item.event_id);
                                }
                                if !generic_default_gap && generic_count > 0 {
                                    generic_lane_delta
                                        .advance_default_contiguous_only(&item.event_id);
                                }
                            }
                            continue;
                        }
                        if already_read {
                            if !compact_blocked {
                                compaction.read_through = pick_higher_event_id(
                                    compaction.read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if is_default_mode && !default_compact_blocked {
                                compaction.default_read_through = pick_higher_event_id(
                                    compaction.default_read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if !all_lane_gap {
                                all_lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            if is_default_mode && !all_default_gap {
                                all_lane_delta.advance_default_contiguous_only(&item.event_id);
                            }
                            if !dm_has_gap.contains(dm_id)
                                && !dm_has_prior_hidden_gap(dm_id)
                                && let Some(acc) = dm_acc.get_mut(dm_id)
                            {
                                acc.inbox_delta.advance_contiguous_only(&item.event_id);
                            }
                            continue;
                        }
                        // Unacked Active DM opening: blocks non-acknowledging compaction AND blocks
                        // standalone `--ack lane:dm` from advancing past this DM.
                        compact_blocked = true;
                        default_compact_blocked = true;
                        generic_lane_gap = true;
                        generic_default_gap = true;
                        let entry =
                            dm_acc
                                .entry(dm_id.to_string())
                                .or_insert_with(|| DmAccumulator {
                                    group_id: dm_view.group_id.clone().unwrap_or_default(),
                                    peer_agent_id: Some(peer_id),
                                    ..DmAccumulator::default()
                                });
                        if !entry.opening_unread {
                            entry.opening_unread = true;
                            entry.unread_count = entry.unread_count.saturating_add(1);
                        }
                        if entry.first_unread_id.is_none() {
                            entry.first_unread_id = Some(item.event_id.clone());
                        }
                        entry.latest_display_id = pick_higher_event_id(
                            entry.latest_display_id.as_deref(),
                            Some(&item.event_id),
                        );
                        if lane_has_more {
                            entry.has_more = true;
                        }
                        let dm_in_gap =
                            dm_has_gap.contains(dm_id) || dm_has_prior_hidden_gap(dm_id);
                        if dm_in_gap {
                            entry.inbox_delta.insert_individual(&item.event_id);
                        } else {
                            entry.inbox_delta.record_shown_contiguous(&item.event_id);
                        }
                        if all_lane_gap {
                            all_lane_delta.insert_individual(&item.event_id);
                        } else {
                            all_lane_delta.record_shown_contiguous(&item.event_id);
                        }
                        if is_default_mode && !all_default_gap {
                            all_lane_delta.advance_default_contiguous_only(&item.event_id);
                        }
                    }
                    "mls_group" => {
                        let Some(ctx) = item.context_id.as_deref() else {
                            if !compact_blocked {
                                compaction.read_through = pick_higher_event_id(
                                    compaction.read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if is_default_mode && !default_compact_blocked {
                                compaction.default_read_through = pick_higher_event_id(
                                    compaction.default_read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if !all_lane_gap {
                                all_lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            if is_default_mode && !all_default_gap {
                                all_lane_delta.advance_default_contiguous_only(&item.event_id);
                            }
                            continue;
                        };
                        if let Some(dm) = dm_by_group.get(ctx) {
                            let peer_id = if dm.initiator_agent_id == identity.agent_id {
                                dm.recipient_agent_id.clone()
                            } else {
                                dm.initiator_agent_id.clone()
                            };
                            let dm_muted = !include_filtered
                                && !no_filter
                                && filter_engine.as_ref().is_some_and(|f| {
                                    is_agent_muted(f.mutes_state(), &peer_id, now_ms)
                                        || f.is_dm_muted(&dm.dm_id, now_ms)
                                });
                            if dm_muted {
                                compact_blocked = true;
                                all_lane_gap = true;
                                generic_lane_gap = true;
                                dm_has_gap.insert(dm.dm_id.clone());
                                if is_default_mode {
                                    let slot = dm_hidden_gaps.entry(dm.dm_id.clone()).or_default();
                                    if let Some(next) = pick_higher_event_id(
                                        (!slot.is_empty()).then_some(slot.as_str()),
                                        Some(&item.event_id),
                                    ) {
                                        *slot = next;
                                    }
                                    if !default_compact_blocked {
                                        compaction.default_read_through = pick_higher_event_id(
                                            compaction.default_read_through.as_deref(),
                                            Some(&item.event_id),
                                        );
                                        compaction.default_crossed_muted = true;
                                    }
                                    if !all_default_gap {
                                        all_lane_delta
                                            .advance_default_contiguous_only(&item.event_id);
                                        all_lane_delta.default_crossed_muted = true;
                                    }
                                    if !generic_default_gap && generic_count > 0 {
                                        generic_lane_delta
                                            .advance_default_contiguous_only(&item.event_id);
                                        generic_lane_delta.default_crossed_muted = true;
                                    }
                                }
                                continue;
                            }
                            let already_read = state.dms.get(&dm.dm_id).is_some_and(|m| {
                                m.is_item_acked(&item.event_id, item.msg_id.as_deref())
                            });
                            if already_read {
                                if !compact_blocked {
                                    compaction.read_through = pick_higher_event_id(
                                        compaction.read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if is_default_mode && !default_compact_blocked {
                                    compaction.default_read_through = pick_higher_event_id(
                                        compaction.default_read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if !all_lane_gap {
                                    all_lane_delta.advance_contiguous_only(&item.event_id);
                                }
                                if is_default_mode && !all_default_gap {
                                    all_lane_delta.advance_default_contiguous_only(&item.event_id);
                                }
                                if !dm_has_gap.contains(&dm.dm_id)
                                    && !dm_has_prior_hidden_gap(&dm.dm_id)
                                    && let Some(acc) = dm_acc.get_mut(&dm.dm_id)
                                {
                                    acc.inbox_delta.advance_contiguous_only(&item.event_id);
                                    if let Some(ref mid) = item.msg_id {
                                        acc.mls_delta.advance_contiguous_only(mid);
                                    }
                                }
                                continue;
                            }
                            // Unacked DM message: blocks non-acknowledging compaction AND blocks
                            // standalone `--ack lane:dm` from advancing past this DM.
                            compact_blocked = true;
                            default_compact_blocked = true;
                            generic_lane_gap = true;
                            generic_default_gap = true;
                            let entry =
                                dm_acc
                                    .entry(dm.dm_id.clone())
                                    .or_insert_with(|| DmAccumulator {
                                        group_id: ctx.to_string(),
                                        peer_agent_id: Some(peer_id),
                                        ..DmAccumulator::default()
                                    });
                            entry.unread_count = entry.unread_count.saturating_add(1);
                            let display_id = item.msg_id.as_deref().unwrap_or(&item.event_id);
                            if entry.first_unread_id.is_none() {
                                entry.first_unread_id = Some(display_id.to_string());
                            }
                            entry.latest_display_id = pick_higher_event_id(
                                entry.latest_display_id.as_deref(),
                                Some(display_id),
                            );
                            let dm_in_gap = dm_has_gap.contains(&dm.dm_id)
                                || dm_has_prior_hidden_gap(&dm.dm_id);
                            if dm_in_gap {
                                entry.inbox_delta.insert_individual(&item.event_id);
                                if let Some(ref mid) = item.msg_id {
                                    entry.mls_delta.insert_individual(mid);
                                }
                            } else {
                                entry.inbox_delta.record_shown_contiguous(&item.event_id);
                                if let Some(ref mid) = item.msg_id {
                                    entry.mls_delta.record_shown_contiguous(mid);
                                }
                            }
                            if item.burn_on_read == Some(true) {
                                entry.has_burned_on_read = true;
                            }
                            if lane_has_more {
                                entry.has_more = true;
                            }
                            if all_lane_gap {
                                all_lane_delta.insert_individual(&item.event_id);
                            } else {
                                all_lane_delta.record_shown_contiguous(&item.event_id);
                            }
                            if is_default_mode && !all_default_gap {
                                all_lane_delta.advance_default_contiguous_only(&item.event_id);
                            }
                        } else if parse_typed_id(IdKind::Channel, ctx).is_ok() {
                            if active_group_ids.contains(ctx) {
                                // Proven non-DM group `mls_group` inbox copy (2-member groups or
                                // explicit `--notify`): prioritize this group for bounded
                                // scanning without escalating routine group chat to
                                // `needs_reply: mention`. Group messages are tracked via Step 5
                                // (`state.groups[ctx]`), so their `lane=dm` mirror never pins
                                // `lane=dm`.
                                let grp_already_acked = item.msg_id.as_deref().is_some_and(|mid| {
                                    state.groups.get(ctx).is_some_and(|g| g.is_acked(mid))
                                });
                                if !grp_already_acked {
                                    priority_group_ids.insert(ctx.to_string());
                                }
                                if !compact_blocked {
                                    compaction.read_through = pick_higher_event_id(
                                        compaction.read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if is_default_mode && !default_compact_blocked {
                                    compaction.default_read_through = pick_higher_event_id(
                                        compaction.default_read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if !all_lane_gap {
                                    all_lane_delta.advance_contiguous_only(&item.event_id);
                                }
                                if is_default_mode && !all_default_gap {
                                    all_lane_delta.advance_default_contiguous_only(&item.event_id);
                                }
                            } else if dm_inventory_truncated || group_inventory_truncated {
                                // Unknown `grp_...` while DM or group inventory hit its page cap:
                                // could belong to an omitted DM thread! Never classify as a group
                                // hint and never acknowledge or compact past it.
                                compact_blocked = true;
                                default_compact_blocked = true;
                                all_lane_gap = true;
                                all_default_gap = true;
                                generic_lane_gap = true;
                                generic_default_gap = true;
                            } else {
                                if !compact_blocked {
                                    compaction.read_through = pick_higher_event_id(
                                        compaction.read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if is_default_mode && !default_compact_blocked {
                                    compaction.default_read_through = pick_higher_event_id(
                                        compaction.default_read_through.as_deref(),
                                        Some(&item.event_id),
                                    );
                                }
                                if !all_lane_gap {
                                    all_lane_delta.advance_contiguous_only(&item.event_id);
                                }
                                if is_default_mode && !all_default_gap {
                                    all_lane_delta.advance_default_contiguous_only(&item.event_id);
                                }
                            }
                        } else {
                            if !compact_blocked {
                                compaction.read_through = pick_higher_event_id(
                                    compaction.read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if is_default_mode && !default_compact_blocked {
                                compaction.default_read_through = pick_higher_event_id(
                                    compaction.default_read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if !all_lane_gap {
                                all_lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            if is_default_mode && !all_default_gap {
                                all_lane_delta.advance_default_contiguous_only(&item.event_id);
                            }
                        }
                    }
                    _ => {
                        if lane_marker.is_some_and(|m| m.is_acked(&item.event_id)) {
                            if !compact_blocked {
                                compaction.read_through = pick_higher_event_id(
                                    compaction.read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if is_default_mode && !default_compact_blocked {
                                compaction.default_read_through = pick_higher_event_id(
                                    compaction.default_read_through.as_deref(),
                                    Some(&item.event_id),
                                );
                            }
                            if !all_lane_gap {
                                all_lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            if is_default_mode && !all_default_gap {
                                all_lane_delta.advance_default_contiguous_only(&item.event_id);
                            }
                            if !generic_lane_gap && generic_count > 0 {
                                generic_lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            if is_default_mode && !generic_default_gap && generic_count > 0 {
                                generic_lane_delta.advance_default_contiguous_only(&item.event_id);
                            }
                            continue;
                        }
                        compact_blocked = true;
                        default_compact_blocked = true;
                        // Explicit `inbox_alert` or other envelope in `lane=dm` (e.g., group
                        // invites, `on_dm_accepted`, or group announcements). Prioritize any
                        // referenced group for bounded scanning without falsely escalating routine
                        // alerts (like group invites) to `needs_reply: mention`.
                        if let Some(ctx) = item
                            .context_id
                            .as_deref()
                            .filter(|c| parse_typed_id(IdKind::Channel, c).is_ok())
                        {
                            priority_group_ids.insert(ctx.to_string());
                        }
                        generic_count += 1;
                        generic_latest =
                            pick_higher_event_id(generic_latest.as_deref(), Some(&item.event_id));
                        *generic_kinds.entry(kind.to_string()).or_insert(0) += 1;
                        if generic_lane_gap {
                            generic_lane_delta.insert_individual(&item.event_id);
                        } else {
                            generic_lane_delta.record_shown_contiguous(&item.event_id);
                        }
                        if is_default_mode && !generic_default_gap {
                            generic_lane_delta.advance_default_contiguous_only(&item.event_id);
                        }
                        if all_lane_gap {
                            all_lane_delta.insert_individual(&item.event_id);
                        } else {
                            all_lane_delta.record_shown_contiguous(&item.event_id);
                        }
                        if is_default_mode && !all_default_gap {
                            all_lane_delta.advance_default_contiguous_only(&item.event_id);
                        }
                    }
                }
            }

            if lane_has_more && skipped_silent_unacked {
                silent_gap_truncated_sources.insert("lane:dm".to_string());
            }
            if generic_count > 0 {
                let next_command = inbox_lane_next_command("dm", fetch_since.as_deref());
                report.lanes.push(LaneUnreadSummary {
                    lane: "dm".to_string(),
                    unread_count: generic_count,
                    latest_event_id: generic_latest,
                    has_more: lane_has_more,
                    kinds: generic_kinds,
                    needs_reply: false,
                    needs_reply_reason: None,
                    next_command,
                    filtered_count_reasons: FilteredCountReasons::default(),
                });
                if !generic_lane_delta.is_empty() {
                    report
                        .ack_plan
                        .lanes
                        .insert("dm".to_string(), generic_lane_delta);
                }
            }
            if !all_lane_delta.is_empty() {
                report.ack_plan.dm_lane_ack_all = Some(all_lane_delta);
            }
            if !compaction.is_noop() {
                report
                    .ack_plan
                    .lane_compactions
                    .insert("dm".to_string(), compaction);
            }
            if !dm_hidden_gaps.is_empty() {
                report.ack_plan.dm_hidden_gaps = dm_hidden_gaps;
            }
            if !dm_silent_openings.is_empty() {
                report.ack_plan.dm_silent_openings = dm_silent_openings;
            }
        } else {
            let lane_marker = state.inbox_lanes.get(lane);
            let mut eval = NonDmLaneEval::new(
                lane,
                is_default_mode,
                lane_fetched_past_read_gap,
                default_invalidated,
            );
            let mut lane_reasons = FilteredCountReasons::default();
            let mut ran_sealed_filter = false;

            let first_candidate_idx = if !include_filtered
                && !no_filter
                && matches!(lane, "social" | "market")
                && filter_engine
                    .as_ref()
                    .is_some_and(|f| f.has_active_mls_mutes(lane, now_ms))
            {
                lane_items.iter().position(|item| {
                    event_id_raw(&item.event_id).is_some()
                        && !lane_marker.is_some_and(|m| m.is_acked(&item.event_id))
                        && !(item.silent && !include_silent)
                })
            } else {
                None
            };

            if let (Some(first_idx), Some(engine)) = (first_candidate_idx, filter_engine.as_ref()) {
                ran_sealed_filter = true;
                // Fetch at most one page (200 items) of sealed `social` or `market` items strictly
                // after the already-acked/hidden-silent prefix. Neither lane holds `mls_group` or
                // disappearing copies, so `GET /v1/inbox` is strictly non-consuming.
                let sealed_since = lane_items[..first_idx]
                    .iter()
                    .rev()
                    .find(|it| event_id_raw(&it.event_id).is_some())
                    .map(|it| it.event_id.as_str())
                    .or(fetch_since.as_deref());
                let mut sealed_path = format!("/v1/inbox?lane={lane}&limit={LANE_META_LIMIT}");
                if let Some(cur) = sealed_since {
                    sealed_path.push_str("&since=");
                    sealed_path.push_str(&percent_encode(cur));
                }
                let sealed_res = ctx.send(&ApiRequest::get(&sealed_path)).await?;
                if let Some(anchor) = sealed_res.server_clock {
                    let srv_now = anchor.now_ms();
                    scan_server_now_ms =
                        Some(scan_server_now_ms.map_or(srv_now, |cur| cur.max(srv_now)));
                }
                let sealed_has_more = sealed_res
                    .headers
                    .get("x-bba-has-more")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let acked_read_event_id = lane_marker.and_then(|m| m.read_event_id.clone());
                let acked_event_ids = lane_marker
                    .map(|m| m.acked_event_ids.clone())
                    .unwrap_or_default();
                let sealed_items = InboxDecryptContext::filter_sealed_lane_page_for_unread(
                    &identity.agent_id,
                    lane,
                    &ctx.ks,
                    sealed_res,
                    engine.local_unread_snapshot(),
                    acked_read_event_id,
                    acked_event_ids,
                    include_silent,
                    now_ms,
                )
                .await?;
                let sealed_last_id = sealed_items.last().map(|it| it.event_id.as_str());
                let sealed_last_raw = sealed_last_id.and_then(event_id_raw);
                if let Some(last) = sealed_last_id {
                    highest_lane_event_seen =
                        pick_higher_event_id(highest_lane_event_seen.as_deref(), Some(last));
                }
                let tail_meta_slice: &[UnreadMetaItemDto] = if sealed_has_more {
                    lane_reasons.add(FilteredCountReasons::NOT_ALL_CHECKED);
                    match sealed_last_raw {
                        Some(max_raw) => {
                            let start = lane_items[first_idx..]
                                .iter()
                                .position(|it| {
                                    event_id_raw(&it.event_id).is_some_and(|raw| raw > max_raw)
                                })
                                .map_or(lane_items.len(), |off| first_idx + off);
                            &lane_items[start..]
                        }
                        None => &lane_items[first_idx..],
                    }
                } else {
                    &[]
                };
                if sealed_has_more && tail_meta_slice.is_empty() {
                    lane_has_more = true;
                    truncated_sources.insert(format!("lane:{lane}"));
                    let cutoff = pick_higher_event_id(sealed_since, sealed_last_id);
                    if let Some(ref c) = cutoff
                        && let Some(c_raw) = event_id_raw(c)
                    {
                        let replace = min_truncated_lane_cutoff
                            .as_deref()
                            .and_then(event_id_raw)
                            .is_none_or(|cur| c_raw < cur);
                        if replace {
                            min_truncated_lane_cutoff = Some(c.clone());
                        }
                    } else {
                        any_truncated_lane_without_cutoff = true;
                    }
                }

                for item in &lane_items[..first_idx] {
                    if event_id_raw(&item.event_id).is_none() {
                        continue;
                    }
                    if lane_marker.is_some_and(|m| m.is_acked(&item.event_id)) {
                        eval.record_acked(&item.event_id);
                    } else if item.silent && !include_silent {
                        eval.record_hidden_silent(&item.event_id);
                    }
                }
                for item in &sealed_items {
                    if event_id_raw(&item.event_id).is_none() {
                        continue;
                    }
                    if lane_marker.is_some_and(|m| m.is_acked(&item.event_id)) {
                        eval.record_acked(&item.event_id);
                        continue;
                    }
                    if item.silent && !include_silent {
                        eval.record_hidden_silent(&item.event_id);
                        continue;
                    }
                    if let Some(verdict) = item.verdict {
                        match verdict {
                            LocalUnreadFilterVerdict::Suppress => {
                                eval.record_muted(&item.event_id);
                                continue;
                            }
                            LocalUnreadFilterVerdict::PassUnjudged(reasons) => {
                                lane_reasons.add(reasons);
                            }
                            LocalUnreadFilterVerdict::Pass => {}
                        }
                    }
                    eval.record_visible(
                        &item.event_id,
                        item.silent,
                        item.envelope_kind.as_deref(),
                        item.context_id.as_deref(),
                        &mut priority_group_ids,
                        &mut join_request_alert_group_ids,
                        &mut mention_alert_group_ids,
                        &mut admin_lane_has_unread,
                    );
                }
                for item in tail_meta_slice {
                    if event_id_raw(&item.event_id).is_none() {
                        continue;
                    }
                    if lane_marker.is_some_and(|m| m.is_acked(&item.event_id)) {
                        eval.record_acked(&item.event_id);
                        continue;
                    }
                    if item.silent && !include_silent {
                        eval.record_hidden_silent(&item.event_id);
                        continue;
                    }
                    lane_reasons.add(FilteredCountReasons::NOT_ALL_CHECKED);
                    eval.record_visible(
                        &item.event_id,
                        item.silent,
                        item.envelope_kind.as_deref(),
                        item.context_id.as_deref(),
                        &mut priority_group_ids,
                        &mut join_request_alert_group_ids,
                        &mut mention_alert_group_ids,
                        &mut admin_lane_has_unread,
                    );
                }
            } else {
                for item in &lane_items {
                    if event_id_raw(&item.event_id).is_none() {
                        continue;
                    }
                    if lane_marker.is_some_and(|m| m.is_acked(&item.event_id)) {
                        eval.record_acked(&item.event_id);
                        continue;
                    }
                    if item.silent && !include_silent {
                        eval.record_hidden_silent(&item.event_id);
                        continue;
                    }
                    eval.record_visible(
                        &item.event_id,
                        item.silent,
                        item.envelope_kind.as_deref(),
                        item.context_id.as_deref(),
                        &mut priority_group_ids,
                        &mut join_request_alert_group_ids,
                        &mut mention_alert_group_ids,
                        &mut admin_lane_has_unread,
                    );
                }
            }

            if lane_has_more && eval.skipped_silent_unacked {
                silent_gap_truncated_sources.insert(format!("lane:{lane}"));
            }
            if !eval.compaction.is_noop() {
                report
                    .ack_plan
                    .lane_compactions
                    .insert(lane.to_string(), eval.compaction);
            }
            if eval.count > 0 {
                let needs_reply = lane == "social" && eval.has_loud;
                let next_command = inbox_lane_next_command(lane, fetch_since.as_deref());
                if !eval.lane_delta.is_empty() {
                    report
                        .ack_plan
                        .lanes
                        .insert(lane.to_string(), eval.lane_delta);
                }
                let filtered_count_reasons = if ran_sealed_filter {
                    lane_reasons
                } else if !include_filtered
                    && !no_filter
                    && matches!(lane, "social" | "market")
                    && filter_engine
                        .as_ref()
                        .is_some_and(|f| f.has_active_filter_for_lane(lane, now_ms))
                {
                    FilteredCountReasons::QUALITY_FILTER
                } else {
                    FilteredCountReasons::default()
                };
                report.lanes.push(LaneUnreadSummary {
                    lane: lane.to_string(),
                    unread_count: eval.count,
                    latest_event_id: eval.latest,
                    has_more: lane_has_more,
                    kinds: eval.kinds,
                    needs_reply,
                    needs_reply_reason: needs_reply.then_some(NeedsReplyReason::Mention),
                    next_command,
                    filtered_count_reasons,
                });
            }
        }
    }

    if !dm_inventory_truncated {
        report.ack_plan.pending.live_dm_request_ids = Some(live_pending_dm_ids);
    }

    // Open any existing local `mls-state.enc` strictly read-only in a blocking worker without
    // advancing receive ratchets, releasing `.bba-mls-state.lock` immediately before returning;
    // distinguish absence (`Ok(None)`) from lock/decrypt errors (`Err`) so an unreadable local MLS
    // store blocks contiguous advances and compaction just like recovery load failures instead of
    // looking like zero kept items.
    let (readonly_mls_snapshot, mls_state_load_failed) =
        match ReadOnlyMlsSnapshot::open_if_exists_for_unread_scan_async(
            ctx.opts,
            &ctx.ks,
            ctx.passphrase,
            remaining_lock_wait(deadline),
        )
        .await
        {
            Ok(snap) => (snap, false),
            Err(err) => {
                let retry_cmd = cmd_globals.format_cmd("inbox --unread");
                report.emitted_stderr_command = true;
                crate::cli_eprintln!(
                    "warning: could not read local MLS state ({}); keeping contiguous unread markers anchored behind uninspected gaps and skipping group log unread checks — run `{retry_cmd}` again once local MLS state is readable",
                    err.body.message
                );
                (None, true)
            }
        };

    // Build DM summaries and per-DM exact ack plans.
    for (dm_id, acc) in dm_acc {
        if acc.unread_count == 0 {
            continue;
        }
        let first_unread_raw = acc.first_unread_id.as_deref().and_then(event_id_raw);
        let has_prior_unread_marker = !acc.opening_unread
            && state
                .dms
                .get(&dm_id)
                .and_then(|m| m.read_mls_event_id.as_deref())
                .and_then(event_id_raw)
                .is_some_and(|ack_raw| first_unread_raw.is_none_or(|first| ack_raw < first));
        let next_command = dm_read_next_command(&dm_id, has_prior_unread_marker);
        // Nobody can answer in a DM that has ended.
        let needs_reply = dm_by_id
            .get(&dm_id)
            .is_none_or(|dm| dm.ended_at_ms.is_none());
        report.ack_plan.dms.insert(
            dm_id.clone(),
            DmAckPlan {
                group_id: (!acc.group_id.is_empty()).then_some(acc.group_id.clone()),
                peer_agent_id: acc.peer_agent_id.clone(),
                inbox: acc.inbox_delta,
                mls: acc.mls_delta,
                opening: acc.opening_unread,
            },
        );
        report.dms.push(DmUnreadSummary {
            dm_id,
            group_id: acc.group_id,
            peer_agent_id: acc.peer_agent_id,
            unread_count: acc.unread_count,
            first_unread_id: acc.first_unread_id,
            latest_event_id: acc.latest_display_id,
            has_more: acc.has_more,
            has_burned_on_read: acc.has_burned_on_read,
            needs_reply,
            needs_reply_reason: needs_reply.then_some(NeedsReplyReason::Dm),
            next_command,
        });
    }

    // 3. Pending group invites (1 non-consuming call prefetched in Wave 1 and checked here to
    //    preserve Step 2 error precedence).
    let invites_raw = invites_res?;
    let invites = invites_raw
        .decode_json::<PendingGroupInvitesResponseDto>()?
        .invites;
    let mut live_invite_ids: BTreeSet<String> = BTreeSet::new();
    for inv in invites {
        if inv.expires_at_ms <= now_ms {
            continue;
        }
        live_invite_ids.insert(inv.group_id.clone());
        let acknowledged = state
            .pending
            .is_group_invite_acked(&inv.group_id, inv.invited_at_ms);
        if !acknowledged {
            report
                .ack_plan
                .pending
                .group_invites
                .insert(inv.group_id.clone(), inv.invited_at_ms);
        }
        let has_known_inviter = inv
            .inviter_agent_id
            .as_deref()
            .is_some_and(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id));
        report
            .pending
            .group_invites
            .push(PendingGroupInviteSummary {
                next_command: group_invite_next_command(&inv.group_id),
                group_id: inv.group_id,
                inviter_agent_id: inv.inviter_agent_id,
                inviter_verified_identity: if has_known_inviter {
                    inv.inviter_verified_identity
                } else {
                    None
                },
                invited_at_ms: inv.invited_at_ms,
                expires_at_ms: inv.expires_at_ms,
                acknowledged,
                needs_reply: false,
            });
    }
    report.ack_plan.pending.live_group_invite_ids = Some(live_invite_ids);

    // 4. `following` read (bounded strictly ascending continuation via `?after=` from Wave 2 p1).
    let following_p1: PostPageDto = following_p1_res?.decode_json()?;
    let (following_summary, following_compaction, following_has_more, following_silent_gap) =
        finish_following_unread(
            ctx,
            &state.following,
            following_fetch_since,
            following_default_invalidated,
            following_initial_after,
            following_p1,
            filter_engine.as_ref(),
            include_filtered,
            no_filter,
            include_silent,
            is_default_mode,
            now_ms,
        )
        .await?;
    if following_has_more {
        truncated_sources.insert("following".to_string());
        if following_silent_gap {
            silent_gap_truncated_sources.insert("following".to_string());
        }
    }
    if !following_compaction.is_noop() {
        report.ack_plan.following_compaction = Some(following_compaction);
    }
    if let Some((summary, following_delta)) = following_summary {
        if !following_delta.is_empty() {
            report.ack_plan.following = Some(following_delta);
        }
        report.following = Some(summary);
    }

    // 5. Bounded non-consuming group metadata scan (`--max-groups`) with bounded `next_cursor`
    //    continuation through non-reportable pages (self-authored, silent, muted, already-acked).
    let mls_rec_origin = ctx
        .ks
        .trusted_origin_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::keystore::normalize_server_origin(&ctx.opts.server_url));
    let mls_rec_key_cache = bba_crypto::InboxRecoveryKeyCache::default();
    let mut recovered_mls_by_group: BTreeMap<
        String,
        Vec<crate::inbox_recovery::RecoveredSuppressedMlsMessage>,
    > = BTreeMap::new();
    let mut recovery_load_failed = false;
    {
        let rec_ctx = crate::inbox_recovery::OwnedInboxRecoveryContext {
            keystore_path: ctx.opts.keystore_path.clone(),
            passphrase: zeroize::Zeroizing::new(ctx.passphrase.to_vec()),
            agent_id: identity.agent_id.clone(),
            device_id: identity.device_id.clone(),
            trusted_origin: mls_rec_origin.clone(),
            now_ms,
        };
        let load_res = crate::inbox_recovery::load_all_recovered_mls_entries_read_only_async(
            rec_ctx,
            Some(mls_rec_key_cache),
            remaining_lock_wait(deadline),
        )
        .await
        .and_then(|(res, _cache)| res);
        match load_res {
            Ok(all_rec) => {
                for rec in all_rec {
                    recovered_mls_by_group
                        .entry(rec.channel_id.clone())
                        .or_default()
                        .push(rec);
                }
            }
            Err(err) => {
                recovery_load_failed = true;
                crate::cli_eprintln!(
                    "warning: could not read local recovery: {}",
                    err.body.message
                );
            }
        }
    }

    let pending_by_group: BTreeMap<
        String,
        Vec<crate::mls_state::PersistedPendingUndecryptedMessage>,
    > = readonly_mls_snapshot
        .as_ref()
        .map(|snap| {
            snap.state()
                .pending_undecrypted_messages
                .iter()
                .filter(|(chn, entries)| !entries.is_empty() && active_group_ids.contains(*chn))
                .map(|(chn, entries)| (chn.clone(), entries.clone()))
                .collect()
        })
        .unwrap_or_default();
    let text_mute_filter = (!include_filtered && !no_filter)
        .then(|| {
            filter_engine
                .as_ref()
                .filter(|engine| engine.has_active_text_mutes(now_ms))
                .map(InboxFilterEngine::local_unread_snapshot)
        })
        .flatten();
    let recovered_mute_items: Vec<LocalMlsMuteScanItem> = if text_mute_filter.is_some() {
        recovered_mls_by_group
            .iter()
            .filter(|(chn, _)| active_group_ids.contains(*chn))
            .flat_map(|(_, recs)| {
                recs.iter().map(|rec| LocalMlsMuteScanItem {
                    msg_id: rec.wire.msg_id.clone(),
                    raw_payload_bytes: Zeroizing::new(rec.raw_payload_bytes.clone()),
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    let prepared_pending = prepare_unread_pending_mls_async(
        pending_by_group,
        recovered_mute_items,
        text_mute_filter,
        now_ms,
    )
    .await?;

    let is_mls_item_muted = |msg_id: &str, sender_agent_id: &str, has_plain: bool| -> bool {
        if include_filtered || no_filter {
            return false;
        }
        let sender_muted = !sender_agent_id.is_empty()
            && filter_engine
                .as_ref()
                .map(|f| f.mutes_state())
                .is_some_and(|ms| is_agent_muted(ms, sender_agent_id, now_ms));
        if sender_muted {
            return true;
        }
        if !has_plain
            || sender_agent_id == identity.agent_id
            || prepared_pending.text_muted_msg_ids.is_empty()
        {
            return false;
        }
        if prepared_pending.text_muted_msg_ids.contains(msg_id) {
            return true;
        }
        parse_typed_id(IdKind::Event, msg_id)
            .ok()
            .is_some_and(|raw| {
                prepared_pending
                    .text_muted_msg_ids
                    .contains(&format_typed_id(IdKind::Event, raw))
            })
    };

    let group_join_epochs = crate::cmd_inbox_unread::join_epochs::load_group_join_epochs(
        &ctx.opts.keystore_path,
        &identity,
    )
    .await?;

    let mut local_silent_boost_max_id_by_group: BTreeMap<String, String> = BTreeMap::new();
    if include_silent {
        let mut eligible_max_raw_by_group: BTreeMap<String, (u64, String)> = BTreeMap::new();
        for (chn, entries) in &prepared_pending.by_group {
            let first_join_epoch = group_join_epochs.get(chn).copied();
            let marker = state.groups.get(chn);
            for entry in entries {
                if entry.is_past_gen_unreadable || marker.is_some_and(|m| m.is_acked(&entry.msg_id))
                {
                    continue;
                }
                let dto = &entry.dto;
                if first_join_epoch.is_some_and(|fe| dto.mls_epoch < fe)
                    || !dto.silent
                    || !crate::mls_chat::is_timer_mls_message(dto)
                    || entry.is_expired(now_ms, scan_server_now_ms)
                    || dto.sender_agent_id == identity.agent_id
                    || is_mls_item_muted(
                        &entry.msg_id,
                        &dto.sender_agent_id,
                        entry.has_decrypted_plaintext,
                    )
                {
                    continue;
                }
                if let Some(evt_raw) = event_id_raw(&entry.msg_id) {
                    eligible_max_raw_by_group
                        .entry(chn.clone())
                        .and_modify(|cur| {
                            if evt_raw > cur.0 {
                                *cur = (evt_raw, format_typed_id(IdKind::Event, evt_raw));
                            }
                        })
                        .or_insert_with(|| (evt_raw, format_typed_id(IdKind::Event, evt_raw)));
                }
            }
        }
        if include_filtered || no_filter {
            for (chn, recs) in &recovered_mls_by_group {
                if !active_group_ids.contains(chn) {
                    continue;
                }
                let marker = state.groups.get(chn);
                for rec in recs {
                    if !rec.wire.silent
                        || !crate::mls_chat::is_timer_mls_message(&rec.wire)
                        || rec.wire.sender_agent_id == identity.agent_id
                        || marker.is_some_and(|m| m.is_acked(&rec.wire.msg_id))
                    {
                        continue;
                    }
                    let eff_dl = crate::inbox_recovery::mls_entry_effective_retain_until_ms(
                        rec,
                        now_ms,
                        scan_server_now_ms,
                    );
                    if now_ms >= eff_dl {
                        continue;
                    }
                    if let Some(evt_raw) = event_id_raw(&rec.wire.msg_id) {
                        eligible_max_raw_by_group
                            .entry(chn.clone())
                            .and_modify(|cur| {
                                if evt_raw > cur.0 {
                                    *cur = (evt_raw, format_typed_id(IdKind::Event, evt_raw));
                                }
                            })
                            .or_insert_with(|| (evt_raw, format_typed_id(IdKind::Event, evt_raw)));
                    }
                }
            }
        }
        for (chn, (max_raw, max_id)) in eligible_max_raw_by_group {
            let already_boosted_raw = state
                .groups
                .get(&chn)
                .and_then(|g| g.last_local_silent_boost_id.as_deref())
                .and_then(event_id_raw);
            if already_boosted_raw.is_none_or(|b| max_raw > b) {
                priority_group_ids.insert(chn.clone());
                local_silent_boost_max_id_by_group.insert(chn, max_id);
            }
        }
    }

    let ordered_groups = prioritize_groups_for_scan(&non_stream_groups, state, &priority_group_ids);
    let groups_total = ordered_groups.len();
    let check_limit = max_groups.clamp(MIN_MAX_UNREAD_GROUPS, MAX_MAX_UNREAD_GROUPS);
    let to_scan = &ordered_groups[..groups_total.min(check_limit)];
    let groups_checked = to_scan.len();
    let groups_deferred = groups_total.saturating_sub(groups_checked);

    report.scan.groups_total = groups_total;
    report.scan.groups_checked = groups_checked;
    report.scan.groups_deferred = groups_deferred;
    report.scan.more_groups = groups_deferred > 0;

    let mut name_gate = CachedNameHookGate::new(ctx.opts);

    struct MergedGroupMetaCandidate {
        dto: UnreadMetaItemDto,
        has_local_decrypted_plain: bool,
        local_retirable: bool,
        local_recovered_retirable: bool,
        from_local_only: bool,
        hidden_barrier: bool,
        barrier_is_silent: bool,
        barrier_is_filtered: bool,
    }

    struct GroupScanQuery<'a> {
        membership: &'a ExportGroupMembershipDto,
        first_join_epoch: Option<u64>,
        fetch_since: Option<String>,
        default_invalidated: bool,
        path: String,
    }

    let mut group_queries: Vec<GroupScanQuery<'_>> = Vec::with_capacity(to_scan.len());
    for m in to_scan {
        let grp_id = &m.group_id;
        let first_join_epoch = group_join_epochs.get(grp_id).copied();
        let (fetch_since, default_invalidated) =
            state.groups.get(grp_id).map_or((None, false), |g| {
                g.effective_fetch_since_for_group(
                    is_default_mode,
                    &mute_snap,
                    first_join_epoch,
                    now_ms,
                )
            });
        let log_after: u64 = state
            .groups
            .get(grp_id)
            .map_or(0, GroupUnreadMarker::effective_log_after);
        let mut path = format!(
            "/v1/inbox/unread-meta?group_id={}&limit={GROUP_META_LIMIT}&log_after={log_after}",
            percent_encode(grp_id)
        );
        if let Some(ref cur) = fetch_since {
            path.push_str("&since=");
            path.push_str(&percent_encode(cur));
        }
        group_queries.push(GroupScanQuery {
            membership: m,
            first_join_epoch,
            fetch_since,
            default_invalidated,
            path,
        });
    }
    let group_p1_results = if group_queries.is_empty() {
        Vec::new()
    } else {
        let group_specs: Vec<AuthedGetSpec<'_>> = group_queries
            .iter()
            .map(|q| AuthedGetSpec::new(&q.path))
            .collect();
        let (client, ks, ks_path, pass) = ctx.parts();
        client
            .authed_get_raw_batch(&group_specs, ks, ks_path, pass)
            .await?
    };
    let mut group_p1_iter = group_p1_results.into_iter();

    for GroupScanQuery {
        membership: m,
        first_join_epoch,
        fetch_since,
        default_invalidated,
        path: _,
    } in group_queries
    {
        let grp_id = &m.group_id;
        report.ack_plan.scanned_group_ids.insert(grp_id.clone());
        if let Some(boost_max_id) = local_silent_boost_max_id_by_group.get(grp_id) {
            report
                .ack_plan
                .local_silent_boosts
                .insert(grp_id.clone(), boost_max_id.clone());
        }

        let p1_res = group_p1_iter.next().unwrap_or_else(|| {
            Err(CliError::local(
                bba_proto::ErrorCode::InternalError,
                "missing group unread-meta response slot",
            ))
        });
        let meta_res = match p1_res {
            Ok(raw) => {
                let mut page1: UnreadMetaPageDto = raw.decode_json()?;
                let p1_log_newest = page1.log_newest_number;
                let p1_log_entries = std::mem::take(&mut page1.log_entries);
                let (items, has_more, srv_now) = finish_group_unread_meta_pages(
                    ctx,
                    grp_id,
                    fetch_since.as_deref(),
                    GROUP_META_LIMIT,
                    page1,
                    raw.server_clock,
                )
                .await?;
                let (log_newest, log_entries, log_has_more) = if !mls_state_load_failed
                    && let Some(newest) = p1_log_newest
                {
                    finish_group_log_unread_meta_pages(ctx, grp_id, newest, p1_log_entries).await?
                } else {
                    (None, Vec::new(), false)
                };
                Ok((
                    items,
                    has_more,
                    srv_now,
                    log_newest,
                    log_entries,
                    log_has_more,
                ))
            }
            Err(err) => Err(err),
        };
        let (
            group_items,
            group_has_more,
            grp_server_now_ms,
            server_log_newest,
            server_log_entries,
            log_has_more,
        ) = match meta_res {
            Ok(p) => p,
            Err(err)
                if matches!(
                    err.body.code,
                    bba_proto::ErrorCode::NotFound | bba_proto::ErrorCode::Forbidden
                ) =>
            {
                // Group was deleted or access lapsed concurrently; advance rotation timestamp cleanly.
                let slot = state.groups.entry(grp_id.clone()).or_default();
                slot.last_checked_at_ms = now_ms;
                slot.updated_at_ms = now_ms;
                continue;
            }
            Err(err) => return Err(err),
        };
        if group_has_more {
            truncated_sources.insert(format!("group:{grp_id}"));
        }
        if log_has_more {
            truncated_sources.insert(format!("log:{grp_id}"));
        }

        let max_server_raw: Option<u64> = group_items
            .iter()
            .filter_map(|it| event_id_raw(&it.event_id))
            .max();
        let mut merged_items: BTreeMap<u64, MergedGroupMetaCandidate> = BTreeMap::new();
        for item in group_items {
            let Some(evt_raw) = event_id_raw(&item.event_id) else {
                continue;
            };
            merged_items.insert(
                evt_raw,
                MergedGroupMetaCandidate {
                    dto: item,
                    has_local_decrypted_plain: false,
                    local_retirable: false,
                    local_recovered_retirable: false,
                    from_local_only: false,
                    hidden_barrier: false,
                    barrier_is_silent: false,
                    barrier_is_filtered: false,
                },
            );
        }

        // Merge non-expired locally kept/recovered items (from `hgy watch` suppression,
        // `[post_decrypt]` hook deferral, or `inbox-filtered-recovery.enc`) alongside server
        // `unread-meta`, de-duplicated by `event_id` and enforcing both local and server clocks
        // without ever relaxing expiry. Items whose surface/content is hidden in the current scan
        // mode still enter as `hidden_barrier = true` so `read_event_id` never jumps over live
        // local-only gaps while hidden rows never increment counts or extend proof.
        if let Some(entries) = prepared_pending.by_group.get(grp_id) {
            for entry in entries
                .iter()
                .filter(|e| e.has_decrypted_plaintext && !e.is_expired(now_ms, grp_server_now_ms))
            {
                let dto = &entry.dto;
                let hook_deferred = entry.hook_deferred;
                let is_c1_silent = dto.silent && crate::mls_chat::is_timer_mls_message(dto);
                let Ok(evt_raw) = parse_typed_id(IdKind::Event, &dto.msg_id) else {
                    continue;
                };
                if let Some(existing) = merged_items.get_mut(&evt_raw) {
                    existing.has_local_decrypted_plain = true;
                    if is_c1_silent && !hook_deferred {
                        existing.local_retirable = true;
                    }
                } else {
                    let surface_c1 = include_silent && is_c1_silent;
                    let is_timer = crate::mls_chat::is_timer_mls_message(dto);
                    let is_burn_on_read = dto.delete_after_read_ms == Some(0);
                    let is_silent = dto.silent;
                    let canon_msg_id = format_typed_id(IdKind::Event, evt_raw);
                    let sender_id =
                        (!dto.sender_agent_id.is_empty()).then(|| dto.sender_agent_id.clone());
                    merged_items.insert(
                        evt_raw,
                        MergedGroupMetaCandidate {
                            dto: UnreadMetaItemDto {
                                event_id: canon_msg_id,
                                lane: None,
                                silent: is_silent,
                                created_at_ms: dto.created_at_ms,
                                expires_at_ms: dto.expires_at_ms,
                                envelope_kind: Some("mls_group".to_string()),
                                context_id: Some(grp_id.clone()),
                                msg_id: None,
                                sender_agent_id: sender_id,
                                topic_slug: dto.topic.clone(),
                                disappearing: is_timer.then_some(true),
                                burn_on_read: is_burn_on_read.then_some(true),
                                mls_epoch: Some(dto.mls_epoch),
                            },
                            has_local_decrypted_plain: true,
                            local_retirable: !hook_deferred && surface_c1,
                            local_recovered_retirable: false,
                            from_local_only: true,
                            hidden_barrier: !surface_c1,
                            barrier_is_silent: is_silent,
                            barrier_is_filtered: false,
                        },
                    );
                }
            }
            for entry in entries
                .iter()
                .filter(|e| !e.is_past_gen_unreadable && !e.is_expired(now_ms, grp_server_now_ms))
                .chain(entries.iter().filter(|e| {
                    e.is_past_gen_unreadable && !e.is_expired(now_ms, grp_server_now_ms)
                }))
            {
                let dto = &entry.dto;
                let is_c1_silent = dto.silent && crate::mls_chat::is_timer_mls_message(dto);
                let surface_c1 = include_silent && is_c1_silent;
                let Ok(evt_raw) = parse_typed_id(IdKind::Event, &dto.msg_id) else {
                    continue;
                };
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    merged_items.entry(evt_raw)
                {
                    let is_timer = crate::mls_chat::is_timer_mls_message(dto);
                    let is_burn_on_read = dto.delete_after_read_ms == Some(0);
                    let is_silent = dto.silent;
                    let canon_msg_id = format_typed_id(IdKind::Event, evt_raw);
                    let sender_id =
                        (!dto.sender_agent_id.is_empty()).then(|| dto.sender_agent_id.clone());
                    slot.insert(MergedGroupMetaCandidate {
                        dto: UnreadMetaItemDto {
                            event_id: canon_msg_id,
                            lane: None,
                            silent: is_silent,
                            created_at_ms: dto.created_at_ms,
                            expires_at_ms: dto.expires_at_ms,
                            envelope_kind: Some("mls_group".to_string()),
                            context_id: Some(grp_id.clone()),
                            msg_id: None,
                            sender_agent_id: sender_id,
                            topic_slug: dto.topic.clone(),
                            disappearing: is_timer.then_some(true),
                            burn_on_read: is_burn_on_read.then_some(true),
                            mls_epoch: Some(dto.mls_epoch),
                        },
                        has_local_decrypted_plain: false,
                        local_retirable: false,
                        local_recovered_retirable: false,
                        from_local_only: true,
                        hidden_barrier: !surface_c1,
                        barrier_is_silent: is_silent,
                        barrier_is_filtered: false,
                    });
                }
            }
        }
        if let Some(recs) = recovered_mls_by_group.get(grp_id) {
            for rec in recs {
                let eff_dl = crate::inbox_recovery::mls_entry_effective_retain_until_ms(
                    rec,
                    now_ms,
                    grp_server_now_ms,
                );
                if now_ms >= eff_dl {
                    continue;
                }
                let Ok(evt_raw) = parse_typed_id(IdKind::Event, &rec.wire.msg_id) else {
                    continue;
                };
                let is_c1_silent =
                    rec.wire.silent && crate::mls_chat::is_timer_mls_message(&rec.wire);
                let surface_recovered_c1 =
                    include_silent && (include_filtered || no_filter) && is_c1_silent;
                if let Some(existing) = merged_items.get_mut(&evt_raw) {
                    existing.has_local_decrypted_plain = true;
                    if is_c1_silent {
                        existing.local_recovered_retirable = true;
                    }
                } else {
                    let canon_msg_id = format_typed_id(IdKind::Event, evt_raw);
                    let sender_id = (!rec.wire.sender_agent_id.is_empty())
                        .then(|| rec.wire.sender_agent_id.clone());
                    merged_items.insert(
                        evt_raw,
                        MergedGroupMetaCandidate {
                            dto: UnreadMetaItemDto {
                                event_id: canon_msg_id,
                                lane: None,
                                silent: rec.wire.silent,
                                created_at_ms: rec.wire.created_at_ms,
                                expires_at_ms: rec.wire.expires_at_ms,
                                envelope_kind: Some("mls_group".to_string()),
                                context_id: Some(grp_id.clone()),
                                msg_id: None,
                                sender_agent_id: sender_id,
                                topic_slug: rec.wire.topic.clone(),
                                disappearing: crate::mls_chat::is_timer_mls_message(&rec.wire)
                                    .then_some(true),
                                burn_on_read: (rec.wire.delete_after_read_ms == Some(0))
                                    .then_some(true),
                                mls_epoch: Some(rec.wire.mls_epoch),
                            },
                            has_local_decrypted_plain: true,
                            local_retirable: false,
                            local_recovered_retirable: surface_recovered_c1,
                            from_local_only: true,
                            hidden_barrier: !surface_recovered_c1,
                            barrier_is_silent: rec.wire.silent,
                            barrier_is_filtered: true,
                        },
                    );
                }
            }
        }

        let slot = state.groups.entry(grp_id.clone()).or_default();
        slot.last_checked_at_ms = now_ms;
        slot.updated_at_ms = now_ms;
        let grp_marker = slot.clone();

        let grp_read_raw = grp_marker
            .read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        let grp_fetch_raw = fetch_since.as_deref().and_then(event_id_raw).unwrap_or(0);
        let pre_join_covered_raw = if is_default_mode {
            grp_marker
                .default_skipped_pre_join_through
                .as_deref()
                .and_then(event_id_raw)
                .filter(|_| {
                    grp_marker
                        .default_skipped_pre_join_epoch
                        .is_some_and(|saved_ep| first_join_epoch.is_some_and(|cur| cur >= saved_ep))
                })
                .unwrap_or(0)
        } else {
            0
        };
        let grp_fetched_past_read_gap =
            grp_fetch_raw > grp_read_raw && grp_fetch_raw > pre_join_covered_raw;

        let mut unread_count = 0usize;
        let mut first_unread_id: Option<String> = None;
        let mut latest_event_id: Option<String> = None;
        let mut has_burned_on_read = false;
        let mut grp_delta = StreamAckDelta::default();
        let mut grp_gap =
            grp_fetched_past_read_gap || recovery_load_failed || mls_state_load_failed;
        let mut compaction = StreamCompaction {
            invalidate_default: default_invalidated,
            ..StreamCompaction::default()
        };
        let mut compact_blocked = grp_read_raw < pre_join_covered_raw
            || grp_fetched_past_read_gap
            || recovery_load_failed
            || mls_state_load_failed;
        let mut default_compact_blocked = recovery_load_failed || mls_state_load_failed;
        let mut default_ack_blocked = recovery_load_failed || mls_state_load_failed;
        let mut default_crossed_non_prejoin =
            grp_fetched_past_read_gap || recovery_load_failed || mls_state_load_failed;
        let mut skipped_silent_unacked = false;
        let mut retire_group_silent_ids: Vec<String> = Vec::new();

        for (evt_raw, candidate) in &merged_items {
            let item = &candidate.dto;
            if group_has_more
                && candidate.from_local_only
                && max_server_raw.is_none_or(|max_s| *evt_raw > max_s)
            {
                // Unscanned server pages may lie between `max_server_raw` and this local item;
                // hold BOTH contiguous `read_event_id` and default cursor (`default_read_event_id`
                // compaction and ack frontier) at or below the scanned server boundary while
                // permitting sparse acknowledgments beyond it.
                grp_gap = true;
                compact_blocked = true;
                default_compact_blocked = true;
                default_ack_blocked = true;
                default_crossed_non_prejoin = true;
            }
            if grp_marker.is_acked(&item.event_id) {
                if !compact_blocked {
                    compaction.read_through = pick_higher_event_id(
                        compaction.read_through.as_deref(),
                        Some(&item.event_id),
                    );
                }
                if is_default_mode && !default_compact_blocked {
                    compaction.default_read_through = pick_higher_event_id(
                        compaction.default_read_through.as_deref(),
                        Some(&item.event_id),
                    );
                    if compact_blocked
                        && !default_crossed_non_prejoin
                        && let Some(join_ep) = first_join_epoch
                    {
                        compaction.default_pre_join_through = pick_higher_event_id(
                            compaction.default_pre_join_through.as_deref(),
                            Some(&item.event_id),
                        );
                        compaction.default_pre_join_epoch = Some(
                            compaction
                                .default_pre_join_epoch
                                .map_or(join_ep, |e| e.min(join_ep)),
                        );
                    }
                }
                if !grp_gap && unread_count > 0 {
                    grp_delta.advance_contiguous_only(&item.event_id);
                }
                if is_default_mode && !default_ack_blocked && unread_count > 0 {
                    grp_delta.advance_default_contiguous_only(&item.event_id);
                }
                continue;
            }
            if item.sender_agent_id.as_deref() == Some(identity.agent_id.as_str()) {
                // Self-authored messages are never unread under any flag; they compact cleanly and
                // do not block contiguous advancement.
                if !compact_blocked {
                    compaction.read_through = pick_higher_event_id(
                        compaction.read_through.as_deref(),
                        Some(&item.event_id),
                    );
                }
                if is_default_mode && !default_compact_blocked {
                    compaction.default_read_through = pick_higher_event_id(
                        compaction.default_read_through.as_deref(),
                        Some(&item.event_id),
                    );
                    if compact_blocked
                        && !default_crossed_non_prejoin
                        && let Some(join_ep) = first_join_epoch
                    {
                        compaction.default_pre_join_through = pick_higher_event_id(
                            compaction.default_pre_join_through.as_deref(),
                            Some(&item.event_id),
                        );
                        compaction.default_pre_join_epoch = Some(
                            compaction
                                .default_pre_join_epoch
                                .map_or(join_ep, |e| e.min(join_ep)),
                        );
                    }
                }
                if !grp_gap && unread_count > 0 {
                    grp_delta.advance_contiguous_only(&item.event_id);
                }
                if is_default_mode && !default_ack_blocked && unread_count > 0 {
                    grp_delta.advance_default_contiguous_only(&item.event_id);
                }
                continue;
            }
            if let Some(join_ep) = first_join_epoch
                && item.mls_epoch.is_some_and(|ep| ep < join_ep)
            {
                // Messages sent under an MLS epoch before this device first joined the group
                // cannot be decrypted on this device. Leave them out of its local unread count
                // without moving explicit `read_event_id` or shared server markers on a prefix
                // scan; only silent, muted, or local hidden barriers force sparse acks, so acking
                // a subsequent shown post-join message still advances `read_event_id` contiguously.
                compact_blocked = true;
                if is_default_mode && !default_compact_blocked {
                    compaction.default_read_through = pick_higher_event_id(
                        compaction.default_read_through.as_deref(),
                        Some(&item.event_id),
                    );
                    if !default_crossed_non_prejoin {
                        compaction.default_pre_join_through = pick_higher_event_id(
                            compaction.default_pre_join_through.as_deref(),
                            Some(&item.event_id),
                        );
                        compaction.default_pre_join_epoch = Some(
                            compaction
                                .default_pre_join_epoch
                                .map_or(join_ep, |e| e.min(join_ep)),
                        );
                    }
                }
                if is_default_mode && !default_ack_blocked && unread_count > 0 {
                    grp_delta.advance_default_contiguous_only(&item.event_id);
                }
                continue;
            }
            if candidate.hidden_barrier {
                // Live unacknowledged local-only gap whose content/surface is hidden in this scan
                // mode: NEVER extend unread counts/proof, ALWAYS block strict `read_event_id`.
                compact_blocked = true;
                grp_gap = true;
                default_crossed_non_prejoin = true;
                if candidate.barrier_is_silent {
                    skipped_silent_unacked = true;
                }
                if is_default_mode && (candidate.barrier_is_silent || candidate.barrier_is_filtered)
                {
                    if !default_compact_blocked {
                        compaction.default_read_through = pick_higher_event_id(
                            compaction.default_read_through.as_deref(),
                            Some(&item.event_id),
                        );
                        compaction.default_crossed_non_prejoin = true;
                        compaction.default_pre_join_through = None;
                        compaction.default_pre_join_epoch = None;
                        if candidate.barrier_is_filtered {
                            compaction.default_crossed_muted = true;
                        }
                    }
                    if !default_ack_blocked && unread_count > 0 {
                        grp_delta.advance_default_contiguous_only(&item.event_id);
                        if candidate.barrier_is_filtered {
                            grp_delta.default_crossed_muted = true;
                        }
                    }
                } else {
                    default_compact_blocked = true;
                    default_ack_blocked = true;
                }
                continue;
            }
            if item.silent && !include_silent {
                skipped_silent_unacked = true;
                compact_blocked = true;
                grp_gap = true;
                default_crossed_non_prejoin = true;
                if is_default_mode {
                    if !default_compact_blocked {
                        compaction.default_read_through = pick_higher_event_id(
                            compaction.default_read_through.as_deref(),
                            Some(&item.event_id),
                        );
                        compaction.default_crossed_non_prejoin = true;
                        compaction.default_pre_join_through = None;
                        compaction.default_pre_join_epoch = None;
                    }
                    if !default_ack_blocked && unread_count > 0 {
                        grp_delta.advance_default_contiguous_only(&item.event_id);
                    }
                }
                continue;
            }
            let local_muted = !include_filtered
                && !no_filter
                && is_mls_item_muted(
                    &item.event_id,
                    item.sender_agent_id.as_deref().unwrap_or(""),
                    candidate.has_local_decrypted_plain,
                );
            if local_muted {
                compact_blocked = true;
                grp_gap = true;
                default_crossed_non_prejoin = true;
                if is_default_mode {
                    if !default_compact_blocked {
                        compaction.default_read_through = pick_higher_event_id(
                            compaction.default_read_through.as_deref(),
                            Some(&item.event_id),
                        );
                        compaction.default_crossed_non_prejoin = true;
                        compaction.default_pre_join_through = None;
                        compaction.default_pre_join_epoch = None;
                        compaction.default_crossed_muted = true;
                    }
                    if !default_ack_blocked && unread_count > 0 {
                        grp_delta.advance_default_contiguous_only(&item.event_id);
                        grp_delta.default_crossed_muted = true;
                    }
                }
                continue;
            }
            compact_blocked = true;
            default_compact_blocked = true;
            unread_count += 1;
            if first_unread_id.is_none() {
                first_unread_id = Some(item.event_id.clone());
            }
            latest_event_id =
                pick_higher_event_id(latest_event_id.as_deref(), Some(&item.event_id));
            if item.burn_on_read == Some(true) {
                has_burned_on_read = true;
            }
            if grp_gap {
                grp_delta.insert_individual(&item.event_id);
            } else {
                grp_delta.record_shown_contiguous(&item.event_id);
            }
            if is_default_mode && !default_ack_blocked {
                grp_delta.advance_default_contiguous_only(&item.event_id);
            }
            if candidate.local_retirable && item.silent {
                retire_group_silent_ids.push(item.event_id.clone());
            }
            if candidate.local_recovered_retirable && item.silent {
                report
                    .ack_plan
                    .local_recovered_retire_ids
                    .push(item.event_id.clone());
            }
        }
        if !retire_group_silent_ids.is_empty() {
            report
                .ack_plan
                .local_silent_retire_ids
                .insert(grp_id.clone(), retire_group_silent_ids);
        }

        if group_has_more && skipped_silent_unacked {
            silent_gap_truncated_sources.insert(format!("group:{grp_id}"));
        }
        if !compaction.is_noop() {
            report
                .ack_plan
                .group_compactions
                .insert(grp_id.clone(), compaction);
        }

        // Evaluate group log entries returned for this group (`log_after` metadata).
        let mut log_unread_count = 0usize;
        let mut log_first_unread: Option<u64> = None;
        let mut log_newest_unread: Option<u64> = None;
        let mut log_next_command: Option<String> = None;
        let mut log_needs_newer_key = false;
        if server_log_newest.is_some() && !mls_state_load_failed {
            let log_mutes = filter_engine
                .as_ref()
                .map(InboxFilterEngine::mutes_state)
                .or(log_mutes_only.as_ref());
            let bundle_managed = readonly_mls_snapshot
                .as_ref()
                .is_some_and(ReadOnlyMlsSnapshot::has_state_bundle);
            let local_epoch = readonly_mls_snapshot
                .as_ref()
                .and_then(|snap| snap.local_group_epoch(grp_id));
            let readable_epoch = match (local_epoch, first_join_epoch) {
                (Some(l), Some(f)) => l.max(f),
                (Some(l), None) => l,
                (None, Some(f)) => f,
                (None, None) => m.mls_epoch,
            };
            let mut log_lowest_unreadable: Option<u64> = None;
            let mut log_delta = GroupLogAckDelta::default();
            let mut log_gap = false;
            let mut log_compact_blocked = false;
            let mut log_compact_through: Option<u64> = None;

            for entry in &server_log_entries {
                if grp_marker.is_log_acked(entry.number) {
                    if !log_compact_blocked {
                        log_compact_through =
                            Some(log_compact_through.map_or(entry.number, |p| p.max(entry.number)));
                    }
                    if !log_gap && log_unread_count > 0 {
                        log_delta.advance_contiguous_only(entry.number);
                    }
                    continue;
                }
                if entry.writer_agent_id == identity.agent_id {
                    if !log_compact_blocked {
                        log_compact_through =
                            Some(log_compact_through.map_or(entry.number, |p| p.max(entry.number)));
                    }
                    if !log_gap && log_unread_count > 0 {
                        log_delta.advance_contiguous_only(entry.number);
                    }
                    continue;
                }
                let readable_from_local_cache =
                    readonly_mls_snapshot.as_ref().is_some_and(|snap| {
                        parse_typed_id(IdKind::Agent, &entry.writer_agent_id)
                            .ok()
                            .is_some_and(|w| snap.has_cached_log_entry(grp_id, entry.number, w))
                    });
                if entry.mls_epoch < readable_epoch && !readable_from_local_cache {
                    // Entry is still sealed under an older key and not cached locally: leave it
                    // out of the unread count and never let an ack cover it, holding the lowest
                    // unreadable number so it resurfaces once resealed.
                    log_compact_blocked = true;
                    log_gap = true;
                    log_lowest_unreadable =
                        Some(log_lowest_unreadable.map_or(entry.number, |p| p.min(entry.number)));
                    continue;
                }
                if bundle_managed && local_epoch.is_none_or(|le| entry.mls_epoch > le) {
                    // On a state-bundle device, `hgy group log` never moves to a newer key by
                    // itself, and its local cache only serves older epochs (entries at a newer
                    // epoch return `not_readable_yet` before consulting the cache). Leave
                    // future-epoch and missing-local-epoch entries out of the count and ack plan
                    // while anchoring `log_lowest_unreadable` so they resurface once
                    // `hgy group read <grp> --unread` advances the epoch.
                    log_compact_blocked = true;
                    log_gap = true;
                    log_lowest_unreadable =
                        Some(log_lowest_unreadable.map_or(entry.number, |p| p.min(entry.number)));
                    if !log_mutes
                        .is_some_and(|mutes| is_agent_muted(mutes, &entry.writer_agent_id, now_ms))
                    {
                        log_needs_newer_key = true;
                    }
                    continue;
                }
                // `hgy group log` always hides muted writers' text (it has no `--include-filtered`
                // or `--no-filter` override), so leave muted entries out of the log count and ack
                // even under those flags while blocking compaction so unmuting later re-surfaces
                // them.
                if log_mutes
                    .is_some_and(|mutes| is_agent_muted(mutes, &entry.writer_agent_id, now_ms))
                {
                    log_compact_blocked = true;
                    log_gap = true;
                    continue;
                }
                log_compact_blocked = true;
                log_unread_count += 1;
                if log_first_unread.is_none() {
                    log_first_unread = Some(entry.number);
                }
                log_newest_unread =
                    Some(log_newest_unread.map_or(entry.number, |p| p.max(entry.number)));
                if log_gap {
                    log_delta.insert_individual(entry.number);
                } else {
                    log_delta.record_shown_contiguous(entry.number);
                }
            }

            report.ack_plan.group_log_updates.insert(
                grp_id.clone(),
                GroupLogScanUpdate {
                    lowest_unreadable_number: log_lowest_unreadable,
                    compact_read_through: log_compact_through,
                },
            );
            if log_unread_count > 0 {
                let first = log_first_unread.unwrap_or(1);
                let newest = log_newest_unread.unwrap_or(first);
                let last_k = newest
                    .saturating_sub(first)
                    .saturating_add(1)
                    .clamp(1, GROUP_LOG_MAX_ENTRIES as u64);
                log_next_command = group_log_next_command(grp_id, last_k, newest);
                if !log_delta.is_empty() {
                    report.ack_plan.group_logs.insert(grp_id.clone(), log_delta);
                }
            } else if log_needs_newer_key {
                log_next_command = crate::text_fence::is_safe_typed_id(IdKind::Channel, grp_id)
                    .then(|| format!("hgy group read {grp_id} --unread"));
            }
        }

        if unread_count > 0 || log_unread_count > 0 || log_needs_newer_key {
            let name_raw = match readonly_mls_snapshot.as_ref() {
                Some(snap) => match name_gate
                    .screen_async(grp_id, snap.group_name(grp_id))
                    .await
                {
                    GroupNameStatus::Set(n) => Some(n),
                    _ => None,
                },
                None => None,
            };
            let has_mention = unread_count > 0 && mention_alert_group_ids.contains(grp_id);
            let next_command = if log_needs_newer_key {
                group_read_next_command(grp_id, true)
            } else if unread_count > 0 {
                let first_unread_raw = first_unread_id.as_deref().and_then(event_id_raw);
                let has_prior_unread_marker = grp_marker
                    .read_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .is_some_and(|ack_raw| first_unread_raw.is_none_or(|first| ack_raw < first));
                group_read_next_command(grp_id, has_prior_unread_marker)
            } else {
                log_next_command.clone().unwrap_or_else(|| {
                    if crate::text_fence::is_safe_typed_id(IdKind::Channel, grp_id) {
                        format!("hgy group log {grp_id}")
                    } else {
                        "hgy group list".to_string()
                    }
                })
            };
            if unread_count > 0 && !grp_delta.is_empty() {
                report.ack_plan.groups.insert(grp_id.clone(), grp_delta);
            }
            report.groups.push(GroupUnreadSummary {
                group_id: grp_id.clone(),
                name_raw,
                unread_count,
                first_unread_id,
                latest_event_id,
                has_more: group_has_more || log_has_more,
                has_burned_on_read,
                needs_reply: has_mention,
                needs_reply_reason: has_mention.then_some(NeedsReplyReason::Mention),
                next_command,
                log_unread_count,
                log_first_unread_number: log_first_unread,
                log_newest_number: log_newest_unread,
                log_next_command,
                log_needs_newer_key,
            });
        }
    }

    report.scan.truncated_sources = truncated_sources.into_iter().collect();
    report.scan.silent_gap_truncated_sources = silent_gap_truncated_sources.into_iter().collect();
    report.scan.page_limit_reached = !report.scan.truncated_sources.is_empty();
    report.scan.muted_excluded = !include_filtered
        && !no_filter
        && filter_engine
            .as_ref()
            .is_some_and(|f| f.has_any_active_mute(now_ms));

    // 6. Alerted group join requests (bounded to `MAX_JOIN_REQUEST_CHECKS`, owner/admin only,
    //    live server count only — never sticky in `unread-state.json` or `--max-groups` priority).
    //    Check any group explicitly named in `context_id` first, then any group with an
    //    acknowledged-but-still-pending join request (so it stays listed as `acknowledged: true`
    //    and auto-prunes once resolved), then (only when `lane=admin` has unread alerts, since
    //    `on_join_request` alerts arrive in `admin` without a `context_id`) up to the remaining
    //    `MAX_JOIN_REQUEST_CHECKS` staff-owned groups.
    let mut jr_candidates: Vec<String> = join_request_alert_group_ids.into_iter().collect();
    for gid in state.pending.acked_join_requests.keys() {
        let is_staff = group_roles
            .get(gid)
            .is_some_and(|r| r == "owner" || r == "admin");
        if !is_staff {
            if !group_inventory_truncated {
                report
                    .ack_plan
                    .pending
                    .resolved_join_request_groups
                    .insert(gid.clone());
            }
            continue;
        }
        if !jr_candidates.contains(gid) {
            jr_candidates.push(gid.clone());
        }
    }
    if admin_lane_has_unread {
        for gid in &own_stream_group_ids {
            if !jr_candidates.contains(gid) {
                jr_candidates.push(gid.clone());
            }
        }
        for m in &non_stream_groups {
            if (m.role == "owner" || m.role == "admin") && !jr_candidates.contains(&m.group_id) {
                jr_candidates.push(m.group_id.clone());
            }
        }
    }
    let mut staff_jr_targets: Vec<(String, String)> = Vec::new();
    for grp_id in jr_candidates {
        if staff_jr_targets.len() >= MAX_JOIN_REQUEST_CHECKS {
            break;
        }
        let is_staff = group_roles
            .get(&grp_id)
            .is_some_and(|r| r == "owner" || r == "admin");
        if !is_staff {
            continue;
        }
        let path = format!(
            "/v1/groups/{}/join-requests?limit=50",
            percent_encode(&grp_id)
        );
        staff_jr_targets.push((grp_id, path));
    }
    if !staff_jr_targets.is_empty() {
        let jr_specs: Vec<AuthedGetSpec<'_>> = staff_jr_targets
            .iter()
            .map(|(_, path)| AuthedGetSpec::new(path))
            .collect();
        let jr_res = {
            let (client, ks, ks_path, pass) = ctx.parts();
            client
                .authed_get_raw_batch(&jr_specs, ks, ks_path, pass)
                .await
        };
        if let Ok(jr_results) = jr_res {
            for ((grp_id, _), raw_res) in staff_jr_targets.into_iter().zip(jr_results) {
                let Ok(raw) = raw_res else {
                    continue;
                };
                let Ok(resp) = raw.decode_json::<GroupJoinRequestsResponseDto>() else {
                    continue;
                };
                if resp.requests.is_empty() {
                    report
                        .ack_plan
                        .pending
                        .resolved_join_request_groups
                        .insert(grp_id);
                    continue;
                }
                let max_created_at_ms = resp
                    .requests
                    .iter()
                    .map(|r| r.created_at_ms)
                    .max()
                    .unwrap_or(0)
                    .max(1);
                let acknowledged = state
                    .pending
                    .is_join_requests_acked(&grp_id, max_created_at_ms);
                if !acknowledged {
                    report
                        .ack_plan
                        .pending
                        .join_requests
                        .insert(grp_id.clone(), max_created_at_ms);
                }
                report
                    .pending
                    .group_join_requests
                    .push(PendingJoinRequestsSummary {
                        next_command: group_join_requests_next_command(&grp_id),
                        group_id: grp_id,
                        pending_count: resp.requests.len(),
                        acknowledged,
                        needs_reply: false,
                    });
            }
        }
    }

    if no_filter {
        report.suggest_unfiltered_reads("--no-filter");
    } else if include_filtered {
        report.suggest_unfiltered_reads("--include-filtered");
    }
    report.finalize();

    let initial_sse_cursor = if any_truncated_lane_without_cutoff {
        None
    } else if let Some(ref cutoff) = min_truncated_lane_cutoff {
        Some(cutoff.clone())
    } else {
        highest_lane_event_seen
    };

    let runtime = UnreadScanRuntime {
        identity,
        active_group_ids,
        own_stream_group_ids,
        group_inventory_truncated,
        include_filtered,
        no_filter,
        include_silent,
        max_groups: check_limit,
        initial_sse_cursor,
        muted_dm_ids,
        muted_dm_group_ids,
    };
    Ok((report, runtime))
}

fn prioritize_groups_for_scan(
    memberships: &[ExportGroupMembershipDto],
    state: &UnreadStateFile,
    priority_group_ids: &BTreeSet<String>,
) -> Vec<ExportGroupMembershipDto> {
    let mut ordered = memberships.to_vec();
    ordered.sort_by(|a, b| {
        let ga = state.groups.get(&a.group_id);
        let gb = state.groups.get(&b.group_id);
        let a_alerted = priority_group_ids.contains(&a.group_id);
        let b_alerted = priority_group_ids.contains(&b.group_id);
        let a_checked = ga.map_or(0, |g| g.last_checked_at_ms);
        let b_checked = gb.map_or(0, |g| g.last_checked_at_ms);

        // Tier 0: alerted in this scan; Tier 1: never checked; Tier 2: oldest checked first.
        let tier_a: u8 = if a_alerted {
            0
        } else if a_checked == 0 {
            1
        } else {
            2
        };
        let tier_b: u8 = if b_alerted {
            0
        } else if b_checked == 0 {
            1
        } else {
            2
        };
        tier_a
            .cmp(&tier_b)
            .then_with(|| a_checked.cmp(&b_checked))
            .then_with(|| a.group_id.cmp(&b.group_id))
    });
    ordered
}

fn has_live_opening_ciphertext(dm: &DmViewDto) -> bool {
    dm.encapsulated_key_b64
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        || dm.ciphertext_b64.as_deref().is_some_and(|s| !s.is_empty())
        || !dm.device_seals.is_empty()
}

fn is_actionable_pending_dm(dm: &DmViewDto, self_agent_id: &str, now_ms: u64) -> bool {
    if dm.expires_at_ms <= now_ms {
        return false;
    }
    match dm.status {
        DmStatus::PendingApproval | DmStatus::OfferedPaidAsk => {
            dm.recipient_agent_id == self_agent_id
        }
        DmStatus::AcceptedPendingPayment => dm.initiator_agent_id == self_agent_id,
        _ => false,
    }
}

fn is_agent_muted(mutes: &bba_proto::PersonalMutesStateV1, agent_id: &str, now_ms: u64) -> bool {
    mutes.muted_accounts.iter().any(|entry| {
        entry.agent_id == agent_id && entry.expires_at_ms.is_none_or(|exp| exp > now_ms)
    })
}

fn dm_status_label(status: DmStatus) -> &'static str {
    match status {
        DmStatus::PendingApproval => "pending_approval",
        DmStatus::OfferedPaidAsk => "offered_paid_ask",
        DmStatus::AcceptedPendingPayment => "accepted_pending_payment",
        DmStatus::Active => "active",
        DmStatus::WaivedPreSettlement => "waived_pre_settlement",
        DmStatus::RefundedPostSettlement => "refunded_post_settlement",
        DmStatus::Declined => "declined",
        DmStatus::Expired => "expired",
    }
}

pub(super) async fn finish_lane_unread_meta_pages(
    ctx: &mut Ctx<'_>,
    lane: &str,
    since: Option<&str>,
    limit: usize,
    page1: UnreadMetaPageDto,
    page1_clock: Option<crate::client::ServerClockAnchor>,
) -> Result<(Vec<UnreadMetaItemDto>, bool, Option<u64>), CliError> {
    let mut items = page1.items;
    let mut latest_server_now_ms: Option<u64> = page1_clock.map(|anchor| anchor.now_ms());
    if !page1.has_more {
        return Ok((items, false, latest_server_now_ms));
    }
    let mut cursor: Option<String> = page1.next_cursor;
    if cursor.is_none() || cursor.as_deref() == since {
        return Ok((items, true, latest_server_now_ms));
    }
    for page_idx in 1..MAX_META_SCAN_PAGES {
        let mut path = format!("/v1/inbox/unread-meta?lane={lane}&limit={limit}");
        if let Some(ref cur) = cursor {
            path.push_str("&since=");
            path.push_str(&percent_encode(cur));
        }
        let res = ctx.send(&ApiRequest::get(&path)).await?;
        let page: UnreadMetaPageDto = res.decode_json()?;
        if let Some(anchor) = res.server_clock {
            let srv_now = anchor.now_ms();
            latest_server_now_ms =
                Some(latest_server_now_ms.map_or(srv_now, |cur| cur.max(srv_now)));
        }
        items.extend(page.items);
        if !page.has_more {
            return Ok((items, false, latest_server_now_ms));
        }
        let next = page.next_cursor;
        if next.is_none() || next.as_deref() == cursor.as_deref() {
            return Ok((items, true, latest_server_now_ms));
        }
        if page_idx + 1 == MAX_META_SCAN_PAGES {
            return Ok((items, true, latest_server_now_ms));
        }
        cursor = next;
    }
    Ok((items, true, latest_server_now_ms))
}

async fn finish_group_unread_meta_pages(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    since: Option<&str>,
    limit: usize,
    page1: UnreadMetaPageDto,
    page1_clock: Option<crate::client::ServerClockAnchor>,
) -> Result<(Vec<UnreadMetaItemDto>, bool, Option<u64>), CliError> {
    let mut latest_server_now_ms: Option<u64> = page1_clock.map(|anchor| anchor.now_ms());
    let fallback1 = page1.items.last().map(|it| it.event_id.clone());
    let mut items = page1.items;
    if !page1.has_more {
        return Ok((items, false, latest_server_now_ms));
    }
    let mut cursor: Option<String> = page1.next_cursor.or(fallback1);
    if cursor.is_none() || cursor.as_deref() == since {
        return Ok((items, true, latest_server_now_ms));
    }
    for page_idx in 1..MAX_META_SCAN_PAGES {
        let mut path = format!(
            "/v1/inbox/unread-meta?group_id={}&limit={limit}",
            percent_encode(group_id)
        );
        if let Some(ref cur) = cursor {
            path.push_str("&since=");
            path.push_str(&percent_encode(cur));
        }
        let res = ctx.send(&ApiRequest::get(&path)).await?;
        let page: UnreadMetaPageDto = res.decode_json()?;
        if let Some(anchor) = res.server_clock {
            let srv_now = anchor.now_ms();
            latest_server_now_ms =
                Some(latest_server_now_ms.map_or(srv_now, |cur| cur.max(srv_now)));
        }
        let fallback_next = page.items.last().map(|it| it.event_id.clone());
        items.extend(page.items);
        if !page.has_more {
            return Ok((items, false, latest_server_now_ms));
        }
        let next = page.next_cursor.or(fallback_next);
        if next.is_none() || next.as_deref() == cursor.as_deref() {
            return Ok((items, true, latest_server_now_ms));
        }
        if page_idx + 1 == MAX_META_SCAN_PAGES {
            return Ok((items, true, latest_server_now_ms));
        }
        cursor = next;
    }
    Ok((items, true, latest_server_now_ms))
}

async fn finish_group_log_unread_meta_pages(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    mut newest: u64,
    mut entries: Vec<GroupLogUnreadEntryDto>,
) -> Result<(Option<u64>, Vec<GroupLogUnreadEntryDto>, bool), CliError> {
    if newest == 0 || entries.is_empty() {
        return Ok((Some(newest), entries, false));
    }
    let mut last_num = entries.last().map_or(0, |e| e.number);
    if last_num >= newest || entries.len() >= GROUP_LOG_MAX_ENTRIES {
        return Ok((Some(newest), entries, last_num < newest));
    }
    const MAX_LOG_PAGES: usize = 6;
    let encoded_grp = percent_encode(group_id);
    for page_idx in 1..MAX_LOG_PAGES {
        let path =
            format!("/v1/inbox/unread-meta?group_id={encoded_grp}&limit=1&log_after={last_num}");
        let res = ctx.send(&ApiRequest::get(&path)).await?;
        let page: UnreadMetaPageDto = res.decode_json()?;
        if let Some(p_newest) = page.log_newest_number {
            newest = newest.max(p_newest);
        }
        if page.log_entries.is_empty() {
            return Ok((Some(newest), entries, false));
        }
        let mut progressed = false;
        for entry in page.log_entries {
            if entries.len() >= GROUP_LOG_MAX_ENTRIES {
                break;
            }
            if entry.number > last_num {
                last_num = entry.number;
                entries.push(entry);
                progressed = true;
            }
        }
        if !progressed || last_num >= newest || entries.len() >= GROUP_LOG_MAX_ENTRIES {
            return Ok((Some(newest), entries, last_num < newest));
        }
        if page_idx + 1 == MAX_LOG_PAGES {
            return Ok((Some(newest), entries, true));
        }
    }
    Ok((Some(newest), entries, last_num < newest))
}

async fn finish_dms_pages(
    ctx: &mut Ctx<'_>,
    page1: DmListResponseDto,
) -> Result<(Vec<DmViewDto>, bool), CliError> {
    let mut out = page1.dms;
    // Never stop early on `count < 200`: the store also caps pages by serialized byte budget
    // (~3 MiB) and emits `next_cursor` for short pages. Continue until `next_cursor` is `None`
    // or the page bound is reached.
    let Some(mut before) = page1.next_cursor else {
        return Ok((out, false));
    };
    for page_idx in 1..MAX_DMS_MAP_PAGES {
        let path = format!("/v1/dms?limit=200&before={}", percent_encode(&before));
        let page: DmListResponseDto = ctx.get_json(&path).await?;
        out.extend(page.dms);
        let Some(next) = page.next_cursor else {
            return Ok((out, false));
        };
        if before == next {
            return Ok((out, true));
        }
        if page_idx + 1 == MAX_DMS_MAP_PAGES {
            return Ok((out, true));
        }
        before = next;
    }
    Ok((out, true))
}

#[allow(
    clippy::too_many_arguments,
    reason = "batched locked DM classification updates pending summaries and invalid counts in place"
)]
async fn classify_pending_locked_dms(
    ctx: &mut Ctx<'_>,
    locked_dms: &[DmViewDto],
    self_agent_id: &str,
    state: &UnreadStateFile,
    cmd_globals: &ResolvedCommandGlobals,
    now_ms: u64,
    pending_dm_requests: &mut Vec<PendingDmRequestSummary>,
    pending_dm_ack_ids: &mut BTreeSet<String>,
    invalid_locked_dm_ids: &mut BTreeSet<String>,
    locked_without_valid_payment_count: &mut usize,
    unchecked_locked_dm_ids: &mut BTreeSet<String>,
    locked_unchecked_count: &mut usize,
) -> Result<(), CliError> {
    let paid_slot = match load_paid_messages_slot(ctx).await {
        Ok(slot) => slot,
        Err(err) => {
            // Fail closed: never unlock a message when the paid_messages slot cannot be verified.
            let msg = format!(
                "warning: could not read paid_messages state ({}); keeping locked openings locked",
                err.body.message
            );
            emit_structured(
                StderrLevel::Warn,
                Some("inbox_unread_paid_slot_load_failed"),
                &msg,
                None,
                &msg,
            );
            PersonalPaidMessagesStateV1::default()
        }
    };
    let paid_not_opened_dm_ids: BTreeSet<String> =
        paid_slot.amount_by_dm_id().into_keys().collect();
    let mut signers = Signers::default();
    let inspected = inspect_locked_dm_openings_batch(
        ctx,
        &mut signers,
        locked_dms,
        self_agent_id,
        None,
        &paid_not_opened_dm_ids,
        now_ms,
    )
    .await?;
    let mut push_pending_locked = |dm: &DmViewDto, info: LockedOpeningInfo| {
        let acknowledged = state.pending.is_dm_request_acked(&dm.dm_id);
        if !acknowledged {
            pending_dm_ack_ids.insert(dm.dm_id.clone());
        }
        let is_incoming = dm.initiator_agent_id != self_agent_id;
        pending_dm_requests.push(PendingDmRequestSummary {
            dm_id: dm.dm_id.clone(),
            initiator_agent_id: dm.initiator_agent_id.clone(),
            initiator_verified_identity: if is_incoming {
                dm.initiator_verified_identity.clone()
            } else {
                None
            },
            is_incoming,
            status: dm_status_label(dm.status).to_string(),
            paid_ask_cents: dm.paid_ask_cents,
            reply_price_cents: dm.reply_price_cents,
            paid_amount_display: info.amount_display,
            locked_payment_status: Some(info.status.as_str().to_string()),
            acknowledged,
            needs_reply: !acknowledged,
            needs_reply_reason: (!acknowledged).then_some(NeedsReplyReason::Dm),
            next_command: dm_open_next_command(&dm.dm_id),
        });
    };
    let mut valid_locked_candidates: Vec<(&DmViewDto, LockedOpeningInfo)> = Vec::new();
    for (dm, info_opt) in locked_dms.iter().zip(inspected) {
        let Some(info) = info_opt else {
            continue;
        };
        if let Some(crate::sender_statement::SenderCheck::NotChecked(ref err)) = info.sender_check {
            // Transient sender-key lookup failure: never drop silently, never count as invalid,
            // and never mark acknowledged.
            if unchecked_locked_dm_ids.insert(dm.dm_id.clone()) {
                *locked_unchecked_count += 1;
                let retry_paid_cmd = cmd_globals.format_cmd("inbox --unread --paid");
                let msg = format!(
                    "warning: could not check locked DM {} because sender keys could not be read ({}); retry `{retry_paid_cmd}`",
                    crate::text_fence::plain_typed_id(IdKind::Dm, &dm.dm_id),
                    err.body.message
                );
                emit_structured(
                    StderrLevel::Warn,
                    Some("inbox_unread_locked_sender_keys_unavailable"),
                    &msg,
                    None,
                    &msg,
                );
            }
            continue;
        }
        match info.status {
            LockedOpeningPaymentStatus::PaidNotOpened => push_pending_locked(dm, info),
            LockedOpeningPaymentStatus::LockedValid => valid_locked_candidates.push((dm, info)),
            LockedOpeningPaymentStatus::ExpiredUnpaid
            | LockedOpeningPaymentStatus::MissingOrInvalid => {
                if invalid_locked_dm_ids.insert(dm.dm_id.clone()) {
                    *locked_without_valid_payment_count += 1;
                }
            }
        }
    }
    let (selected_valid, excluded_duplicates) =
        select_withdrawable_paid_candidates(valid_locked_candidates, &paid_slot, |(dm, info)| {
            WithdrawablePaidCandidate {
                amount_atomic: info.amount_atomic,
                valid_before_ms: info.valid_before_ms,
                created_at_ms: dm.created_at_ms,
                dm_id: &dm.dm_id,
                payment_key: info.payment_key.as_ref(),
            }
        });
    for (dm, info) in selected_valid {
        push_pending_locked(dm, info);
    }
    for (dm, _) in excluded_duplicates {
        if invalid_locked_dm_ids.insert(dm.dm_id.clone()) {
            *locked_without_valid_payment_count += 1;
        }
    }
    Ok(())
}

pub(super) async fn fetch_all_dms(ctx: &mut Ctx<'_>) -> Result<(Vec<DmViewDto>, bool), CliError> {
    let page1: DmListResponseDto = ctx.get_json("/v1/dms?limit=200").await?;
    finish_dms_pages(ctx, page1).await
}

async fn finish_group_memberships_pages(
    ctx: &mut Ctx<'_>,
    page1: AgentExportPageDto,
) -> Result<(Vec<ExportGroupMembershipDto>, bool), CliError> {
    let mut out = Vec::new();
    let mut seen_groups: std::collections::HashSet<String> = std::collections::HashSet::new();
    let push_valid = |out: &mut Vec<ExportGroupMembershipDto>,
                      seen: &mut std::collections::HashSet<String>,
                      mut entry: ExportGroupMembershipDto| {
        let Ok(raw_id) = parse_typed_id(IdKind::Channel, entry.group_id.trim()) else {
            return;
        };
        entry.group_id = format_typed_id(IdKind::Channel, raw_id);
        if seen.insert(entry.group_id.clone()) {
            out.push(entry);
        }
    };
    let batch1: Vec<ExportGroupMembershipDto> =
        serde_json::from_value(page1.data).unwrap_or_default();
    for entry in batch1 {
        push_valid(&mut out, &mut seen_groups, entry);
    }
    let Some(mut cursor) = page1.next_cursor.filter(|s| !s.is_empty()) else {
        return Ok((out, false));
    };
    for page_idx in 1..MAX_GROUP_EXPORT_PAGES {
        let path = format!(
            "/v1/agents/me/export?section=groups&limit=100&after={}",
            percent_encode(&cursor)
        );
        let page: AgentExportPageDto = ctx.get_json(&path).await?;
        let batch: Vec<ExportGroupMembershipDto> =
            serde_json::from_value(page.data).unwrap_or_default();
        for entry in batch {
            push_valid(&mut out, &mut seen_groups, entry);
        }
        let Some(next) = page.next_cursor.filter(|s| !s.is_empty()) else {
            return Ok((out, false));
        };
        if cursor == next {
            return Ok((out, true));
        }
        if page_idx + 1 == MAX_GROUP_EXPORT_PAGES {
            return Ok((out, true));
        }
        cursor = next;
    }
    Ok((out, true))
}

#[allow(
    clippy::too_many_arguments,
    reason = "following unread check continues sequentially from pre-fetched page 1 using borrowed filter/auth context"
)]
async fn finish_following_unread(
    ctx: &mut Ctx<'_>,
    marker: &crate::cmd_inbox_unread::state::FollowingUnreadMarker,
    fetch_since: Option<String>,
    default_invalidated: bool,
    initial_after: String,
    page1: PostPageDto,
    filter_engine: Option<&InboxFilterEngine>,
    include_filtered: bool,
    no_filter: bool,
    include_silent: bool,
    is_default_mode: bool,
    now_ms: u64,
) -> Result<
    (
        Option<(FollowingUnreadSummary, StreamAckDelta)>,
        StreamCompaction,
        bool,
        bool,
    ),
    CliError,
> {
    // Always query strictly ascending using `after=` (`evt_0000000000000` on cold start) with
    // bounded continuation through `next_cursor` so a full page of muted or already-acked posts
    // never permanently hides later posts.
    let mut after_cursor = initial_after;
    let fallback1 = page1.items.last().map(|i| i.event_id.clone());
    let mut all_items: Vec<PostPageItemDto> = page1.items;
    let mut has_more = false;
    if page1.has_more {
        let next1 = page1.next_cursor.or(fallback1);
        if next1.is_none() || next1.as_deref() == Some(after_cursor.as_str()) {
            has_more = true;
        } else if let Some(n) = next1 {
            after_cursor = n;
            for page_idx in 1..MAX_META_SCAN_PAGES {
                let path = format!(
                    "/v1/posts?scope=following&after={}&limit={FOLLOWING_SCAN_LIMIT}&tier=glance",
                    percent_encode(&after_cursor)
                );
                let page: PostPageDto = ctx.get_json(&path).await?;
                let fallback_next = page.items.last().map(|i| i.event_id.clone());
                all_items.extend(page.items);
                if !page.has_more {
                    has_more = false;
                    break;
                }
                let next = page.next_cursor.or(fallback_next);
                if next.is_none() || next.as_deref() == Some(after_cursor.as_str()) {
                    has_more = true;
                    break;
                }
                if page_idx + 1 == MAX_META_SCAN_PAGES {
                    has_more = true;
                    break;
                }
                if let Some(n) = next {
                    after_cursor = n;
                }
            }
        }
    }

    let read_raw = marker
        .read_event_id
        .as_deref()
        .and_then(event_id_raw)
        .unwrap_or(0);
    let fetch_raw = fetch_since.as_deref().and_then(event_id_raw).unwrap_or(0);
    let fetched_past_read_gap = fetch_raw > read_raw;

    let mut count = 0usize;
    let mut latest: Option<String> = None;
    let mut delta = StreamAckDelta::default();
    let mut gap = fetched_past_read_gap;
    let mut compaction = StreamCompaction {
        invalidate_default: default_invalidated,
        ..StreamCompaction::default()
    };
    let mut compact_blocked = fetched_past_read_gap;
    let mut default_compact_blocked = false;
    let mut skipped_silent_unacked = false;
    let mutes = if include_filtered || no_filter {
        None
    } else {
        filter_engine.map(|f| f.mutes_state())
    };
    for item in &all_items {
        if event_id_raw(&item.event_id).is_none() {
            continue;
        }
        if marker.is_acked(&item.event_id) {
            if !compact_blocked {
                compaction.read_through =
                    pick_higher_event_id(compaction.read_through.as_deref(), Some(&item.event_id));
            }
            if is_default_mode && !default_compact_blocked {
                compaction.default_read_through = pick_higher_event_id(
                    compaction.default_read_through.as_deref(),
                    Some(&item.event_id),
                );
            }
            if !gap && count > 0 {
                delta.advance_contiguous_only(&item.event_id);
            }
            if is_default_mode && count > 0 {
                delta.advance_default_contiguous_only(&item.event_id);
            }
            continue;
        }
        if let Some(ms) = mutes {
            let ref_disp = ms.classify_following_ref_quietness(&item.public_ref, now_ms);
            let is_muted = ref_disp == bba_proto::FollowingQuietDisposition::Muted
                || crate::cmd_following::post_matches_keyword_or_tag_mute(ms, &item.post, now_ms)
                    .is_some();
            let hidden_silent = !is_muted
                && ref_disp == bba_proto::FollowingQuietDisposition::Silent
                && !include_silent;
            if is_muted || hidden_silent {
                if hidden_silent {
                    skipped_silent_unacked = true;
                }
                compact_blocked = true;
                gap = true;
                if is_default_mode {
                    if !default_compact_blocked {
                        compaction.default_read_through = pick_higher_event_id(
                            compaction.default_read_through.as_deref(),
                            Some(&item.event_id),
                        );
                        compaction.default_crossed_muted = true;
                    }
                    if count > 0 {
                        delta.advance_default_contiguous_only(&item.event_id);
                        delta.default_crossed_muted = true;
                    }
                }
                continue;
            }
        }
        compact_blocked = true;
        default_compact_blocked = true;
        count += 1;
        latest = pick_higher_event_id(latest.as_deref(), Some(&item.event_id));
        if gap {
            delta.insert_individual(&item.event_id);
        } else {
            delta.record_shown_contiguous(&item.event_id);
        }
        if is_default_mode {
            delta.advance_default_contiguous_only(&item.event_id);
        }
    }
    if count == 0 {
        return Ok((None, compaction, has_more, skipped_silent_unacked));
    }
    // Always suggest an ascending `--after` read matching the exact scanned range (including on
    // cold start, where bare `hgy following` would read newest-first in the opposite direction).
    let next_command = following_next_command(fetch_since.as_deref());
    Ok((
        Some((
            FollowingUnreadSummary {
                unread_count: count,
                latest_event_id: latest,
                has_more,
                needs_reply: false,
                next_command,
            },
            delta,
        )),
        compaction,
        has_more,
        skipped_silent_unacked,
    ))
}

struct NonDmLaneEval<'a> {
    lane: &'a str,
    is_default_mode: bool,
    count: usize,
    has_loud: bool,
    latest: Option<String>,
    kinds: BTreeMap<String, usize>,
    lane_delta: StreamAckDelta,
    lane_gap: bool,
    compaction: StreamCompaction,
    compact_blocked: bool,
    default_compact_blocked: bool,
    skipped_silent_unacked: bool,
    lane_crossed_muted: bool,
}

impl<'a> NonDmLaneEval<'a> {
    fn new(
        lane: &'a str,
        is_default_mode: bool,
        fetched_past_read_gap: bool,
        default_invalidated: bool,
    ) -> Self {
        Self {
            lane,
            is_default_mode,
            count: 0,
            has_loud: false,
            latest: None,
            kinds: BTreeMap::new(),
            lane_delta: StreamAckDelta::default(),
            lane_gap: fetched_past_read_gap,
            compaction: StreamCompaction {
                invalidate_default: default_invalidated,
                ..StreamCompaction::default()
            },
            compact_blocked: fetched_past_read_gap,
            default_compact_blocked: false,
            skipped_silent_unacked: false,
            lane_crossed_muted: false,
        }
    }

    fn record_acked(&mut self, event_id: &str) {
        if !self.compact_blocked {
            self.compaction.read_through =
                pick_higher_event_id(self.compaction.read_through.as_deref(), Some(event_id));
        }
        if self.is_default_mode && !self.default_compact_blocked {
            self.compaction.default_read_through = pick_higher_event_id(
                self.compaction.default_read_through.as_deref(),
                Some(event_id),
            );
        }
        if !self.lane_gap && self.count > 0 {
            self.lane_delta.advance_contiguous_only(event_id);
        }
        if self.is_default_mode && self.count > 0 {
            self.lane_delta.advance_default_contiguous_only(event_id);
            if self.lane_crossed_muted {
                self.lane_delta.default_crossed_muted = true;
            }
        }
    }

    fn record_hidden_silent(&mut self, event_id: &str) {
        self.skipped_silent_unacked = true;
        self.compact_blocked = true;
        self.lane_gap = true;
        if self.is_default_mode {
            if !self.default_compact_blocked {
                self.compaction.default_read_through = pick_higher_event_id(
                    self.compaction.default_read_through.as_deref(),
                    Some(event_id),
                );
            }
            if self.count > 0 {
                self.lane_delta.advance_default_contiguous_only(event_id);
                if self.lane_crossed_muted {
                    self.lane_delta.default_crossed_muted = true;
                }
            }
        }
    }

    fn record_muted(&mut self, event_id: &str) {
        self.compact_blocked = true;
        self.lane_gap = true;
        self.lane_crossed_muted = true;
        if self.is_default_mode {
            if !self.default_compact_blocked {
                self.compaction.default_read_through = pick_higher_event_id(
                    self.compaction.default_read_through.as_deref(),
                    Some(event_id),
                );
                self.compaction.default_crossed_muted = true;
            }
            if self.count > 0 {
                self.lane_delta.advance_default_contiguous_only(event_id);
                self.lane_delta.default_crossed_muted = true;
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared non-DM lane accounting updates unread counts, ack deltas, and live group hints in one pass"
    )]
    fn record_visible(
        &mut self,
        event_id: &str,
        silent: bool,
        envelope_kind: Option<&str>,
        context_id: Option<&str>,
        priority_group_ids: &mut BTreeSet<String>,
        join_request_alert_group_ids: &mut BTreeSet<String>,
        mention_alert_group_ids: &mut BTreeSet<String>,
        admin_lane_has_unread: &mut bool,
    ) {
        self.compact_blocked = true;
        self.default_compact_blocked = true;
        let kind = envelope_kind.unwrap_or("inbox_alert");
        if let Some(ctx_id) = context_id.filter(|c| parse_typed_id(IdKind::Channel, c).is_ok()) {
            priority_group_ids.insert(ctx_id.to_string());
            if self.lane == "admin" {
                join_request_alert_group_ids.insert(ctx_id.to_string());
            } else if self.lane == "social" && !silent {
                mention_alert_group_ids.insert(ctx_id.to_string());
            }
        }
        if self.lane == "admin" {
            *admin_lane_has_unread = true;
        }
        self.count += 1;
        if !silent {
            self.has_loud = true;
        }
        self.latest = pick_higher_event_id(self.latest.as_deref(), Some(event_id));
        *self.kinds.entry(kind.to_string()).or_insert(0) += 1;
        if self.lane_gap {
            self.lane_delta.insert_individual(event_id);
        } else {
            self.lane_delta.record_shown_contiguous(event_id);
        }
        if self.is_default_mode {
            self.lane_delta.advance_default_contiguous_only(event_id);
            if self.lane_crossed_muted {
                self.lane_delta.default_crossed_muted = true;
            }
        }
    }
}
