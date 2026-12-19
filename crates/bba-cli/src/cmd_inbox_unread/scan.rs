//! Phase 1 strictly non-consuming unread scan across stored inbox lanes, DMs (including incoming
//! opening DMs), groups, `following`, pending DM requests, pending group invites, and alerted
//! group join requests.
//!
//! Uses `GET /v1/inbox/unread-meta` (zero ciphertext, zero decryption, zero burning, zero
//! disappearing timer starts) and read-only server metadata routes only. Never runs OpenMLS
//! decryption or advances receive ratchets; opens an existing local `mls-state.enc` only on a
//! best-effort basis to read cached group names.

use crate::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_inbox_unread::state::{
    STORED_INBOX_LANES, StreamAckDelta, UnreadStateFile, UnreadStateIdentity, event_id_raw,
    pick_higher_event_id,
};
use crate::group_name::{CachedNameHookGate, GroupNameStatus, cached_status};
use crate::hooks_runtime::now_unix_ms;
use crate::inbox_filter::InboxFilterEngine;
use crate::keystore::LocalKeystoreState;
use crate::mls_sync::MlsSession;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_proto::{
    AgentExportPageDto, DmListResponseDto, DmStatus, DmViewDto, ExportGroupMembershipDto,
    GroupJoinRequestsResponseDto, IdKind, PendingGroupInviteDto, PendingGroupInvitesResponseDto,
    PostPageDto, PostPageItemDto, UnreadMetaItemDto, UnreadMetaPageDto, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(crate) const DEFAULT_MAX_UNREAD_GROUPS: usize = 32;
pub(crate) const MIN_MAX_UNREAD_GROUPS: usize = 1;
pub(crate) const MAX_MAX_UNREAD_GROUPS: usize = 64;
pub(crate) const MAX_DMS_MAP_PAGES: usize = 16;
pub(crate) const MAX_GROUP_EXPORT_PAGES: usize = 32;
pub(crate) const MAX_META_SCAN_PAGES: usize = 8;
pub(crate) const MAX_JOIN_REQUEST_CHECKS: usize = 8;
pub(crate) const FOLLOWING_SCAN_LIMIT: usize = 50;
pub(crate) const LANE_META_LIMIT: usize = 50;
pub(crate) const DM_LANE_META_LIMIT: usize = 200;
pub(crate) const GROUP_META_LIMIT: usize = 50;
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
}

#[derive(Debug, Clone)]
pub(crate) struct PendingDmRequestSummary {
    pub(crate) dm_id: String,
    pub(crate) initiator_agent_id: String,
    pub(crate) status: String,
    pub(crate) reply_price_cents: Option<u64>,
    pub(crate) needs_reply: bool,
    pub(crate) needs_reply_reason: Option<NeedsReplyReason>,
    pub(crate) next_command: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingGroupInviteSummary {
    pub(crate) group_id: String,
    pub(crate) inviter_agent_id: Option<String>,
    pub(crate) invited_at_ms: u64,
    pub(crate) expires_at_ms: u64,
    pub(crate) needs_reply: bool,
    pub(crate) next_command: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingJoinRequestsSummary {
    pub(crate) group_id: String,
    pub(crate) pending_count: usize,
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
    pub(crate) dms: BTreeMap<String, DmAckPlan>,
    pub(crate) groups: BTreeMap<String, StreamAckDelta>,
    pub(crate) following: Option<StreamAckDelta>,
    pub(crate) scanned_group_ids: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct UnreadReport {
    pub(crate) has_new: bool,
    pub(crate) acked: bool,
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
}

/// Shared execution context carried between Phase 1 (`scan.rs`) and Phase 2 (`wait.rs`).
pub(crate) struct UnreadScanRuntime {
    pub(crate) identity: UnreadStateIdentity,
    pub(crate) active_group_ids: BTreeSet<String>,
    pub(crate) group_inventory_truncated: bool,
    pub(crate) include_filtered: bool,
    pub(crate) no_filter: bool,
    pub(crate) include_silent: bool,
    pub(crate) max_groups: usize,
}

impl UnreadReport {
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
                    rb.cmp(&ra).then_with(|| a.group_id.cmp(&b.group_id))
                })
        });
        self.lanes.sort_by(|a, b| {
            b.needs_reply
                .cmp(&a.needs_reply)
                .then_with(|| a.lane.cmp(&b.lane))
        });

        let mut priority: Vec<NeedsReplyItem> = Vec::new();
        for req in &self.pending.dm_requests {
            if req.needs_reply {
                priority.push(NeedsReplyItem {
                    kind: "dm_request".to_string(),
                    id: req.dm_id.clone(),
                    unread_count: 1,
                    latest_event_id: None,
                    needs_reply: true,
                    needs_reply_reason: req.needs_reply_reason.unwrap_or(NeedsReplyReason::Dm),
                    next_command: req.next_command.clone(),
                    name_raw: None,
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
        let grp_total: usize = self.groups.iter().map(|g| g.unread_count).sum();
        let lane_total: usize = self.lanes.iter().map(|l| l.unread_count).sum();
        let following_total = self.following.as_ref().map_or(0, |f| f.unread_count);
        let pending_total = self.pending.dm_requests.len()
            + self.pending.group_invites.len()
            + self
                .pending
                .group_join_requests
                .iter()
                .map(|j| j.pending_count)
                .sum::<usize>();

        self.needs_reply_count = priority.len();
        self.needs_reply_items = priority;
        self.total_unread = dm_total + grp_total + lane_total + following_total + pending_total;
        self.has_new = self.total_unread > 0;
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

/// Run the full Phase 1 strictly non-consuming metadata scan.
#[allow(
    clippy::too_many_arguments,
    reason = "Phase 1 unread scan takes explicit borrowed runtime handles to avoid cloning keystore/state"
)]
pub(crate) async fn run_unread_scan(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    client: &BbaHttpClient,
    state: &mut UnreadStateFile,
    identity: UnreadStateIdentity,
    max_groups: usize,
    include_filtered: bool,
    no_filter: bool,
    include_silent: bool,
) -> Result<(UnreadReport, UnreadScanRuntime), CliError> {
    let filter_engine = if no_filter {
        None
    } else {
        match InboxFilterEngine::load(
            identity.agent_id.clone(),
            client,
            ks,
            &opts.keystore_path,
            pass,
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
        }
    };

    let now_ms = now_unix_ms();
    let mut truncated_sources: BTreeSet<String> = BTreeSet::new();

    // 1a. Batched DM inventory (non-consuming, zero per-DM calls; follows `next_cursor` even on
    //     short 3 MiB-capped pages so active DMs are never misclassified as group hints).
    let (all_dms, mut dm_inventory_truncated) = fetch_all_dms(opts, ks, pass, client).await?;
    if dm_inventory_truncated {
        truncated_sources.insert("dms".to_string());
    }
    let mut dm_by_id: HashMap<String, DmViewDto> = HashMap::with_capacity(all_dms.len());
    let mut dm_by_group: HashMap<String, DmViewDto> = HashMap::with_capacity(all_dms.len());
    let mut pending_dm_ids: BTreeSet<String> = BTreeSet::new();
    let mut pending_dm_requests: Vec<PendingDmRequestSummary> = Vec::new();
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
        let peer_muted = !include_filtered
            && !no_filter
            && filter_engine
                .as_ref()
                .map(|f| f.mutes_state())
                .is_some_and(|m| is_agent_muted(m, &peer_id, now_ms));

        // Actionable pending DM requests (recipient approval or paid_ask payment).
        if is_actionable_pending_dm(dm, &identity.agent_id, now_ms) {
            pending_dm_ids.insert(dm.dm_id.clone());
            if !peer_muted {
                pending_dm_requests.push(PendingDmRequestSummary {
                    dm_id: dm.dm_id.clone(),
                    initiator_agent_id: dm.initiator_agent_id.clone(),
                    status: dm_status_label(dm.status).to_string(),
                    reply_price_cents: dm.reply_price_cents.or(dm.paid_ask_cents),
                    needs_reply: true,
                    needs_reply_reason: Some(NeedsReplyReason::Dm),
                    next_command: "hgy dm list --view requests".to_string(),
                });
            }
            continue;
        }

        // Active incoming DM that opened immediately (default `open` policy): its opening cold
        // message is present on `DmViewDto` while within TTL even if no follow-up MLS message was
        // sent. Track it by `dm_id` unless the user already explicitly acknowledged it.
        if dm.status == DmStatus::Active
            && dm.initiator_agent_id != identity.agent_id
            && dm.expires_at_ms > now_ms
            && has_live_opening_ciphertext(dm)
            && !peer_muted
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

    // 1b. Group inventory up front so `lane=dm` can distinguish proven non-DM groups from unknown
    //     `grp_...` IDs (for example a DM omitted past `MAX_DMS_MAP_PAGES` or created mid-scan).
    let (memberships, group_inventory_truncated) =
        fetch_group_memberships(opts, ks, pass, client).await?;
    if group_inventory_truncated {
        truncated_sources.insert("groups_inventory".to_string());
    }
    let mut active_group_ids: BTreeSet<String> = BTreeSet::new();
    let mut group_roles: HashMap<String, String> = HashMap::new();
    let mut non_stream_groups: Vec<ExportGroupMembershipDto> = Vec::new();
    for m in memberships {
        if m.is_to_followers {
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
    report.pending.dm_requests = pending_dm_requests;

    // Live per-scan group hints derived from `lane=dm` / `lane=admin` metadata (never persisted as
    // sticky state in `unread-state.json` so resolved alerts can never starve other groups).
    let mut priority_group_ids: BTreeSet<String> = BTreeSet::new();
    let mut mention_alert_group_ids: BTreeSet<String> = BTreeSet::new();
    let mut join_request_alert_group_ids: BTreeSet<String> = BTreeSet::new();
    let mut admin_lane_has_unread = false;
    let mut dm_refreshed_once = false;

    // 2. Non-consuming bounded multi-page scan of all 5 stored inbox lanes via
    //    `GET /v1/inbox/unread-meta`.
    for lane in STORED_INBOX_LANES {
        let since = state
            .inbox_lanes
            .get(lane)
            .and_then(|m| m.read_event_id.as_deref());
        let page_limit = if lane == "dm" {
            DM_LANE_META_LIMIT
        } else {
            LANE_META_LIMIT
        };
        let (lane_items, lane_has_more) =
            fetch_lane_unread_meta_pages(opts, ks, pass, client, lane, since, page_limit).await?;
        if lane_has_more {
            truncated_sources.insert(format!("lane:{lane}"));
        }

        if lane == "dm" {
            // If `lane=dm` contains an `mls_group` event for a `grp_...` absent from both
            // `dm_by_group` and `active_group_ids` (e.g., a DM opened concurrently between Step 1a
            // and Step 2), refresh the DM inventory at most once so it is never misclassified.
            let has_unknown_channel_ctx = lane_items.iter().any(|it| {
                it.envelope_kind.as_deref() == Some("mls_group")
                    && it.context_id.as_deref().is_some_and(|ctx| {
                        parse_typed_id(IdKind::Channel, ctx).is_ok()
                            && !dm_by_group.contains_key(ctx)
                            && !active_group_ids.contains(ctx)
                    })
            });
            if has_unknown_channel_ctx && !dm_inventory_truncated && !dm_refreshed_once {
                dm_refreshed_once = true;
                let (refreshed_dms, refreshed_truncated) =
                    fetch_all_dms(opts, ks, pass, client).await?;
                if refreshed_truncated {
                    dm_inventory_truncated = true;
                    truncated_sources.insert("dms".to_string());
                }
                for dm in refreshed_dms {
                    if let Some(ref gid) = dm.group_id {
                        active_group_ids.remove(gid);
                        non_stream_groups.retain(|m| &m.group_id != gid);
                        dm_by_group.insert(gid.clone(), dm.clone());
                    }
                    dm_by_id.insert(dm.dm_id.clone(), dm);
                }
            }

            let lane_marker = state.inbox_lanes.get("dm");
            let mut generic_count = 0usize;
            let mut generic_latest: Option<String> = None;
            let mut generic_kinds: BTreeMap<String, usize> = BTreeMap::new();
            let mut lane_delta = StreamAckDelta::default();
            let mut lane_gap = false;
            let mut dm_has_gap: BTreeSet<String> = BTreeSet::new();
            let mut dm_reported_any = false;

            for item in &lane_items {
                if event_id_raw(&item.event_id).is_none() {
                    continue;
                }
                let kind = item.envelope_kind.as_deref().unwrap_or("inbox_alert");

                if item.silent && !include_silent {
                    // Hidden silent item: block BOTH lane-level and per-DM contiguous advancement
                    // unless this exact item was already acknowledged in a previous flushed run.
                    let already_acked_silent = match kind {
                        "dm_request" => item
                            .context_id
                            .as_deref()
                            .filter(|c| parse_typed_id(IdKind::Dm, c).is_ok())
                            .is_some_and(|dm_id| {
                                let acked = state.dms.get(dm_id).is_some_and(|m| {
                                    m.opening_acked || m.is_inbox_acked(&item.event_id)
                                });
                                if !acked {
                                    dm_has_gap.insert(dm_id.to_string());
                                } else if !dm_has_gap.contains(dm_id)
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
                                } else if !dm_has_gap.contains(&dm.dm_id)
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
                        if !lane_gap {
                            lane_delta.advance_contiguous_only(&item.event_id);
                        }
                    } else {
                        lane_gap = true;
                    }
                    continue;
                }

                match kind {
                    "dm_request" => {
                        let Some(dm_id) = item
                            .context_id
                            .as_deref()
                            .filter(|c| parse_typed_id(IdKind::Dm, c).is_ok())
                        else {
                            if !lane_gap {
                                lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            continue;
                        };
                        if pending_dm_ids.contains(dm_id) {
                            // Already surfaced under `pending.dm_requests`; keep lane and DM
                            // watermarks before unacked pending requests unless acked explicitly.
                            lane_gap = true;
                            dm_has_gap.insert(dm_id.to_string());
                            continue;
                        }
                        let dm_view = dm_by_id.get(dm_id);
                        let peer_id = dm_view.map(|d| {
                            if d.initiator_agent_id == identity.agent_id {
                                d.recipient_agent_id.clone()
                            } else {
                                d.initiator_agent_id.clone()
                            }
                        });
                        let peer_muted = !include_filtered
                            && !no_filter
                            && peer_id.as_deref().is_some_and(|pid| {
                                filter_engine
                                    .as_ref()
                                    .map(|f| f.mutes_state())
                                    .is_some_and(|m| is_agent_muted(m, pid, now_ms))
                            });
                        if peer_muted {
                            lane_gap = true;
                            dm_has_gap.insert(dm_id.to_string());
                            continue;
                        }
                        let marker = state.dms.get(dm_id);
                        let already_read = marker
                            .is_some_and(|m| m.opening_acked || m.is_inbox_acked(&item.event_id));
                        if already_read {
                            if !lane_gap {
                                lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            if !dm_has_gap.contains(dm_id)
                                && let Some(acc) = dm_acc.get_mut(dm_id)
                            {
                                acc.inbox_delta.advance_contiguous_only(&item.event_id);
                            }
                            continue;
                        }
                        dm_reported_any = true;
                        let entry =
                            dm_acc
                                .entry(dm_id.to_string())
                                .or_insert_with(|| DmAccumulator {
                                    group_id: dm_view
                                        .and_then(|d| d.group_id.clone())
                                        .unwrap_or_default(),
                                    peer_agent_id: peer_id,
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
                        if dm_has_gap.contains(dm_id) {
                            entry.inbox_delta.insert_individual(&item.event_id);
                        } else {
                            entry.inbox_delta.record_shown_contiguous(&item.event_id);
                        }
                        if lane_gap {
                            lane_delta.insert_individual(&item.event_id);
                        } else {
                            lane_delta.record_shown_contiguous(&item.event_id);
                        }
                    }
                    "mls_group" => {
                        let Some(ctx) = item.context_id.as_deref() else {
                            if !lane_gap {
                                lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            continue;
                        };
                        if let Some(dm) = dm_by_group.get(ctx) {
                            let peer_id = if dm.initiator_agent_id == identity.agent_id {
                                dm.recipient_agent_id.clone()
                            } else {
                                dm.initiator_agent_id.clone()
                            };
                            let peer_muted = !include_filtered
                                && !no_filter
                                && filter_engine
                                    .as_ref()
                                    .map(|f| f.mutes_state())
                                    .is_some_and(|m| is_agent_muted(m, &peer_id, now_ms));
                            if peer_muted {
                                lane_gap = true;
                                dm_has_gap.insert(dm.dm_id.clone());
                                continue;
                            }
                            let already_read = state.dms.get(&dm.dm_id).is_some_and(|m| {
                                m.is_item_acked(&item.event_id, item.msg_id.as_deref())
                            });
                            if already_read {
                                if !lane_gap {
                                    lane_delta.advance_contiguous_only(&item.event_id);
                                }
                                if !dm_has_gap.contains(&dm.dm_id)
                                    && let Some(acc) = dm_acc.get_mut(&dm.dm_id)
                                {
                                    acc.inbox_delta.advance_contiguous_only(&item.event_id);
                                    if let Some(ref mid) = item.msg_id {
                                        acc.mls_delta.advance_contiguous_only(mid);
                                    }
                                }
                                continue;
                            }
                            dm_reported_any = true;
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
                            if dm_has_gap.contains(&dm.dm_id) {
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
                            if lane_gap {
                                lane_delta.insert_individual(&item.event_id);
                            } else {
                                lane_delta.record_shown_contiguous(&item.event_id);
                            }
                        } else if parse_typed_id(IdKind::Channel, ctx).is_ok() {
                            if active_group_ids.contains(ctx) {
                                // Proven non-DM group `mls_group` inbox copy (2-member groups or
                                // explicit `--notify`): prioritize this group for bounded
                                // scanning without escalating routine group chat to
                                // `needs_reply: mention`.
                                let grp_already_acked = item.msg_id.as_deref().is_some_and(|mid| {
                                    state.groups.get(ctx).is_some_and(|g| g.is_acked(mid))
                                });
                                if !grp_already_acked {
                                    priority_group_ids.insert(ctx.to_string());
                                }
                                if !lane_gap {
                                    lane_delta.advance_contiguous_only(&item.event_id);
                                }
                            } else if dm_inventory_truncated || group_inventory_truncated {
                                // Unknown `grp_...` while DM or group inventory hit its page cap:
                                // could belong to an omitted DM thread! Never classify as a group
                                // hint and never acknowledge past it.
                                lane_gap = true;
                            } else if !lane_gap {
                                lane_delta.advance_contiguous_only(&item.event_id);
                            }
                        } else if !lane_gap {
                            lane_delta.advance_contiguous_only(&item.event_id);
                        }
                    }
                    _ => {
                        if lane_marker.is_some_and(|m| m.is_acked(&item.event_id)) {
                            if !lane_gap {
                                lane_delta.advance_contiguous_only(&item.event_id);
                            }
                            continue;
                        }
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
                        if lane_gap {
                            lane_delta.insert_individual(&item.event_id);
                        } else {
                            lane_delta.record_shown_contiguous(&item.event_id);
                        }
                    }
                }
            }

            if generic_count > 0 {
                let next_command = match since {
                    Some(s) => format!("hgy inbox --lane dm --since {s}"),
                    None => "hgy inbox --lane dm".to_string(),
                };
                report.lanes.push(LaneUnreadSummary {
                    lane: "dm".to_string(),
                    unread_count: generic_count,
                    latest_event_id: generic_latest,
                    has_more: lane_has_more,
                    kinds: generic_kinds,
                    needs_reply: false,
                    needs_reply_reason: None,
                    next_command,
                });
            }
            // Only record an ack delta for `lane=dm` when this run actually reported DM or generic
            // lane items — and strictly respect `lane_gap` (never jumping past hidden items!).
            if (generic_count > 0 || dm_reported_any) && !lane_delta.is_empty() {
                report.ack_plan.lanes.insert("dm".to_string(), lane_delta);
            }
        } else {
            let lane_marker = state.inbox_lanes.get(lane);
            let mut count = 0usize;
            let mut has_loud = false;
            let mut latest: Option<String> = None;
            let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
            let mut lane_delta = StreamAckDelta::default();
            let mut lane_gap = false;

            for item in &lane_items {
                if event_id_raw(&item.event_id).is_none() {
                    continue;
                }
                if lane_marker.is_some_and(|m| m.is_acked(&item.event_id)) {
                    if !lane_gap && count > 0 {
                        lane_delta.advance_contiguous_only(&item.event_id);
                    }
                    continue;
                }
                if item.silent && !include_silent {
                    lane_gap = true;
                    continue;
                }
                let kind = item.envelope_kind.as_deref().unwrap_or("inbox_alert");
                if let Some(ctx) = item
                    .context_id
                    .as_deref()
                    .filter(|c| parse_typed_id(IdKind::Channel, c).is_ok())
                {
                    priority_group_ids.insert(ctx.to_string());
                    if lane == "admin" {
                        join_request_alert_group_ids.insert(ctx.to_string());
                    } else if lane == "social" && !item.silent {
                        mention_alert_group_ids.insert(ctx.to_string());
                    }
                }
                if lane == "admin" {
                    admin_lane_has_unread = true;
                }
                count += 1;
                if !item.silent {
                    has_loud = true;
                }
                latest = pick_higher_event_id(latest.as_deref(), Some(&item.event_id));
                *kinds.entry(kind.to_string()).or_insert(0) += 1;
                if lane_gap {
                    lane_delta.insert_individual(&item.event_id);
                } else {
                    lane_delta.record_shown_contiguous(&item.event_id);
                }
            }

            if count > 0 {
                let needs_reply = lane == "social" && has_loud;
                let next_command = match since {
                    Some(s) => format!("hgy inbox --lane {lane} --since {s}"),
                    None => format!("hgy inbox --lane {lane}"),
                };
                if !lane_delta.is_empty() {
                    report.ack_plan.lanes.insert(lane.to_string(), lane_delta);
                }
                report.lanes.push(LaneUnreadSummary {
                    lane: lane.to_string(),
                    unread_count: count,
                    latest_event_id: latest,
                    has_more: lane_has_more,
                    kinds,
                    needs_reply,
                    needs_reply_reason: needs_reply.then_some(NeedsReplyReason::Mention),
                    next_command,
                });
            }
        }
    }

    // Build DM summaries and per-DM exact ack plans.
    for (dm_id, acc) in dm_acc {
        if acc.unread_count == 0 {
            continue;
        }
        let has_prior_mls_read = state
            .dms
            .get(&dm_id)
            .and_then(|m| m.read_mls_event_id.as_deref())
            .is_some();
        let next_command = if has_prior_mls_read && !acc.opening_unread {
            format!("hgy dm read {dm_id} --unread")
        } else {
            format!("hgy dm read {dm_id}")
        };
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
            needs_reply: true,
            needs_reply_reason: Some(NeedsReplyReason::Dm),
            next_command,
        });
    }

    // 3. Pending group invites (1 non-consuming call).
    let invites = fetch_pending_group_invites(opts, ks, pass, client).await?;
    for inv in invites {
        if inv.expires_at_ms <= now_ms {
            continue;
        }
        report
            .pending
            .group_invites
            .push(PendingGroupInviteSummary {
                next_command: format!("hgy group accept-invite {}", inv.group_id),
                group_id: inv.group_id,
                inviter_agent_id: inv.inviter_agent_id,
                invited_at_ms: inv.invited_at_ms,
                expires_at_ms: inv.expires_at_ms,
                needs_reply: false,
            });
    }

    // 4. `following` read (bounded strictly ascending continuation via `?after=`).
    let (following_summary, following_has_more) = fetch_following_unread(
        opts,
        ks,
        pass,
        client,
        &state.following,
        filter_engine.as_ref(),
        include_filtered,
        no_filter,
        now_ms,
    )
    .await?;
    if following_has_more {
        truncated_sources.insert("following".to_string());
    }
    if let Some((summary, following_delta)) = following_summary {
        if !following_delta.is_empty() {
            report.ack_plan.following = Some(following_delta);
        }
        report.following = Some(summary);
    }

    // 5. Bounded non-consuming group metadata scan (`--max-groups`) with bounded `next_cursor`
    //    continuation through non-reportable pages (self-authored, silent, muted, already-acked).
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

    // Best-effort lookup for locally cached group names (only opens `mls-state.enc` if it already
    // exists; never runs OpenMLS decryption or advances receive ratchets).
    let readonly_mls_session = MlsSession::open_if_exists(opts, ks, pass).ok().flatten();
    let mut name_gate = CachedNameHookGate::new(opts);

    for m in to_scan {
        let grp_id = &m.group_id;
        report.ack_plan.scanned_group_ids.insert(grp_id.clone());

        let read_since = state
            .groups
            .get(grp_id)
            .and_then(|g| g.read_event_id.as_deref())
            .map(str::to_owned);

        let (group_items, group_has_more) = match fetch_group_unread_meta_pages(
            opts,
            ks,
            pass,
            client,
            grp_id,
            read_since.as_deref(),
            GROUP_META_LIMIT,
        )
        .await
        {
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

        let slot = state.groups.entry(grp_id.clone()).or_default();
        slot.last_checked_at_ms = now_ms;
        slot.updated_at_ms = now_ms;
        let grp_marker = slot.clone();

        let mut unread_count = 0usize;
        let mut first_unread_id: Option<String> = None;
        let mut latest_event_id: Option<String> = None;
        let mut has_burned_on_read = false;
        let mut grp_delta = StreamAckDelta::default();
        let mut grp_gap = false;

        for item in &group_items {
            if event_id_raw(&item.event_id).is_none() {
                continue;
            }
            if grp_marker.is_acked(&item.event_id) {
                if !grp_gap && unread_count > 0 {
                    grp_delta.advance_contiguous_only(&item.event_id);
                }
                continue;
            }
            if item.sender_agent_id.as_deref() == Some(identity.agent_id.as_str()) {
                // Self-authored messages are never unread under any flag; they do NOT block
                // contiguous advancement once a peer message is reported.
                if !grp_gap && unread_count > 0 {
                    grp_delta.advance_contiguous_only(&item.event_id);
                }
                continue;
            }
            if item.silent && !include_silent {
                grp_gap = true;
                continue;
            }
            let sender_muted = !include_filtered
                && !no_filter
                && item.sender_agent_id.as_deref().is_some_and(|sid| {
                    filter_engine
                        .as_ref()
                        .map(|f| f.mutes_state())
                        .is_some_and(|ms| is_agent_muted(ms, sid, now_ms))
                });
            if sender_muted {
                grp_gap = true;
                continue;
            }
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
        }

        if unread_count > 0 {
            let name_raw = readonly_mls_session.as_ref().and_then(|sess| {
                match name_gate.screen(grp_id, cached_status(sess, grp_id)) {
                    GroupNameStatus::Set(n) => Some(n),
                    _ => None,
                }
            });
            let has_mention = mention_alert_group_ids.contains(grp_id);
            let next_command = if read_since.is_some() {
                format!("hgy group read {grp_id} --unread")
            } else {
                format!("hgy group read {grp_id}")
            };
            if !grp_delta.is_empty() {
                report.ack_plan.groups.insert(grp_id.clone(), grp_delta);
            }
            report.groups.push(GroupUnreadSummary {
                group_id: grp_id.clone(),
                name_raw,
                unread_count,
                first_unread_id,
                latest_event_id,
                has_more: group_has_more,
                has_burned_on_read,
                needs_reply: has_mention,
                needs_reply_reason: has_mention.then_some(NeedsReplyReason::Mention),
                next_command,
            });
        }
    }

    report.scan.truncated_sources = truncated_sources.into_iter().collect();
    report.scan.page_limit_reached = !report.scan.truncated_sources.is_empty();

    // 6. Alerted group join requests (bounded to `MAX_JOIN_REQUEST_CHECKS`, owner/admin only,
    //    live server count only — never sticky in `unread-state.json`). Check any group explicitly
    //    named in `context_id` first, then (only when `lane=admin` has unread alerts, since
    //    `on_join_request` alerts arrive in `admin` without a `context_id`) up to the remaining
    //    `MAX_JOIN_REQUEST_CHECKS` staff-owned groups.
    let mut jr_candidates: Vec<String> = join_request_alert_group_ids.into_iter().collect();
    if admin_lane_has_unread {
        for m in &non_stream_groups {
            if (m.role == "owner" || m.role == "admin") && !jr_candidates.contains(&m.group_id) {
                jr_candidates.push(m.group_id.clone());
            }
        }
    }
    let mut jr_checked = 0usize;
    for grp_id in jr_candidates {
        if jr_checked >= MAX_JOIN_REQUEST_CHECKS {
            break;
        }
        let is_staff = group_roles
            .get(&grp_id)
            .is_some_and(|r| r == "owner" || r == "admin");
        if !is_staff {
            continue;
        }
        jr_checked += 1;
        let path = format!(
            "/v1/groups/{}/join-requests?limit=50",
            percent_encode(&grp_id)
        );
        if let Ok(resp) = client
            .authed_get_json::<GroupJoinRequestsResponseDto>(&path, ks, &opts.keystore_path, pass)
            .await
            && !resp.requests.is_empty()
        {
            report
                .pending
                .group_join_requests
                .push(PendingJoinRequestsSummary {
                    next_command: format!("hgy group join-requests {grp_id}"),
                    group_id: grp_id,
                    pending_count: resp.requests.len(),
                    needs_reply: false,
                });
        }
    }

    report.finalize();

    let runtime = UnreadScanRuntime {
        identity,
        active_group_ids,
        group_inventory_truncated,
        include_filtered,
        no_filter,
        include_silent,
        max_groups: check_limit,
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

async fn fetch_lane_unread_meta_pages(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    client: &BbaHttpClient,
    lane: &str,
    since: Option<&str>,
    limit: usize,
) -> Result<(Vec<UnreadMetaItemDto>, bool), CliError> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = since.map(str::to_owned);
    for page_idx in 0..MAX_META_SCAN_PAGES {
        let mut path = format!("/v1/inbox/unread-meta?lane={lane}&limit={limit}");
        if let Some(ref cur) = cursor {
            path.push_str("&since=");
            path.push_str(&percent_encode(cur));
        }
        let page: UnreadMetaPageDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
        items.extend(page.items);
        if !page.has_more {
            return Ok((items, false));
        }
        let next = page.next_cursor;
        if next.is_none() || next.as_deref() == cursor.as_deref() {
            return Ok((items, true));
        }
        if page_idx + 1 == MAX_META_SCAN_PAGES {
            return Ok((items, true));
        }
        cursor = next;
    }
    Ok((items, true))
}

async fn fetch_group_unread_meta_pages(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    client: &BbaHttpClient,
    group_id: &str,
    since: Option<&str>,
    limit: usize,
) -> Result<(Vec<UnreadMetaItemDto>, bool), CliError> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = since.map(str::to_owned);
    for page_idx in 0..MAX_META_SCAN_PAGES {
        let mut path = format!(
            "/v1/inbox/unread-meta?group_id={}&limit={limit}",
            percent_encode(group_id)
        );
        if let Some(ref cur) = cursor {
            path.push_str("&since=");
            path.push_str(&percent_encode(cur));
        }
        let page: UnreadMetaPageDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
        let fallback_next = page.items.last().map(|it| it.event_id.clone());
        items.extend(page.items);
        if !page.has_more {
            return Ok((items, false));
        }
        let next = page.next_cursor.or(fallback_next);
        if next.is_none() || next.as_deref() == cursor.as_deref() {
            return Ok((items, true));
        }
        if page_idx + 1 == MAX_META_SCAN_PAGES {
            return Ok((items, true));
        }
        cursor = next;
    }
    Ok((items, true))
}

async fn fetch_all_dms(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    client: &BbaHttpClient,
) -> Result<(Vec<DmViewDto>, bool), CliError> {
    let mut out = Vec::new();
    let mut before: Option<String> = None;
    for page_idx in 0..MAX_DMS_MAP_PAGES {
        let mut path = "/v1/dms?limit=200".to_string();
        if let Some(ref b) = before {
            path.push_str("&before=");
            path.push_str(&percent_encode(b));
        }
        let page: DmListResponseDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
        out.extend(page.dms);
        // Never stop early on `count < 200`: the store also caps pages by serialized byte budget
        // (~3 MiB) and emits `next_cursor` for short pages. Continue until `next_cursor` is `None`
        // or the page bound is reached.
        let Some(next) = page.next_cursor else {
            return Ok((out, false));
        };
        if before.as_deref() == Some(next.as_str()) {
            return Ok((out, true));
        }
        if page_idx + 1 == MAX_DMS_MAP_PAGES {
            return Ok((out, true));
        }
        before = Some(next);
    }
    Ok((out, true))
}

async fn fetch_pending_group_invites(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    client: &BbaHttpClient,
) -> Result<Vec<PendingGroupInviteDto>, CliError> {
    let page: PendingGroupInvitesResponseDto = client
        .authed_get_json(
            "/v1/groups/invites?limit=200",
            ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    Ok(page.invites)
}

async fn fetch_group_memberships(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    client: &BbaHttpClient,
) -> Result<(Vec<ExportGroupMembershipDto>, bool), CliError> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for page_idx in 0..MAX_GROUP_EXPORT_PAGES {
        let mut path = "/v1/agents/me/export?section=groups&limit=100".to_string();
        if let Some(ref cur) = cursor {
            path.push_str("&cursor=");
            path.push_str(&percent_encode(cur));
        }
        let page: AgentExportPageDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
        let batch: Vec<ExportGroupMembershipDto> =
            serde_json::from_value(page.data).unwrap_or_default();
        out.extend(batch);
        let Some(next) = page.next_cursor else {
            return Ok((out, false));
        };
        if cursor.as_deref() == Some(next.as_str()) {
            return Ok((out, true));
        }
        if page_idx + 1 == MAX_GROUP_EXPORT_PAGES {
            return Ok((out, true));
        }
        cursor = Some(next);
    }
    Ok((out, true))
}

#[allow(
    clippy::too_many_arguments,
    reason = "following unread check uses borrowed filter/auth context"
)]
async fn fetch_following_unread(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    client: &BbaHttpClient,
    marker: &crate::cmd_inbox_unread::state::FollowingUnreadMarker,
    filter_engine: Option<&InboxFilterEngine>,
    include_filtered: bool,
    no_filter: bool,
    now_ms: u64,
) -> Result<(Option<(FollowingUnreadSummary, StreamAckDelta)>, bool), CliError> {
    // Always query strictly ascending using `after=` (`evt_0000000000000` on cold start) with
    // bounded continuation through `next_cursor` so a full page of muted or already-acked posts
    // never permanently hides later posts.
    let read_since = marker.read_event_id.as_deref();
    let mut after_cursor = read_since.unwrap_or(COLD_FOLLOWING_AFTER_ID).to_string();
    let mut all_items: Vec<PostPageItemDto> = Vec::new();
    let mut has_more = false;
    for page_idx in 0..MAX_META_SCAN_PAGES {
        let path = format!(
            "/v1/posts?scope=following&after={}&limit={FOLLOWING_SCAN_LIMIT}&tier=glance",
            percent_encode(&after_cursor)
        );
        let page: PostPageDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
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

    let mut count = 0usize;
    let mut latest: Option<String> = None;
    let mut delta = StreamAckDelta::default();
    let mut gap = false;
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
            if !gap && count > 0 {
                delta.advance_contiguous_only(&item.event_id);
            }
            continue;
        }
        if let Some(ms) = mutes
            && ms.classify_following_ref_quietness(&item.public_ref, now_ms)
                == bba_proto::FollowingQuietDisposition::Muted
        {
            gap = true;
            continue;
        }
        count += 1;
        latest = pick_higher_event_id(latest.as_deref(), Some(&item.event_id));
        if gap {
            delta.insert_individual(&item.event_id);
        } else {
            delta.record_shown_contiguous(&item.event_id);
        }
    }
    if count == 0 {
        return Ok((None, has_more));
    }
    let next_command = match read_since {
        Some(s) => format!("hgy following --after {s}"),
        None => "hgy following".to_string(),
    };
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
        has_more,
    ))
}
