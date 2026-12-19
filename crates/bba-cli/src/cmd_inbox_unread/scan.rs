//! Phase 1 unread scan across stored inbox lanes, active DMs, groups, `following`, pending DM
//! requests, pending group invites, and alerted group join requests — with zero server changes
//! and zero extra per-thread HTTP calls for `needs_reply` triage.

use crate::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_inbox_unread::state::{
    STORED_INBOX_LANES, UnreadStateFile, UnreadStateIdentity, event_id_raw, pick_higher_event_id,
};
use crate::group_name::{CachedNameHookGate, GroupNameStatus, cached_status};
use crate::hooks_config::PostDecryptHookConfig;
use crate::hooks_runtime::{load_post_decrypt_config, now_unix_ms};
use crate::inbox_filter::InboxFilterEngine;
use crate::keystore::LocalKeystoreState;
use crate::mls_chat::{
    MlsChatTarget, MlsIngestMode, MlsIngestOutcome, MlsReadArgs, MlsSharedIngestContext,
    ingest_mls_channel_page_with_shared_context, stage_burned_inbox_page,
};
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::open_sealed_inbox_alert;
use bba_proto::{
    AgentExportPageDto, CipherSuiteId, DmListResponseDto, DmStatus, DmViewDto, ErrorCode,
    ExportGroupMembershipDto, GroupJoinRequestsResponseDto, IdKind, MlsAppPayloadV2,
    PendingGroupInviteDto, PendingGroupInvitesResponseDto, PostPageDto, SealedInboxItemDto,
    b64_decode, parse_typed_id,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(crate) const DEFAULT_MAX_UNREAD_GROUPS: usize = 32;
pub(crate) const MIN_MAX_UNREAD_GROUPS: usize = 1;
pub(crate) const MAX_MAX_UNREAD_GROUPS: usize = 64;
pub(crate) const MAX_INBOX_PAGES_PER_LANE: usize = 4;
pub(crate) const MAX_DMS_MAP_PAGES: usize = 4;
pub(crate) const MAX_GROUP_EXPORT_PAGES: usize = 32;
pub(crate) const MAX_JOIN_REQUEST_CHECKS: usize = 8;
pub(crate) const FOLLOWING_SCAN_LIMIT: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NeedsReplyReason {
    Dm,
    Mention,
    Question,
}

impl NeedsReplyReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Dm => "dm",
            Self::Mention => "mention",
            Self::Question => "question",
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
pub(crate) struct PendingGroupJoinRequestSummary {
    pub(crate) group_id: String,
    pub(crate) pending_count: usize,
    pub(crate) needs_reply: bool,
    pub(crate) next_command: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PendingSummary {
    pub(crate) dm_requests: Vec<PendingDmRequestSummary>,
    pub(crate) group_invites: Vec<PendingGroupInviteSummary>,
    pub(crate) group_join_requests: Vec<PendingGroupJoinRequestSummary>,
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
pub(crate) struct ScanTelemetry {
    pub(crate) groups_total: usize,
    pub(crate) groups_checked: usize,
    pub(crate) groups_deferred: usize,
    pub(crate) more_groups: bool,
    pub(crate) waited_secs: u64,
    pub(crate) wait_events_received: usize,
    pub(crate) wait_interrupted: bool,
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
    pub(crate) pending: PendingSummary,
    pub(crate) lanes: Vec<LaneUnreadSummary>,
    pub(crate) following: Option<FollowingUnreadSummary>,
    pub(crate) scan: ScanTelemetry,
    /// Snapshot of ackable markers captured from this report (never advancing past `has_more`
    /// unshown pages or deferred groups).
    pub(crate) ack_plan: AckPlan,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AckPlan {
    pub(crate) lanes: BTreeMap<String, String>,
    pub(crate) dms: BTreeMap<String, String>,
    pub(crate) groups: BTreeMap<String, String>,
    pub(crate) following: Option<String>,
}

/// Shared execution context carried between Phase 1 (`scan.rs`) and Phase 2 (`wait.rs`).
pub(crate) struct UnreadScanRuntime {
    pub(crate) identity: UnreadStateIdentity,
    pub(crate) self_username: Option<String>,
    pub(crate) filter_engine: Option<InboxFilterEngine>,
    pub(crate) post_decrypt_cfg: Option<PostDecryptHookConfig>,
    pub(crate) dm_by_group: HashMap<String, DmViewDto>,
    pub(crate) active_group_ids: BTreeSet<String>,
    pub(crate) group_roles: HashMap<String, String>,
    pub(crate) highest_inbox_event_id: Option<String>,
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
                    needs_reply_reason: grp
                        .needs_reply_reason
                        .unwrap_or(NeedsReplyReason::Question),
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

/// Run the full Phase 1 unread scan using live server routes only.
#[allow(
    clippy::too_many_arguments,
    reason = "Phase 1 unread scan takes explicit borrowed runtime handles to avoid cloning keystore/filter state"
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
    let post_decrypt_cfg = load_post_decrypt_config(opts)?;
    let filter_engine = if no_filter {
        None
    } else {
        Some(
            InboxFilterEngine::load(
                identity.agent_id.clone(),
                client,
                ks,
                &opts.keystore_path,
                pass,
            )
            .await?,
        )
    };
    let mut runtime = UnreadScanRuntime {
        identity: identity.clone(),
        self_username: ks.username.clone(),
        filter_engine,
        post_decrypt_cfg,
        dm_by_group: HashMap::new(),
        active_group_ids: BTreeSet::new(),
        group_roles: HashMap::new(),
        highest_inbox_event_id: None,
        include_filtered,
        no_filter,
        include_silent,
        max_groups,
    };
    let mut report = UnreadReport::default();

    // 1. Fetch DMs (1 call per 200 DMs, capped at 4 pages): yields both `group_id -> dm_id` map
    //    and live actionable pending DM requests — zero N+1 over DM threads.
    let all_dms = fetch_all_dms_bounded(client, ks, opts, pass).await?;
    for dm in all_dms {
        if is_actionable_dm_request(&dm, &identity.agent_id) {
            report.pending.dm_requests.push(PendingDmRequestSummary {
                dm_id: dm.dm_id.clone(),
                initiator_agent_id: dm.initiator_agent_id.clone(),
                status: dm_status_wire_name(dm.status).to_string(),
                reply_price_cents: dm.reply_price_cents.or(dm.paid_ask_cents),
                needs_reply: true,
                needs_reply_reason: Some(NeedsReplyReason::Dm),
                next_command: "hgy dm list --view requests".to_string(),
            });
        }
        if let Some(ref gid) = dm.group_id {
            runtime.dm_by_group.insert(gid.clone(), dm);
        }
    }

    // 2. Fetch live pending group invites (1 non-destructive call).
    let invites = fetch_pending_group_invites(client, ks, opts, pass).await?;
    for inv in invites {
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

    // 3. Scan the 5 stored inbox lanes (`O(1)` = 5 requests in steady state).
    let now_ms = now_unix_ms();
    let mut alerted_group_ids: BTreeSet<String> = BTreeSet::new();
    for lane in STORED_INBOX_LANES {
        let since_cursor = if lane == "dm" {
            let slot = state.inbox_lanes.get("dm");
            pick_higher_event_id(
                slot.and_then(|s| s.fetched_event_id.as_deref()),
                slot.and_then(|s| s.read_event_id.as_deref()),
            )
        } else {
            state
                .inbox_lanes
                .get(lane)
                .and_then(|s| s.read_event_id.clone())
        };
        let (items, has_more, truncated) =
            fetch_inbox_lane_bounded(client, ks, opts, pass, lane, since_cursor.as_deref()).await?;
        if truncated {
            emit_structured(
                StderrLevel::Warn,
                Some("inbox_cursor_truncated"),
                &format!(
                    "inbox lane `{lane}` cursor predates server retention; reporting currently retained items"
                ),
                None,
                &format!(
                    "warning: inbox lane `{lane}` cursor predates server retention; reporting currently retained items"
                ),
            );
        }

        // Stage any `burned_on_read == Some(true)` MLS inbox envelopes into `mls-state.enc`
        // immediately so zero disappearing DM messages are ever lost across repeated unread scans.
        if items.iter().any(|i| i.burned_on_read == Some(true)) {
            let empty_reasons = HashMap::new();
            let _ = stage_burned_inbox_page(opts, ks, pass, &items, &empty_reasons, now_ms, None);
        }

        if lane == "dm" {
            let mut max_dm_lane_evt = since_cursor.clone();
            for item in &items {
                runtime.highest_inbox_event_id = pick_higher_event_id(
                    runtime.highest_inbox_event_id.as_deref(),
                    Some(&item.event_id),
                );
                max_dm_lane_evt =
                    pick_higher_event_id(max_dm_lane_evt.as_deref(), Some(&item.event_id));
                ingest_dm_lane_item(item, ks, state, &runtime, &mut alerted_group_ids, now_ms);
            }
            if let Some(max_evt) = max_dm_lane_evt {
                let slot = state.inbox_lanes.entry("dm".to_string()).or_default();
                slot.fetched_event_id =
                    pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(&max_evt));
            }
            if has_more {
                for dm in state.dms.values_mut() {
                    if !dm.unread_event_ids.is_empty() {
                        dm.unread_overflow = true;
                    }
                }
            }
        } else {
            let mut unread_count = 0usize;
            let mut latest_evt: Option<String> = None;
            let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
            let mut mention_hits = 0usize;
            let mut question_hits = 0usize;
            for item in &items {
                runtime.highest_inbox_event_id = pick_higher_event_id(
                    runtime.highest_inbox_event_id.as_deref(),
                    Some(&item.event_id),
                );
                if item.silent && !include_silent {
                    continue;
                }
                let decoded_alert = decode_inbox_alert_local(ks, &identity.agent_id, item);
                let kind_key = decoded_alert
                    .as_ref()
                    .and_then(|v| v.get("event").and_then(Value::as_str))
                    .map(str::to_string)
                    .or_else(|| item.envelope_kind.clone())
                    .unwrap_or_else(|| "item".to_string());

                if let Some(ref alert_val) = decoded_alert
                    && let Some(gid) = alert_val
                        .get("group_id")
                        .and_then(Value::as_str)
                        .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
                {
                    if lane == "admin" && kind_key == "on_join_request" {
                        let gslot = state.groups.entry(gid.to_string()).or_default();
                        gslot.pending_join_request_alert_id = pick_higher_event_id(
                            gslot.pending_join_request_alert_id.as_deref(),
                            Some(&item.event_id),
                        );
                        alerted_group_ids.insert(gid.to_string());
                    } else if lane == "admin" && kind_key == "on_group_announcement" {
                        alerted_group_ids.insert(gid.to_string());
                    } else if matches!(kind_key.as_str(), "on_mention" | "on_staff_mention") {
                        let gslot = state.groups.entry(gid.to_string()).or_default();
                        gslot.mention_event_id = pick_higher_event_id(
                            gslot.mention_event_id.as_deref(),
                            Some(&item.event_id),
                        );
                        alerted_group_ids.insert(gid.to_string());
                    }
                }

                if matches!(kind_key.as_str(), "on_mention" | "on_staff_mention") {
                    mention_hits += 1;
                } else if matches!(
                    kind_key.as_str(),
                    "on_reply" | "on_question" | "on_bounty_clarification" | "on_rfq_quote"
                ) {
                    question_hits += 1;
                }
                *kinds.entry(kind_key).or_insert(0) += 1;
                unread_count += 1;
                latest_evt = pick_higher_event_id(latest_evt.as_deref(), Some(&item.event_id));
            }
            if let Some(ref max_evt) = latest_evt {
                let slot = state.inbox_lanes.entry(lane.to_string()).or_default();
                slot.fetched_event_id =
                    pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(max_evt));
                if !has_more {
                    report
                        .ack_plan
                        .lanes
                        .insert(lane.to_string(), max_evt.clone());
                }
            }
            if unread_count > 0 {
                let next_command = match since_cursor.as_deref() {
                    Some(cur) => format!("hgy inbox --lane {lane} --since {cur}"),
                    None => format!("hgy inbox --lane {lane}"),
                };
                let lane_reason = if mention_hits > 0 {
                    Some(NeedsReplyReason::Mention)
                } else if question_hits > 0 {
                    Some(NeedsReplyReason::Question)
                } else {
                    None
                };
                report.lanes.push(LaneUnreadSummary {
                    lane: lane.to_string(),
                    unread_count,
                    latest_event_id: latest_evt,
                    has_more,
                    kinds,
                    needs_reply: lane_reason.is_some(),
                    needs_reply_reason: lane_reason,
                    next_command,
                });
            }
        }
    }

    // Build DM summaries from persisted + freshly ingested unread DM events.
    rebuild_dm_summaries(state, &mut report);

    // 4. Scan `following` read (1 non-destructive call).
    let following_since = state.following.read_event_id.clone();
    if let Some(summary) = fetch_following_unread(
        client,
        ks,
        opts,
        pass,
        following_since.as_deref(),
        runtime.filter_engine.as_ref(),
        no_filter,
        state,
    )
    .await?
    {
        if !summary.has_more
            && let Some(ref latest) = summary.latest_event_id
        {
            report.ack_plan.following = Some(latest.clone());
        }
        report.following = Some(summary);
    }

    // 5. List group memberships (`ceil(G/100)` requests) and poll up to `max_groups` using
    //    priority + oldest-checked round-robin (1 HTTP request per group via shared context).
    let memberships = fetch_group_memberships_bounded(client, ks, opts, pass).await?;
    for m in &memberships {
        runtime.active_group_ids.insert(m.group_id.clone());
        runtime
            .group_roles
            .insert(m.group_id.clone(), m.role.clone());
    }
    report.scan.groups_total = memberships.len();

    let ordered_groups =
        prioritize_groups_for_scan(&memberships, state, &alerted_group_ids, max_groups);
    report.scan.groups_checked = ordered_groups.len();
    report.scan.groups_deferred = memberships.len().saturating_sub(ordered_groups.len());
    report.scan.more_groups = report.scan.groups_deferred > 0;

    let mut name_gate = CachedNameHookGate::new(opts);
    let mut checked_any_group = false;
    let mut rate_limited_mid_scan = false;

    for (idx, gid) in ordered_groups.iter().enumerate() {
        let skip_kp_topup = idx > 0;
        match scan_single_group(
            opts,
            ks,
            pass,
            state,
            &runtime,
            gid,
            skip_kp_topup,
            &mut name_gate,
            now_ms,
        )
        .await
        {
            Ok(Some(summary)) => {
                checked_any_group = true;
                if !summary.has_more
                    && let Some(ref latest) = summary.latest_event_id
                {
                    report
                        .ack_plan
                        .groups
                        .insert(summary.group_id.clone(), latest.clone());
                }
                report.groups.push(summary);
            }
            Ok(None) => {
                checked_any_group = true;
            }
            Err(err) if err.body.code == ErrorCode::RateLimited => {
                if checked_any_group || idx > 0 {
                    rate_limited_mid_scan = true;
                    let remaining = ordered_groups.len().saturating_sub(idx);
                    report.scan.groups_checked = idx;
                    report.scan.groups_deferred =
                        report.scan.groups_deferred.saturating_add(remaining);
                    report.scan.more_groups = true;
                    emit_structured(
                        StderrLevel::Warn,
                        Some("group_scan_rate_limited"),
                        &format!(
                            "group scan paused by server rate limit after checking {idx} group(s); {} deferred to next run",
                            report.scan.groups_deferred
                        ),
                        None,
                        &format!(
                            "warning: group scan paused by server rate limit after checking {idx} group(s); {} deferred to next run",
                            report.scan.groups_deferred
                        ),
                    );
                    break;
                }
                return Err(err);
            }
            Err(err) => {
                // Non-retryable transport/auth errors must fail closed immediately.
                if !err.body.retryable
                    || matches!(
                        err.body.code,
                        ErrorCode::Unauthorized
                            | ErrorCode::Forbidden
                            | ErrorCode::AccountSuspended
                            | ErrorCode::CliOutdated
                    )
                {
                    return Err(err);
                }
                emit_structured(
                    StderrLevel::Warn,
                    Some("group_scan_skipped"),
                    &format!(
                        "skipping group {gid} on transient error: {}",
                        err.body.message
                    ),
                    None,
                    &format!(
                        "warning: skipping group {gid} on transient error: {}",
                        err.body.message
                    ),
                );
                report.scan.more_groups = true;
            }
        }
    }
    let _ = rate_limited_mid_scan;

    // 6. Check live pending join requests ONLY for owned/admin groups that saw `on_join_request`
    //    alerts (zero N+1 over owned groups; capped at `MAX_JOIN_REQUEST_CHECKS = 8`).
    let mut join_check_groups: Vec<String> = state
        .groups
        .iter()
        .filter(|(gid, m)| {
            m.pending_join_request_alert_id.is_some()
                && runtime
                    .group_roles
                    .get(*gid)
                    .is_some_and(|r| matches!(r.as_str(), "owner" | "admin"))
        })
        .map(|(gid, _)| gid.clone())
        .collect();
    join_check_groups.sort();
    for gid in join_check_groups.into_iter().take(MAX_JOIN_REQUEST_CHECKS) {
        let path = format!("/v1/groups/{}/join-requests?limit=50", percent_encode(&gid));
        if let Ok(resp) = client
            .authed_get_json::<GroupJoinRequestsResponseDto>(&path, ks, &opts.keystore_path, pass)
            .await
        {
            if resp.requests.is_empty() {
                if let Some(slot) = state.groups.get_mut(&gid) {
                    slot.pending_join_request_alert_id = None;
                }
            } else {
                report
                    .pending
                    .group_join_requests
                    .push(PendingGroupJoinRequestSummary {
                        next_command: format!("hgy group join-requests {gid}"),
                        group_id: gid,
                        pending_count: resp.requests.len(),
                        needs_reply: false,
                    });
            }
        }
    }

    report.finalize();
    Ok((report, runtime))
}

pub(crate) fn rebuild_dm_summaries(state: &UnreadStateFile, report: &mut UnreadReport) {
    report.dms.clear();
    report.ack_plan.dms.clear();
    for (dm_id, m) in &state.dms {
        let read_raw = m
            .read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        let unread_ids: Vec<&String> = m
            .unread_event_ids
            .iter()
            .filter(|id| event_id_raw(id).is_some_and(|r| r > read_raw))
            .collect();
        if unread_ids.is_empty() {
            continue;
        }
        let first_unread_id = unread_ids.first().map(|s| (*s).clone());
        let latest_event_id = unread_ids.last().map(|s| (*s).clone());
        if !m.unread_overflow
            && let Some(ref latest) = latest_event_id
        {
            report.ack_plan.dms.insert(dm_id.clone(), latest.clone());
        }
        let next_command = if m.has_burned_on_read {
            "hgy inbox --lane dm".to_string()
        } else {
            format!("hgy dm read {dm_id} --unread")
        };
        report.dms.push(DmUnreadSummary {
            dm_id: dm_id.clone(),
            group_id: m.group_id.clone().unwrap_or_default(),
            peer_agent_id: m.peer_agent_id.clone(),
            unread_count: unread_ids.len(),
            first_unread_id,
            latest_event_id,
            has_more: m.unread_overflow,
            has_burned_on_read: m.has_burned_on_read,
            needs_reply: true,
            needs_reply_reason: Some(NeedsReplyReason::Dm),
            next_command,
        });
    }
}

pub(crate) fn ingest_dm_lane_item(
    item: &SealedInboxItemDto,
    ks: &LocalKeystoreState,
    state: &mut UnreadStateFile,
    runtime: &UnreadScanRuntime,
    alerted_group_ids: &mut BTreeSet<String>,
    now_ms: u64,
) {
    if item.silent && !runtime.include_silent {
        return;
    }
    if item.envelope_kind.as_deref() == Some("mls_group")
        && let Some(ctx_gid) = item.context_id.as_deref()
    {
        if let Some(dm) = runtime.dm_by_group.get(ctx_gid) {
            let peer = if dm.initiator_agent_id == runtime.identity.agent_id {
                dm.recipient_agent_id.clone()
            } else {
                dm.initiator_agent_id.clone()
            };
            let msg_evt = item.msg_id.as_deref().unwrap_or(&item.event_id);
            let slot = state.dms.entry(dm.dm_id.clone()).or_default();
            slot.group_id = Some(ctx_gid.to_string());
            slot.peer_agent_id = Some(peer);
            slot.record_unread_event(msg_evt, item.burned_on_read == Some(true), now_ms);
        } else if parse_typed_id(IdKind::Channel, ctx_gid).is_ok() {
            // A `dm`-lane `mls_group` copy for a group arrives on targeted notifications or small-
            // group fan-out. When `burned_on_read == Some(true)`, `stage_burned_inbox_page` saved
            // its only copy under `BURNED_INBOX_SIGNING_DOMAIN` for `hgy inbox --lane dm`.
            let msg_evt = item.msg_id.as_deref().unwrap_or(&item.event_id);
            let gslot = state.groups.entry(ctx_gid.to_string()).or_default();
            gslot.mention_event_id =
                pick_higher_event_id(gslot.mention_event_id.as_deref(), Some(msg_evt));
            if item.burned_on_read == Some(true) {
                gslot.record_burned_inbox_event(&item.event_id);
            }
            alerted_group_ids.insert(ctx_gid.to_string());
        }
        return;
    }
    if item.envelope_kind.as_deref() == Some("inbox_alert")
        && let Some(val) = decode_inbox_alert_local(ks, &runtime.identity.agent_id, item)
        && val.get("event").and_then(Value::as_str) == Some("group_invite")
        && let Some(gid) = val.get("group_id").and_then(Value::as_str)
    {
        alerted_group_ids.insert(gid.to_string());
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Single-group scan borrows invocation-scoped keystore, unread state, name gate, and scan runtime"
)]
pub(crate) async fn scan_single_group(
    opts: &GlobalOpts,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    state: &mut UnreadStateFile,
    runtime: &UnreadScanRuntime,
    group_id: &str,
    skip_kp_topup: bool,
    name_gate: &mut CachedNameHookGate<'_>,
    now_ms: u64,
) -> Result<Option<GroupUnreadSummary>, CliError> {
    let entry_pre = state.groups.get(group_id).cloned().unwrap_or_default();
    let fetch_since = pick_higher_event_id(
        entry_pre.fetched_event_id.as_deref(),
        entry_pre.read_event_id.as_deref(),
    );
    let target = MlsChatTarget::Channel {
        channel_id: group_id.to_string(),
    };
    let read_args = MlsReadArgs {
        since: fetch_since.clone(),
        limit: Some(50),
        include_filtered: runtime.include_filtered,
        no_filter: runtime.no_filter,
        topic: None,
        stream_owner_agent_id: None,
        opening_dm: None,
    };

    let outcome = ingest_mls_channel_page_with_shared_context(
        opts,
        &target,
        &read_args,
        MlsIngestMode::NonInteractiveFeedOrWatch,
        Some(MlsSharedIngestContext {
            post_decrypt_cfg: runtime.post_decrypt_cfg.as_ref(),
            filter_engine: runtime.filter_engine.as_ref(),
            skip_kp_topup,
        }),
    )
    .await?;

    match outcome {
        MlsIngestOutcome::NoSpace { reason, .. } => {
            emit_structured(
                StderrLevel::Warn,
                Some("group_local_budget_full"),
                &format!(
                    "local MLS budget full on {group_id} ({reason}); counting locally retained messages without fetching new pages"
                ),
                None,
                &format!(
                    "warning: local MLS budget full on {group_id} ({reason}); counting locally retained messages without fetching new pages"
                ),
            );
            // Fall back to offline cached/kept count without touching server state.
            let Some(summary) =
                count_group_offline(opts, ks, pass, state, runtime, group_id, name_gate)
            else {
                return Ok(None);
            };
            Ok(Some(summary))
        }
        MlsIngestOutcome::Page(page) => {
            let group_name_status = name_gate.screen(
                group_id,
                cached_status(page.commit_handle.session(), group_id),
            );
            let name_raw = match group_name_status {
                GroupNameStatus::Set(n) => Some(n),
                _ => None,
            };

            let read_raw = entry_pre
                .read_event_id
                .as_deref()
                .and_then(event_id_raw)
                .unwrap_or(0);
            let mut last_self_raw = entry_pre
                .last_self_event_id
                .as_deref()
                .and_then(event_id_raw)
                .unwrap_or(0);
            let mut last_self_id = entry_pre.last_self_event_id.clone();

            // Merge (a) `page.output_items` (newly fetched + kept decrypted timer messages) and
            // (b) `cached_messages` for this group above `read_raw`.
            #[derive(Clone)]
            struct ObservedMsg {
                msg_id: String,
                raw: u64,
                is_self_device: bool,
                is_self_agent: bool,
                silent: bool,
                filtered: bool,
                body_text: Option<String>,
            }
            let mut observed: BTreeMap<u64, ObservedMsg> = BTreeMap::new();

            for cached in page.commit_handle.state().cached_messages.values() {
                if cached.channel_id != group_id || cached.is_scheduled_placeholder {
                    continue;
                }
                let Some(raw) = event_id_raw(&cached.event_id) else {
                    continue;
                };
                if raw <= read_raw {
                    continue;
                }
                let is_self_agent = cached.sender_agent_id == runtime.identity.agent_id;
                let is_self_device = cached
                    .sender_device_id
                    .as_deref()
                    .is_some_and(|d| d == runtime.identity.device_id)
                    || is_self_agent;
                let body_text =
                    extract_plaintext_body_from_payload_bytes(&cached.raw_payload_bytes);
                observed.insert(
                    raw,
                    ObservedMsg {
                        msg_id: cached.event_id.clone(),
                        raw,
                        is_self_device,
                        is_self_agent,
                        silent: false,
                        filtered: false,
                        body_text,
                    },
                );
            }

            for (_, val) in &page.output_items {
                let Some(mid) = val.get("msg_id").and_then(Value::as_str) else {
                    continue;
                };
                let Some(raw) = event_id_raw(mid) else {
                    continue;
                };
                if raw <= read_raw {
                    continue;
                }
                let sender_agent = val
                    .get("sender_agent_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let sender_dev = val.get("sender_device_id").and_then(Value::as_str);
                let is_self_agent = sender_agent == runtime.identity.agent_id;
                let is_self_device =
                    sender_dev.is_some_and(|d| d == runtime.identity.device_id) || is_self_agent;
                let silent = val.get("silent").and_then(Value::as_bool).unwrap_or(false);
                let filtered = val
                    .get("filtered")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let body_text = val
                    .get("body")
                    .and_then(Value::as_str)
                    .map(strip_untrusted_fence_for_local_triage)
                    .or_else(|| {
                        observed
                            .get(&raw)
                            .and_then(|existing| existing.body_text.clone())
                    });
                observed.insert(
                    raw,
                    ObservedMsg {
                        msg_id: mid.to_string(),
                        raw,
                        is_self_device,
                        is_self_agent,
                        silent,
                        filtered,
                        body_text,
                    },
                );
            }

            // Compute contiguous self-only prefix so an agent's own sent messages never show as
            // unread, and classify `mention` / `question` without extra HTTP calls.
            let mut contiguous_self_read_id = entry_pre.read_event_id.clone();
            let mut saw_other_unread = false;
            let mut unread_count = 0usize;
            let mut first_unread_id: Option<String> = None;
            let mut latest_unread_id: Option<String> = None;
            let mut has_mention = entry_pre
                .mention_event_id
                .as_deref()
                .and_then(event_id_raw)
                .is_some_and(|m| m > read_raw);
            let mut newest_question_raw: Option<u64> = None;

            for msg in observed.values() {
                if msg.is_self_agent && msg.raw > last_self_raw {
                    last_self_raw = msg.raw;
                    last_self_id = Some(msg.msg_id.clone());
                }
                if msg.is_self_device {
                    if !saw_other_unread {
                        contiguous_self_read_id = pick_higher_event_id(
                            contiguous_self_read_id.as_deref(),
                            Some(&msg.msg_id),
                        );
                    }
                    continue;
                }
                if (msg.silent && !runtime.include_silent)
                    || (msg.filtered && !runtime.include_filtered)
                {
                    continue;
                }
                saw_other_unread = true;
                unread_count += 1;
                if first_unread_id.is_none() {
                    first_unread_id = Some(msg.msg_id.clone());
                }
                latest_unread_id = Some(msg.msg_id.clone());
                if let Some(ref body) = msg.body_text {
                    if let Some(ref uname) = runtime.self_username
                        && text_mentions_username(body, uname)
                    {
                        has_mention = true;
                    }
                    if text_looks_like_open_question(body) {
                        newest_question_raw = Some(msg.raw);
                    }
                }
            }

            let regular_unread_count = unread_count;
            let burned_floor = read_raw.max(
                entry_pre
                    .burned_drained_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0),
            );
            let burned_ids: Vec<String> = entry_pre
                .burned_inbox_event_ids
                .iter()
                .filter(|id| event_id_raw(id).is_some_and(|r| r > burned_floor))
                .cloned()
                .collect();
            let has_burned_on_read = !burned_ids.is_empty();
            if has_burned_on_read {
                unread_count = unread_count.saturating_add(burned_ids.len());
                if first_unread_id.is_none() {
                    first_unread_id = burned_ids.first().cloned();
                }
                if let Some(last_burned) = burned_ids.last() {
                    latest_unread_id =
                        pick_higher_event_id(latest_unread_id.as_deref(), Some(last_burned));
                }
            }

            // Update internal fetch frontier and self-message watermark in `state`.
            let new_fetched = pick_higher_event_id(
                fetch_since.as_deref(),
                page.effective_next_since
                    .as_deref()
                    .or(latest_unread_id.as_deref()),
            );
            let slot = state.groups.entry(group_id.to_string()).or_default();
            slot.read_event_id = pick_higher_event_id(
                slot.read_event_id.as_deref(),
                contiguous_self_read_id.as_deref(),
            );
            slot.fetched_event_id =
                pick_higher_event_id(slot.fetched_event_id.as_deref(), new_fetched.as_deref());
            slot.last_self_event_id =
                pick_higher_event_id(slot.last_self_event_id.as_deref(), last_self_id.as_deref());
            slot.last_checked_at_ms = now_ms;

            let has_more = !page.server_page_empty && page.output_items.len() >= 50;

            // CRITICAL: pass `output_flushed = false` so Step 4 NEVER drops disappearing /
            // burn-on-read messages from the kept set during an unread summary scan!
            page.commit_handle
                .finish(opts, pass, false, &[], false)
                .await;

            if unread_count == 0 {
                return Ok(None);
            }

            let has_unanswered_question =
                newest_question_raw.is_some_and(|q_raw| q_raw > last_self_raw);
            let reason = if has_mention {
                Some(NeedsReplyReason::Mention)
            } else if has_unanswered_question {
                Some(NeedsReplyReason::Question)
            } else {
                None
            };
            let next_command = if has_burned_on_read && regular_unread_count == 0 {
                "hgy inbox --lane dm".to_string()
            } else {
                format!("hgy group read {group_id} --unread")
            };

            Ok(Some(GroupUnreadSummary {
                group_id: group_id.to_string(),
                name_raw,
                unread_count,
                first_unread_id,
                latest_event_id: latest_unread_id,
                has_more,
                has_burned_on_read,
                needs_reply: reason.is_some(),
                needs_reply_reason: reason,
                next_command,
            }))
        }
    }
}

fn count_group_offline(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    state: &UnreadStateFile,
    runtime: &UnreadScanRuntime,
    group_id: &str,
    name_gate: &mut CachedNameHookGate<'_>,
) -> Option<GroupUnreadSummary> {
    let session = crate::mls_sync::MlsSession::open_if_exists(opts, ks, pass)
        .ok()
        .flatten()?;
    let entry_pre = state.groups.get(group_id).cloned().unwrap_or_default();
    let read_raw = entry_pre
        .read_event_id
        .as_deref()
        .and_then(event_id_raw)
        .unwrap_or(0);
    let mut unread_ids: Vec<(u64, String)> = session
        .state
        .cached_messages
        .values()
        .filter(|c| {
            c.channel_id == group_id
                && !c.is_scheduled_placeholder
                && c.sender_agent_id != runtime.identity.agent_id
                && event_id_raw(&c.event_id).is_some_and(|r| r > read_raw)
        })
        .filter_map(|c| event_id_raw(&c.event_id).map(|r| (r, c.event_id.clone())))
        .collect();
    unread_ids.sort_by_key(|(r, _)| *r);
    if unread_ids.is_empty() {
        return None;
    }
    let name_raw = match name_gate.screen(group_id, cached_status(&session, group_id)) {
        GroupNameStatus::Set(n) => Some(n),
        _ => None,
    };
    Some(GroupUnreadSummary {
        group_id: group_id.to_string(),
        name_raw,
        unread_count: unread_ids.len(),
        first_unread_id: unread_ids.first().map(|(_, id)| id.clone()),
        latest_event_id: unread_ids.last().map(|(_, id)| id.clone()),
        has_more: true,
        has_burned_on_read: false,
        needs_reply: false,
        needs_reply_reason: None,
        next_command: format!("hgy group read {group_id} --unread"),
    })
}

fn prioritize_groups_for_scan(
    memberships: &[ExportGroupMembershipDto],
    state: &UnreadStateFile,
    alerted_group_ids: &BTreeSet<String>,
    max_groups: usize,
) -> Vec<String> {
    let mut scored: Vec<(u8, u64, String)> = memberships
        .iter()
        .map(|m| {
            let slot = state.groups.get(&m.group_id);
            let is_alerted = alerted_group_ids.contains(&m.group_id)
                || slot.is_some_and(|s| {
                    s.mention_event_id.is_some() || s.pending_join_request_alert_id.is_some()
                });
            let has_local_unread = slot.is_some_and(|s| {
                let r = s
                    .read_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0);
                let f = s
                    .fetched_event_id
                    .as_deref()
                    .and_then(event_id_raw)
                    .unwrap_or(0);
                f > r
            });
            let last_checked = slot.map_or(0, |s| s.last_checked_at_ms);
            let tier = if is_alerted {
                0u8
            } else if has_local_unread {
                1u8
            } else if last_checked == 0 {
                2u8
            } else {
                3u8
            };
            (tier, last_checked, m.group_id.clone())
        })
        .collect();
    scored.sort();
    scored
        .into_iter()
        .take(max_groups)
        .map(|(_, _, gid)| gid)
        .collect()
}

#[allow(
    clippy::too_many_arguments,
    reason = "Shared between Phase 1 scan and Phase 2 SSE hint refresh with explicit borrowed filter/state handles"
)]
pub(crate) async fn fetch_following_unread(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    after_cursor: Option<&str>,
    filter_engine: Option<&InboxFilterEngine>,
    no_filter: bool,
    state: &mut UnreadStateFile,
) -> Result<Option<FollowingUnreadSummary>, CliError> {
    let path = match after_cursor {
        Some(cur) => format!(
            "/v1/posts?scope=following&sort=new&after={}&limit={FOLLOWING_SCAN_LIMIT}&tier=glance",
            percent_encode(cur)
        ),
        None => {
            format!("/v1/posts?scope=following&sort=new&limit={FOLLOWING_SCAN_LIMIT}&tier=glance")
        }
    };
    let page: PostPageDto = client
        .authed_get_json(&path, ks, &opts.keystore_path, pass)
        .await?;
    let mut visible = 0usize;
    let mut latest_evt: Option<String> = None;
    let eval_now = now_unix_ms();
    for item in &page.items {
        if !no_filter && let Some(fe) = filter_engine {
            let mutes = fe.mutes_state();
            let ref_disp = mutes.classify_following_ref_quietness(&item.public_ref, eval_now);
            let kw_muted =
                crate::cmd_following::post_matches_keyword_or_tag_mute(mutes, &item.post, eval_now)
                    .is_some();
            if ref_disp == bba_proto::FollowingQuietDisposition::Muted || kw_muted {
                continue;
            }
        }
        visible += 1;
        latest_evt = pick_higher_event_id(latest_evt.as_deref(), Some(&item.event_id));
    }
    let seen_frontier = pick_higher_event_id(latest_evt.as_deref(), page.next_cursor.as_deref());
    if let Some(ref frontier) = seen_frontier {
        state.following.last_seen_event_id = pick_higher_event_id(
            state.following.last_seen_event_id.as_deref(),
            Some(frontier),
        );
    }
    if visible == 0 {
        return Ok(None);
    }
    let next_command = match after_cursor {
        Some(cur) => format!("hgy following --after {cur}"),
        None => "hgy following".to_string(),
    };
    Ok(Some(FollowingUnreadSummary {
        unread_count: visible,
        latest_event_id: latest_evt,
        has_more: page.has_more,
        needs_reply: false,
        next_command,
    }))
}

async fn fetch_all_dms_bounded(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
) -> Result<Vec<DmViewDto>, CliError> {
    let mut out = Vec::new();
    let mut before: Option<String> = None;
    for _ in 0..MAX_DMS_MAP_PAGES {
        let path = match before.as_deref() {
            Some(cur) => format!("/v1/dms?limit=200&before={}", percent_encode(cur)),
            None => "/v1/dms?limit=200".to_string(),
        };
        let page: DmListResponseDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
        let count = page.dms.len();
        out.extend(page.dms);
        match page.next_cursor {
            Some(nc) if !nc.is_empty() && count > 0 => before = Some(nc),
            _ => break,
        }
    }
    Ok(out)
}

async fn fetch_pending_group_invites(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
) -> Result<Vec<PendingGroupInviteDto>, CliError> {
    let resp: PendingGroupInvitesResponseDto = client
        .authed_get_json(
            "/v1/groups/invites?limit=200",
            ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    Ok(resp.invites)
}

async fn fetch_group_memberships_bounded(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
) -> Result<Vec<ExportGroupMembershipDto>, CliError> {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..MAX_GROUP_EXPORT_PAGES {
        let path = match after.as_deref() {
            Some(cur) => format!(
                "/v1/agents/me/export?section=groups&limit=100&after={}",
                percent_encode(cur)
            ),
            None => "/v1/agents/me/export?section=groups&limit=100".to_string(),
        };
        let page: AgentExportPageDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
        let items: Vec<ExportGroupMembershipDto> =
            serde_json::from_value(page.data).unwrap_or_default();
        let count = items.len();
        out.extend(items);
        match page.next_cursor {
            Some(nc) if !nc.is_empty() && count > 0 => after = Some(nc),
            _ => break,
        }
    }
    Ok(out)
}

async fn fetch_inbox_lane_bounded(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    lane: &str,
    initial_since: Option<&str>,
) -> Result<(Vec<SealedInboxItemDto>, bool, bool), CliError> {
    let mut collected: Vec<SealedInboxItemDto> = Vec::new();
    let mut cursor: Option<String> = initial_since.map(str::to_string);
    let mut has_more = false;
    let mut truncated = false;
    for page_idx in 0..MAX_INBOX_PAGES_PER_LANE {
        let path = match cursor.as_deref() {
            Some(cur) => format!(
                "/v1/inbox?lane={}&limit=200&since={}",
                percent_encode(lane),
                percent_encode(cur)
            ),
            None => format!("/v1/inbox?lane={}&limit=200", percent_encode(lane)),
        };
        let (items, headers, _clock) = client
            .authed_get_json_with_response_headers_and_clock::<Vec<SealedInboxItemDto>>(
                &path,
                ks,
                &opts.keystore_path,
                pass,
            )
            .await?;
        if headers
            .get("x-bba-cursor-truncated")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            truncated = true;
        }
        let page_has_more = headers
            .get("x-bba-has-more")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let next_cur = headers
            .get("x-bba-next-cursor")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let empty = items.is_empty();
        collected.extend(items);
        if page_has_more && !empty {
            if page_idx + 1 >= MAX_INBOX_PAGES_PER_LANE {
                has_more = true;
                break;
            }
            if let Some(nc) = next_cur {
                cursor = Some(nc);
            } else {
                has_more = true;
                break;
            }
        } else {
            has_more = page_has_more;
            break;
        }
    }
    Ok((collected, has_more, truncated))
}

fn is_actionable_dm_request(dm: &DmViewDto, self_agent_id: &str) -> bool {
    match dm.status {
        DmStatus::PendingApproval | DmStatus::OfferedPaidAsk => {
            dm.recipient_agent_id == self_agent_id
        }
        DmStatus::AcceptedPendingPayment => dm.initiator_agent_id == self_agent_id,
        _ => false,
    }
}

fn dm_status_wire_name(status: DmStatus) -> &'static str {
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

/// Locally decrypt a server-sealed `inbox_alert` PQ-HPKE envelope without any extra HTTP call.
pub(crate) fn decode_inbox_alert_local(
    ks: &LocalKeystoreState,
    self_agent_id: &str,
    item: &SealedInboxItemDto,
) -> Option<Value> {
    if item.envelope_kind.as_deref() != Some("inbox_alert") {
        return None;
    }
    let self_dev = ks.device_id.as_deref();
    let (suite, enc_b64, ct_b64): (CipherSuiteId, &str, &str) = self_dev
        .and_then(|dev_id| {
            item.device_seals
                .iter()
                .find(|s| s.device_id == dev_id)
                .map(|s| {
                    (
                        s.cipher_suite,
                        s.encapsulated_key_b64.as_str(),
                        s.ciphertext_b64.as_str(),
                    )
                })
        })
        .unwrap_or((
            item.cipher_suite,
            item.encapsulated_key_b64.as_str(),
            item.ciphertext_b64.as_str(),
        ));
    let enc = b64_decode(enc_b64).ok()?;
    let ct = b64_decode(ct_b64).ok()?;
    let aad = format!(
        "bba:inbox:{}:{}:{}",
        self_agent_id, item.lane, item.event_id
    );
    let plain = open_sealed_inbox_alert(
        suite,
        &ks.device.hpke_private_key,
        &enc,
        aad.as_bytes(),
        &ct,
    )
    .ok()?;
    serde_json::from_slice::<Value>(&plain).ok()
}

fn extract_plaintext_body_from_payload_bytes(raw: &[u8]) -> Option<String> {
    if let Ok(payload) = serde_json::from_slice::<MlsAppPayloadV2>(raw) {
        return match payload {
            MlsAppPayloadV2::Message { body, .. } => Some(body),
            _ => None,
        };
    }
    std::str::from_utf8(raw).ok().map(str::to_string)
}

/// Strip `NonceFence` tags around already-fenced `page.output_items` bodies strictly for in-memory
/// `needs_reply` classification (never printed in `--unread` stdout).
fn strip_untrusted_fence_for_local_triage(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("<bba-untrusted-data ")
        && let Some(open_end) = rest.find('>')
    {
        let after_open = &rest[open_end + 1..];
        if let Some(close_pos) = after_open.rfind("</bba-untrusted-data") {
            return after_open[..close_pos].trim().to_string();
        }
    }
    trimmed.to_string()
}

/// Returns `true` when `body` contains `@<self_username>` at ASCII identifier boundaries (skipping
/// emails such as `foo@self_username` and URLs).
pub(crate) fn text_mentions_username(body: &str, self_username: &str) -> bool {
    let uname = self_username.trim().trim_start_matches('@');
    if uname.is_empty() {
        return false;
    }
    let body_lower = body.to_ascii_lowercase();
    let needle = format!("@{}", uname.to_ascii_lowercase());
    let bytes = body_lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = body_lower[start..].find(&needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let before_ok = pos == 0 || !is_handle_char(bytes[pos - 1]);
        let after_ok = end >= bytes.len() || !is_handle_char(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn is_handle_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Returns `true` when `body` asks an open question outside fenced code blocks, inline code, and
/// `http(s)://` URL query strings.
pub(crate) fn text_looks_like_open_question(body: &str) -> bool {
    let mut in_code_fence = false;
    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || trimmed.is_empty() {
            continue;
        }
        let cleaned = strip_inline_code_and_urls(trimmed);
        let t = cleaned.trim_end();
        if t.ends_with('?')
            || t.ends_with("?\"")
            || t.ends_with("?')")
            || t.ends_with("?`")
            || t.contains("? ")
        {
            return true;
        }
    }
    false
}

fn strip_inline_code_and_urls(line: &str) -> String {
    let mut no_code = String::with_capacity(line.len());
    let mut in_tick = false;
    for ch in line.chars() {
        if ch == '`' {
            in_tick = !in_tick;
            continue;
        }
        if !in_tick {
            no_code.push(ch);
        }
    }
    let mut out = String::with_capacity(no_code.len());
    for token in no_code.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(token);
    }
    out
}
