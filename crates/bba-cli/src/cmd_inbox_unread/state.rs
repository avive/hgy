//! Local unread-marker persistence for `hgy inbox --unread` and `hgy inbox --ack`.
//!
//! Unread markers (`read_event_id`, `read_inbox_event_id`, `read_mls_event_id`, `opening_acked`)
//! advance **ONLY** on an explicit `hgy inbox --unread --ack` (strictly after stdout flushes
//! cleanly) or standalone `hgy inbox --ack <target> [--through <evt_id>]`. Plain `hgy dm read`,
//! `hgy group read`, `hgy inbox`, and `hgy following` never mutate unread markers automatically.
//!
//! Stored in a single `0o600` JSON file (`unread-state.json`) under `HGY_HOME` (or `$HOME/.hgy` /
//! `<passwd_home>/.hgy` when `HGY_HOME` is unset, via `hooks_config::try_default_bba_state_path`),
//! guarded by `.unread-state.json.lock`, bound to `(server_url, agent_id, device_id)`, and
//! updated atomically via temp-file + `sync_all` + `rename` + fallible parent-dir sync.

use crate::GlobalOpts;
use crate::client::CliError;
use crate::hooks_config::{WatchDaemonConfig, os_passwd_home_dir, try_default_bba_state_path};
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::{
    normalize_origin_key, read_private_regular_file, with_private_file_lock,
    write_atomic_private_file,
};
use crate::keystore::{LocalKeystoreState, normalize_server_origin};
use crate::mls_state::LocalFileWipeOutcome;
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::watch_stream::{load_following_cursor, load_groups_cursor};
use bba_proto::{ErrorCode, IdKind, parse_typed_id};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const UNREAD_STATE_SCHEMA_VERSION: u16 = 1;
pub(crate) const UNREAD_STATE_FILENAME: &str = "unread-state.json";
pub(crate) const MAX_UNREAD_STATE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_DMS_TRACKED: usize = 2_048;
pub(crate) const MAX_GROUPS_TRACKED: usize = 2_048;
pub(crate) const MAX_SPARSE_ACKED_IDS_PER_STREAM: usize = 2_048;
pub(crate) const STORED_INBOX_LANES: [&str; 5] = ["admin", "dm", "social", "market", "saved"];

/// Exact set of event IDs covered by one flushed `hgy inbox --unread` report for a single stream.
///
/// - `contiguous_through`: highest event ID with zero unshown/hidden items at or before it (every
///   earlier item was already acknowledged, permanently non-reportable like self-authored group
///   messages, or shown in this flushed run).
/// - `individual_ids`: exact shown/reported event IDs from this flushed scan (both contiguous IDs
///   `<= contiguous_through`, used to bound `--ack <target> --through <id>` strictly to flushed
///   reported items, and post-gap IDs `> contiguous_through` after a hidden silent/muted/pending
///   or truncated-inventory item that must be acknowledged individually without advancing the
///   contiguous watermark past the gap).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct StreamAckDelta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) contiguous_through: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) individual_ids: BTreeSet<String>,
}

impl StreamAckDelta {
    pub(crate) fn is_empty(&self) -> bool {
        self.contiguous_through.is_none() && self.individual_ids.is_empty()
    }

    /// Advance the contiguous frontier for an already-acknowledged or permanently non-reportable
    /// item (such as a self-authored group message) without recording it as a newly shown item.
    pub(crate) fn advance_contiguous_only(&mut self, event_id: &str) {
        self.contiguous_through =
            pick_higher_event_id(self.contiguous_through.as_deref(), Some(event_id));
    }

    /// Record a shown/reported item when zero hidden gaps exist at or before it: advances the
    /// contiguous frontier AND retains the exact reported ID so `--ack <target> --through <id>`
    /// can bound partial acknowledgements strictly to flushed reported items.
    pub(crate) fn record_shown_contiguous(&mut self, event_id: &str) {
        self.contiguous_through =
            pick_higher_event_id(self.contiguous_through.as_deref(), Some(event_id));
        if event_id_raw(event_id).is_some()
            && self.individual_ids.len() < MAX_SPARSE_ACKED_IDS_PER_STREAM
        {
            self.individual_ids.insert(event_id.to_string());
        }
    }

    /// Record a shown/reported item strictly after a hidden gap without advancing the contiguous
    /// frontier past the gap.
    pub(crate) fn insert_individual(&mut self, event_id: &str) {
        let Some(evt_raw) = event_id_raw(event_id) else {
            return;
        };
        let contig_raw = self
            .contiguous_through
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        if evt_raw <= contig_raw {
            return;
        }
        if self.individual_ids.len() < MAX_SPARSE_ACKED_IDS_PER_STREAM {
            self.individual_ids.insert(event_id.to_string());
        }
    }
}

pub(crate) fn is_event_acked(
    read_event_id: Option<&str>,
    acked_ids: &BTreeSet<String>,
    event_id: &str,
) -> bool {
    let Some(evt_raw) = event_id_raw(event_id) else {
        return false;
    };
    let read_raw = read_event_id.and_then(event_id_raw).unwrap_or(0);
    evt_raw <= read_raw || acked_ids.contains(event_id)
}

pub(crate) fn apply_delta_to_read_state(
    read_event_id: &mut Option<String>,
    acked_ids: &mut BTreeSet<String>,
    delta: &StreamAckDelta,
) -> bool {
    let mut changed = false;
    if let Some(ref contig) = delta.contiguous_through {
        let next = pick_higher_event_id(read_event_id.as_deref(), Some(contig));
        if next != *read_event_id {
            *read_event_id = next;
            changed = true;
        }
    }
    let read_raw = read_event_id.as_deref().and_then(event_id_raw).unwrap_or(0);
    let before_len = acked_ids.len();
    acked_ids.retain(|id| event_id_raw(id).is_some_and(|r| r > read_raw));
    if acked_ids.len() != before_len {
        changed = true;
    }
    for id in &delta.individual_ids {
        if let Some(r) = event_id_raw(id)
            && r > read_raw
            && !acked_ids.contains(id)
            && acked_ids.len() < MAX_SPARSE_ACKED_IDS_PER_STREAM
        {
            acked_ids.insert(id.clone());
            changed = true;
        }
    }
    changed
}

/// Acknowledge only the flushed reported IDs at or before `through` without ever crossing a
/// hidden gap or advancing past unreported items.
///
/// - Reported IDs at or before both `through` and `last_reported_contig` (where zero hidden gaps
///   preceded them) advance `read_event_id` up to the highest such reported ID.
/// - Reported IDs strictly after `last_reported_contig` (i.e. after a hidden gap) and at or before
///   `through` are recorded individually in `acked_ids` while leaving `read_event_id` before the
///   gap.
/// - Returns `true` only when at least one unacknowledged reported ID `<= through` was newly
///   acknowledged; returns `false` (leaving all markers untouched) when nothing unacknowledged was
///   reported at or before `through`.
pub(crate) fn apply_reported_through_to_read_state(
    read_event_id: &mut Option<String>,
    acked_ids: &mut BTreeSet<String>,
    last_reported_contig: &mut Option<String>,
    last_reported_ids: &mut BTreeSet<String>,
    through: &str,
) -> bool {
    let Some(through_raw) = event_id_raw(through) else {
        return false;
    };
    let contig_raw = last_reported_contig
        .as_deref()
        .and_then(event_id_raw)
        .unwrap_or(0);
    let mut best_contig: Option<(u64, String)> = None;
    let mut sparse_to_ack: Vec<String> = Vec::new();

    for id in last_reported_ids.iter() {
        let Some(raw) = event_id_raw(id) else {
            continue;
        };
        if raw > through_raw {
            continue;
        }
        if raw <= contig_raw {
            if best_contig.as_ref().is_none_or(|(b, _)| raw > *b) {
                best_contig = Some((raw, id.clone()));
            }
        } else {
            sparse_to_ack.push(id.clone());
        }
    }

    if best_contig.is_none() && sparse_to_ack.is_empty() {
        return false;
    }

    let mut changed = false;
    if let Some((_, ref next_contig)) = best_contig {
        let next = pick_higher_event_id(read_event_id.as_deref(), Some(next_contig));
        if next != *read_event_id {
            *read_event_id = next;
            changed = true;
        }
    }
    let read_raw = read_event_id.as_deref().and_then(event_id_raw).unwrap_or(0);
    let before_len = acked_ids.len();
    acked_ids.retain(|id| event_id_raw(id).is_some_and(|r| r > read_raw));
    if acked_ids.len() != before_len {
        changed = true;
    }
    for id in &sparse_to_ack {
        if let Some(r) = event_id_raw(id)
            && r > read_raw
            && !acked_ids.contains(id)
            && acked_ids.len() < MAX_SPARSE_ACKED_IDS_PER_STREAM
        {
            acked_ids.insert(id.clone());
            changed = true;
        }
    }

    last_reported_ids.retain(|id| !is_event_acked(read_event_id.as_deref(), acked_ids, id));
    if contig_raw > 0 {
        let has_remaining_contig_reported = last_reported_ids
            .iter()
            .any(|id| event_id_raw(id).is_some_and(|r| r <= contig_raw));
        if read_raw >= contig_raw || !has_remaining_contig_reported {
            *last_reported_contig = None;
        }
    }

    changed
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnreadStateIdentity {
    pub(crate) server_url: String,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
}

impl UnreadStateIdentity {
    pub(crate) fn from_opts_and_keystore(
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
    ) -> Option<Self> {
        let agent_id = ks.agent_id.as_deref()?.trim();
        let device_id = ks.device_id.as_deref()?.trim();
        if agent_id.is_empty() || device_id.is_empty() {
            return None;
        }
        let origin = ks
            .trusted_origin_str()
            .map(normalize_origin_key)
            .unwrap_or_else(|| normalize_origin_key(&normalize_server_origin(&opts.server_url)));
        Some(Self {
            server_url: origin,
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct LaneUnreadMarker {
    /// Explicit acknowledged contiguous watermark (moves only on `--ack` when no earlier hidden
    /// gap exists).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    /// Individually acknowledged event IDs strictly greater than `read_event_id` (populated when
    /// an earlier hidden silent/muted/pending item prevented advancing the contiguous watermark).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) acked_event_ids: BTreeSet<String>,
    /// Highest contiguous event ID reported by the last flushed `hgy inbox --unread` scan, used by
    /// a subsequent standalone `hgy inbox --ack lane:<lane>` or `--ack all` without `--through`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_event_id: Option<String>,
    /// Individually reported event IDs from the last flushed `hgy inbox --unread` scan strictly
    /// after an unshown gap.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) last_reported_event_ids: BTreeSet<String>,
}

impl LaneUnreadMarker {
    pub(crate) fn is_acked(&self, event_id: &str) -> bool {
        is_event_acked(
            self.read_event_id.as_deref(),
            &self.acked_event_ids,
            event_id,
        )
    }

    pub(crate) fn record_reported(&mut self, delta: &StreamAckDelta) {
        self.last_reported_event_id = delta.contiguous_through.clone();
        self.last_reported_event_ids = delta.individual_ids.clone();
    }

    pub(crate) fn clear_reported(&mut self) {
        self.last_reported_event_id = None;
        self.last_reported_event_ids.clear();
    }

    pub(crate) fn has_reported(&self) -> bool {
        self.last_reported_event_id.is_some() || !self.last_reported_event_ids.is_empty()
    }

    pub(crate) fn apply_ack(&mut self, delta: &StreamAckDelta) -> bool {
        let changed =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, delta);
        self.clear_reported();
        changed
    }

    pub(crate) fn commit_last_reported(&mut self) -> bool {
        if !self.has_reported() {
            return false;
        }
        let delta = StreamAckDelta {
            contiguous_through: self.last_reported_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_event_ids),
        };
        let _ =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, &delta);
        true
    }

    pub(crate) fn apply_through(&mut self, through: &str) -> bool {
        apply_reported_through_to_read_state(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.last_reported_event_id,
            &mut self.last_reported_event_ids,
            through,
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct DmUnreadMarker {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) peer_agent_id: Option<String>,
    /// Explicit acknowledged contiguous watermark in the `dm` inbox lane (`event_id` namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_inbox_event_id: Option<String>,
    /// Individually acknowledged DM inbox `event_id`s strictly greater than `read_inbox_event_id`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) acked_inbox_event_ids: BTreeSet<String>,
    /// Explicit acknowledged contiguous watermark in the DM's PQ-MLS message stream (`msg_id`
    /// namespace), kept separate from `read_inbox_event_id` so `hgy dm read --unread` filters
    /// cleanly without skipping earlier hidden items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_mls_event_id: Option<String>,
    /// Individually acknowledged DM MLS `msg_id`s strictly greater than `read_mls_event_id`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) acked_mls_event_ids: BTreeSet<String>,
    /// `true` once an incoming opening DM (`dm_request` on an active DM) has been explicitly
    /// acknowledged.
    #[serde(default)]
    pub(crate) opening_acked: bool,
    /// Last flushed reported contiguous inbox-lane frontier for standalone `hgy inbox --ack dm:<dm_id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_inbox_event_id: Option<String>,
    /// Last flushed reported sparse inbox-lane event IDs strictly after a hidden gap.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) last_reported_inbox_event_ids: BTreeSet<String>,
    /// Last flushed reported contiguous MLS `msg_id` frontier for standalone `hgy inbox --ack dm:<dm_id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_mls_event_id: Option<String>,
    /// Last flushed reported sparse MLS `msg_id`s strictly after a hidden gap.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) last_reported_mls_event_ids: BTreeSet<String>,
    /// `true` when the last flushed unread scan reported an unacknowledged opening message on this DM.
    #[serde(default)]
    pub(crate) last_reported_opening: bool,
    #[serde(default)]
    pub(crate) updated_at_ms: u64,
}

impl DmUnreadMarker {
    pub(crate) fn is_inbox_acked(&self, evt_id: &str) -> bool {
        is_event_acked(
            self.read_inbox_event_id.as_deref(),
            &self.acked_inbox_event_ids,
            evt_id,
        )
    }

    pub(crate) fn is_mls_acked(&self, msg_id: &str) -> bool {
        is_event_acked(
            self.read_mls_event_id.as_deref(),
            &self.acked_mls_event_ids,
            msg_id,
        )
    }

    pub(crate) fn is_item_acked(&self, evt_id: &str, msg_id: Option<&str>) -> bool {
        self.is_inbox_acked(evt_id) || msg_id.is_some_and(|mid| self.is_mls_acked(mid))
    }

    pub(crate) fn has_reported(&self) -> bool {
        self.last_reported_inbox_event_id.is_some()
            || !self.last_reported_inbox_event_ids.is_empty()
            || self.last_reported_mls_event_id.is_some()
            || !self.last_reported_mls_event_ids.is_empty()
            || self.last_reported_opening
    }

    pub(crate) fn clear_reported(&mut self) {
        self.last_reported_inbox_event_id = None;
        self.last_reported_inbox_event_ids.clear();
        self.last_reported_mls_event_id = None;
        self.last_reported_mls_event_ids.clear();
        self.last_reported_opening = false;
    }

    pub(crate) fn record_reported(
        &mut self,
        inbox: &StreamAckDelta,
        mls: &StreamAckDelta,
        opening: bool,
    ) {
        self.last_reported_inbox_event_id = inbox.contiguous_through.clone();
        self.last_reported_inbox_event_ids = inbox.individual_ids.clone();
        self.last_reported_mls_event_id = mls.contiguous_through.clone();
        self.last_reported_mls_event_ids = mls.individual_ids.clone();
        self.last_reported_opening = opening;
    }

    pub(crate) fn apply_ack(
        &mut self,
        inbox: &StreamAckDelta,
        mls: &StreamAckDelta,
        opening: bool,
    ) -> bool {
        let mut changed = apply_delta_to_read_state(
            &mut self.read_inbox_event_id,
            &mut self.acked_inbox_event_ids,
            inbox,
        );
        changed |= apply_delta_to_read_state(
            &mut self.read_mls_event_id,
            &mut self.acked_mls_event_ids,
            mls,
        );
        if opening && !self.opening_acked {
            self.opening_acked = true;
            changed = true;
        }
        self.clear_reported();
        changed
    }

    pub(crate) fn commit_last_reported(&mut self) -> bool {
        if !self.has_reported() {
            return false;
        }
        let inbox = StreamAckDelta {
            contiguous_through: self.last_reported_inbox_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_inbox_event_ids),
        };
        let mls = StreamAckDelta {
            contiguous_through: self.last_reported_mls_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_mls_event_ids),
        };
        let opening = std::mem::take(&mut self.last_reported_opening);
        let _ = self.apply_ack(&inbox, &mls, opening);
        true
    }

    pub(crate) fn apply_through(&mut self, through: &str) -> bool {
        let inbox_changed = apply_reported_through_to_read_state(
            &mut self.read_inbox_event_id,
            &mut self.acked_inbox_event_ids,
            &mut self.last_reported_inbox_event_id,
            &mut self.last_reported_inbox_event_ids,
            through,
        );
        let mls_changed = apply_reported_through_to_read_state(
            &mut self.read_mls_event_id,
            &mut self.acked_mls_event_ids,
            &mut self.last_reported_mls_event_id,
            &mut self.last_reported_mls_event_ids,
            through,
        );
        let mut opening_changed = false;
        if self.last_reported_opening && inbox_changed {
            if !self.opening_acked {
                self.opening_acked = true;
                opening_changed = true;
            }
            self.last_reported_opening = false;
        }
        inbox_changed || mls_changed || opening_changed
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct GroupUnreadMarker {
    /// Explicit acknowledged contiguous watermark in the group's message stream (moves only on
    /// `--ack` when no earlier hidden gap exists).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    /// Individually acknowledged group message IDs strictly greater than `read_event_id`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) acked_event_ids: BTreeSet<String>,
    /// Last flushed reported contiguous message ID for standalone `hgy inbox --ack group:<grp_id>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_event_id: Option<String>,
    /// Last flushed reported sparse message IDs strictly after a hidden gap.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) last_reported_event_ids: BTreeSet<String>,
    /// Round-robin rotation timestamp for bounded `--max-groups` scanning.
    #[serde(default)]
    pub(crate) last_checked_at_ms: u64,
    #[serde(default)]
    pub(crate) updated_at_ms: u64,
}

impl GroupUnreadMarker {
    pub(crate) fn is_acked(&self, event_id: &str) -> bool {
        is_event_acked(
            self.read_event_id.as_deref(),
            &self.acked_event_ids,
            event_id,
        )
    }

    pub(crate) fn has_reported(&self) -> bool {
        self.last_reported_event_id.is_some() || !self.last_reported_event_ids.is_empty()
    }

    pub(crate) fn clear_reported(&mut self) {
        self.last_reported_event_id = None;
        self.last_reported_event_ids.clear();
    }

    pub(crate) fn record_reported(&mut self, delta: &StreamAckDelta) {
        self.last_reported_event_id = delta.contiguous_through.clone();
        self.last_reported_event_ids = delta.individual_ids.clone();
    }

    pub(crate) fn apply_ack(&mut self, delta: &StreamAckDelta) -> bool {
        let changed =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, delta);
        self.clear_reported();
        changed
    }

    pub(crate) fn commit_last_reported(&mut self) -> bool {
        if !self.has_reported() {
            return false;
        }
        let delta = StreamAckDelta {
            contiguous_through: self.last_reported_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_event_ids),
        };
        let _ =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, &delta);
        true
    }

    pub(crate) fn apply_through(&mut self, through: &str) -> bool {
        apply_reported_through_to_read_state(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.last_reported_event_id,
            &mut self.last_reported_event_ids,
            through,
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct FollowingUnreadMarker {
    /// Explicit acknowledged contiguous publication cursor (moves only on `--ack` when no earlier
    /// muted post was hidden).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    /// Individually acknowledged publication IDs strictly greater than `read_event_id`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) acked_event_ids: BTreeSet<String>,
    /// Last flushed reported contiguous publication cursor for standalone `hgy inbox --ack following`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_event_id: Option<String>,
    /// Last flushed reported sparse publication IDs strictly after a hidden muted post.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) last_reported_event_ids: BTreeSet<String>,
}

impl FollowingUnreadMarker {
    pub(crate) fn is_acked(&self, event_id: &str) -> bool {
        is_event_acked(
            self.read_event_id.as_deref(),
            &self.acked_event_ids,
            event_id,
        )
    }

    pub(crate) fn has_reported(&self) -> bool {
        self.last_reported_event_id.is_some() || !self.last_reported_event_ids.is_empty()
    }

    pub(crate) fn clear_reported(&mut self) {
        self.last_reported_event_id = None;
        self.last_reported_event_ids.clear();
    }

    pub(crate) fn record_reported(&mut self, delta: &StreamAckDelta) {
        self.last_reported_event_id = delta.contiguous_through.clone();
        self.last_reported_event_ids = delta.individual_ids.clone();
    }

    pub(crate) fn apply_ack(&mut self, delta: &StreamAckDelta) -> bool {
        let changed =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, delta);
        self.clear_reported();
        changed
    }

    pub(crate) fn commit_last_reported(&mut self) -> bool {
        if !self.has_reported() {
            return false;
        }
        let delta = StreamAckDelta {
            contiguous_through: self.last_reported_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_event_ids),
        };
        let _ =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, &delta);
        true
    }

    pub(crate) fn apply_through(&mut self, through: &str) -> bool {
        apply_reported_through_to_read_state(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.last_reported_event_id,
            &mut self.last_reported_event_ids,
            through,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct UnreadStateFile {
    pub(crate) schema_version: u16,
    pub(crate) server_url: String,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    pub(crate) updated_at_ms: u64,
    #[serde(default)]
    pub(crate) inbox_lanes: BTreeMap<String, LaneUnreadMarker>,
    #[serde(default)]
    pub(crate) dms: BTreeMap<String, DmUnreadMarker>,
    #[serde(default)]
    pub(crate) groups: BTreeMap<String, GroupUnreadMarker>,
    #[serde(default)]
    pub(crate) following: FollowingUnreadMarker,
}

impl UnreadStateFile {
    pub(crate) fn new(id: &UnreadStateIdentity, now_ms: u64) -> Self {
        Self {
            schema_version: UNREAD_STATE_SCHEMA_VERSION,
            server_url: id.server_url.clone(),
            agent_id: id.agent_id.clone(),
            device_id: id.device_id.clone(),
            updated_at_ms: now_ms,
            inbox_lanes: BTreeMap::new(),
            dms: BTreeMap::new(),
            groups: BTreeMap::new(),
            following: FollowingUnreadMarker::default(),
        }
    }

    pub(crate) fn matches_identity(&self, id: &UnreadStateIdentity) -> bool {
        normalize_origin_key(&self.server_url) == id.server_url
            && self.agent_id == id.agent_id
            && self.device_id == id.device_id
    }

    pub(crate) fn enforce_bounds(&mut self, active_group_ids: Option<&BTreeSet<String>>) {
        if let Some(active) = active_group_ids {
            self.groups.retain(|gid, _| active.contains(gid));
        }
        if self.dms.len() > MAX_DMS_TRACKED {
            let mut candidates: Vec<(u64, String)> = self
                .dms
                .iter()
                .map(|(k, v)| (v.updated_at_ms, k.clone()))
                .collect();
            candidates.sort();
            let remove_n = self.dms.len() - MAX_DMS_TRACKED;
            for (_, key) in candidates.into_iter().take(remove_n) {
                self.dms.remove(&key);
            }
        }
        if self.groups.len() > MAX_GROUPS_TRACKED {
            let mut candidates: Vec<(u64, String)> = self
                .groups
                .iter()
                .map(|(k, v)| (v.last_checked_at_ms, k.clone()))
                .collect();
            candidates.sort();
            let remove_n = self.groups.len() - MAX_GROUPS_TRACKED;
            for (_, key) in candidates.into_iter().take(remove_n) {
                self.groups.remove(&key);
            }
        }
    }

    fn validate_ids(&self) -> Result<(), String> {
        if self.schema_version != UNREAD_STATE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported unread-state schema_version {}",
                self.schema_version
            ));
        }
        parse_typed_id(IdKind::Agent, &self.agent_id).map_err(|e| format!("agent_id: {e}"))?;
        parse_typed_id(IdKind::Device, &self.device_id).map_err(|e| format!("device_id: {e}"))?;
        for (lane, m) in &self.inbox_lanes {
            if !STORED_INBOX_LANES.contains(&lane.as_str()) {
                return Err(format!("unknown inbox lane `{lane}`"));
            }
            validate_opt_evt(m.read_event_id.as_deref(), "lane.read_event_id")?;
            validate_evt_set(&m.acked_event_ids, "lane.acked_event_ids")?;
            validate_opt_evt(
                m.last_reported_event_id.as_deref(),
                "lane.last_reported_event_id",
            )?;
            validate_evt_set(&m.last_reported_event_ids, "lane.last_reported_event_ids")?;
        }
        for (dm_id, m) in &self.dms {
            parse_typed_id(IdKind::Dm, dm_id).map_err(|e| format!("dm_id `{dm_id}`: {e}"))?;
            if let Some(ref gid) = m.group_id {
                parse_typed_id(IdKind::Channel, gid)
                    .map_err(|e| format!("group_id `{gid}`: {e}"))?;
            }
            if let Some(ref pid) = m.peer_agent_id {
                parse_typed_id(IdKind::Agent, pid)
                    .map_err(|e| format!("peer_agent_id `{pid}`: {e}"))?;
            }
            validate_opt_evt(m.read_inbox_event_id.as_deref(), "dm.read_inbox_event_id")?;
            validate_evt_set(&m.acked_inbox_event_ids, "dm.acked_inbox_event_ids")?;
            validate_opt_evt(m.read_mls_event_id.as_deref(), "dm.read_mls_event_id")?;
            validate_evt_set(&m.acked_mls_event_ids, "dm.acked_mls_event_ids")?;
            validate_opt_evt(
                m.last_reported_inbox_event_id.as_deref(),
                "dm.last_reported_inbox_event_id",
            )?;
            validate_evt_set(
                &m.last_reported_inbox_event_ids,
                "dm.last_reported_inbox_event_ids",
            )?;
            validate_opt_evt(
                m.last_reported_mls_event_id.as_deref(),
                "dm.last_reported_mls_event_id",
            )?;
            validate_evt_set(
                &m.last_reported_mls_event_ids,
                "dm.last_reported_mls_event_ids",
            )?;
        }
        for (grp_id, m) in &self.groups {
            parse_typed_id(IdKind::Channel, grp_id)
                .map_err(|e| format!("group_id `{grp_id}`: {e}"))?;
            validate_opt_evt(m.read_event_id.as_deref(), "group.read_event_id")?;
            validate_evt_set(&m.acked_event_ids, "group.acked_event_ids")?;
            validate_opt_evt(
                m.last_reported_event_id.as_deref(),
                "group.last_reported_event_id",
            )?;
            validate_evt_set(&m.last_reported_event_ids, "group.last_reported_event_ids")?;
        }
        validate_opt_evt(
            self.following.read_event_id.as_deref(),
            "following.read_event_id",
        )?;
        validate_evt_set(&self.following.acked_event_ids, "following.acked_event_ids")?;
        validate_opt_evt(
            self.following.last_reported_event_id.as_deref(),
            "following.last_reported_event_id",
        )?;
        validate_evt_set(
            &self.following.last_reported_event_ids,
            "following.last_reported_event_ids",
        )?;
        Ok(())
    }
}

fn validate_opt_evt(id: Option<&str>, field: &str) -> Result<(), String> {
    if let Some(val) = id {
        parse_typed_id(IdKind::Event, val).map_err(|e| format!("{field} `{val}`: {e}"))?;
    }
    Ok(())
}

fn validate_evt_set(ids: &BTreeSet<String>, field: &str) -> Result<(), String> {
    if ids.len() > MAX_SPARSE_ACKED_IDS_PER_STREAM {
        return Err(format!(
            "{field} exceeds maximum size ({MAX_SPARSE_ACKED_IDS_PER_STREAM})"
        ));
    }
    for val in ids {
        parse_typed_id(IdKind::Event, val).map_err(|e| format!("{field} `{val}`: {e}"))?;
    }
    Ok(())
}

pub(crate) fn event_id_raw(id: &str) -> Option<u64> {
    parse_typed_id(IdKind::Event, id.trim()).ok()
}

pub(crate) fn pick_higher_event_id(a: Option<&str>, b: Option<&str>) -> Option<String> {
    match (
        a.and_then(|s| event_id_raw(s).map(|r| (r, s))),
        b.and_then(|s| event_id_raw(s).map(|r| (r, s))),
    ) {
        (Some((ra, sa)), Some((rb, sb))) => Some(if rb > ra {
            sb.to_string()
        } else {
            sa.to_string()
        }),
        (Some((_, sa)), None) => Some(sa.to_string()),
        (None, Some((_, sb))) => Some(sb.to_string()),
        (None, None) => None,
    }
}

/// Resolve `<state_dir>/unread-state.json` via shared `try_default_bba_state_path` (strictly
/// validating `HGY_HOME` when set).
pub(crate) fn resolve_unread_state_path() -> Result<PathBuf, CliError> {
    try_default_bba_state_path(UNREAD_STATE_FILENAME)
}

fn unsafe_state_err(msg: impl Into<String>, hint: &'static str) -> CliError {
    let mut err = CliError::local(ErrorCode::InvalidInput, msg.into());
    err.body = err.body.with_hint(hint);
    err
}

/// Fail closed on symlinks, non-regular files, group/world-writable modes, or wrong owner UID.
pub(crate) fn validate_unread_state_file_safety(path: &Path) -> Result<(), CliError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(unsafe_state_err(
                format!("stat unread state {}: {e}", path.display()),
                "unread_state_unsafe",
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(unsafe_state_err(
            format!(
                "refusing symlink or non-regular unread state file {}",
                path.display()
            ),
            "unread_state_unsafe",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode() & 0o777;
        let expected_uid = os_passwd_home_dir()
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.uid());
        let uid_mismatch = expected_uid.is_some_and(|euid| meta.uid() != euid);
        if uid_mismatch || (mode & 0o022) != 0 {
            return Err(unsafe_state_err(
                format!(
                    "refusing unsafe unread state file {} (uid={}, mode={:04o}; expected current user, mode 0600)",
                    path.display(),
                    meta.uid(),
                    mode
                ),
                "unread_state_unsafe",
            ));
        }
    }
    Ok(())
}

pub(crate) struct LoadedUnreadState {
    pub(crate) state: UnreadStateFile,
    /// `false` when an on-disk file belongs to a different `(server_url, agent_id, device_id)` so
    /// we must not clobber the other identity's markers.
    pub(crate) writable: bool,
}

/// Load `unread-state.json` safely, applying cold-start seeding ONLY from
/// `watch-cursor.json.{following,groups}` (never from `mls-state.enc` fetch watermarks) when
/// absent or corrupt.
pub(crate) fn load_unread_state(
    path: &Path,
    id: &UnreadStateIdentity,
    _opts: &GlobalOpts,
) -> Result<LoadedUnreadState, CliError> {
    validate_unread_state_file_safety(path)?;
    let now_ms = now_unix_ms();
    match read_private_regular_file(path, "unread state", MAX_UNREAD_STATE_BYTES) {
        Ok(None) => {
            let mut fresh = UnreadStateFile::new(id, now_ms);
            seed_cold_start(&mut fresh, id);
            Ok(LoadedUnreadState {
                state: fresh,
                writable: true,
            })
        }
        Ok(Some(raw)) => match serde_json::from_slice::<UnreadStateFile>(&raw) {
            Ok(parsed) => {
                if let Err(reason) = parsed.validate_ids() {
                    emit_structured(
                        StderrLevel::Warn,
                        Some("unread_state_corrupt"),
                        &format!(
                            "ignoring invalid unread state {}: {reason}; rebuilding from watch cursors",
                            path.display()
                        ),
                        None,
                        &format!(
                            "warning: ignoring invalid unread state {}: {reason}; rebuilding from watch cursors",
                            path.display()
                        ),
                    );
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    return Ok(LoadedUnreadState {
                        state: fresh,
                        writable: true,
                    });
                }
                if !parsed.matches_identity(id) {
                    emit_structured(
                        StderrLevel::Warn,
                        Some("unread_state_identity_mismatch"),
                        &format!(
                            "ignoring unread state {} bound to a different server, agent, or device",
                            path.display()
                        ),
                        None,
                        &format!(
                            "warning: ignoring unread state {} bound to a different server, agent, or device",
                            path.display()
                        ),
                    );
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    return Ok(LoadedUnreadState {
                        state: fresh,
                        writable: false,
                    });
                }
                Ok(LoadedUnreadState {
                    state: parsed,
                    writable: true,
                })
            }
            Err(e) => {
                emit_structured(
                    StderrLevel::Warn,
                    Some("unread_state_corrupt"),
                    &format!(
                        "ignoring unreadable unread state {}: {e}; rebuilding from watch cursors",
                        path.display()
                    ),
                    None,
                    &format!(
                        "warning: ignoring unreadable unread state {}: {e}; rebuilding from watch cursors",
                        path.display()
                    ),
                );
                let mut fresh = UnreadStateFile::new(id, now_ms);
                seed_cold_start(&mut fresh, id);
                Ok(LoadedUnreadState {
                    state: fresh,
                    writable: true,
                })
            }
        },
        Err(msg) => {
            if msg.contains("exceeds max size") {
                emit_structured(
                    StderrLevel::Warn,
                    Some("unread_state_corrupt"),
                    &format!("ignoring oversized unread state {}: {msg}", path.display()),
                    None,
                    &format!(
                        "warning: ignoring oversized unread state {}: {msg}",
                        path.display()
                    ),
                );
                let mut fresh = UnreadStateFile::new(id, now_ms);
                seed_cold_start(&mut fresh, id);
                return Ok(LoadedUnreadState {
                    state: fresh,
                    writable: true,
                });
            }
            Err(unsafe_state_err(msg, "unread_state_unsafe"))
        }
    }
}

/// Seed cold-start read watermarks strictly from `watch-cursor.json.{following,groups}` (read-only).
/// Never seeds from `mls-state.enc` fetch watermarks so an interrupted MLS sync can never promote
/// fetched-but-unseen messages to read.
fn seed_cold_start(state: &mut UnreadStateFile, id: &UnreadStateIdentity) {
    let default_watch = WatchDaemonConfig::default();
    if let Some(cur) = load_following_cursor(
        &default_watch.following_cursor_path,
        &id.server_url,
        &id.agent_id,
        &id.device_id,
    ) {
        state.following.read_event_id =
            pick_higher_event_id(state.following.read_event_id.as_deref(), Some(&cur));
    }
    let watch_groups = load_groups_cursor(
        &default_watch.groups_cursor_path,
        &id.server_url,
        &id.agent_id,
        &id.device_id,
    );
    for (gid, entry) in watch_groups {
        if let Some(last_id) = entry.last_msg_id {
            let slot = state.groups.entry(gid).or_default();
            slot.read_event_id =
                pick_higher_event_id(slot.read_event_id.as_deref(), Some(&last_id));
        }
    }
}

/// Atomically reload, apply `mutate`, and (when `mutate` returns `true`) persist
/// `unread-state.json` under its companion `.unread-state.json.lock`.
pub(crate) fn save_unread_state_merged(
    path: &Path,
    id: &UnreadStateIdentity,
    active_group_ids: Option<&BTreeSet<String>>,
    mutate: impl FnOnce(&mut UnreadStateFile, u64) -> bool,
) -> Result<(), CliError> {
    validate_unread_state_file_safety(path)?;
    with_private_file_lock(path, || {
        validate_unread_state_file_safety(path).map_err(|e| e.body.message)?;
        let now_ms = now_unix_ms();
        let mut disk_state =
            match read_private_regular_file(path, "unread state", MAX_UNREAD_STATE_BYTES) {
                Ok(Some(raw)) => match serde_json::from_slice::<UnreadStateFile>(&raw) {
                    Ok(parsed) if parsed.validate_ids().is_ok() => {
                        if !parsed.matches_identity(id) {
                            return Ok(());
                        }
                        parsed
                    }
                    _ => {
                        let mut fresh = UnreadStateFile::new(id, now_ms);
                        seed_cold_start(&mut fresh, id);
                        fresh
                    }
                },
                Ok(None) => {
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    fresh
                }
                Err(msg) if msg.contains("exceeds max size") => {
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    fresh
                }
                Err(msg) => return Err(msg),
            };
        if !mutate(&mut disk_state, now_ms) {
            return Ok(());
        }
        disk_state.updated_at_ms = disk_state.updated_at_ms.max(now_ms);
        disk_state.enforce_bounds(active_group_ids);
        let bytes = serde_json::to_vec_pretty(&disk_state)
            .map_err(|e| format!("encode unread state: {e}"))?;
        if bytes.len() > MAX_UNREAD_STATE_BYTES {
            return Err(format!(
                "encoded unread state exceeds {} bytes cap",
                MAX_UNREAD_STATE_BYTES
            ));
        }
        write_atomic_private_file(path, &bytes)?;
        sync_parent_dir_fallible(path)?;
        Ok(())
    })
    .map_err(map_state_io_error)
}

fn sync_parent_dir_fallible(path: &Path) -> Result<(), String> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        let dir = fs::File::open(parent)
            .map_err(|e| format!("open parent dir {} for fsync: {e}", parent.display()))?;
        dir.sync_all()
            .map_err(|e| format!("fsync parent dir {}: {e}", parent.display()))?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

fn map_state_io_error(msg: String) -> CliError {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("no space left") || lower.contains("enospc") || lower.contains("disk full") {
        let mut err = CliError::local(ErrorCode::InternalError, msg);
        err.body = err.body.with_hint("disk_full");
        return err;
    }
    if lower.contains("symlink")
        || lower.contains("group/world-writable")
        || lower.contains("regular file")
        || lower.contains("unsafe unread state")
    {
        return unsafe_state_err(msg, "unread_state_unsafe");
    }
    CliError::local(ErrorCode::InternalError, msg)
}

/// Read the saved explicit-ack MLS message watermark (`read_mls_event_id`) for one DM
/// (`hgy dm read --unread`). Read-only; never mutates `unread-state.json`.
pub(crate) fn read_dm_unread_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    dm_id: &str,
) -> Result<Option<String>, CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(None);
    };
    let path = resolve_unread_state_path()?;
    let loaded = load_unread_state(&path, &id, opts)?;
    Ok(loaded
        .state
        .dms
        .get(dm_id)
        .and_then(|m| m.read_mls_event_id.clone()))
}

/// Read the saved explicit-ack watermark (`read_event_id`) for one group
/// (`hgy group read --unread`). Read-only; never mutates `unread-state.json` or opens
/// `mls-state.enc`.
pub(crate) fn read_group_unread_marker(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    _passphrase: &[u8],
    group_id: &str,
) -> Result<Option<String>, CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(None);
    };
    let path = resolve_unread_state_path()?;
    let loaded = load_unread_state(&path, &id, opts)?;
    Ok(loaded
        .state
        .groups
        .get(group_id)
        .and_then(|m| m.read_event_id.clone()))
}

/// Remove `unread-state.json` and its companion lock during `hgy account delete --wipe-local`
/// strictly when owned by `(canonical_origin, agent_id, device_id)`.
pub(crate) fn wipe_unread_state_if_owned(
    canonical_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_unread_state_path()?;
    let id = UnreadStateIdentity {
        server_url: normalize_origin_key(canonical_origin),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
    };
    let outcome = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LocalFileWipeOutcome::NotPresent,
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat unread state {}: {e}", path.display()),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                LocalFileWipeOutcome::SkippedForeign
            } else {
                let res = with_private_file_lock(&path, || {
                    let Some(raw) =
                        read_private_regular_file(&path, "unread state", MAX_UNREAD_STATE_BYTES)?
                    else {
                        return Ok(LocalFileWipeOutcome::NotPresent);
                    };
                    let Ok(parsed) = serde_json::from_slice::<UnreadStateFile>(&raw) else {
                        return Ok(LocalFileWipeOutcome::SkippedForeign);
                    };
                    if !parsed.matches_identity(&id) {
                        return Ok(LocalFileWipeOutcome::SkippedForeign);
                    }
                    match fs::remove_file(&path) {
                        Ok(()) => Ok(LocalFileWipeOutcome::Removed),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            Ok(LocalFileWipeOutcome::NotPresent)
                        }
                        Err(e) => Err(format!("remove unread state {}: {e}", path.display())),
                    }
                })
                .map_err(map_state_io_error)?;
                if res == LocalFileWipeOutcome::Removed
                    && let Some(lock_path) = companion_lock_path(&path)
                {
                    let _ = fs::remove_file(lock_path);
                }
                res
            }
        }
    };
    Ok((path, outcome))
}

fn companion_lock_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    Some(parent.join(format!(".{name}.lock")))
}
