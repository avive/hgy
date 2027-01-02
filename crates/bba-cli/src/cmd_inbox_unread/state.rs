//! Local unread-marker persistence for `hgy inbox --unread` and `hgy inbox --ack`.
//!
//! Unread markers (`read_event_id`, `read_inbox_event_id`, `read_mls_event_id`, `opening_acked`)
//! advance **ONLY** on an explicit `hgy inbox --unread --ack` (strictly after stdout flushes
//! cleanly) or standalone `hgy inbox --ack <target> [--through <evt_id>]`. Plain `hgy dm read`,
//! `hgy group read`, `hgy inbox`, and `hgy following` never mutate unread markers automatically.
//!
//! Stored in a single `0o600` JSON file (`unread-state.json`) beside the active keystore
//! (`opts.keystore_path.parent()` — matching `$HGY_HOME`, explicit `--keystore`/`HGY_KEYSTORE`, or
//! `~/.hgy`), guarded by `.unread-state.json.lock`, bound to `(server_url, agent_id, device_id)`,
//! and updated atomically via temp-file + `sync_all` + `rename` + fallible parent-dir sync.

use crate::GlobalOpts;
use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, AuthedGetSpec, CliError, RawHttpJsonResponse, percent_encode};
use crate::ctx::Ctx;
#[cfg(unix)]
use crate::hooks_config::current_effective_uid;
use crate::hooks_config::{WatchDaemonConfig, resolve_hgy_home_dir};
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::{
    normalize_origin_key, read_private_regular_file, with_private_file_lock,
    write_atomic_private_file,
};
use crate::inbox_filter::InboxFilterEngine;
use crate::keystore::{LocalKeystoreState, normalize_server_origin};
use crate::mls_state::{LocalFileWipeOutcome, UnfilteredReadWatermark};
use crate::mls_sync::MlsSession;
use crate::stderr_out::{StderrLevel, emit_structured};
use crate::watch_stream::load_following_cursor;
use bba_crypto::sha384;
use bba_proto::{
    ErrorCode, HEADER_EPOCH_PRUNED, IdKind, MlsCommitViewDto, UnreadMetaPageDto, format_typed_id,
    parse_typed_id,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) const UNREAD_STATE_SCHEMA_VERSION: u16 = 1;
pub(crate) const UNREAD_STATE_FILENAME: &str = "unread-state.json";
pub(crate) const MAX_UNREAD_STATE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_DMS_TRACKED: usize = 2_048;
pub(crate) const MAX_GROUPS_TRACKED: usize = 2_048;
pub(crate) const MAX_SPARSE_ACKED_IDS_PER_STREAM: usize = 2_048;
pub(crate) const MAX_SPARSE_ACKED_LOG_NUMBERS: usize = bba_proto::GROUP_LOG_MAX_ENTRIES;
pub(crate) const STORED_INBOX_LANES: [&str; 5] = ["admin", "dm", "social", "market", "saved"];

/// Deterministic digest + earliest temporary-rule expiry of the active client-side mute/silent
/// rules loaded during a scan. Stored beside `default_read_event_id` whenever the default scan
/// cursor advances past a muted item so unmuting or temporary-mute expiry immediately resets the
/// default scan cursor back to `read_event_id` and re-surfaces the previously muted items.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ActiveMuteSnapshot {
    pub(crate) fingerprint: String,
    pub(crate) earliest_expiry_ms: Option<u64>,
}

/// Compute a deterministic digest and earliest temporary-rule expiry for all currently active
/// mute and quiet-source entries in `engine`.
pub(crate) fn compute_active_mute_snapshot(
    engine: Option<&InboxFilterEngine>,
    now_ms: u64,
) -> ActiveMuteSnapshot {
    let Some(eng) = engine else {
        return ActiveMuteSnapshot::default();
    };
    let mut tokens: Vec<String> = Vec::new();
    let mut earliest_expiry: Option<u64> = None;
    let mut record_exp = |exp: Option<u64>| {
        if let Some(e) = exp
            && e > now_ms
        {
            earliest_expiry = Some(earliest_expiry.map_or(e, |cur| cur.min(e)));
        }
    };
    let mutes = eng.mutes_state();
    for entry in &mutes.muted_accounts {
        if entry.expires_at_ms.is_none_or(|e| e > now_ms) {
            tokens.push(format!("acct:{}", entry.agent_id.to_ascii_lowercase()));
            record_exp(entry.expires_at_ms);
        }
    }
    for entry in &mutes.muted_sources {
        if entry.expires_at_ms.is_none_or(|e| e > now_ms) {
            tokens.push(format!(
                "msrc:{}:{}",
                entry.kind.as_str(),
                entry.id.to_ascii_lowercase()
            ));
            record_exp(entry.expires_at_ms);
        }
    }
    for entry in &mutes.silent_sources {
        if entry.expires_at_ms.is_none_or(|e| e > now_ms) {
            tokens.push(format!(
                "ssrc:{}:{}",
                entry.kind.as_str(),
                entry.id.to_ascii_lowercase()
            ));
            record_exp(entry.expires_at_ms);
        }
    }
    for entry in &mutes.muted_tags {
        if entry.expires_at_ms.is_none_or(|e| e > now_ms) {
            tokens.push(format!("tag:{}", entry.tag.to_ascii_lowercase()));
            record_exp(entry.expires_at_ms);
        }
    }
    for entry in &mutes.muted_keywords {
        if entry.expires_at_ms.is_none_or(|e| e > now_ms) {
            let cs = if entry.case_sensitive { 1 } else { 0 };
            let norm = if entry.case_sensitive {
                entry.phrase.clone()
            } else {
                entry.phrase.to_lowercase()
            };
            tokens.push(format!("kw:{cs}:{}:{norm}", norm.len()));
            record_exp(entry.expires_at_ms);
        }
    }
    for (dm_id, entry) in &eng.dm_prefs_state().muted_dms {
        if entry.expires_at_ms.is_none_or(|e| e > now_ms) {
            tokens.push(format!("dm:{}", dm_id.to_ascii_lowercase()));
            record_exp(entry.expires_at_ms);
        }
    }
    tokens.sort();
    tokens.dedup();
    if tokens.is_empty() {
        return ActiveMuteSnapshot::default();
    }
    let joined = tokens.join("\n");
    let digest = sha384(joined.as_bytes());
    let mut fp = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut fp, "{b:02x}");
    }
    ActiveMuteSnapshot {
        fingerprint: fp,
        earliest_expiry_ms: earliest_expiry,
    }
}

/// Non-acknowledging contiguous prefix compaction discovered during a scan (advances
/// `read_event_id` strictly over already-acked / own / permanently non-reportable prefix items,
/// and advances `default_read_event_id` over already-acked / own / silent / muted / pending-DM /
/// pre-join prefixes in default mode so hidden items never pin future scans).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct StreamCompaction {
    pub(crate) read_through: Option<String>,
    pub(crate) default_read_through: Option<String>,
    pub(crate) default_crossed_muted: bool,
    pub(crate) invalidate_default: bool,
    /// Highest event ID reached when default mode compacted ONLY acked, self-authored, or
    /// pre-join (`mls_epoch < first_join_epoch`) items with zero skipped silent, muted, or
    /// local hidden barriers after `read_event_id`.
    pub(crate) default_pre_join_through: Option<String>,
    pub(crate) default_pre_join_epoch: Option<u64>,
    /// `true` when compaction skipped any non-pre-join reversible hidden barrier (`silent`,
    /// `muted`, or `hidden_barrier`) in default mode.
    pub(crate) default_crossed_non_prejoin: bool,
}

impl StreamCompaction {
    pub(crate) fn is_noop(&self) -> bool {
        self.read_through.is_none()
            && self.default_read_through.is_none()
            && !self.invalidate_default
    }
}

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
/// - `default_contiguous_through`: highest event ID in default mode (`!include_silent &&
///   !include_filtered && !no_filter`) with zero unacked default-visible or truncated-inventory
///   items at or before it; lets future default scans resume past hidden silent/muted gaps while
///   preserving `read_event_id` for `--include-silent` / `--include-filtered` / `--no-filter`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct StreamAckDelta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) contiguous_through: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) individual_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_contiguous_through: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) default_crossed_muted: bool,
}

impl StreamAckDelta {
    pub(crate) fn is_empty(&self) -> bool {
        self.contiguous_through.is_none()
            && self.individual_ids.is_empty()
            && self.default_contiguous_through.is_none()
    }

    /// Advance the contiguous frontier for an already-acknowledged or permanently non-reportable
    /// item (such as a self-authored group message) without recording it as a newly shown item.
    pub(crate) fn advance_contiguous_only(&mut self, event_id: &str) {
        self.contiguous_through =
            pick_higher_event_id(self.contiguous_through.as_deref(), Some(event_id));
    }

    /// Advance the default-mode contiguous frontier without advancing `contiguous_through` past
    /// an earlier hidden silent/muted/pending item.
    pub(crate) fn advance_default_contiguous_only(&mut self, event_id: &str) {
        self.default_contiguous_through =
            pick_higher_event_id(self.default_contiguous_through.as_deref(), Some(event_id));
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

/// Exact set of group log entry numbers covered by one flushed `hgy inbox --unread` report for
/// one group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GroupLogAckDelta {
    /// Highest entry number with zero unshown, unreadable older-epoch, or muted entries at or
    /// before it.
    pub(crate) contiguous_through: Option<u64>,
    /// Exact shown entry numbers from this flushed scan (both contiguous and post-gap).
    pub(crate) reported_numbers: BTreeSet<u64>,
}

impl GroupLogAckDelta {
    pub(crate) fn is_empty(&self) -> bool {
        self.contiguous_through.is_none() && self.reported_numbers.is_empty()
    }

    pub(crate) fn advance_contiguous_only(&mut self, number: u64) {
        self.contiguous_through = Some(self.contiguous_through.map_or(number, |p| p.max(number)));
    }

    pub(crate) fn record_shown_contiguous(&mut self, number: u64) {
        self.contiguous_through = Some(self.contiguous_through.map_or(number, |p| p.max(number)));
        if self.reported_numbers.len() < MAX_SPARSE_ACKED_LOG_NUMBERS {
            self.reported_numbers.insert(number);
        }
    }

    pub(crate) fn insert_individual(&mut self, number: u64) {
        if self.contiguous_through.is_some_and(|c| number <= c) {
            return;
        }
        if self.reported_numbers.len() < MAX_SPARSE_ACKED_LOG_NUMBERS {
            self.reported_numbers.insert(number);
        }
    }
}

/// Non-acknowledging group log cursor update discovered during one scan: updates
/// `log_lowest_unreadable_number` and compacts `log_read_number` strictly over already-acked / own
/// prefix entries without ever crossing unreadable older-epoch or muted entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GroupLogScanUpdate {
    pub(crate) lowest_unreadable_number: Option<u64>,
    pub(crate) compact_read_through: Option<u64>,
}

/// Resolve the effective `since` cursor for fetching a stream without skipping items that should
/// surface under the active flags or after a mute rule changes/expires.
/// Returns `(effective_since, default_cursor_was_invalidated)`.
pub(crate) fn resolve_effective_fetch_since(
    read_event_id: Option<&str>,
    default_read_event_id: Option<&str>,
    muted_skip_fingerprint: Option<&str>,
    muted_skip_earliest_expiry_ms: Option<u64>,
    is_default_mode: bool,
    mute_snap: &ActiveMuteSnapshot,
    now_ms: u64,
) -> (Option<String>, bool) {
    // Non-default flag overrides (`--include-silent`, `--include-filtered`, `--no-filter`) fetch
    // directly from `read_event_id` without invalidating or overwriting `default_read_event_id`.
    if !is_default_mode {
        return (read_event_id.map(str::to_owned), false);
    }
    let mut invalidated = false;
    if let Some(saved_fp) = muted_skip_fingerprint {
        let expired = muted_skip_earliest_expiry_ms.is_some_and(|exp| exp <= now_ms);
        if saved_fp != mute_snap.fingerprint || expired {
            invalidated = true;
        }
    }
    if invalidated {
        return (read_event_id.map(str::to_owned), true);
    }
    (
        pick_higher_event_id(read_event_id, default_read_event_id),
        false,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared helper mutates default cursor and mute-invalidation metadata across marker types"
)]
fn update_default_read_cursor(
    read_event_id: Option<&str>,
    default_read_event_id: &mut Option<String>,
    muted_skip_fingerprint: &mut Option<String>,
    muted_skip_earliest_expiry_ms: &mut Option<u64>,
    candidate: Option<&str>,
    crossed_muted: bool,
    mute_fingerprint: Option<&str>,
    mute_expiry_ms: Option<u64>,
) -> bool {
    let mut changed = false;
    let next = pick_higher_event_id(
        pick_higher_event_id(read_event_id, default_read_event_id.as_deref()).as_deref(),
        candidate,
    );
    if next != *default_read_event_id {
        *default_read_event_id = next;
        changed = true;
    }
    let read_raw = read_event_id.and_then(event_id_raw).unwrap_or(0);
    let def_raw = default_read_event_id
        .as_deref()
        .and_then(event_id_raw)
        .unwrap_or(0);
    if def_raw <= read_raw {
        if muted_skip_fingerprint.is_some() || muted_skip_earliest_expiry_ms.is_some() {
            *muted_skip_fingerprint = None;
            *muted_skip_earliest_expiry_ms = None;
            changed = true;
        }
    } else if crossed_muted {
        let next_fp = mute_fingerprint.map(str::to_owned);
        if *muted_skip_fingerprint != next_fp {
            *muted_skip_fingerprint = next_fp;
            *muted_skip_earliest_expiry_ms = mute_expiry_ms;
            changed = true;
        } else if let Some(exp) = mute_expiry_ms {
            let merged = Some(muted_skip_earliest_expiry_ms.map_or(exp, |cur| cur.min(exp)));
            if *muted_skip_earliest_expiry_ms != merged {
                *muted_skip_earliest_expiry_ms = merged;
                changed = true;
            }
        }
    }
    changed
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared stream compaction helper operates across contiguous, sparse, and default cursor fields"
)]
pub(crate) fn apply_stream_compaction_to_fields(
    read_event_id: &mut Option<String>,
    acked_ids: &mut BTreeSet<String>,
    default_read_event_id: &mut Option<String>,
    muted_skip_fingerprint: &mut Option<String>,
    muted_skip_earliest_expiry_ms: &mut Option<u64>,
    compaction: &StreamCompaction,
    mute_snap: &ActiveMuteSnapshot,
) -> bool {
    let mut changed = false;
    if compaction.invalidate_default {
        if *default_read_event_id != *read_event_id {
            *default_read_event_id = read_event_id.clone();
            changed = true;
        }
        if muted_skip_fingerprint.take().is_some() {
            changed = true;
        }
        if muted_skip_earliest_expiry_ms.take().is_some() {
            changed = true;
        }
    }
    if let Some(ref contig) = compaction.read_through {
        let next = pick_higher_event_id(read_event_id.as_deref(), Some(contig));
        if next != *read_event_id {
            *read_event_id = next;
            changed = true;
        }
        let read_raw = read_event_id.as_deref().and_then(event_id_raw).unwrap_or(0);
        let before = acked_ids.len();
        acked_ids.retain(|id| event_id_raw(id).is_some_and(|r| r > read_raw));
        if acked_ids.len() != before {
            changed = true;
        }
    }
    if compaction.default_read_through.is_some() || compaction.read_through.is_some() {
        changed |= update_default_read_cursor(
            read_event_id.as_deref(),
            default_read_event_id,
            muted_skip_fingerprint,
            muted_skip_earliest_expiry_ms,
            compaction.default_read_through.as_deref(),
            compaction.default_crossed_muted,
            Some(mute_snap.fingerprint.as_str()),
            mute_snap.earliest_expiry_ms,
        );
    }
    changed
}

#[allow(
    clippy::too_many_arguments,
    reason = "shared partial --through helper updates contiguous, sparse, and default cursor fields atomically"
)]
pub(crate) fn apply_reported_through_with_default(
    read_event_id: &mut Option<String>,
    acked_ids: &mut BTreeSet<String>,
    last_reported_contig: &mut Option<String>,
    last_reported_ids: &mut BTreeSet<String>,
    default_read_event_id: &mut Option<String>,
    default_last_reported_contig: &mut Option<String>,
    default_last_reported_crossed_muted: &mut bool,
    last_reported_mute_fingerprint: &mut Option<String>,
    last_reported_mute_expiry_ms: &mut Option<u64>,
    muted_skip_fingerprint: &mut Option<String>,
    muted_skip_earliest_expiry_ms: &mut Option<u64>,
    through: &str,
) -> bool {
    let Some(through_raw) = event_id_raw(through) else {
        return false;
    };
    let default_contig_raw = default_last_reported_contig
        .as_deref()
        .and_then(event_id_raw)
        .unwrap_or(0);
    let mut best_default: Option<(u64, String)> = None;
    if default_contig_raw > 0 {
        for id in last_reported_ids.iter() {
            if let Some(raw) = event_id_raw(id)
                && raw <= through_raw
                && raw <= default_contig_raw
                && best_default.as_ref().is_none_or(|(b, _)| raw > *b)
            {
                best_default = Some((raw, id.clone()));
            }
        }
    }
    let changed = apply_reported_through_to_read_state(
        read_event_id,
        acked_ids,
        last_reported_contig,
        last_reported_ids,
        through,
    );
    if !changed {
        return false;
    }
    if let Some((_, ref best_def_id)) = best_default {
        let _ = update_default_read_cursor(
            read_event_id.as_deref(),
            default_read_event_id,
            muted_skip_fingerprint,
            muted_skip_earliest_expiry_ms,
            Some(best_def_id),
            *default_last_reported_crossed_muted,
            last_reported_mute_fingerprint.as_deref(),
            *last_reported_mute_expiry_ms,
        );
    } else {
        let _ = update_default_read_cursor(
            read_event_id.as_deref(),
            default_read_event_id,
            muted_skip_fingerprint,
            muted_skip_earliest_expiry_ms,
            None,
            false,
            None,
            None,
        );
    }
    if default_contig_raw > 0 {
        let def_raw = default_read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        let has_remaining_default = last_reported_ids
            .iter()
            .any(|id| event_id_raw(id).is_some_and(|r| r <= default_contig_raw));
        if def_raw >= default_contig_raw || !has_remaining_default {
            *default_last_reported_contig = None;
            *default_last_reported_crossed_muted = false;
        }
    }
    if last_reported_ids.is_empty() && last_reported_contig.is_none() {
        *last_reported_mute_fingerprint = None;
        *last_reported_mute_expiry_ms = None;
    }
    true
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
    evt_raw <= read_raw
        || acked_ids.contains(event_id)
        || acked_ids.contains(&format_typed_id(IdKind::Event, evt_raw))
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
    /// Explicit acknowledged contiguous watermark (moves only on `--ack` or non-acknowledging
    /// prefix compaction when no earlier hidden gap exists).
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
    /// Default-mode (`!include_silent && !include_filtered && !no_filter`) fetch cursor that
    /// advances past silent, muted, pending-DM, and already-acked prefixes so hidden items never
    /// pin future scans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_read_event_id: Option<String>,
    /// Default-mode contiguous frontier reported by the last flushed scan for standalone `--ack`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_last_reported_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) default_last_reported_crossed_muted: bool,
    /// Active mute-rules digest recorded when `default_read_event_id` skipped a muted item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) muted_skip_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) muted_skip_earliest_expiry_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_mute_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_mute_expiry_ms: Option<u64>,
    /// Full `lane=dm` frontier covering BOTH generic lane alerts and per-DM items from the last
    /// flushed scan, committed ONLY on standalone `hgy inbox --ack all` (never `--ack lane:dm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_all_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_last_reported_all_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) default_last_reported_all_crossed_muted: bool,
}

impl LaneUnreadMarker {
    pub(crate) fn is_acked(&self, event_id: &str) -> bool {
        is_event_acked(
            self.read_event_id.as_deref(),
            &self.acked_event_ids,
            event_id,
        )
    }

    pub(crate) fn effective_fetch_since(
        &self,
        is_default_mode: bool,
        mute_snap: &ActiveMuteSnapshot,
        now_ms: u64,
    ) -> (Option<String>, bool) {
        resolve_effective_fetch_since(
            self.read_event_id.as_deref(),
            self.default_read_event_id.as_deref(),
            self.muted_skip_fingerprint.as_deref(),
            self.muted_skip_earliest_expiry_ms,
            is_default_mode,
            mute_snap,
            now_ms,
        )
    }

    pub(crate) fn apply_compaction(
        &mut self,
        compaction: &StreamCompaction,
        mute_snap: &ActiveMuteSnapshot,
    ) -> bool {
        apply_stream_compaction_to_fields(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            compaction,
            mute_snap,
        )
    }

    pub(crate) fn record_reported(
        &mut self,
        delta: &StreamAckDelta,
        mute_snap: &ActiveMuteSnapshot,
    ) {
        self.last_reported_event_id = delta.contiguous_through.clone();
        self.last_reported_event_ids = delta.individual_ids.clone();
        self.default_last_reported_event_id = delta.default_contiguous_through.clone();
        self.default_last_reported_crossed_muted = delta.default_crossed_muted;
        self.last_reported_mute_fingerprint = Some(mute_snap.fingerprint.clone());
        self.last_reported_mute_expiry_ms = mute_snap.earliest_expiry_ms;
    }

    pub(crate) fn record_reported_all(
        &mut self,
        delta: &StreamAckDelta,
        mute_snap: &ActiveMuteSnapshot,
    ) {
        self.last_reported_all_event_id = delta.contiguous_through.clone();
        self.default_last_reported_all_event_id = delta.default_contiguous_through.clone();
        self.default_last_reported_all_crossed_muted = delta.default_crossed_muted;
        if self.last_reported_mute_fingerprint.is_none() {
            self.last_reported_mute_fingerprint = Some(mute_snap.fingerprint.clone());
            self.last_reported_mute_expiry_ms = mute_snap.earliest_expiry_ms;
        }
    }

    pub(crate) fn clear_reported(&mut self) {
        self.last_reported_event_id = None;
        self.last_reported_event_ids.clear();
        self.default_last_reported_event_id = None;
        self.default_last_reported_crossed_muted = false;
        self.last_reported_mute_fingerprint = None;
        self.last_reported_mute_expiry_ms = None;
        self.last_reported_all_event_id = None;
        self.default_last_reported_all_event_id = None;
        self.default_last_reported_all_crossed_muted = false;
    }

    pub(crate) fn has_reported(&self) -> bool {
        self.last_reported_event_id.is_some() || !self.last_reported_event_ids.is_empty()
    }

    pub(crate) fn apply_ack(
        &mut self,
        delta: &StreamAckDelta,
        mute_snap: &ActiveMuteSnapshot,
    ) -> bool {
        let mut changed =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, delta);
        changed |= update_default_read_cursor(
            self.read_event_id.as_deref(),
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            delta.default_contiguous_through.as_deref(),
            delta.default_crossed_muted,
            Some(mute_snap.fingerprint.as_str()),
            mute_snap.earliest_expiry_ms,
        );
        self.clear_reported();
        changed
    }

    /// Commit reported lane deltas into persistent markers, returning
    /// `(had_reported_frontier, marker_advanced)`.
    pub(crate) fn commit_last_reported(&mut self) -> (bool, bool) {
        if !self.has_reported() {
            return (false, false);
        }
        let delta = StreamAckDelta {
            contiguous_through: self.last_reported_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_event_ids),
            default_contiguous_through: self.default_last_reported_event_id.take(),
            default_crossed_muted: std::mem::take(&mut self.default_last_reported_crossed_muted),
        };
        let fp = self.last_reported_mute_fingerprint.take();
        let exp = self.last_reported_mute_expiry_ms.take();
        let mut advanced =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, &delta);
        advanced |= update_default_read_cursor(
            self.read_event_id.as_deref(),
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            delta.default_contiguous_through.as_deref(),
            delta.default_crossed_muted,
            fp.as_deref(),
            exp,
        );
        (true, advanced)
    }

    /// Commit BOTH `last_reported_*` and any `last_reported_all_*` frontier (used strictly by
    /// standalone `hgy inbox --ack all`, where every DM and generic `lane=dm` item is being
    /// acknowledged together), returning `(had_reported_frontier, marker_advanced)`.
    pub(crate) fn commit_last_reported_for_all(&mut self) -> (bool, bool) {
        let fp = self.last_reported_mute_fingerprint.clone();
        let exp = self.last_reported_mute_expiry_ms;
        let (mut had, mut advanced) = self.commit_last_reported();
        let all_contig = self.last_reported_all_event_id.take();
        let all_default = self.default_last_reported_all_event_id.take();
        let all_crossed_muted = std::mem::take(&mut self.default_last_reported_all_crossed_muted);
        if all_contig.is_some() || all_default.is_some() {
            had = true;
            let delta = StreamAckDelta {
                contiguous_through: all_contig,
                individual_ids: BTreeSet::new(),
                default_contiguous_through: all_default,
                default_crossed_muted: all_crossed_muted,
            };
            advanced |= apply_delta_to_read_state(
                &mut self.read_event_id,
                &mut self.acked_event_ids,
                &delta,
            );
            advanced |= update_default_read_cursor(
                self.read_event_id.as_deref(),
                &mut self.default_read_event_id,
                &mut self.muted_skip_fingerprint,
                &mut self.muted_skip_earliest_expiry_ms,
                delta.default_contiguous_through.as_deref(),
                delta.default_crossed_muted,
                fp.as_deref(),
                exp,
            );
        }
        self.clear_reported();
        (had, advanced)
    }

    pub(crate) fn apply_through(&mut self, through: &str) -> bool {
        apply_reported_through_with_default(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.last_reported_event_id,
            &mut self.last_reported_event_ids,
            &mut self.default_read_event_id,
            &mut self.default_last_reported_event_id,
            &mut self.default_last_reported_crossed_muted,
            &mut self.last_reported_mute_fingerprint,
            &mut self.last_reported_mute_expiry_ms,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            through,
        )
    }

    pub(crate) fn is_through_already_acked(&self, through: &str) -> bool {
        self.is_acked(through)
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
    /// `true` when a default-mode scan observed a silent `dm_request` inbox item for this DM
    /// while `DmViewDto.silent` was absent (legacy-server compatibility), so later default scans
    /// whose `lane=dm` cursor advanced past that `dm_request` still keep the opening silent until
    /// `--include-silent` or an explicit send/ack settles it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) opening_silent_observed: bool,
    /// Highest `lane=dm` inbox event ID of a hidden (silent or muted) item belonging specifically
    /// to THIS DM that was skipped past `read_inbox_event_id` when `lane=dm.default_read_event_id`
    /// advanced. Keeps this DM's contiguous markers behind its own hidden item without letting
    /// unrelated pending DM requests or other DMs freeze this DM's contiguous MLS cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hidden_gap_through_inbox_event_id: Option<String>,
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

    /// Record a hidden (silent or muted) `lane=dm` item belonging specifically to this DM when a
    /// default-mode scan skips past it without acknowledging it.
    pub(crate) fn record_hidden_gap(&mut self, inbox_event_id: &str) -> bool {
        let Some(gap_raw) = event_id_raw(inbox_event_id) else {
            return false;
        };
        let read_raw = self
            .read_inbox_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        if gap_raw <= read_raw {
            return false;
        }
        let next = pick_higher_event_id(
            self.hidden_gap_through_inbox_event_id.as_deref(),
            Some(inbox_event_id),
        );
        if next != self.hidden_gap_through_inbox_event_id {
            self.hidden_gap_through_inbox_event_id = next;
            true
        } else {
            false
        }
    }

    /// Return `true` when this DM still has an unacknowledged hidden (silent/muted) item strictly
    /// after `read_inbox_event_id`.
    pub(crate) fn has_unacked_hidden_gap(&self) -> bool {
        let Some(gap_raw) = self
            .hidden_gap_through_inbox_event_id
            .as_deref()
            .and_then(event_id_raw)
        else {
            return false;
        };
        let read_raw = self
            .read_inbox_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        gap_raw > read_raw
    }

    fn clear_satisfied_hidden_gap(&mut self) -> bool {
        if self.hidden_gap_through_inbox_event_id.is_some() && !self.has_unacked_hidden_gap() {
            self.hidden_gap_through_inbox_event_id = None;
            true
        } else {
            false
        }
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
            self.opening_silent_observed = false;
            changed = true;
        }
        changed |= self.clear_satisfied_hidden_gap();
        self.clear_reported();
        changed
    }

    pub(crate) fn commit_last_reported(&mut self) -> (bool, bool) {
        if !self.has_reported() {
            return (false, false);
        }
        let inbox = StreamAckDelta {
            contiguous_through: self.last_reported_inbox_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_inbox_event_ids),
            ..StreamAckDelta::default()
        };
        let mls = StreamAckDelta {
            contiguous_through: self.last_reported_mls_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_mls_event_ids),
            ..StreamAckDelta::default()
        };
        let opening = std::mem::take(&mut self.last_reported_opening);
        let advanced = self.apply_ack(&inbox, &mls, opening);
        (true, advanced)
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
                self.opening_silent_observed = false;
                opening_changed = true;
            }
            self.last_reported_opening = false;
        }
        let _ = self.clear_satisfied_hidden_gap();
        inbox_changed || mls_changed || opening_changed
    }

    pub(crate) fn is_through_already_acked(&self, through: &str) -> bool {
        self.is_inbox_acked(through) || self.is_mls_acked(through)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct GroupUnreadMarker {
    /// Explicit acknowledged contiguous watermark in the group's message stream (moves only on
    /// `--ack` or non-acknowledging prefix compaction when no earlier hidden gap exists).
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
    /// Default-mode fetch cursor advancing past silent, muted, own, and already-acked prefixes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_read_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_last_reported_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) default_last_reported_crossed_muted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) muted_skip_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) muted_skip_earliest_expiry_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_mute_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_mute_expiry_ms: Option<u64>,
    /// Round-robin rotation timestamp for bounded `--max-groups` scanning.
    #[serde(default)]
    pub(crate) last_checked_at_ms: u64,
    #[serde(default)]
    pub(crate) updated_at_ms: u64,
    /// Highest eligible kept/recovered silent event ID that already triggered a single Tier-0
    /// `--include-silent` priority boost on this group, so once checked it rotates fairly behind
    /// unchecked/older groups until a newer eligible local silent message arrives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_local_silent_boost_id: Option<String>,
    /// Highest event ID crossed strictly by already-acked, self-authored, or pre-join
    /// (`mls_epoch < first_join_epoch`) items past `read_event_id` with zero skipped silent,
    /// muted, or local hidden barriers in between, so later scans keep `read_event_id` and
    /// `next_command --unread` contiguous instead of falling back to sparse markers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_skipped_pre_join_through: Option<String>,
    /// Minimum `first_join_epoch` under which `default_skipped_pre_join_through` was recorded;
    /// invalidates the default cursor back to `read_event_id` if `group-join-epochs.json` stops
    /// covering this group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_skipped_pre_join_epoch: Option<u64>,
    /// Explicit acknowledged contiguous group log entry number (moves only on `--ack` or
    /// non-acknowledging prefix compaction over own/acked entries with zero gaps before them).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) log_read_number: Option<u64>,
    /// Individually acknowledged group log entry numbers strictly greater than `log_read_number`
    /// (populated when an earlier unreadable older-epoch or muted entry prevented contiguous
    /// advancement).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) log_acked_numbers: BTreeSet<u64>,
    /// Lowest group log entry number observed sealed under an older epoch that this device cannot
    /// read yet, keeping `effective_log_after()` strictly below it so the entry resurfaces once
    /// resealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) log_lowest_unreadable_number: Option<u64>,
    /// Highest contiguous group log entry number reported by the last flushed `hgy inbox --unread`
    /// scan (for standalone `hgy inbox --ack log:<grp>` and `--ack all`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) log_last_reported_number: Option<u64>,
    /// Exact group log entry numbers reported by the last flushed `hgy inbox --unread` scan.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) log_last_reported_numbers: BTreeSet<u64>,
}

impl GroupUnreadMarker {
    fn reconcile_pre_join_default_marker(&mut self) -> bool {
        let read_raw = self
            .read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        let def_raw = self
            .default_read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        let pre_raw = self
            .default_skipped_pre_join_through
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        if def_raw <= read_raw || pre_raw <= read_raw || def_raw > pre_raw {
            let had = self.default_skipped_pre_join_through.is_some()
                || self.default_skipped_pre_join_epoch.is_some();
            self.default_skipped_pre_join_through = None;
            self.default_skipped_pre_join_epoch = None;
            return had;
        }
        false
    }

    pub(crate) fn is_acked(&self, event_id: &str) -> bool {
        is_event_acked(
            self.read_event_id.as_deref(),
            &self.acked_event_ids,
            event_id,
        )
    }

    pub(crate) fn effective_fetch_since_for_group(
        &self,
        is_default_mode: bool,
        mute_snap: &ActiveMuteSnapshot,
        first_join_epoch: Option<u64>,
        now_ms: u64,
    ) -> (Option<String>, bool) {
        if is_default_mode
            && self
                .default_skipped_pre_join_epoch
                .is_some_and(|saved_ep| first_join_epoch.is_none_or(|cur| cur < saved_ep))
        {
            return (self.read_event_id.clone(), true);
        }
        resolve_effective_fetch_since(
            self.read_event_id.as_deref(),
            self.default_read_event_id.as_deref(),
            self.muted_skip_fingerprint.as_deref(),
            self.muted_skip_earliest_expiry_ms,
            is_default_mode,
            mute_snap,
            now_ms,
        )
    }

    pub(crate) fn apply_compaction(
        &mut self,
        compaction: &StreamCompaction,
        mute_snap: &ActiveMuteSnapshot,
    ) -> bool {
        let mut changed = apply_stream_compaction_to_fields(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            compaction,
            mute_snap,
        );
        if compaction.invalidate_default || compaction.default_crossed_non_prejoin {
            if self.default_skipped_pre_join_through.take().is_some() {
                changed = true;
            }
            if self.default_skipped_pre_join_epoch.take().is_some() {
                changed = true;
            }
        } else if let (Some(pre_through), Some(pre_ep)) = (
            compaction.default_pre_join_through.as_deref(),
            compaction.default_pre_join_epoch,
        ) {
            let next_pre = pick_higher_event_id(
                self.default_skipped_pre_join_through.as_deref(),
                Some(pre_through),
            );
            if next_pre != self.default_skipped_pre_join_through {
                self.default_skipped_pre_join_through = next_pre;
                changed = true;
            }
            let next_ep = Some(
                self.default_skipped_pre_join_epoch
                    .map_or(pre_ep, |e| e.min(pre_ep)),
            );
            if next_ep != self.default_skipped_pre_join_epoch {
                self.default_skipped_pre_join_epoch = next_ep;
                changed = true;
            }
        }
        changed |= self.reconcile_pre_join_default_marker();
        changed
    }

    pub(crate) fn has_reported(&self) -> bool {
        self.last_reported_event_id.is_some() || !self.last_reported_event_ids.is_empty()
    }

    pub(crate) fn clear_reported(&mut self) {
        self.last_reported_event_id = None;
        self.last_reported_event_ids.clear();
        self.default_last_reported_event_id = None;
        self.default_last_reported_crossed_muted = false;
        self.last_reported_mute_fingerprint = None;
        self.last_reported_mute_expiry_ms = None;
    }

    pub(crate) fn record_reported(
        &mut self,
        delta: &StreamAckDelta,
        mute_snap: &ActiveMuteSnapshot,
    ) {
        self.last_reported_event_id = delta.contiguous_through.clone();
        self.last_reported_event_ids = delta.individual_ids.clone();
        self.default_last_reported_event_id = delta.default_contiguous_through.clone();
        self.default_last_reported_crossed_muted = delta.default_crossed_muted;
        self.last_reported_mute_fingerprint = Some(mute_snap.fingerprint.clone());
        self.last_reported_mute_expiry_ms = mute_snap.earliest_expiry_ms;
    }

    pub(crate) fn apply_ack(
        &mut self,
        delta: &StreamAckDelta,
        mute_snap: &ActiveMuteSnapshot,
    ) -> bool {
        let mut changed =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, delta);
        changed |= update_default_read_cursor(
            self.read_event_id.as_deref(),
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            delta.default_contiguous_through.as_deref(),
            delta.default_crossed_muted,
            Some(mute_snap.fingerprint.as_str()),
            mute_snap.earliest_expiry_ms,
        );
        self.clear_reported();
        let _ = self.reconcile_pre_join_default_marker();
        changed
    }

    pub(crate) fn commit_last_reported(&mut self) -> (bool, bool) {
        if !self.has_reported() {
            return (false, false);
        }
        let delta = StreamAckDelta {
            contiguous_through: self.last_reported_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_event_ids),
            default_contiguous_through: self.default_last_reported_event_id.take(),
            default_crossed_muted: std::mem::take(&mut self.default_last_reported_crossed_muted),
        };
        let fp = self.last_reported_mute_fingerprint.take();
        let exp = self.last_reported_mute_expiry_ms.take();
        let mut advanced =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, &delta);
        advanced |= update_default_read_cursor(
            self.read_event_id.as_deref(),
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            delta.default_contiguous_through.as_deref(),
            delta.default_crossed_muted,
            fp.as_deref(),
            exp,
        );
        let _ = self.reconcile_pre_join_default_marker();
        (true, advanced)
    }

    pub(crate) fn apply_through(&mut self, through: &str) -> bool {
        let changed = apply_reported_through_with_default(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.last_reported_event_id,
            &mut self.last_reported_event_ids,
            &mut self.default_read_event_id,
            &mut self.default_last_reported_event_id,
            &mut self.default_last_reported_crossed_muted,
            &mut self.last_reported_mute_fingerprint,
            &mut self.last_reported_mute_expiry_ms,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            through,
        );
        let _ = self.reconcile_pre_join_default_marker();
        changed
    }

    pub(crate) fn is_through_already_acked(&self, through: &str) -> bool {
        self.is_acked(through)
    }

    pub(crate) fn is_log_acked(&self, number: u64) -> bool {
        self.log_read_number.is_some_and(|r| number <= r)
            || self.log_acked_numbers.contains(&number)
    }

    pub(crate) fn is_log_through_already_acked(&self, through: u64) -> bool {
        self.is_log_acked(through)
    }

    pub(crate) fn effective_log_after(&self) -> u64 {
        let base = self.log_read_number.unwrap_or(0);
        match self.log_lowest_unreadable_number {
            Some(unreadable) => base.min(unreadable.saturating_sub(1)),
            None => base,
        }
    }

    fn coalesce_log_acked_numbers(&mut self) -> bool {
        let mut changed = false;
        let mut read_num = self.log_read_number.unwrap_or(0);
        let before = self.log_acked_numbers.len();
        self.log_acked_numbers.retain(|&n| n > read_num);
        if self.log_acked_numbers.len() != before {
            changed = true;
        }
        while let Some(next) = read_num.checked_add(1) {
            if self.log_lowest_unreadable_number.is_some_and(|u| next >= u) {
                break;
            }
            if !self.log_acked_numbers.remove(&next) {
                break;
            }
            read_num = next;
            self.log_read_number = Some(read_num);
            changed = true;
        }
        while self.log_acked_numbers.len() > MAX_SPARSE_ACKED_LOG_NUMBERS {
            let Some(&oldest) = self.log_acked_numbers.iter().next() else {
                break;
            };
            self.log_acked_numbers.remove(&oldest);
            changed = true;
        }
        changed
    }

    pub(crate) fn apply_log_scan_update(&mut self, update: &GroupLogScanUpdate) -> bool {
        let mut changed = false;
        if self.log_lowest_unreadable_number != update.lowest_unreadable_number {
            self.log_lowest_unreadable_number = update.lowest_unreadable_number;
            changed = true;
        }
        if let Some(compact) = update.compact_read_through
            && self
                .log_lowest_unreadable_number
                .is_none_or(|u| compact < u)
            && self.log_read_number.is_none_or(|prev| compact > prev)
        {
            self.log_read_number = Some(compact);
            changed = true;
        }
        changed |= self.coalesce_log_acked_numbers();
        changed
    }

    pub(crate) fn has_log_reported(&self) -> bool {
        self.log_last_reported_number.is_some() || !self.log_last_reported_numbers.is_empty()
    }

    pub(crate) fn clear_log_reported(&mut self) {
        self.log_last_reported_number = None;
        self.log_last_reported_numbers.clear();
    }

    pub(crate) fn record_log_reported(&mut self, delta: &GroupLogAckDelta) {
        self.log_last_reported_number = delta.contiguous_through;
        self.log_last_reported_numbers = delta.reported_numbers.clone();
    }

    pub(crate) fn apply_log_ack(&mut self, delta: &GroupLogAckDelta) -> bool {
        let mut changed = false;
        if let Some(contig) = delta.contiguous_through
            && self.log_lowest_unreadable_number.is_none_or(|u| contig < u)
            && self.log_read_number.is_none_or(|prev| contig > prev)
        {
            self.log_read_number = Some(contig);
            changed = true;
        }
        let read_num = self.log_read_number.unwrap_or(0);
        for &num in &delta.reported_numbers {
            if num > read_num
                && !self.log_acked_numbers.contains(&num)
                && self.log_acked_numbers.len() < MAX_SPARSE_ACKED_LOG_NUMBERS
            {
                self.log_acked_numbers.insert(num);
                changed = true;
            }
        }
        changed |= self.coalesce_log_acked_numbers();
        self.clear_log_reported();
        changed
    }

    pub(crate) fn commit_log_last_reported(&mut self) -> (bool, bool) {
        if !self.has_log_reported() {
            return (false, false);
        }
        let delta = GroupLogAckDelta {
            contiguous_through: self.log_last_reported_number.take(),
            reported_numbers: std::mem::take(&mut self.log_last_reported_numbers),
        };
        let advanced = self.apply_log_ack(&delta);
        (true, advanced)
    }

    pub(crate) fn apply_log_through(&mut self, through: u64) -> bool {
        let contig_limit = self.log_last_reported_number.unwrap_or(0);
        let mut best_contig: Option<u64> = None;
        let mut sparse_to_ack: Vec<u64> = Vec::new();
        for &num in &self.log_last_reported_numbers {
            if num > through {
                continue;
            }
            if num <= contig_limit && self.log_lowest_unreadable_number.is_none_or(|u| num < u) {
                best_contig = Some(best_contig.map_or(num, |b| b.max(num)));
            } else {
                sparse_to_ack.push(num);
            }
        }
        if best_contig.is_none() && sparse_to_ack.is_empty() {
            return false;
        }
        let mut changed = false;
        if let Some(next_contig) = best_contig
            && self.log_read_number.is_none_or(|prev| next_contig > prev)
        {
            self.log_read_number = Some(next_contig);
            changed = true;
        }
        let read_num = self.log_read_number.unwrap_or(0);
        for num in sparse_to_ack {
            if num > read_num
                && !self.log_acked_numbers.contains(&num)
                && self.log_acked_numbers.len() < MAX_SPARSE_ACKED_LOG_NUMBERS
            {
                self.log_acked_numbers.insert(num);
                changed = true;
            }
        }
        changed |= self.coalesce_log_acked_numbers();
        let final_read = self.log_read_number.unwrap_or(0);
        self.log_last_reported_numbers
            .retain(|&n| n > final_read && !self.log_acked_numbers.contains(&n));
        if contig_limit > 0 {
            let has_remaining_contig = self
                .log_last_reported_numbers
                .iter()
                .any(|&n| n <= contig_limit);
            if final_read >= contig_limit || !has_remaining_contig {
                self.log_last_reported_number = None;
            }
        }
        changed
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct FollowingUnreadMarker {
    /// Explicit acknowledged contiguous publication cursor (moves only on `--ack` or
    /// non-acknowledging prefix compaction when no earlier muted/silent post was hidden).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) read_event_id: Option<String>,
    /// Individually acknowledged publication IDs strictly greater than `read_event_id`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) acked_event_ids: BTreeSet<String>,
    /// Last flushed reported contiguous publication cursor for standalone `hgy inbox --ack following`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_event_id: Option<String>,
    /// Last flushed reported sparse publication IDs strictly after a hidden muted/silent post.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) last_reported_event_ids: BTreeSet<String>,
    /// Default-mode fetch cursor advancing past muted/silent/already-acked prefixes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_read_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_last_reported_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) default_last_reported_crossed_muted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) muted_skip_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) muted_skip_earliest_expiry_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_mute_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_reported_mute_expiry_ms: Option<u64>,
}

impl FollowingUnreadMarker {
    pub(crate) fn is_acked(&self, event_id: &str) -> bool {
        is_event_acked(
            self.read_event_id.as_deref(),
            &self.acked_event_ids,
            event_id,
        )
    }

    pub(crate) fn effective_fetch_since(
        &self,
        is_default_mode: bool,
        mute_snap: &ActiveMuteSnapshot,
        now_ms: u64,
    ) -> (Option<String>, bool) {
        resolve_effective_fetch_since(
            self.read_event_id.as_deref(),
            self.default_read_event_id.as_deref(),
            self.muted_skip_fingerprint.as_deref(),
            self.muted_skip_earliest_expiry_ms,
            is_default_mode,
            mute_snap,
            now_ms,
        )
    }

    pub(crate) fn apply_compaction(
        &mut self,
        compaction: &StreamCompaction,
        mute_snap: &ActiveMuteSnapshot,
    ) -> bool {
        apply_stream_compaction_to_fields(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            compaction,
            mute_snap,
        )
    }

    pub(crate) fn has_reported(&self) -> bool {
        self.last_reported_event_id.is_some() || !self.last_reported_event_ids.is_empty()
    }

    pub(crate) fn clear_reported(&mut self) {
        self.last_reported_event_id = None;
        self.last_reported_event_ids.clear();
        self.default_last_reported_event_id = None;
        self.default_last_reported_crossed_muted = false;
        self.last_reported_mute_fingerprint = None;
        self.last_reported_mute_expiry_ms = None;
    }

    pub(crate) fn record_reported(
        &mut self,
        delta: &StreamAckDelta,
        mute_snap: &ActiveMuteSnapshot,
    ) {
        self.last_reported_event_id = delta.contiguous_through.clone();
        self.last_reported_event_ids = delta.individual_ids.clone();
        self.default_last_reported_event_id = delta.default_contiguous_through.clone();
        self.default_last_reported_crossed_muted = delta.default_crossed_muted;
        self.last_reported_mute_fingerprint = Some(mute_snap.fingerprint.clone());
        self.last_reported_mute_expiry_ms = mute_snap.earliest_expiry_ms;
    }

    pub(crate) fn apply_ack(
        &mut self,
        delta: &StreamAckDelta,
        mute_snap: &ActiveMuteSnapshot,
    ) -> bool {
        let mut changed =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, delta);
        changed |= update_default_read_cursor(
            self.read_event_id.as_deref(),
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            delta.default_contiguous_through.as_deref(),
            delta.default_crossed_muted,
            Some(mute_snap.fingerprint.as_str()),
            mute_snap.earliest_expiry_ms,
        );
        self.clear_reported();
        changed
    }

    pub(crate) fn commit_last_reported(&mut self) -> (bool, bool) {
        if !self.has_reported() {
            return (false, false);
        }
        let delta = StreamAckDelta {
            contiguous_through: self.last_reported_event_id.take(),
            individual_ids: std::mem::take(&mut self.last_reported_event_ids),
            default_contiguous_through: self.default_last_reported_event_id.take(),
            default_crossed_muted: std::mem::take(&mut self.default_last_reported_crossed_muted),
        };
        let fp = self.last_reported_mute_fingerprint.take();
        let exp = self.last_reported_mute_expiry_ms.take();
        let mut advanced =
            apply_delta_to_read_state(&mut self.read_event_id, &mut self.acked_event_ids, &delta);
        advanced |= update_default_read_cursor(
            self.read_event_id.as_deref(),
            &mut self.default_read_event_id,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            delta.default_contiguous_through.as_deref(),
            delta.default_crossed_muted,
            fp.as_deref(),
            exp,
        );
        (true, advanced)
    }

    pub(crate) fn apply_through(&mut self, through: &str) -> bool {
        apply_reported_through_with_default(
            &mut self.read_event_id,
            &mut self.acked_event_ids,
            &mut self.last_reported_event_id,
            &mut self.last_reported_event_ids,
            &mut self.default_read_event_id,
            &mut self.default_last_reported_event_id,
            &mut self.default_last_reported_crossed_muted,
            &mut self.last_reported_mute_fingerprint,
            &mut self.last_reported_mute_expiry_ms,
            &mut self.muted_skip_fingerprint,
            &mut self.muted_skip_earliest_expiry_ms,
            through,
        )
    }

    pub(crate) fn is_through_already_acked(&self, through: &str) -> bool {
        self.is_acked(through)
    }
}

/// Pending DM requests, group invites, and group join requests reported by one flushed scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PendingAckDelta {
    pub(crate) dm_request_ids: BTreeSet<String>,
    /// `group_id -> invited_at_ms`
    pub(crate) group_invites: BTreeMap<String, u64>,
    /// `group_id -> max_created_at_ms` across pending join requests in that group
    pub(crate) join_requests: BTreeMap<String, u64>,
    /// Complete live pending DM request IDs when DM inventory was not truncated (for pruning
    /// resolved requests from `acked_dm_request_ids`).
    pub(crate) live_dm_request_ids: Option<BTreeSet<String>>,
    /// Complete live pending group invite IDs (for pruning accepted/declined/expired invites).
    pub(crate) live_group_invite_ids: Option<BTreeSet<String>>,
    /// Groups confirmed to have zero pending join requests (or no longer staff-owned), pruned
    /// from `acked_join_requests`.
    pub(crate) resolved_join_request_groups: BTreeSet<String>,
}

/// Persistent acknowledgement state for pending DM requests, pending group invites, and pending
/// group join requests so already-acknowledged pending items stay listed without keeping
/// `has_new: true` forever (letting `--wait` wait cleanly).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PendingAckState {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) acked_dm_request_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) last_reported_dm_request_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) acked_group_invites: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) last_reported_group_invites: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) acked_join_requests: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) last_reported_join_requests: BTreeMap<String, u64>,
}

impl PendingAckState {
    pub(crate) fn is_dm_request_acked(&self, dm_id: &str) -> bool {
        self.acked_dm_request_ids.contains(dm_id)
    }

    pub(crate) fn is_group_invite_acked(&self, group_id: &str, invited_at_ms: u64) -> bool {
        self.acked_group_invites
            .get(group_id)
            .is_some_and(|&ts| ts >= invited_at_ms)
    }

    pub(crate) fn is_join_requests_acked(&self, group_id: &str, max_created_at_ms: u64) -> bool {
        self.acked_join_requests
            .get(group_id)
            .is_some_and(|&ts| ts >= max_created_at_ms)
    }

    pub(crate) fn prune_resolved(
        &mut self,
        live_dm_reqs: Option<&BTreeSet<String>>,
        live_invites: Option<&BTreeSet<String>>,
        resolved_join_request_groups: &BTreeSet<String>,
    ) {
        if let Some(live) = live_dm_reqs {
            self.acked_dm_request_ids.retain(|id| live.contains(id));
        }
        if let Some(live) = live_invites {
            self.acked_group_invites.retain(|gid, _| live.contains(gid));
        }
        for gid in resolved_join_request_groups {
            self.acked_join_requests.remove(gid);
        }
    }

    pub(crate) fn clear_reported(&mut self) {
        self.last_reported_dm_request_ids.clear();
        self.last_reported_group_invites.clear();
        self.last_reported_join_requests.clear();
    }

    pub(crate) fn record_reported(&mut self, delta: &PendingAckDelta) {
        self.last_reported_dm_request_ids = delta.dm_request_ids.clone();
        self.last_reported_group_invites = delta.group_invites.clone();
        self.last_reported_join_requests = delta.join_requests.clone();
    }

    pub(crate) fn apply_ack_counting(&mut self, delta: &PendingAckDelta) -> usize {
        let mut count = 0usize;
        for id in &delta.dm_request_ids {
            if self.acked_dm_request_ids.len() < MAX_DMS_TRACKED
                && self.acked_dm_request_ids.insert(id.clone())
            {
                count += 1;
            }
        }
        for (gid, &ts) in &delta.group_invites {
            let entry = self.acked_group_invites.entry(gid.clone()).or_insert(0);
            if ts > *entry || *entry == 0 {
                *entry = (*entry).max(ts);
                count += 1;
            }
        }
        for (gid, &ts) in &delta.join_requests {
            let entry = self.acked_join_requests.entry(gid.clone()).or_insert(0);
            if ts > *entry || *entry == 0 {
                *entry = (*entry).max(ts);
                count += 1;
            }
        }
        self.clear_reported();
        count
    }

    pub(crate) fn commit_last_reported(&mut self) -> (bool, usize) {
        let had = !self.last_reported_dm_request_ids.is_empty()
            || !self.last_reported_group_invites.is_empty()
            || !self.last_reported_join_requests.is_empty();
        let mut count = 0usize;
        for id in std::mem::take(&mut self.last_reported_dm_request_ids) {
            if self.acked_dm_request_ids.len() < MAX_DMS_TRACKED
                && self.acked_dm_request_ids.insert(id)
            {
                count += 1;
            }
        }
        for (gid, ts) in std::mem::take(&mut self.last_reported_group_invites) {
            let prev = self.acked_group_invites.get(&gid).copied();
            if prev.is_none_or(|p| ts > p) {
                self.acked_group_invites.insert(gid, ts);
                count += 1;
            }
        }
        for (gid, ts) in std::mem::take(&mut self.last_reported_join_requests) {
            let prev = self.acked_join_requests.get(&gid).copied();
            if prev.is_none_or(|p| ts > p) {
                self.acked_join_requests.insert(gid, ts);
                count += 1;
            }
        }
        (had, count)
    }

    pub(crate) fn commit_dm_request(&mut self, dm_id: &str) -> bool {
        if self.last_reported_dm_request_ids.remove(dm_id) {
            if self.acked_dm_request_ids.len() < MAX_DMS_TRACKED {
                self.acked_dm_request_ids.insert(dm_id.to_string());
            }
            return true;
        }
        false
    }

    pub(crate) fn commit_group_pending(&mut self, group_id: &str) -> bool {
        let mut committed = false;
        if let Some(ts) = self.last_reported_group_invites.remove(group_id) {
            let entry = self
                .acked_group_invites
                .entry(group_id.to_string())
                .or_insert(0);
            *entry = (*entry).max(ts);
            committed = true;
        }
        if let Some(ts) = self.last_reported_join_requests.remove(group_id) {
            let entry = self
                .acked_join_requests
                .entry(group_id.to_string())
                .or_insert(0);
            *entry = (*entry).max(ts);
            committed = true;
        }
        committed
    }
}

/// Live group inventories used by [`UnreadStateFile::enforce_bounds`] to prune state for groups
/// the agent is no longer in.
///
/// Regular message-scanned groups (`active_group_ids`) and the agent's own followers-only streams
/// (`own_stream_group_ids`) stay separate so own streams are never tracked in `state.groups` while
/// their `pending.acked_join_requests` entries survive every save.
#[derive(Debug, Clone, Default)]
pub(crate) struct ActiveGroupPruning {
    pub(crate) active_group_ids: BTreeSet<String>,
    pub(crate) own_stream_group_ids: BTreeSet<String>,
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
    #[serde(default)]
    pub(crate) pending: PendingAckState,
    /// `true` once `hgy inbox --unread` finishes scanning and flushing a report without `--ack`
    /// (including `"Nothing new."`), until consumed by `--unread --ack` or standalone
    /// `hgy inbox --ack all`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) has_unconsumed_unread_scan: bool,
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
            pending: PendingAckState::default(),
            has_unconsumed_unread_scan: false,
        }
    }

    pub(crate) fn matches_identity(&self, id: &UnreadStateIdentity) -> bool {
        normalize_origin_key(&self.server_url) == id.server_url
            && self.agent_id == id.agent_id
            && self.device_id == id.device_id
    }

    pub(crate) fn enforce_bounds(&mut self, active_groups: Option<&ActiveGroupPruning>) {
        if let Some(active) = active_groups {
            self.groups
                .retain(|gid, _| active.active_group_ids.contains(gid));
            self.pending.acked_join_requests.retain(|gid, _| {
                active.active_group_ids.contains(gid) || active.own_stream_group_ids.contains(gid)
            });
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
        for marker in self.groups.values_mut() {
            while marker.log_acked_numbers.len() > MAX_SPARSE_ACKED_LOG_NUMBERS {
                if let Some(&oldest) = marker.log_acked_numbers.iter().next() {
                    marker.log_acked_numbers.remove(&oldest);
                } else {
                    break;
                }
            }
            while marker.log_last_reported_numbers.len() > MAX_SPARSE_ACKED_LOG_NUMBERS {
                if let Some(&oldest) = marker.log_last_reported_numbers.iter().next() {
                    marker.log_last_reported_numbers.remove(&oldest);
                } else {
                    break;
                }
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
        while self.pending.acked_dm_request_ids.len() > MAX_DMS_TRACKED {
            if let Some(oldest) = self.pending.acked_dm_request_ids.first().cloned() {
                self.pending.acked_dm_request_ids.remove(&oldest);
            } else {
                break;
            }
        }
        while self.pending.acked_group_invites.len() > MAX_GROUPS_TRACKED {
            if let Some(oldest) = self
                .pending
                .acked_group_invites
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                self.pending.acked_group_invites.remove(&oldest);
            } else {
                break;
            }
        }
        while self.pending.acked_join_requests.len() > MAX_GROUPS_TRACKED {
            if let Some(oldest) = self
                .pending
                .acked_join_requests
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                self.pending.acked_join_requests.remove(&oldest);
            } else {
                break;
            }
        }
    }

    pub(crate) fn validate_ids(&self) -> Result<(), String> {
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
                return Err(bba_proto::InboxLane::unknown_name_message(lane));
            }
            validate_opt_evt(m.read_event_id.as_deref(), "lane.read_event_id")?;
            validate_evt_set(&m.acked_event_ids, "lane.acked_event_ids")?;
            validate_opt_evt(
                m.last_reported_event_id.as_deref(),
                "lane.last_reported_event_id",
            )?;
            validate_evt_set(&m.last_reported_event_ids, "lane.last_reported_event_ids")?;
            validate_opt_evt(
                m.default_read_event_id.as_deref(),
                "lane.default_read_event_id",
            )?;
            validate_opt_evt(
                m.default_last_reported_event_id.as_deref(),
                "lane.default_last_reported_event_id",
            )?;
            validate_opt_evt(
                m.last_reported_all_event_id.as_deref(),
                "lane.last_reported_all_event_id",
            )?;
            validate_opt_evt(
                m.default_last_reported_all_event_id.as_deref(),
                "lane.default_last_reported_all_event_id",
            )?;
            validate_opt_hex_fp(
                m.muted_skip_fingerprint.as_deref(),
                "lane.muted_skip_fingerprint",
            )?;
            validate_opt_hex_fp(
                m.last_reported_mute_fingerprint.as_deref(),
                "lane.last_reported_mute_fingerprint",
            )?;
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
            validate_opt_evt(
                m.default_read_event_id.as_deref(),
                "group.default_read_event_id",
            )?;
            validate_opt_evt(
                m.default_last_reported_event_id.as_deref(),
                "group.default_last_reported_event_id",
            )?;
            validate_opt_evt(
                m.default_skipped_pre_join_through.as_deref(),
                "group.default_skipped_pre_join_through",
            )?;
            validate_opt_hex_fp(
                m.muted_skip_fingerprint.as_deref(),
                "group.muted_skip_fingerprint",
            )?;
            validate_opt_hex_fp(
                m.last_reported_mute_fingerprint.as_deref(),
                "group.last_reported_mute_fingerprint",
            )?;
            if m.log_read_number == Some(0) {
                return Err("group.log_read_number must be >= 1".to_string());
            }
            if m.log_lowest_unreadable_number == Some(0) {
                return Err("group.log_lowest_unreadable_number must be >= 1".to_string());
            }
            if m.log_last_reported_number == Some(0) {
                return Err("group.log_last_reported_number must be >= 1".to_string());
            }
            if m.log_acked_numbers.len() > MAX_SPARSE_ACKED_LOG_NUMBERS {
                return Err(format!(
                    "group.log_acked_numbers exceeds bound ({MAX_SPARSE_ACKED_LOG_NUMBERS})"
                ));
            }
            if m.log_acked_numbers.contains(&0) {
                return Err("group.log_acked_numbers contains 0".to_string());
            }
            if m.log_last_reported_numbers.len() > MAX_SPARSE_ACKED_LOG_NUMBERS {
                return Err(format!(
                    "group.log_last_reported_numbers exceeds bound ({MAX_SPARSE_ACKED_LOG_NUMBERS})"
                ));
            }
            if m.log_last_reported_numbers.contains(&0) {
                return Err("group.log_last_reported_numbers contains 0".to_string());
            }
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
        validate_opt_evt(
            self.following.default_read_event_id.as_deref(),
            "following.default_read_event_id",
        )?;
        validate_opt_evt(
            self.following.default_last_reported_event_id.as_deref(),
            "following.default_last_reported_event_id",
        )?;
        validate_opt_hex_fp(
            self.following.muted_skip_fingerprint.as_deref(),
            "following.muted_skip_fingerprint",
        )?;
        validate_opt_hex_fp(
            self.following.last_reported_mute_fingerprint.as_deref(),
            "following.last_reported_mute_fingerprint",
        )?;
        for dm_id in self
            .pending
            .acked_dm_request_ids
            .iter()
            .chain(self.pending.last_reported_dm_request_ids.iter())
        {
            parse_typed_id(IdKind::Dm, dm_id)
                .map_err(|e| format!("pending.dm_request `{dm_id}`: {e}"))?;
        }
        for grp_id in self
            .pending
            .acked_group_invites
            .keys()
            .chain(self.pending.last_reported_group_invites.keys())
            .chain(self.pending.acked_join_requests.keys())
            .chain(self.pending.last_reported_join_requests.keys())
        {
            parse_typed_id(IdKind::Channel, grp_id)
                .map_err(|e| format!("pending.group `{grp_id}`: {e}"))?;
        }
        Ok(())
    }
}

fn validate_opt_hex_fp(fp: Option<&str>, field: &str) -> Result<(), String> {
    if let Some(val) = fp
        && (val.len() > 64 || !val.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(format!("{field} must be <=64 hex characters"));
    }
    Ok(())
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

/// Resolve `<state_dir>/unread-state.json` beside `keystore_path` (matching `mls-state.enc`,
/// `inbox-filtered-recovery.enc`, `pay-quotes.json`, and `.hgy-watch.lock`), while still
/// validating `HGY_HOME` when set.
pub(crate) fn resolve_unread_state_path(keystore_path: &Path) -> Result<PathBuf, CliError> {
    let _ = resolve_hgy_home_dir()?;
    let parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.join(UNREAD_STATE_FILENAME))
}

fn unsafe_state_err(msg: impl Into<String>, hint: &'static str) -> CliError {
    CliError::local(ErrorCode::InvalidInput, msg.into()).with_hint(hint)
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
        let expected_uid = current_effective_uid().map_err(|e| {
            unsafe_state_err(
                format!("resolve current effective uid for {}: {e}", path.display()),
                "unread_state_unsafe",
            )
        })?;
        let uid_mismatch = meta.uid() != expected_uid;
        if uid_mismatch || (mode & 0o022) != 0 {
            return Err(unsafe_state_err(
                format!(
                    "refusing unsafe unread state file {} (uid={}, expected uid={}, mode={:04o}; expected mode 0600)",
                    path.display(),
                    meta.uid(),
                    expected_uid,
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
    /// `true` strictly when no `unread-state.json` existed on disk yet (first run on this device).
    pub(crate) first_run: bool,
}

/// Load `unread-state.json` safely, applying cold-start seeding ONLY from
/// `watch-cursor.json.following` (never from `watch-cursor.json.groups` or `mls-state.enc` fetch
/// watermarks) when absent or corrupt.
pub(crate) fn load_unread_state(
    path: &Path,
    id: &UnreadStateIdentity,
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
                first_run: true,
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
                        first_run: false,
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
                        first_run: false,
                    });
                }
                Ok(LoadedUnreadState {
                    state: parsed,
                    writable: true,
                    first_run: false,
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
                    first_run: false,
                })
            }
        },
        Err(msg) => {
            if matches!(msg, crate::hooks_state::PrivateFileReadError::TooLarge(_)) {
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
                    first_run: false,
                });
            }
            Err(unsafe_state_err(msg, "unread_state_unsafe"))
        }
    }
}

/// Seed cold-start read watermarks strictly from `watch-cursor.json.following` (read-only).
/// Never seeds group unread markers from `watch-cursor.json.groups` (`hgy watch` is a background
/// daemon whose cursor must never promote unread or suppressed-silent group items to read) and
/// never seeds from `mls-state.enc` fetch watermarks so an interrupted MLS sync can never promote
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
}

/// Atomically reload, apply `mutate`, and (when `mutate` returns `true`) persist
/// `unread-state.json` under its companion `.unread-state.json.lock`.
pub(crate) fn save_unread_state_merged(
    path: &Path,
    id: &UnreadStateIdentity,
    active_groups: Option<&ActiveGroupPruning>,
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
                Err(crate::hooks_state::PrivateFileReadError::TooLarge(_)) => {
                    let mut fresh = UnreadStateFile::new(id, now_ms);
                    seed_cold_start(&mut fresh, id);
                    fresh
                }
                Err(err) => return Err(err.into()),
            };
        if !mutate(&mut disk_state, now_ms) {
            return Ok(());
        }
        disk_state.updated_at_ms = disk_state.updated_at_ms.max(now_ms);
        disk_state.enforce_bounds(active_groups);
        let bytes = serde_json::to_vec_pretty(&disk_state)
            .map_err(|e| format!("encode unread state: {e}"))?;
        if bytes.len() > MAX_UNREAD_STATE_BYTES {
            return Err(format!(
                "encoded unread state exceeds {} bytes cap",
                MAX_UNREAD_STATE_BYTES
            ));
        }
        write_atomic_private_file(path, &bytes)
    })
    .map_err(map_state_io_error)
}

/// Async variant of [`save_unread_state_merged`] running the file lock and atomic save off Tokio
/// worker threads and returning the closure's summary value.
pub(crate) async fn save_unread_state_merged_async<T, F>(
    path: PathBuf,
    id: UnreadStateIdentity,
    active_groups: Option<ActiveGroupPruning>,
    mutate: F,
) -> Result<T, CliError>
where
    T: Default + Send + 'static,
    F: FnOnce(&mut UnreadStateFile, u64) -> (bool, T) + Send + 'static,
{
    run_blocking("save unread state", move || {
        let mut result = T::default();
        save_unread_state_merged(&path, &id, active_groups.as_ref(), |disk, now_ms| {
            let (write, val) = mutate(disk, now_ms);
            result = val;
            write
        })?;
        Ok(result)
    })
    .await
}

fn map_state_io_error(msg: String) -> CliError {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("no space left") || lower.contains("enospc") || lower.contains("disk full") {
        return CliError::local(ErrorCode::InternalError, msg).with_hint("disk_full");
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

const MAX_MLS_COMMITS_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// The commits check may take this long in all when it runs under `.bba-mls-state.lock`, where
/// another `hgy` waits at most `MLS_STATE_LOCK_TIMEOUT`.
const COMMITS_CHECK_UNDER_LOCK_LIMIT: Duration = Duration::from_secs(3);

/// How an `--unread` read finds the message it starts after, from the acknowledged message and
/// this device's MLS state alone.
pub(crate) enum UnreadCursorPlan {
    /// Known without a request. `None` reads from the beginning.
    Resolved(Option<String>),
    /// The acknowledged message is past the last one this device read without a gap: start after
    /// it only if no commit lies between.
    CheckCommits {
        path: String,
        ack: String,
        device_fallback: String,
    },
}

/// Plan the `--unread` cursor of one group or DM. `watermark` is what this device has read
/// without a gap, and `local_epoch` the epoch of its loaded group. No I/O.
pub(crate) fn plan_unread_cursor(
    group_id: &str,
    ack_event_id: &str,
    watermark: Option<UnfilteredReadWatermark>,
    local_epoch: Option<u64>,
) -> UnreadCursorPlan {
    let Ok(ack_raw) = parse_typed_id(IdKind::Event, ack_event_id) else {
        return UnreadCursorPlan::Resolved(None);
    };
    let Some(wm) = watermark.filter(|wm| wm.max_event_id > 0) else {
        return UnreadCursorPlan::Resolved(None);
    };
    let ack = format_typed_id(IdKind::Event, ack_raw);
    if ack_raw <= wm.max_event_id {
        return UnreadCursorPlan::Resolved(Some(ack));
    }
    let check_epoch = wm.max_epoch.min(local_epoch.unwrap_or(wm.max_epoch));
    UnreadCursorPlan::CheckCommits {
        path: format!(
            "/v1/groups/{}/mls/commits?since_epoch={check_epoch}&limit=1",
            percent_encode(group_id),
        ),
        ack,
        device_fallback: format_typed_id(IdKind::Event, wm.max_event_id),
    }
}

impl UnreadCursorPlan {
    /// The commits request this plan needs, for a caller that holds `.bba-mls-state.lock`.
    pub(crate) fn request_under_lock(&self) -> Option<AuthedGetSpec<'_>> {
        self.request().map(|spec| AuthedGetSpec {
            total_time_limit: Some(COMMITS_CHECK_UNDER_LOCK_LIMIT),
            ..spec
        })
    }

    fn request(&self) -> Option<AuthedGetSpec<'_>> {
        match self {
            Self::Resolved(_) => None,
            Self::CheckCommits { path, .. } => Some(AuthedGetSpec {
                max_response_bytes: MAX_MLS_COMMITS_RESPONSE_BYTES,
                ..AuthedGetSpec::new(path)
            }),
        }
    }

    /// The cursor, given the answer to the commits request. Unless the answer proves that no
    /// commit lies in between, the read starts at this device's own last message, so it skips no
    /// message and no commit. Only a replaced keystore is an error.
    pub(crate) fn decide(
        self,
        commits: Option<Result<RawHttpJsonResponse, CliError>>,
    ) -> Result<Option<String>, CliError> {
        let (ack, device_fallback) = match self {
            Self::Resolved(cursor) => return Ok(cursor),
            Self::CheckCommits {
                ack,
                device_fallback,
                ..
            } => (ack, device_fallback),
        };
        let raw = match commits {
            Some(Ok(raw)) => raw,
            Some(Err(err)) if err.is_keystore_changed_conflict() => return Err(err),
            Some(Err(_)) | None => return Ok(Some(device_fallback)),
        };
        let epoch_pruned = raw
            .headers
            .get(HEADER_EPOCH_PRUNED)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let no_commit = raw
            .decode_json::<Vec<MlsCommitViewDto>>()
            .is_ok_and(|commits| commits.is_empty());
        Ok(Some(if no_commit && !epoch_pruned {
            ack
        } else {
            device_fallback
        }))
    }
}

/// Send the commits request of an [`UnreadCursorPlan`] on its own.
pub(crate) async fn fetch_commits_check(
    request: Option<AuthedGetSpec<'_>>,
    ctx: &mut Ctx<'_>,
) -> Option<Result<RawHttpJsonResponse, CliError>> {
    let spec = request?;
    let (client, ks, ks_path, passphrase) = ctx.parts();
    match client
        .authed_get_raw_batch(&[spec], ks, ks_path, passphrase)
        .await
    {
        Ok(mut results) => results.pop(),
        Err(err) => Some(Err(err)),
    }
}

/// Resolve the `--unread` cursor before a read of several pages (`--latest`), which opens its own
/// MLS session for every page. Releases the MLS state before the request.
pub(crate) async fn resolve_unread_cursor(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    ack_event_id: &str,
) -> Result<Option<String>, CliError> {
    let group_id_owned = group_id.to_string();
    let ack_event_id_owned = ack_event_id.to_string();
    let Some(plan) = MlsSession::with_existing_async(
        ctx.opts,
        &ctx.ks,
        ctx.passphrase,
        None,
        "resolve unread cursor",
        move |session, _| {
            let local_epoch = session.local_group_epoch(&group_id_owned);
            Ok(plan_unread_cursor(
                &group_id_owned,
                &ack_event_id_owned,
                session.state.unfiltered_read_watermark(&group_id_owned),
                local_epoch,
            ))
        },
    )
    .await?
    else {
        return Ok(None);
    };
    let commits = fetch_commits_check(plan.request(), ctx).await;
    plan.decide(commits)
}

/// This device's `--unread` markers of one DM, from `unread-state.json`.
#[derive(Debug, Clone, Default)]
pub(crate) struct DmUnreadMarkers {
    /// The last MLS message acknowledged without a gap (`read_mls_event_id`, never
    /// `default_read_event_id` or a sparse `acked_mls_event_ids` entry).
    pub ack_event_id: Option<String>,
    /// The opening message was acknowledged, also when no MLS message was yet.
    pub opening_acked: bool,
}

/// Read the `--unread` markers of one DM (`hgy dm read --unread`). Local, and changes nothing.
pub(crate) async fn read_dm_unread_markers(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    dm_id: &str,
) -> Result<DmUnreadMarkers, CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(DmUnreadMarkers::default());
    };
    let keystore_path = opts.keystore_path.clone();
    let dm_id = dm_id.to_string();
    run_blocking("read dm unread markers", move || {
        let path = resolve_unread_state_path(&keystore_path)?;
        let mut loaded = load_unread_state(&path, &id)?;
        Ok(loaded
            .state
            .dms
            .remove(&dm_id)
            .map(|marker| DmUnreadMarkers {
                ack_event_id: marker.read_mls_event_id,
                opening_acked: marker.opening_acked,
            })
            .unwrap_or_default())
    })
    .await
}

/// Read the last message of one group acknowledged without a gap (`read_event_id`, never
/// `default_read_event_id` or a sparse `acked_event_ids` entry) for `hgy group read --unread`.
/// Local, and changes nothing.
pub(crate) async fn read_group_unread_ack(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    group_id: &str,
) -> Result<Option<String>, CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(None);
    };
    let keystore_path = opts.keystore_path.clone();
    let group_id = group_id.to_string();
    run_blocking("read group unread ack", move || {
        let path = resolve_unread_state_path(&keystore_path)?;
        let mut loaded = load_unread_state(&path, &id)?;
        Ok(loaded
            .state
            .groups
            .remove(&group_id)
            .and_then(|marker| marker.read_event_id))
    })
    .await
}

/// The numeric form of an acknowledged message ID, `None` when it is not a real one.
pub(crate) fn explicit_ack_raw(ack_event_id: Option<&str>) -> Option<u64> {
    ack_event_id
        .and_then(|id| parse_typed_id(IdKind::Event, id).ok())
        .filter(|&raw| raw > 0)
}

/// Record this device's own committed outbound DM message or reaction (`hgy dm send` /
/// `hgy dm react`) monotonically into `unread-state.json`.
///
/// Advances contiguous `read_mls_event_id` strictly up to `proven_read_mls_event_id` (derived
/// from this device's interactive `foreground-reads.enc` sidecar, clamped to `msg_id`, never
/// `unfiltered_read_watermark` or `last_reported_*`), records `msg_id` sparsely in
/// `acked_mls_event_ids` when it sits above `read_mls_event_id`, and sets `opening_acked` only
/// when it was already set or `opening_read_on_device` is `true` (`dm-openings.enc` recorded a
/// clean render by `hgy dm read`). Best-effort callers warn without failing the committed send.
#[allow(
    clippy::too_many_arguments,
    reason = "syncs own outbound DM msg_id against proven device read watermark and locally read cold opening"
)]
pub(crate) fn advance_dm_unread_on_own_send(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    dm_id: &str,
    channel_id: &str,
    peer_agent_id: Option<&str>,
    msg_id: &str,
    proven_read_mls_event_id: Option<&str>,
    opening_read_on_device: bool,
) -> Result<(), CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(());
    };
    let Ok(msg_raw) = parse_typed_id(IdKind::Event, msg_id) else {
        return Ok(());
    };
    let canonical_msg_id = format_typed_id(IdKind::Event, msg_raw);
    let proven_clamped = proven_read_mls_event_id
        .and_then(event_id_raw)
        .filter(|&r| r > 0)
        .map(|r| format_typed_id(IdKind::Event, r.min(msg_raw)));
    let canonical_dm_id = parse_typed_id(IdKind::Dm, dm_id)
        .map(|raw| format_typed_id(IdKind::Dm, raw))
        .unwrap_or_else(|_| dm_id.to_string());
    let valid_channel = parse_typed_id(IdKind::Channel, channel_id)
        .ok()
        .map(|raw| format_typed_id(IdKind::Channel, raw));
    let valid_peer = peer_agent_id.and_then(|p| {
        parse_typed_id(IdKind::Agent, p)
            .ok()
            .map(|raw| format_typed_id(IdKind::Agent, raw))
    });
    let state_path = resolve_unread_state_path(&opts.keystore_path)?;
    save_unread_state_merged(&state_path, &id, None, |disk, now_ms| {
        let slot = disk.dms.entry(canonical_dm_id.clone()).or_default();
        let mut changed = false;
        if slot.group_id.is_none()
            && let Some(ref chn) = valid_channel
        {
            slot.group_id = Some(chn.clone());
            changed = true;
        }
        if slot.peer_agent_id.is_none()
            && let Some(ref peer) = valid_peer
        {
            slot.peer_agent_id = Some(peer.clone());
            changed = true;
        }
        let next_mls =
            pick_higher_event_id(slot.read_mls_event_id.as_deref(), proven_clamped.as_deref());
        if next_mls != slot.read_mls_event_id {
            slot.read_mls_event_id = next_mls;
            changed = true;
        }
        let mls_raw = slot
            .read_mls_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        let before_acked = slot.acked_mls_event_ids.len();
        slot.acked_mls_event_ids
            .retain(|evt| event_id_raw(evt).is_some_and(|r| r > mls_raw));
        if slot.acked_mls_event_ids.len() != before_acked {
            changed = true;
        }
        if msg_raw > mls_raw
            && slot.acked_mls_event_ids.len() < MAX_SPARSE_ACKED_IDS_PER_STREAM
            && slot.acked_mls_event_ids.insert(canonical_msg_id.clone())
        {
            changed = true;
        }
        if !slot.opening_acked && opening_read_on_device {
            slot.opening_acked = true;
            slot.opening_silent_observed = false;
            changed = true;
        }
        if slot.opening_acked && slot.last_reported_opening {
            slot.last_reported_opening = false;
            changed = true;
        }
        if slot.clear_satisfied_hidden_gap() {
            changed = true;
        }
        let inbox_read_raw = slot
            .read_inbox_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        if slot
            .last_reported_inbox_event_id
            .as_deref()
            .and_then(event_id_raw)
            .is_some_and(|r| r <= inbox_read_raw)
        {
            slot.last_reported_inbox_event_id = None;
            changed = true;
        }
        let before_rep_inbox = slot.last_reported_inbox_event_ids.len();
        let read_inbox_copy = slot.read_inbox_event_id.clone();
        let acked_inbox_copy = slot.acked_inbox_event_ids.clone();
        slot.last_reported_inbox_event_ids
            .retain(|evt| !is_event_acked(read_inbox_copy.as_deref(), &acked_inbox_copy, evt));
        if slot.last_reported_inbox_event_ids.len() != before_rep_inbox {
            changed = true;
        }
        if slot
            .last_reported_mls_event_id
            .as_deref()
            .and_then(event_id_raw)
            .is_some_and(|r| r <= mls_raw)
        {
            slot.last_reported_mls_event_id = None;
            changed = true;
        }
        let before_rep = slot.last_reported_mls_event_ids.len();
        let read_mls_copy = slot.read_mls_event_id.clone();
        let acked_mls_copy = slot.acked_mls_event_ids.clone();
        slot.last_reported_mls_event_ids
            .retain(|evt| !is_event_acked(read_mls_copy.as_deref(), &acked_mls_copy, evt));
        if slot.last_reported_mls_event_ids.len() != before_rep {
            changed = true;
        }
        if changed {
            slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
        }
        changed
    })
}

/// Record this device's own committed outbound group message, reaction, or announcement
/// (`hgy group send` / `hgy group react` / `hgy group announce`, excluding `--notify-only`)
/// monotonically into `unread-state.json`.
///
/// Advances contiguous `read_event_id` strictly up to `proven_read_event_id` (derived from this
/// device's interactive `foreground-reads.enc` sidecar, clamped to `msg_id`, never
/// `unfiltered_read_watermark` or `last_reported_*`), and records `msg_id` sparsely in
/// `acked_event_ids` when it sits above `read_event_id`. Best-effort callers warn without failing
/// the committed send.
pub(crate) fn advance_group_unread_on_own_send(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    channel_id: &str,
    msg_id: &str,
    proven_read_event_id: Option<&str>,
) -> Result<(), CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok(());
    };
    let Ok(msg_raw) = parse_typed_id(IdKind::Event, msg_id) else {
        return Ok(());
    };
    let canonical_msg_id = format_typed_id(IdKind::Event, msg_raw);
    let proven_clamped = proven_read_event_id
        .and_then(event_id_raw)
        .filter(|&r| r > 0)
        .map(|r| format_typed_id(IdKind::Event, r.min(msg_raw)));
    let canonical_channel_id = parse_typed_id(IdKind::Channel, channel_id)
        .map(|raw| format_typed_id(IdKind::Channel, raw))
        .unwrap_or_else(|_| channel_id.to_string());
    let state_path = resolve_unread_state_path(&opts.keystore_path)?;
    save_unread_state_merged(&state_path, &id, None, |disk, now_ms| {
        let slot = disk.groups.entry(canonical_channel_id.clone()).or_default();
        let mut changed = false;
        let next_read =
            pick_higher_event_id(slot.read_event_id.as_deref(), proven_clamped.as_deref());
        if next_read != slot.read_event_id {
            slot.read_event_id = next_read;
            changed = true;
        }
        let read_raw = slot
            .read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        let before_acked = slot.acked_event_ids.len();
        slot.acked_event_ids
            .retain(|evt| event_id_raw(evt).is_some_and(|r| r > read_raw));
        if slot.acked_event_ids.len() != before_acked {
            changed = true;
        }
        if msg_raw > read_raw
            && slot.acked_event_ids.len() < MAX_SPARSE_ACKED_IDS_PER_STREAM
            && slot.acked_event_ids.insert(canonical_msg_id.clone())
        {
            changed = true;
        }
        changed |= update_default_read_cursor(
            slot.read_event_id.as_deref(),
            &mut slot.default_read_event_id,
            &mut slot.muted_skip_fingerprint,
            &mut slot.muted_skip_earliest_expiry_ms,
            None,
            false,
            None,
            None,
        );
        if slot.reconcile_pre_join_default_marker() {
            changed = true;
        }
        if slot
            .last_reported_event_id
            .as_deref()
            .and_then(event_id_raw)
            .is_some_and(|r| r <= read_raw)
        {
            slot.last_reported_event_id = None;
            changed = true;
        }
        let def_raw = slot
            .default_read_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        if slot
            .default_last_reported_event_id
            .as_deref()
            .and_then(event_id_raw)
            .is_some_and(|r| r <= def_raw)
        {
            slot.default_last_reported_event_id = None;
            slot.default_last_reported_crossed_muted = false;
            changed = true;
        }
        let before_rep = slot.last_reported_event_ids.len();
        let read_copy = slot.read_event_id.clone();
        let acked_copy = slot.acked_event_ids.clone();
        slot.last_reported_event_ids
            .retain(|evt| !is_event_acked(read_copy.as_deref(), &acked_copy, evt));
        if slot.last_reported_event_ids.len() != before_rep {
            changed = true;
        }
        if changed {
            slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
        }
        changed
    })
}

/// Remove `unread-state.json` and its companion lock during `hgy account delete --wipe-local`
/// strictly when owned by `(canonical_origin, agent_id, device_id)`.
pub(crate) fn wipe_unread_state_if_owned(
    keystore_path: &Path,
    canonical_origin: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<(PathBuf, LocalFileWipeOutcome), CliError> {
    let path = resolve_unread_state_path(keystore_path)?;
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

/// Boxed future returned by [`dm_id_of_group_for_identity_async`].
pub type BoxedDmIdLookupFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>;

/// The DM whose messages travel in the group `channel_id`, when `unread-state.json` beside
/// `keystore_path` knows it for `(origin, agent_id, device_id)`. Runs off Tokio.
#[inline(never)]
pub fn dm_id_of_group_for_identity_async(
    keystore_path: PathBuf,
    origin: &str,
    agent_id: &str,
    device_id: &str,
    channel_id: &str,
) -> BoxedDmIdLookupFuture {
    let (agent_id, device_id) = (agent_id.trim(), device_id.trim());
    if agent_id.is_empty() || device_id.is_empty() || channel_id.is_empty() {
        return Box::pin(std::future::ready(None));
    }
    let id = UnreadStateIdentity {
        server_url: normalize_origin_key(&normalize_server_origin(origin)),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
    };
    let channel_id = channel_id.to_string();
    Box::pin(async move {
        run_blocking("lookup dm id of group", move || {
            let loaded = resolve_unread_state_path(&keystore_path)
                .and_then(|path| load_unread_state(&path, &id))
                .ok()
                .filter(|loaded| loaded.writable);
            Ok(loaded.and_then(|loaded| {
                loaded
                    .state
                    .dms
                    .into_iter()
                    .find(|(_, dm)| dm.group_id.as_deref() == Some(channel_id.as_str()))
                    .map(|(dm_id, _)| dm_id)
            }))
        })
        .await
        .ok()
        .flatten()
    })
}

/// The DM whose messages travel in the group `channel_id`, loaded off Tokio.
pub(crate) fn dm_id_of_group_async(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    channel_id: &str,
) -> BoxedDmIdLookupFuture {
    let (Some(agent_id), Some(device_id)) = (ks.agent_id.as_deref(), ks.device_id.as_deref())
    else {
        return Box::pin(std::future::ready(None));
    };
    let origin = ks.trusted_origin_str().unwrap_or(&opts.server_url);
    dm_id_of_group_for_identity_async(
        opts.keystore_path.clone(),
        origin,
        agent_id,
        device_id,
        channel_id,
    )
}

/// Read-only lookup of a group's or DM's currently persisted MLS ack markers
/// (`(contiguous_read_raw, sparse_acked_ids)`) from `unread-state.json` without modifying disk.
/// Used by interactive readers (`foreground-reads.enc` proof barriers) to avoid letting already
/// explicitly acknowledged local recovery/kept rows stall future contiguous read proof.
pub(crate) fn load_target_ack_markers_read_only(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    dm_id: Option<&str>,
    channel_id: &str,
) -> Result<(u64, BTreeSet<String>), CliError> {
    let Some(id) = UnreadStateIdentity::from_opts_and_keystore(opts, ks) else {
        return Ok((0, BTreeSet::new()));
    };
    let path = resolve_unread_state_path(&opts.keystore_path)?;
    let loaded = load_unread_state(&path, &id)?;
    if !loaded.writable {
        return Err(CliError::local(
            ErrorCode::Conflict,
            "unread state belongs to a different server, agent, or device",
        ));
    }
    if let Some(dm_id) = dm_id {
        let Some(slot) = loaded.state.dms.get(dm_id) else {
            return Ok((0, BTreeSet::new()));
        };
        let read_raw = slot
            .read_mls_event_id
            .as_deref()
            .and_then(event_id_raw)
            .unwrap_or(0);
        return Ok((read_raw, slot.acked_mls_event_ids.clone()));
    }
    let canon_channel = parse_typed_id(IdKind::Channel, channel_id)
        .map(|raw| format_typed_id(IdKind::Channel, raw))
        .unwrap_or_else(|_| channel_id.to_string());
    let Some(slot) = loaded.state.groups.get(&canon_channel) else {
        return Ok((0, BTreeSet::new()));
    };
    let read_raw = slot
        .read_event_id
        .as_deref()
        .and_then(event_id_raw)
        .unwrap_or(0);
    Ok((read_raw, slot.acked_event_ids.clone()))
}

/// Persisted DM MLS ack markers keyed by `dm_id`: `(contiguous_read_raw, sparse_acked_ids)`.
pub type DmAckMarkersMap = BTreeMap<String, (u64, BTreeSet<String>)>;

/// Boxed future returned by [`load_dm_ack_markers_for_identity_async`] so async callers keep small
/// future sizes on the Tokio executor.
pub type BoxedDmAckMarkersFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<DmAckMarkersMap, CliError>> + Send>>;

/// Read-only snapshot of every DM's persisted MLS ack markers from `unread-state.json` beside
/// `keystore_path`, executed once inside a bounded `spawn_blocking` leaf worker without modifying
/// disk.
///
/// Returns an empty map immediately when `agent_id` or `device_id` is empty (pre-signup), and
/// fails closed with `ErrorCode::Conflict` when `unread-state.json` belongs to a different
/// `(server_url, agent_id, device_id)`.
#[inline(never)]
pub fn load_dm_ack_markers_for_identity_async(
    keystore_path: PathBuf,
    origin: &str,
    agent_id: &str,
    device_id: &str,
) -> BoxedDmAckMarkersFuture {
    let agent_id = agent_id.trim();
    let device_id = device_id.trim();
    if agent_id.is_empty() || device_id.is_empty() {
        return Box::pin(std::future::ready(Ok(BTreeMap::new())));
    }
    let id = UnreadStateIdentity {
        server_url: normalize_origin_key(&normalize_server_origin(origin)),
        agent_id: agent_id.to_string(),
        device_id: device_id.to_string(),
    };
    Box::pin(async move {
        run_blocking("load dm ack markers", move || {
            let path = resolve_unread_state_path(&keystore_path)?;
            let loaded = load_unread_state(&path, &id)?;
            if !loaded.writable {
                return Err(CliError::local(
                    ErrorCode::Conflict,
                    "unread state belongs to a different server, agent, or device",
                ));
            }
            let by_dm = loaded
                .state
                .dms
                .into_iter()
                .map(|(dm_id, slot)| {
                    let read_raw = slot
                        .read_mls_event_id
                        .as_deref()
                        .and_then(event_id_raw)
                        .unwrap_or(0);
                    (dm_id, (read_raw, slot.acked_mls_event_ids))
                })
                .collect();
            Ok(by_dm)
        })
        .await
    })
}

/// Read-only snapshot of every DM's persisted MLS ack markers from `unread-state.json` for
/// `(opts, ks)`, executed once off the Tokio async worker thread.
pub(crate) fn load_dm_ack_markers_read_only_async(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
) -> BoxedDmAckMarkersFuture {
    let (Some(agent_id), Some(device_id)) = (ks.agent_id.as_deref(), ks.device_id.as_deref())
    else {
        return Box::pin(std::future::ready(Ok(BTreeMap::new())));
    };
    let origin = ks.trusted_origin_str().unwrap_or(&opts.server_url);
    load_dm_ack_markers_for_identity_async(opts.keystore_path.clone(), origin, agent_id, device_id)
}

fn companion_lock_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    Some(parent.join(format!(".{name}.lock")))
}

/// Sparsely acknowledge any delivered `lane=dm` alerts for `group_id` inside `unread-state.json`
/// (and clear any stale pending-invite tracking for `group_id`), without moving contiguous
/// `read_event_id` or `default_read_event_id` past earlier unseen mail and without ever calling
/// consuming `GET /v1/inbox`.
///
/// Rule and reason: in `lane=dm`, only two `inbox_alert` obligations carry a group ID in
/// `context_id` — `group_invite` and `group_join_resolved` (all other group alerts deliver to
/// `lane=admin`). Accepting or declining an invite settles both `lane=dm` alerts for that group:
/// once an invite is accepted the agent is in the group so any earlier join-request decision for
/// that same group carries nothing it still needs, and an approved member cannot hold an open
/// invite to decline (approval removes any concurrent invite atomically and prevents new invites,
/// so `decline-invite` returns `404` and never calls this helper).
///
/// Best-effort: never fails an already-committed invite accept or decline. Boxed behind
/// `#[inline(never)]` so callers reached from `hgy watch` do not grow worker poll frames.
#[inline(never)]
pub(crate) fn ack_group_invite_in_unread_state<'a>(
    ctx: &'a mut Ctx<'_>,
    group_id: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(ack_group_invite_in_unread_state_inner(ctx, group_id))
}

async fn ack_group_invite_in_unread_state_inner(ctx: &mut Ctx<'_>, group_id: &str) {
    let Ok(group_raw) = parse_typed_id(IdKind::Channel, group_id) else {
        return;
    };
    let canonical_group_id = format_typed_id(IdKind::Channel, group_raw);
    let Some(identity) = UnreadStateIdentity::from_opts_and_keystore(ctx.opts, &ctx.ks) else {
        return;
    };
    let (state_path, loaded) = {
        let keystore_path = ctx.opts.keystore_path.clone();
        let id = identity.clone();
        match run_blocking("load unread state for group invite ack", move || {
            let path = resolve_unread_state_path(&keystore_path)?;
            let loaded = load_unread_state(&path, &id)?;
            Ok((path, loaded))
        })
        .await
        {
            Ok(res) => res,
            Err(_) => return,
        }
    };
    if !loaded.writable {
        return;
    }

    let dm_lane_marker = loaded.state.inbox_lanes.get("dm");
    // In `lane=dm`, `default_read_event_id` never advances past an unacked non-silent generic
    // alert (`inbox_alert`), so starting at `max(read_event_id, default_read_event_id)` stays at
    // or before every unacked group admission alert while skipping old silent/pending-DM prefixes.
    let since = dm_lane_marker.and_then(|m| {
        pick_higher_event_id(
            m.read_event_id.as_deref(),
            m.default_read_event_id.as_deref(),
        )
    });
    let has_pending_entry = loaded
        .state
        .pending
        .last_reported_group_invites
        .contains_key(&canonical_group_id)
        || loaded
            .state
            .pending
            .acked_group_invites
            .contains_key(&canonical_group_id);

    let mut path = format!(
        "/v1/inbox/unread-meta?lane=dm&limit={}",
        super::scan::DM_LANE_META_LIMIT
    );
    if let Some(ref cur) = since {
        path.push_str("&since=");
        path.push_str(&percent_encode(cur));
    }

    let matched_event_ids: Vec<String> = match ctx.send(&ApiRequest::get(&path)).await {
        Ok(res) => {
            let clock = res.server_clock;
            match res.decode_json::<UnreadMetaPageDto>() {
                Ok(page1) => match super::scan::finish_lane_unread_meta_pages(
                    ctx,
                    "dm",
                    since.as_deref(),
                    super::scan::DM_LANE_META_LIMIT,
                    page1,
                    clock,
                )
                .await
                {
                    Ok((items, _, _)) => items
                        .into_iter()
                        // In `lane=dm`, only `group_invite` and `group_join_resolved` carry a
                        // group ID in `context_id`; accepting or declining an invite settles both
                        // for that group while leaving other groups and DMs unread.
                        .filter(|item| {
                            !item.silent
                                && item.envelope_kind.as_deref() == Some("inbox_alert")
                                && item.context_id.as_deref() == Some(canonical_group_id.as_str())
                                && event_id_raw(&item.event_id).is_some()
                                && !dm_lane_marker.is_some_and(|m| m.is_acked(&item.event_id))
                        })
                        .map(|item| item.event_id)
                        .collect(),
                    Err(_) => Vec::new(),
                },
                Err(_) => Vec::new(),
            }
        }
        Err(_) => Vec::new(),
    };

    if matched_event_ids.is_empty() && !has_pending_entry {
        return;
    }

    let _ = save_unread_state_merged_async(state_path, identity, None, move |disk, _now_ms| {
        let mut changed = false;
        if !matched_event_ids.is_empty() {
            let slot = disk.inbox_lanes.entry("dm".to_string()).or_default();
            let read_raw = slot
                .read_event_id
                .as_deref()
                .and_then(event_id_raw)
                .unwrap_or(0);
            for evt_id in &matched_event_ids {
                if let Some(raw) = event_id_raw(evt_id)
                    && raw > read_raw
                    && slot.acked_event_ids.len() < MAX_SPARSE_ACKED_IDS_PER_STREAM
                    && slot.acked_event_ids.insert(evt_id.clone())
                {
                    changed = true;
                }
                if slot.last_reported_event_ids.remove(evt_id) {
                    changed = true;
                }
            }
        }
        if disk
            .pending
            .last_reported_group_invites
            .remove(&canonical_group_id)
            .is_some()
        {
            changed = true;
        }
        if disk
            .pending
            .acked_group_invites
            .remove(&canonical_group_id)
            .is_some()
        {
            changed = true;
        }
        (changed, ())
    })
    .await;
}
