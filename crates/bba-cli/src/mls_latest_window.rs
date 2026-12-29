//! How `--latest <n>` reads back through messages this device has read before.
//!
//! The server pages forward only, so older messages are read in windows, newest first. A window
//! starts just before a message the cache can still show and ends where the part already read
//! begins. When the pages run out, what is missing is therefore always the oldest part, and what
//! is printed has no hole in it.

use crate::client::CliError;
use crate::inbox_filter::LocalUnreadFilterSnapshot;
use crate::mls_cache_render::{CachedHistoryInputRow, classify_cached_history_async};
use crate::mls_state::LocalMlsStateV2;
use bba_proto::{IdKind, parse_typed_id};
use std::collections::{BTreeSet, HashSet};
use zeroize::Zeroizing;

/// One cached message of the group or DM.
struct CachedRow {
    raw: u64,
    msg_id: String,
    /// A chat message (not a reaction) that the mutes let through.
    showable: bool,
}

/// Owned, read-only snapshot of a channel's cached rows ready for off-thread classification.
pub(crate) struct CachedHistoryInputs {
    rows: Vec<CachedHistoryInputRow>,
    oldest_unpinned_raw: u64,
}

/// The messages this device's cache holds for one group or DM.
pub(crate) struct CachedHistory {
    rows: Vec<CachedRow>,
    /// The oldest cached row that eviction could have taken. Eviction takes the oldest rows
    /// first, so nothing newer than this one was evicted. A pinned row can be older, with a gap
    /// of unknown length after it.
    oldest_unpinned_raw: u64,
}

/// One stretch of older messages, read forward from `start_raw` (exclusive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OldWindow {
    pub start_raw: u64,
    /// It starts before several messages at once, sized to fit one page.
    pub holds_several: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextWindow {
    Read(OldWindow),
    /// Enough messages were read.
    Enough,
    /// The cache holds nothing older that can be shown.
    NothingOlder,
    /// Older messages are left, and no page is.
    OutOfPages,
}

/// What the next window is chosen from.
pub(crate) struct WindowRequest<'a> {
    /// The messages that can fill the read, newest first: see [`CachedHistory::older_messages`].
    pub older: &'a [u64],
    pub missing: usize,
    /// A page that reaches this ID finishes the window: it is the first row of the part already
    /// read, or the last row this device had read before.
    pub end_raw: u64,
    pub page_limit: usize,
    pub pages_left: usize,
    /// An earlier window did not fit its page, so take only the newest message.
    pub newest_only: bool,
    /// The last message an earlier read proved shown, or an acknowledgement covers.
    pub settled_raw: Option<u64>,
}

impl CachedHistory {
    /// Snapshot the channel's non-expired, non-scheduled cached rows and eviction horizon under
    /// `state` (zero payload decoding), so callers can drop `MlsSession` before classifying in a
    /// `spawn_blocking` leaf worker.
    pub(crate) fn snapshot_inputs(
        state: &LocalMlsStateV2,
        channel_id: &str,
        now_ms: u64,
    ) -> CachedHistoryInputs {
        // A message `--latest` skipped is no sign of a gap, so it counts as one eviction could
        // have taken. Whatever is missing between two of them was printed before.
        let latest_pinned = state.latest_pinned_ids();
        let feed_pinned: BTreeSet<&str> = state
            .feed_cache_pins
            .values()
            .flatten()
            .map(String::as_str)
            .collect();
        let commitment_pinned = state.commitment_cache_pins.active_pinned_event_ids(now_ms);
        let mut oldest_unpinned_raw: Option<u64> = None;
        let mut rows: Vec<CachedHistoryInputRow> = Vec::new();
        for cached in state.cached_messages.values() {
            if cached.channel_id != channel_id
                || cached.is_scheduled_placeholder
                || cached.expires_at_ms.is_some_and(|exp| exp <= now_ms)
            {
                continue;
            }
            let id = cached.event_id.as_str();
            let Ok(raw) = parse_typed_id(IdKind::Event, id) else {
                continue;
            };
            if latest_pinned.contains(id)
                || (!feed_pinned.contains(id) && !commitment_pinned.contains(id))
            {
                oldest_unpinned_raw = Some(oldest_unpinned_raw.map_or(raw, |o| o.min(raw)));
            }
            rows.push(CachedHistoryInputRow {
                raw,
                msg_id: cached.event_id.clone(),
                sender_agent_id: cached.sender_agent_id.clone(),
                raw_payload_bytes: Zeroizing::new(cached.raw_payload_bytes.clone()),
            });
        }
        CachedHistoryInputs {
            rows,
            oldest_unpinned_raw: oldest_unpinned_raw.unwrap_or(0),
        }
    }

    /// Classify the snapshotted cached rows off the async thread in one `spawn_blocking` worker.
    pub(crate) async fn load_from_inputs_async(
        inputs: CachedHistoryInputs,
        is_dm: bool,
        filter_snapshot: Option<LocalUnreadFilterSnapshot>,
        include_filtered: bool,
        no_filter: bool,
        now_ms: u64,
    ) -> Result<Self, CliError> {
        let classified = classify_cached_history_async(
            inputs.rows,
            is_dm,
            filter_snapshot,
            include_filtered,
            no_filter,
            now_ms,
        )
        .await?;
        let rows = classified
            .into_iter()
            .map(|row| CachedRow {
                raw: row.raw,
                msg_id: row.msg_id,
                showable: row.showable,
            })
            .collect();
        Ok(Self {
            rows,
            oldest_unpinned_raw: inputs.oldest_unpinned_raw,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The IDs, newest first, of the messages that can still fill the read, among those at or below
    /// `read_from_raw` (everything after it was read without a hole): cached ones this run has not prepared, and `held` ones it has. A held message is one
    /// that a page returned from a local store, or from a window that was not finished.
    pub(crate) fn older_messages(
        &self,
        prepared: &HashSet<String>,
        held: impl Iterator<Item = u64>,
        read_from_raw: u64,
        ack_raw: Option<u64>,
    ) -> Vec<u64> {
        let mut older: Vec<u64> = self
            .rows
            .iter()
            .filter(|r| r.showable && !prepared.contains(&r.msg_id))
            .map(|r| r.raw)
            .chain(held)
            .filter(|raw| *raw <= read_from_raw && ack_raw.is_none_or(|ack| *raw > ack))
            .collect();
        older.sort_unstable_by(|a, b| b.cmp(a));
        older.dedup();
        older
    }

    /// Whether reading back to `raw` stays within history that eviction left whole.
    pub(crate) fn reaches(&self, raw: u64) -> bool {
        raw >= self.oldest_unpinned_raw
    }

    /// Whether the rows after `start_raw` fit one page, with room for the row at `end_raw`, which
    /// shows that the window is finished.
    fn fits_one_page(&self, start_raw: u64, req: &WindowRequest<'_>) -> bool {
        let rows = self
            .rows
            .iter()
            .filter(|r| r.raw > start_raw && r.raw < req.end_raw)
            .count();
        rows < req.page_limit
    }

    pub(crate) fn next_window(&self, req: &WindowRequest<'_>) -> NextWindow {
        if req.missing == 0 {
            return NextWindow::Enough;
        }
        let in_reach = req.older.partition_point(|raw| self.reaches(*raw));
        let older = &req.older[..in_reach];
        let Some(&newest) = older.first() else {
            return NextWindow::NothingOlder;
        };
        if req.pages_left == 0 {
            return NextWindow::OutOfPages;
        }
        let mut take = 1;
        // A window of several messages can turn out too long for its page, because rows that left
        // the cache aren't counted. The second page then still reads the newest message.
        if req.pages_left >= 2 && !req.newest_only {
            while take < req.missing
                && older
                    .get(take)
                    .is_some_and(|raw| self.fits_one_page(raw.saturating_sub(1), req))
            {
                take += 1;
            }
        }
        let oldest = older.get(take - 1).copied().unwrap_or(newest);
        let mut start_raw = oldest.saturating_sub(1);
        // Starting at the last settled message, when nothing showable lies between, lets the read
        // proof continue from there.
        if let Some(settled) = req.settled_raw
            && settled < oldest
            && self.reaches(settled)
            && older.get(take).is_none_or(|next| *next <= settled)
            && self.fits_one_page(settled, req)
            && req.pages_left >= 2
            && !req.newest_only
        {
            start_raw = settled;
        }
        NextWindow::Read(OldWindow {
            start_raw,
            holds_several: take > 1 || start_raw < oldest.saturating_sub(1),
        })
    }
}

/// Where a read has to start to show the messages that are still missing: just before the oldest
/// of the `missing` newest ones in `older`.
pub(crate) fn start_of_missing(older: &[u64], missing: usize) -> Option<u64> {
    let last = missing.min(older.len()).checked_sub(1)?;
    older.get(last).map(|raw| raw.saturating_sub(1))
}
