//! Pass 1 batch worker for `hgy watch --replay-dlq`: decodes every claimed `SealedItem` fenced
//! envelope once off Tokio worker threads, authenticates device-sealed retention deadlines on
//! every claimed row, deduplicates live burn-on-read `SealedItem` rows by
//! `(origin, device_id, route, event_id)`, and returns the distinct live MLS group IDs needed for
//! [`crate::waiting_welcomes::WaitingWelcomes`] before decryption.

use crate::blocking_io::run_blocking_with_cache;
use crate::client::CliError;
use crate::hooks_runtime::{WatchDlqEntry, normalize_origin_key, now_unix_ms};
use crate::hooks_state::{
    DlqMlsReplay, WatchDlqEntryKind, is_expired_dlq_entry_at_server_time,
    is_withheld_dlq_entry_for_clock_step,
};
use crate::http_date::ServerClockAnchor;
use crate::inbox_decrypt::sealed_mls_item_for_replay;
use crate::watch_dlq_copy::{
    DlqCopyDeadlineVerdict, DlqCopyDeadlines, DlqMlsCopy, DlqSealedItemAuth,
};
use bba_crypto::InboxRecoveryKeyCache;
use bba_proto::SealedInboxItemDto;
use std::collections::{HashMap, HashSet};
use zeroize::Zeroizing;

pub type BurnedDedupKey = (String, String, String, String);
pub type QuarantineDeliveryKey = (String, String, String);

/// Authenticated MLS dead-letter metadata opened and deadline-checked before dispatch.
pub enum PreopenedMlsRow {
    LocalSealed {
        copy: Box<DlqMlsCopy>,
        checked: Box<WatchDlqEntry>,
    },
    SealedItem {
        deadlines: DlqCopyDeadlines,
        checked: Box<WatchDlqEntry>,
        /// Parsed once in Pass 1 off Tokio worker threads (`None` when `fenced_body` does not
        /// carry a matching sealed MLS envelope so Pass 2 still refuses fail-closed).
        sealed: Option<Box<SealedInboxItemDto>>,
    },
    Other,
}

/// One deduplicated live dead-letter row ready for Pass 2 dispatch.
pub struct ReadyReplayItem {
    pub entry: WatchDlqEntry,
    pub preopened: PreopenedMlsRow,
    pub burned_key: Option<BurnedDedupKey>,
    /// Burned `(channel_id, event_id)` pair extracted once in Pass 1 for post-replay spool
    /// cleanup without re-parsing `entry.fenced_body` on the async thread.
    pub burned_watch_item: Option<(String, String)>,
    pub duplicate_entry_ids: Vec<String>,
}

/// Complete outcome of Pass 1 batch decoding, deadline authentication, and burned-row
/// deduplication.
#[derive(Default)]
pub struct ReplayPass1Outcome {
    pub ready_items: Vec<ReadyReplayItem>,
    /// Distinct MLS group IDs of live decoded `SealedItem` rows for `WaitingWelcomes::take` and
    /// `MlsReadOnlyBatch::for_groups`.
    pub mls_groups: Vec<String>,
    pub burned_expired_keys: HashSet<BurnedDedupKey>,
    pub quarantined_delivery_keys: HashSet<QuarantineDeliveryKey>,
    pub attempted: usize,
    pub expired_before_dispatch: usize,
    pub withheld_before_dispatch_server: usize,
    pub withheld_before_dispatch_legacy: usize,
    pub removed_ids: HashSet<String>,
    pub withheld_ids: HashSet<String>,
    pub failed_updates: HashMap<String, (String, u64)>,
    pub finished_burned_watch_items: Vec<(String, String)>,
}

/// Authenticate deadlines on every claimed row, decode each `SealedItem` fenced envelope once,
/// and deduplicate live burn-on-read `SealedItem` rows in a single blocking worker off Tokio
/// worker threads. Runs before `WaitingWelcomes::take` and `MlsReadOnlyBatch` so Pass 2 never
/// re-parses sealed envelopes on the async thread.
pub async fn prepare_replay_dlq_pass1_async(
    claimed_rows: Vec<WatchDlqEntry>,
    passphrase: &[u8],
    replay_server_clock: Option<ServerClockAnchor>,
    copy_cache: &mut InboxRecoveryKeyCache,
) -> Result<ReplayPass1Outcome, CliError> {
    let pass1_passphrase = Zeroizing::new(passphrase.to_vec());
    run_blocking_with_cache(
        "authenticate dead-letter replay batch",
        Some(copy_cache),
        |err| err,
        move |mut cache| -> Result<ReplayPass1Outcome, CliError> {
            let earlier_opt = |a: Option<u64>, b: Option<u64>| match (a, b) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (Some(x), None) => Some(x),
                (None, Some(y)) => Some(y),
                (None, None) => None,
            };
            let mut ready_items: Vec<ReadyReplayItem> = Vec::with_capacity(claimed_rows.len());
            let mut mls_groups: Vec<String> = Vec::new();
            let mut seen_mls_groups: HashSet<String> = HashSet::new();
            let mut burned_ready_index: HashMap<BurnedDedupKey, usize> = HashMap::new();
            let mut burned_expired_keys: HashSet<BurnedDedupKey> = HashSet::new();
            let mut quarantined_delivery_keys: HashSet<QuarantineDeliveryKey> = HashSet::new();
            let mut attempted = 0usize;
            let mut expired_before_dispatch = 0usize;
            let mut withheld_before_dispatch_server = 0usize;
            let mut withheld_before_dispatch_legacy = 0usize;
            let mut removed_ids: HashSet<String> = HashSet::new();
            let mut withheld_ids: HashSet<String> = HashSet::new();
            let mut failed_updates: HashMap<String, (String, u64)> = HashMap::new();
            let mut finished_burned_watch_items: Vec<(String, String)> = Vec::new();

            for entry in claimed_rows {
                let delivery_key: BurnedDedupKey = (
                    normalize_origin_key(&entry.server_url),
                    entry.device_id.clone(),
                    entry.route.clone(),
                    entry.event_id.clone(),
                );
                // Decode each `SealedItem` fenced envelope at most once here off the async thread
                // and carry the parsed item into Pass 2.
                let decoded_sealed: Option<Box<SealedInboxItemDto>> =
                    matches!(entry.mls_replay, Some(DlqMlsReplay::SealedItem { .. }))
                        .then(|| {
                            sealed_mls_item_for_replay(
                                &entry.route,
                                &entry.event_id,
                                &entry.fenced_body,
                            )
                            .map(Box::new)
                        })
                        .flatten();
                let is_burned_sealed = entry.entry_kind == WatchDlqEntryKind::CallbackFailure
                    && decoded_sealed
                        .as_deref()
                        .is_some_and(|s| s.burned_on_read == Some(true));
                let burned_key: Option<BurnedDedupKey> =
                    is_burned_sealed.then(|| delivery_key.clone());
                let burned_watch_item: Option<(String, String)> = decoded_sealed
                    .as_deref()
                    .filter(|s| s.burned_on_read == Some(true))
                    .and_then(|s| s.context_id.as_ref())
                    .map(|chn| (chn.clone(), entry.event_id.clone()));

                let check_now = now_unix_ms();
                let check_srv = replay_server_clock.map(|a| a.now_ms());
                if is_expired_dlq_entry_at_server_time(&entry, check_now, check_srv) {
                    expired_before_dispatch += 1;
                    if let Some(item) = burned_watch_item {
                        finished_burned_watch_items.push(item);
                    }
                    removed_ids.insert(entry.entry_id);
                    if let Some(k) = burned_key {
                        burned_expired_keys.insert(k);
                    }
                    continue;
                }
                // Rows with device-sealed deadlines (`LocalSealed` and `SealedItem`) evaluate their
                // authenticated deadlines BEFORE plain-field missing-server-cutoff withholding so a
                // mixed edit (extending plain `retain_until_ms` while stripping plain
                // `server_retain_until_ms`) can never retain an expired copy indefinitely on disk.
                let preopened = match entry.mls_replay.as_ref() {
                    Some(DlqMlsReplay::LocalSealed) => {
                        let copy = match DlqMlsCopy::open_for(
                            &entry,
                            &pass1_passphrase,
                            cache.as_deref_mut(),
                        ) {
                            Ok(copy) => copy,
                            Err(reason) => {
                                attempted += 1;
                                failed_updates.insert(entry.entry_id, (reason, now_unix_ms()));
                                continue;
                            }
                        };
                        match copy.deadlines.judge(&entry, check_now, check_srv) {
                            DlqCopyDeadlineVerdict::Live(checked) => {
                                if !copy.screening_pending && copy.text_parts.is_empty() {
                                    let norm_origin = normalize_origin_key(&entry.server_url);
                                    quarantined_delivery_keys.insert((
                                        norm_origin.clone(),
                                        entry.device_id.clone(),
                                        entry.event_id.clone(),
                                    ));
                                    if let Some(ref gmid) = copy.msg_id {
                                        quarantined_delivery_keys.insert((
                                            norm_origin,
                                            entry.device_id.clone(),
                                            gmid.clone(),
                                        ));
                                    }
                                }
                                PreopenedMlsRow::LocalSealed {
                                    copy: Box::new(copy),
                                    checked,
                                }
                            }
                            DlqCopyDeadlineVerdict::Expired => {
                                expired_before_dispatch += 1;
                                removed_ids.insert(entry.entry_id);
                                continue;
                            }
                            DlqCopyDeadlineVerdict::Refused => {
                                attempted += 1;
                                failed_updates.insert(
                                    entry.entry_id,
                                    (
                                        "the row's retention deadline was removed or moved past its sealed copy's"
                                            .to_string(),
                                        now_unix_ms(),
                                    ),
                                );
                                continue;
                            }
                            DlqCopyDeadlineVerdict::Withheld => {
                                withheld_ids.insert(entry.entry_id);
                                if entry.server_retain_until_ms.is_some()
                                    || copy.deadlines.server_retain_until_ms.is_some()
                                {
                                    withheld_before_dispatch_server += 1;
                                } else {
                                    withheld_before_dispatch_legacy += 1;
                                }
                                continue;
                            }
                        }
                    }
                    Some(DlqMlsReplay::SealedItem { deadlines_seal }) => {
                        let Some(blob) = deadlines_seal.as_deref() else {
                            attempted += 1;
                            failed_updates.insert(
                                entry.entry_id,
                                (
                                    "the row's sealed deadlines are missing".to_string(),
                                    now_unix_ms(),
                                ),
                            );
                            continue;
                        };
                        let auth = match DlqSealedItemAuth::open_for(
                            &entry,
                            blob,
                            &pass1_passphrase,
                            cache.as_deref_mut(),
                        ) {
                            Ok(auth) => auth,
                            Err(reason) => {
                                attempted += 1;
                                failed_updates.insert(entry.entry_id, (reason, now_unix_ms()));
                                continue;
                            }
                        };
                        match auth.deadlines.judge(&entry, check_now, check_srv) {
                            DlqCopyDeadlineVerdict::Live(checked) => PreopenedMlsRow::SealedItem {
                                deadlines: auth.deadlines,
                                checked,
                                sealed: decoded_sealed,
                            },
                            DlqCopyDeadlineVerdict::Expired => {
                                expired_before_dispatch += 1;
                                if let Some(item) = burned_watch_item {
                                    finished_burned_watch_items.push(item);
                                }
                                removed_ids.insert(entry.entry_id);
                                if let Some(k) = burned_key {
                                    burned_expired_keys.insert(k);
                                }
                                continue;
                            }
                            DlqCopyDeadlineVerdict::Refused => {
                                attempted += 1;
                                failed_updates.insert(
                                    entry.entry_id,
                                    (
                                        "the row's retention deadline was removed or moved past its sealed copy's"
                                            .to_string(),
                                        now_unix_ms(),
                                    ),
                                );
                                continue;
                            }
                            DlqCopyDeadlineVerdict::Withheld => {
                                withheld_ids.insert(entry.entry_id);
                                if entry.server_retain_until_ms.is_some()
                                    || auth.deadlines.server_retain_until_ms.is_some()
                                {
                                    withheld_before_dispatch_server += 1;
                                } else {
                                    withheld_before_dispatch_legacy += 1;
                                }
                                continue;
                            }
                        }
                    }
                    _ => {
                        if is_withheld_dlq_entry_for_clock_step(&entry, check_now, check_srv) {
                            if entry.server_retain_until_ms.is_some() {
                                withheld_before_dispatch_server += 1;
                            } else {
                                withheld_before_dispatch_legacy += 1;
                            }
                            continue;
                        }
                        PreopenedMlsRow::Other
                    }
                };
                if let Some(ref key) = burned_key {
                    if burned_expired_keys.contains(key) {
                        expired_before_dispatch += 1;
                        if let Some(item) = burned_watch_item {
                            finished_burned_watch_items.push(item);
                        }
                        removed_ids.insert(entry.entry_id);
                        continue;
                    }
                    if let Some(&idx) = burned_ready_index.get(key) {
                        let rep = &mut ready_items[idx];
                        if let (
                            PreopenedMlsRow::SealedItem {
                                deadlines: rep_dl,
                                checked: rep_checked,
                                ..
                            },
                            PreopenedMlsRow::SealedItem {
                                deadlines: dup_dl,
                                checked: dup_checked,
                                ..
                            },
                        ) = (&mut rep.preopened, &preopened)
                        {
                            rep_dl.retain_until_ms =
                                earlier_opt(rep_dl.retain_until_ms, dup_dl.retain_until_ms);
                            rep_dl.server_retain_until_ms = earlier_opt(
                                rep_dl.server_retain_until_ms,
                                dup_dl.server_retain_until_ms,
                            );
                            rep_checked.retain_until_ms = earlier_opt(
                                rep_checked.retain_until_ms,
                                dup_checked.retain_until_ms,
                            );
                            rep_checked.server_retain_until_ms = earlier_opt(
                                rep_checked.server_retain_until_ms,
                                dup_checked.server_retain_until_ms,
                            );
                        }
                        if rep.burned_watch_item.is_none() {
                            rep.burned_watch_item = burned_watch_item;
                        }
                        rep.duplicate_entry_ids.push(entry.entry_id);
                        continue;
                    }
                    let idx = ready_items.len();
                    burned_ready_index.insert(key.clone(), idx);
                }
                if let PreopenedMlsRow::SealedItem {
                    sealed: Some(ref s),
                    ..
                } = preopened
                    && let Some(ref chn) = s.context_id
                    && seen_mls_groups.insert(chn.clone())
                {
                    mls_groups.push(chn.clone());
                }
                ready_items.push(ReadyReplayItem {
                    entry,
                    preopened,
                    burned_key,
                    burned_watch_item,
                    duplicate_entry_ids: Vec::new(),
                });
            }

            Ok(ReplayPass1Outcome {
                ready_items,
                mls_groups,
                burned_expired_keys,
                quarantined_delivery_keys,
                attempted,
                expired_before_dispatch,
                withheld_before_dispatch_server,
                withheld_before_dispatch_legacy,
                removed_ids,
                withheld_ids,
                failed_updates,
                finished_burned_watch_items,
            })
        },
    )
    .await
}
