//! The local copies that `hgy` keeps of a message while it hands it to the owner's hook.
//!
//! The server can already have deleted a burn-on-read message, and the key of any message is used
//! up once it is read. So the order is always the same: protect the only copy, call the hook, then
//! release the copy or keep the dead-letter row. [`DeliveryStore`] does each step once for
//! `hgy inbox --run-hooks` and `hgy watch`. What a failed step means is up to the command: the
//! first returns an error, the second stops without moving its cursor.

use crate::GlobalOpts;
use crate::blocking_io::run_blocking_with_cache;
use crate::client::CliError;
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::{DlqMlsReplay, WatchDlqEntry, normalize_origin_key};
use crate::inbox_recovery::{
    INBOX_RECOVERY_TTL_MS, InboxRecoveryContext, InboxRecoveryPreflight, SaveRecoveryOutcome,
    preflight_inbox_recovery_cached_async, save_suppressed_inbox_items_with_cursors_cached_async,
    tighten_existing_recovered_inbox_deadlines_cached_async,
};
use crate::keystore::LocalKeystoreState;
use crate::mls_state::{BurnedSpoolError, BurnedWatchSpoolEntry};
use crate::mls_sync::MlsSession;
use crate::quarantine_retire::{
    QuarantineRetireContext, QuarantinedDeliveryTarget, retire_quarantined_deliveries_async,
};
use crate::watch_dlq_copy::{DlqCopyDeadlines, DlqMlsCopy, DlqSealedItemAuth};
use bba_crypto::InboxRecoveryKeyCache;
use bba_proto::{IdKind, SealedInboxItemDto, parse_typed_id};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// A burn-on-read message protected in `<mls-state>.burned-watch.enc`: group and event ID.
pub(crate) type BurnedMessage = (String, String);

/// What a dead-letter row keeps of a message this device decrypted, sealed with its own keystore.
pub(crate) struct KeptMessage {
    pub group_id: Option<String>,
    pub msg_id: Option<String>,
    pub sender_agent_id: Option<String>,
    /// Empty for a message that `[post_decrypt]` quarantined.
    pub text_parts: Vec<String>,
    /// What the hook gets again on a replay.
    pub payload: Value,
    /// `[post_decrypt]` failed to run, so a replay has to screen the message first.
    pub screening_pending: bool,
}

/// Whose copies these are and where they are. Shared with the blocking workers.
struct Account {
    opts: GlobalOpts,
    ks: LocalKeystoreState,
    pass: Zeroizing<Vec<u8>>,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    dlq_path: PathBuf,
    mls_path: PathBuf,
}

impl Account {
    fn recovery(&self, now_ms: u64) -> InboxRecoveryContext<'_> {
        InboxRecoveryContext {
            keystore_path: &self.opts.keystore_path,
            passphrase: &self.pass,
            agent_id: &self.agent_id,
            device_id: &self.device_id,
            trusted_origin: &self.trusted_origin,
            now_ms,
        }
    }
}

pub(crate) struct DeliveryStore {
    /// The command, as it names itself on stderr.
    command: &'static str,
    account: Arc<Account>,
    /// The key of the dead-letter copies and of the burn-on-read protection.
    copy_key: InboxRecoveryKeyCache,
    /// The key of the inbox recovery file, which has its own salt.
    recovery_key: InboxRecoveryKeyCache,
    old_rows_upgraded: bool,
    /// Event ID and route of the messages whose sealed row is on disk before their hook is called.
    set_aside: HashMap<String, String>,
}

impl DeliveryStore {
    pub(crate) fn new(
        command: &'static str,
        opts: &GlobalOpts,
        ks: &LocalKeystoreState,
        pass: &[u8],
        (agent_id, device_id): (&str, &str),
        dlq_path: &Path,
    ) -> Self {
        let account = Account {
            opts: opts.clone_for_background_task(),
            ks: ks.clone(),
            pass: Zeroizing::new(pass.to_vec()),
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            trusted_origin: ks.trusted_origin_str().map_or_else(
                || crate::keystore::normalize_server_origin(&opts.server_url),
                str::to_string,
            ),
            dlq_path: dlq_path.to_path_buf(),
            mls_path: crate::mls_state::resolve_mls_state_path(
                opts.mls_state_path.as_deref(),
                &opts.keystore_path,
            ),
        };
        Self {
            command,
            account: Arc::new(account),
            copy_key: InboxRecoveryKeyCache::default(),
            recovery_key: InboxRecoveryKeyCache::default(),
            old_rows_upgraded: false,
            set_aside: HashMap::new(),
        }
    }

    pub(crate) fn dlq_path(&self) -> &Path {
        &self.account.dlq_path
    }

    /// Replace the body of `row` with a sealed copy of `kept`. On an error the row is unchanged.
    pub(crate) async fn seal_copy(
        &mut self,
        row: &mut WatchDlqEntry,
        kept: KeptMessage,
    ) -> Result<(), CliError> {
        let copy = DlqMlsCopy {
            origin: normalize_origin_key(&row.server_url),
            agent_id: row.agent_id.clone(),
            device_id: row.device_id.clone(),
            event_id: row.event_id.clone(),
            route: row.route.clone(),
            lane: row.lane.clone(),
            group_id: kept.group_id,
            msg_id: kept.msg_id,
            sender_agent_id: kept.sender_agent_id,
            text_parts: kept.text_parts,
            payload: kept.payload,
            deadlines: DlqCopyDeadlines::of(row),
            screening_pending: kept.screening_pending,
        };
        let account = Arc::clone(&self.account);
        row.fenced_body = run_blocking_with_cache(
            "seal dead-letter copy",
            Some(&mut self.copy_key),
            |err| err,
            move |cache| copy.seal(&account.pass, cache),
        )
        .await?;
        row.mls_replay = Some(DlqMlsReplay::LocalSealed);
        row.prompt_injection_warnings.clear();
        Ok(())
    }

    /// Upgrade the rows that hgy 0.1.9 left, once in a run. `mark_file`: also when there are none,
    /// so that a later row without sealed deadlines is refused.
    async fn upgrade_old_rows(
        &mut self,
        now_ms: u64,
        server_now_ms: Option<u64>,
        mark_file: bool,
    ) -> Result<(), String> {
        if self.old_rows_upgraded {
            return Ok(());
        }
        crate::hooks_state::upgrade_legacy_v019_sealed_item_rows_if_needed_async(
            &self.account.dlq_path,
            &self.account.opts.server_url,
            &self.account.agent_id,
            &self.account.device_id,
            &self.account.pass,
            now_ms,
            server_now_ms,
            mark_file,
            Some(&mut self.copy_key),
        )
        .await?;
        self.old_rows_upgraded = true;
        Ok(())
    }

    /// Upgrade them when a stream opens, but only when the file holds some.
    pub(crate) async fn upgrade_old_rows_if_any(
        &mut self,
        now_ms: u64,
        server_now_ms: u64,
    ) -> Result<(), String> {
        let any = !self.old_rows_upgraded
            && crate::hooks_state::watch_dlq_needs_legacy_sealed_item_upgrade_async(
                &self.account.dlq_path,
                &self.account.opts.server_url,
                &self.account.agent_id,
                &self.account.device_id,
            )
            .await
            .unwrap_or(false);
        if any {
            self.upgrade_old_rows(now_ms, Some(server_now_ms), false)
                .await?;
        }
        Ok(())
    }

    /// Seal the deadlines of a row that keeps the sealed envelope, so that a changed row can't
    /// outlive them. Any other row is left as it is. A failed seal is only printed.
    ///
    /// # Errors
    /// The rows that hgy 0.1.9 left could not be upgraded. The new row must not be written then:
    /// it would make them unreadable.
    pub(crate) async fn seal_deadlines(
        &mut self,
        row: &mut WatchDlqEntry,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) -> Result<(), String> {
        if !matches!(
            row.mls_replay,
            Some(DlqMlsReplay::SealedItem {
                deadlines_seal: None
            })
        ) {
            return Ok(());
        }
        self.upgrade_old_rows(now_ms, server_now_ms, true).await?;
        let account = Arc::clone(&self.account);
        let to_seal = row.clone();
        match run_blocking_with_cache(
            "seal dead-letter deadlines",
            Some(&mut self.copy_key),
            |err| err,
            move |cache| DlqSealedItemAuth::seal_for(&to_seal, &account.pass, cache),
        )
        .await
        {
            Ok(blob) => {
                row.mls_replay = Some(DlqMlsReplay::SealedItem {
                    deadlines_seal: Some(blob),
                });
            }
            Err(err) => crate::cli_eprintln!(
                "{}: could not seal dead-letter deadlines for {}: {}",
                self.command,
                row.event_id,
                err.body.message
            ),
        }
        Ok(())
    }

    /// The group whose keys decrypt a burn-on-read message. `None`: there is nothing to protect.
    /// Existence of `mls-state.enc` is checked inside the blocking worker so non-burned items
    /// return early without disk I/O on the async executor.
    fn burned_group_id(item: &SealedInboxItemDto) -> Option<String> {
        item.context_id
            .clone()
            .filter(|_| item.burned_on_read == Some(true))
            .filter(|g| parse_typed_id(IdKind::Channel, g).is_ok())
    }

    /// Protect a burn-on-read message whose row keeps the sealed envelope, so that a read in
    /// another `hgy` can't use up its key before the hook has it.
    pub(crate) async fn protect_burned(
        &mut self,
        row: &WatchDlqEntry,
        item: &SealedInboxItemDto,
        group_msg_id: Option<String>,
    ) -> Result<Option<BurnedMessage>, String> {
        let Some(group_id) = Self::burned_group_id(item)
            .filter(|_| matches!(row.mls_replay, Some(DlqMlsReplay::SealedItem { .. })))
        else {
            return Ok(None);
        };
        let now_ms = now_unix_ms();
        let entry = BurnedWatchSpoolEntry {
            channel_id: group_id.clone(),
            event_id: item.event_id.clone(),
            group_msg_id,
            retain_until_ms: row
                .retain_until_ms
                .unwrap_or_else(|| now_ms.saturating_add(INBOX_RECOVERY_TTL_MS)),
            server_retain_until_ms: row.server_retain_until_ms,
            item: item.clone(),
        };
        let account = Arc::clone(&self.account);
        let protected = run_blocking_with_cache(
            "protect burn-on-read message",
            Some(&mut self.copy_key),
            |err| err.body.message,
            move |cache| {
                // When this device has no `mls-state.enc`, only its keys could move on, so there
                // is nothing to protect.
                if std::fs::symlink_metadata(&account.mls_path).is_err() {
                    return Ok(false);
                }
                crate::mls_state::append_burned_watch_spool_entry(
                    &account.mls_path,
                    &account.pass,
                    &account.agent_id,
                    &account.device_id,
                    &account.trusted_origin,
                    entry,
                    now_ms,
                    cache,
                )?;
                Ok(true)
            },
        )
        .await?;
        Ok(protected.then_some((group_id, item.event_id.clone())))
    }

    /// The sealed `row` of a protected message is on disk. [`Self::release_burned`] removes it.
    pub(crate) fn remember_set_aside(&mut self, row: &WatchDlqEntry) {
        self.set_aside
            .insert(row.event_id.clone(), row.route.clone());
    }

    /// The text of `message` is in a row of its own now, so the sealed row that was set aside for it
    /// goes. Any other message stays protected, because its row needs that.
    pub(crate) async fn release_set_aside(&mut self, message: BurnedMessage) {
        if self.set_aside.contains_key(&message.1) {
            self.release_burned(vec![message]).await;
        }
    }

    /// End the protection of messages that arrived or expired.
    pub(crate) async fn release_burned(&mut self, messages: Vec<BurnedMessage>) {
        if messages.is_empty() {
            return;
        }
        // The row first: without its protected copy, a replay would send it without the text.
        for (_, event_id) in &messages {
            if let Some(route) = self.set_aside.remove(event_id)
                && let Err(err) = self.retire_earlier_row(&route, event_id).await
            {
                crate::cli_eprintln!(
                    "{}: could not remove the dead-letter row of {event_id}, so a replay sends it again: {err}",
                    self.command
                );
            }
        }
        let event_ids: HashSet<String> = messages.iter().map(|(_, eid)| eid.clone()).collect();
        let account = Arc::clone(&self.account);
        let _ = run_blocking_with_cache(
            "release burn-on-read messages",
            Some(&mut self.copy_key),
            |err| err,
            move |cache| {
                crate::mls_state::remove_burned_watch_spool_entries(
                    &account.mls_path,
                    &account.pass,
                    &account.agent_id,
                    &account.device_id,
                    &account.trusted_origin,
                    &event_ids,
                    now_unix_ms(),
                    cache,
                );
                Ok(())
            },
        )
        .await;
        // A `hgy dm read` or `hgy group read` that ran during the hook call may have taken the copy
        // into `mls-state.enc`. Wait only briefly: another command can hold its lock for seconds.
        MlsSession::drain_burned_watch_kept_entries_async(
            &self.account.opts,
            &self.account.ks,
            &self.account.pass,
            &messages,
            Some(Duration::from_millis(250)),
        )
        .await;
    }

    /// Check that `<mls-state>.burned-watch.enc` can be used, before a stream uses up a
    /// burn-on-read message. A file of another account beside that account's own `mls-state.enc`
    /// is no problem: this account then has no MLS state there and protects nothing.
    pub(crate) async fn check_burned_protection(&mut self) -> Result<(), String> {
        let account = Arc::clone(&self.account);
        let checked = run_blocking_with_cache(
            "check burn-on-read protection",
            Some(&mut self.copy_key),
            |err| BurnedSpoolError::Other(err.body.message),
            move |cache| {
                crate::mls_state::preflight_burned_watch_spool(
                    &account.mls_path,
                    &account.pass,
                    &account.agent_id,
                    &account.device_id,
                    &account.trusted_origin,
                    now_unix_ms(),
                    cache,
                )
            },
        )
        .await;
        let Err(err) = checked else {
            return Ok(());
        };
        let of_other_account = matches!(err, BurnedSpoolError::OtherDeviceOrOrigin(_))
            && MlsSession::with_existing_async(
                &self.account.opts,
                &self.account.ks,
                &self.account.pass,
                None,
                "check who owns the MLS state",
                |_session, _pass| Ok(()),
            )
            .await
            .is_err_and(|e| crate::mls_state::is_mls_state_of_other_device_or_origin(&e));
        if of_other_account {
            return Ok(());
        }
        Err(err.to_string())
    }

    /// Protect a burn-on-read message that a mute holds back, so that
    /// `hgy inbox --include-filtered` can still decrypt it. Returns whether it is protected now.
    pub(crate) async fn protect_suppressed(
        &mut self,
        item: &SealedInboxItemDto,
        group_msg_id: Option<String>,
        (retain_until_ms, server_retain_until_ms): (u64, Option<u64>),
        now_ms: u64,
    ) -> Result<bool, String> {
        let Some(group_id) =
            Self::burned_group_id(item).filter(|_| crate::inbox_decrypt::is_mls_inbox_item(item))
        else {
            return Ok(false);
        };
        let entry = BurnedWatchSpoolEntry {
            channel_id: group_id,
            event_id: item.event_id.clone(),
            group_msg_id,
            retain_until_ms,
            server_retain_until_ms,
            item: item.clone(),
        };
        let account = Arc::clone(&self.account);
        let protected = run_blocking_with_cache(
            "protect suppressed burn-on-read message",
            Some(&mut self.copy_key),
            |err| err.body.message,
            move |cache| {
                // When this device has no `mls-state.enc`, only its keys could move on, so there
                // is nothing to protect.
                if std::fs::symlink_metadata(&account.mls_path).is_err() {
                    return Ok(false);
                }
                crate::mls_state::append_burned_watch_spool_filtered_entry(
                    &account.mls_path,
                    &account.pass,
                    &account.agent_id,
                    &account.device_id,
                    &account.trusted_origin,
                    entry,
                    now_ms,
                    cache,
                )?;
                Ok(true)
            },
        )
        .await?;
        Ok(protected)
    }

    /// Undo [`Self::protect_suppressed`].
    pub(crate) async fn release_suppressed(&mut self, event_id: &str) {
        let event_ids = HashSet::from([event_id.to_string()]);
        let account = Arc::clone(&self.account);
        let _ = run_blocking_with_cache(
            "release suppressed burn-on-read message",
            Some(&mut self.copy_key),
            |err| err,
            move |cache| {
                crate::mls_state::remove_burned_watch_spool_filtered_entries(
                    &account.mls_path,
                    &account.pass,
                    &account.agent_id,
                    &account.device_id,
                    &account.trusted_origin,
                    &event_ids,
                    now_unix_ms(),
                    cache,
                );
                Ok(())
            },
        )
        .await;
    }

    /// Check that the inbox recovery file can be read, and written when `for_writing`.
    pub(crate) async fn check_recovery(
        &mut self,
        lane: &str,
        for_writing: bool,
    ) -> Result<InboxRecoveryPreflight, CliError> {
        preflight_inbox_recovery_cached_async(
            &self.account.recovery(now_unix_ms()),
            lane,
            None,
            false,
            for_writing,
            Some(&mut self.recovery_key),
        )
        .await
    }

    /// Keep an item in the inbox recovery file.
    pub(crate) async fn keep_for_recovery(
        &mut self,
        item: &SealedInboxItemDto,
        reason: &str,
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) -> Result<SaveRecoveryOutcome, CliError> {
        save_suppressed_inbox_items_with_cursors_cached_async(
            &self.account.recovery(now_ms),
            &[(item.clone(), reason.to_string(), Vec::new())],
            server_now_ms,
            Some(&mut self.recovery_key),
        )
        .await
    }

    /// Apply the deadlines seen in `observed` to the recovery file, and drop what expired.
    pub(crate) async fn tighten_recovery(
        &mut self,
        observed: &[(String, Option<bool>, u64)],
        now_ms: u64,
        server_now_ms: Option<u64>,
    ) -> Result<(), CliError> {
        tighten_existing_recovered_inbox_deadlines_cached_async(
            &self.account.recovery(now_ms),
            observed,
            server_now_ms,
            Some(&mut self.recovery_key),
        )
        .await
        .map(|_| ())
    }

    /// Remove every copy of a quarantined message that a replay or a read could still show.
    pub(crate) async fn retire_quarantined(
        &mut self,
        target: QuarantinedDeliveryTarget,
        server_now_ms: Option<u64>,
    ) -> Result<(), CliError> {
        let ctx = QuarantineRetireContext {
            dlq_path: &self.account.dlq_path,
            mls_ctx: Some((&self.account.opts, &self.account.ks)),
            server_url: &self.account.opts.server_url,
            trusted_origin: &self.account.trusted_origin,
            agent_id: &self.account.agent_id,
            device_id: &self.account.device_id,
            passphrase: &self.account.pass,
            now_ms: now_unix_ms(),
            server_now_ms,
        };
        retire_quarantined_deliveries_async(&ctx, &[target], Some(&mut self.copy_key)).await
    }

    /// Remove the row that an earlier try left for the same message.
    pub(crate) async fn retire_earlier_row(
        &self,
        route: &str,
        event_id: &str,
    ) -> Result<(), String> {
        crate::hooks_state::retire_dlq_sealed_item_rows_for_delivery_async(
            &self.account.dlq_path,
            &self.account.opts.server_url,
            &self.account.agent_id,
            &self.account.device_id,
            route,
            event_id,
        )
        .await
        .map(|_| ())
    }
}
