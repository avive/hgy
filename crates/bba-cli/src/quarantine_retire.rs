//! Single canonical quarantine-retirement helper invoked whenever `[post_decrypt]` accepts an
//! explicit quarantine verdict (`quarantined && !hook_failed`) across `hgy inbox`,
//! `hgy inbox --run-hooks`, `hgy watch`, `hgy watch --replay-dlq`, and direct `dm`/`group`/`feed`
//! reads.
//!
//! Enforces one rule across every local store, atomically or fail-closed:
//! 1. `watch-dlq.jsonl`: atomically persist any notice-only `LocalSealed` replacement row and
//!    retire every replayable `SealedItem`, `GroupCache`, or plaintext/unscreened `LocalSealed`
//!    copy of the same delivery across all routes, while keeping notice-only `LocalSealed` rows.
//! 2. `<mls-state>.burned-watch.enc`: remove matching watch and filtered spool entries for that
//!    delivery (before cleaning `mls-state.enc` so a concurrent read cannot re-absorb them).
//! 3. `inbox-filtered-recovery.enc`: drain matching `unstaged_burned` delivery-retry copies
//!    (before cleaning `mls-state.enc` so a concurrent read cannot re-import them), leaving every
//!    unrelated filtered/muted delivery untouched.
//! 4. `mls-state.enc`: remove matching `hgy-watch-burned`, `hgy-inbox-burned`,
//!    `hgy-inbox-burned-filtered`, non-staged kept rows, and `cached_messages` entries.

use crate::GlobalOpts;
use crate::blocking_io::run_blocking_with_cache;
use crate::hooks_state::{
    QuarantinedDlqTarget, WatchDlqEntry, retire_replayable_dlq_rows_for_quarantine,
};
use crate::keystore::LocalKeystoreState;
use crate::mls_sync::MlsSession;
use bba_proto::{ErrorCode, IdKind, parse_typed_id};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// One delivery whose `[post_decrypt]` verdict was an explicit quarantine
/// (`quarantined && !hook_failed`).
#[derive(Debug, Clone)]
pub(crate) struct QuarantinedDeliveryTarget {
    /// Inbox event ID (or group/DM message ID when originating from a direct group/DM/feed read).
    pub event_id: String,
    /// Optional group/DM message (`evt_...`) ID when known (may equal `event_id` on direct
    /// group/DM/feed reads so inbox-keyed stores match by `msg_id`).
    pub group_msg_id: Option<String>,
    /// Optional notice-only DLQ `entry_id` already on disk to preserve.
    pub keep_dlq_entry_id: Option<String>,
    /// Optional notice-only `LocalSealed` DLQ row to persist atomically in the same DLQ lock
    /// acquisition that retires every superseded replayable row for this delivery.
    pub persist_notice_dlq_entry: Option<Box<WatchDlqEntry>>,
    /// When `true`, leave `hgy-inbox-burned*` in `mls-state.enc` and `unstaged_burned` in
    /// `inbox-filtered-recovery.enc` intact until stdout flushes (used strictly when plain
    /// `hgy inbox` failed to flush stdout so a follow-up read can still display the notice).
    pub defer_inbox_kept_until_stdout_flush: bool,
}

impl QuarantinedDeliveryTarget {
    /// Construct a standard immediate quarantine-retirement target retiring every store copy.
    #[must_use]
    pub(crate) fn immediate(event_id: String, group_msg_id: Option<String>) -> Self {
        let valid_group_msg_id = group_msg_id.filter(|m| parse_typed_id(IdKind::Event, m).is_ok());
        Self {
            event_id,
            group_msg_id: valid_group_msg_id,
            keep_dlq_entry_id: None,
            persist_notice_dlq_entry: None,
            defer_inbox_kept_until_stdout_flush: false,
        }
    }
}

/// Shared identity, path, and clock context for [`retire_quarantined_deliveries`].
pub(crate) struct QuarantineRetireContext<'a> {
    pub dlq_path: &'a Path,
    pub mls_ctx: Option<(&'a GlobalOpts, &'a LocalKeystoreState)>,
    pub server_url: &'a str,
    pub trusted_origin: &'a str,
    pub agent_id: &'a str,
    pub device_id: &'a str,
    pub passphrase: &'a [u8],
    pub now_ms: u64,
    pub server_now_ms: Option<u64>,
}

/// Owned copy of [`QuarantineRetireContext`] moved into the blocking worker.
struct OwnedQuarantineRetireContext {
    dlq_path: PathBuf,
    mls_ctx: Option<(GlobalOpts, LocalKeystoreState)>,
    server_url: String,
    trusted_origin: String,
    agent_id: String,
    device_id: String,
    passphrase: Zeroizing<Vec<u8>>,
    now_ms: u64,
    server_now_ms: Option<u64>,
}

impl QuarantineRetireContext<'_> {
    fn to_owned_ctx(&self) -> OwnedQuarantineRetireContext {
        OwnedQuarantineRetireContext {
            dlq_path: self.dlq_path.to_path_buf(),
            mls_ctx: self
                .mls_ctx
                .map(|(o, k)| (o.clone_for_background_task(), k.clone())),
            server_url: self.server_url.to_string(),
            trusted_origin: self.trusted_origin.to_string(),
            agent_id: self.agent_id.to_string(),
            device_id: self.device_id.to_string(),
            passphrase: Zeroizing::new(self.passphrase.to_vec()),
            now_ms: self.now_ms,
            server_now_ms: self.server_now_ms,
        }
    }
}

impl OwnedQuarantineRetireContext {
    fn as_ctx(&self) -> QuarantineRetireContext<'_> {
        QuarantineRetireContext {
            dlq_path: &self.dlq_path,
            mls_ctx: self.mls_ctx.as_ref().map(|(o, k)| (o, k)),
            server_url: &self.server_url,
            trusted_origin: &self.trusted_origin,
            agent_id: &self.agent_id,
            device_id: &self.device_id,
            passphrase: &self.passphrase,
            now_ms: self.now_ms,
            server_now_ms: self.server_now_ms,
        }
    }
}

/// Async variant of [`retire_quarantined_deliveries`] running all four local encrypted-store
/// updates off Tokio worker threads while preserving the caller's single
/// [`bba_crypto::InboxRecoveryKeyCache`].
pub(crate) async fn retire_quarantined_deliveries_async(
    ctx: &QuarantineRetireContext<'_>,
    targets: &[QuarantinedDeliveryTarget],
    cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
) -> Result<(), crate::CliError> {
    if targets.is_empty() {
        return Ok(());
    }
    let owned = ctx.to_owned_ctx();
    let targets = targets.to_vec();
    run_blocking_with_cache(
        "retire quarantined deliveries",
        cache,
        |err| err,
        move |cache| retire_quarantined_deliveries(&owned.as_ctx(), &targets, cache),
    )
    .await
}

/// Retire every replayable copy of `targets` across `watch-dlq.jsonl`,
/// `<mls-state>.burned-watch.enc`, `inbox-filtered-recovery.enc` (`unstaged_burned`), and
/// `mls-state.enc`. Fails closed if any store fails to verify, lock, or update.
pub(crate) fn retire_quarantined_deliveries(
    ctx: &QuarantineRetireContext<'_>,
    targets: &[QuarantinedDeliveryTarget],
    mut cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
) -> Result<(), crate::CliError> {
    if targets.is_empty() {
        return Ok(());
    }

    // 1. `watch-dlq.jsonl`: atomically persist any notice-only replacement row and retire every
    //    superseded `SealedItem`, `GroupCache`, and plaintext/unscreened `LocalSealed` row.
    let dlq_targets: Vec<QuarantinedDlqTarget> = targets
        .iter()
        .map(|t| QuarantinedDlqTarget {
            event_id: t.event_id.clone(),
            group_msg_id: t.group_msg_id.clone(),
            keep_entry_id: t.keep_dlq_entry_id.clone(),
            persist_notice_entry: t.persist_notice_dlq_entry.clone(),
        })
        .collect();
    retire_replayable_dlq_rows_for_quarantine(
        ctx.dlq_path,
        ctx.server_url,
        ctx.agent_id,
        ctx.device_id,
        ctx.passphrase,
        &dlq_targets,
        ctx.now_ms,
        ctx.server_now_ms,
        cache.as_deref_mut(),
    )
    .map_err(|e| {
        crate::CliError::local(
            ErrorCode::InternalError,
            format!("failed retiring quarantined replayable DLQ rows: {e}"),
        )
    })?;

    let Some((opts, ks)) = ctx.mls_ctx else {
        return Ok(());
    };

    let mut all_ids: HashSet<String> = HashSet::new();
    let mut immediate_ids: HashSet<String> = HashSet::new();
    let mut deferred_inbox_ids: HashSet<String> = HashSet::new();
    for target in targets {
        all_ids.insert(target.event_id.clone());
        if let Some(ref gmid) = target.group_msg_id {
            all_ids.insert(gmid.clone());
        }
        if target.defer_inbox_kept_until_stdout_flush {
            deferred_inbox_ids.insert(target.event_id.clone());
            if let Some(ref gmid) = target.group_msg_id {
                deferred_inbox_ids.insert(gmid.clone());
            }
        } else {
            immediate_ids.insert(target.event_id.clone());
            if let Some(ref gmid) = target.group_msg_id {
                immediate_ids.insert(gmid.clone());
            }
        }
    }

    let mls_path = crate::mls_state::resolve_mls_state_path(
        opts.mls_state_path.as_deref(),
        &opts.keystore_path,
    );

    // 2. `<mls-state>.burned-watch.enc`: remove matching watch and filtered spool entries before
    //    touching `mls-state.enc` so a concurrent read cannot re-absorb them.
    if let Err(err) = crate::mls_state::remove_burned_watch_spool_entries_both_strict(
        &mls_path,
        ctx.passphrase,
        ctx.agent_id,
        ctx.device_id,
        ctx.trusted_origin,
        &all_ids,
        &all_ids,
        ctx.now_ms,
        cache.as_deref_mut(),
    ) {
        let paired_foreign_mls = matches!(
            err,
            crate::mls_state::BurnedSpoolError::OtherDeviceOrOrigin(_)
        ) && matches!(
            MlsSession::open_if_exists(opts, ks, ctx.passphrase),
            Err(ref mls_err)
                if crate::mls_state::is_mls_state_of_other_device_or_origin(mls_err)
        );
        if !paired_foreign_mls {
            return Err(crate::CliError::local(
                ErrorCode::InternalError,
                format!("failed retiring quarantined burned-watch spool entries: {err}"),
            ));
        }
    }

    // 3. `inbox-filtered-recovery.enc`: drain matching `unstaged_burned` delivery-retry copies
    //    (leaving every unrelated filtered/muted delivery intact) before cleaning `mls-state.enc`
    //    so a concurrent read cannot re-import them.
    if !immediate_ids.is_empty() && !ctx.device_id.is_empty() {
        let (rec_path, _) =
            crate::inbox_recovery::resolve_inbox_recovery_paths(&opts.keystore_path);
        let rec_exists = match std::fs::symlink_metadata(&rec_path) {
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Ok(_) => true,
            Err(e) => {
                return Err(crate::CliError::local(
                    ErrorCode::InternalError,
                    format!(
                        "failed inspecting encrypted inbox recovery {} during quarantine retirement: {e}",
                        rec_path.display()
                    ),
                ));
            }
        };
        if rec_exists {
            let rec_ctx = crate::inbox_recovery::InboxRecoveryContext {
                keystore_path: &opts.keystore_path,
                passphrase: ctx.passphrase,
                agent_id: ctx.agent_id,
                device_id: ctx.device_id,
                trusted_origin: ctx.trusted_origin,
                now_ms: ctx.now_ms,
            };
            crate::inbox_recovery::drain_quarantined_delivery_retry_inbox_items_cached(
                &rec_ctx,
                &immediate_ids,
                ctx.server_now_ms,
                cache,
            )?;
        }
    }

    // 4. `mls-state.enc`: retire matching `hgy-watch-burned`, `hgy-inbox-burned`,
    //    `hgy-inbox-burned-filtered`, non-staged kept entries, and `cached_messages`.
    match MlsSession::open_if_exists(opts, ks, ctx.passphrase) {
        Ok(Some(mut session)) => {
            let mut mutated = false;
            if !immediate_ids.is_empty()
                && crate::mls_state::remove_quarantined_mls_entries(
                    &mut session.state,
                    &immediate_ids,
                    false,
                )
            {
                mutated = true;
            }
            if !deferred_inbox_ids.is_empty()
                && crate::mls_state::remove_quarantined_mls_entries(
                    &mut session.state,
                    &deferred_inbox_ids,
                    true,
                )
            {
                mutated = true;
            }
            if mutated {
                session.save_core_only(ctx.passphrase)?;
            }
        }
        Ok(None) => {}
        Err(err) if crate::mls_state::is_mls_state_of_other_device_or_origin(&err) => {}
        Err(err) => return Err(err),
    }

    Ok(())
}
