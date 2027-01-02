//! Per-group FIFO outbox draining for `hgy group log add`, `hgy group log`, other `hgy group`
//! commands, and `hgy inbox`.
//!
//! Durability and ordering invariants:
//! - Every `hgy group log add` persists `{ entry_nonce, salt, text }` to `<grp_id>.log-outbox.enc`
//!   under `.bba-mls-state.lock` BEFORE attempting any network send.
//! - Entries drain oldest-first (FIFO) through [`super::seal_sign_and_post_log_entry`], which owns
//!   `max_entry_chars` negotiation and `413` recount-and-retry in one place.
//! - Only a verified Hyperground API error outside the auth ceremony with HTTP status `400`
//!   (excluding `INVALID_INPUT` hint `signed_at_ms_stale`), `402`, `403`, `404`, or `413` removes
//!   an entry permanently and reports its whole text; every other error (`401`, `426`, `429`,
//!   `5xx`, proxy HTML, auth ceremony errors, network/timeout, `signed_at_ms_stale`) keeps the
//!   entry in the outbox and stops draining that group so FIFO order holds.
//! - After a permanently refused entry is popped, draining continues with the next waiting entry
//!   in that group.
//! - On state-bundle-managed devices, draining NEVER advances a group's MLS epoch; entries wait
//!   until `hgy group read <grp> --unread` advances the epoch and drains them.
//! - In `hgy inbox` and bare `hgy group sync-mls`, draining runs strictly at each group's current
//!   epoch, silently skips any waiting queue for a group this device currently has no MLS keys for,
//!   and stops draining all remaining groups after the first network failure or timeout.

use super::verify::format_utc_ymd_hm;
use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _};
use crate::cmd_channel::sanitize_single_line_warning;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::hooks_runtime::now_unix_ms;
use crate::mls_state::{
    GroupLogOutboxEntry, any_device_has_any_group_log_outbox_fast,
    any_device_has_group_log_outbox_fast, has_group_log_outbox_fast,
    list_group_log_outbox_ids_fast, resolve_mls_state_path,
};
use crate::mls_sync::{
    BootstrapPolicy, CatchUpOptions, CommitCatchUpMode, MlsSession, PACK_BUNDLE_TAIL,
    UNPACK_BUNDLE_TAIL,
};
use crate::{GlobalOpts, print_json};
use bba_crypto::{MlsGroup, random_bytes};
use bba_proto::{
    AddGroupLogEntryResponseDto, ErrorCode, GROUP_LOG_ENTRY_NONCE_BYTES, GROUP_LOG_SALT_BYTES,
    IdKind, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::io::Write as _;

/// Maximum send tries across `409 CONFLICT` MLS epoch changes for one entry in one command before
/// keeping the entry in the outbox.
pub(crate) const MAX_LOG_EPOCH_CONFLICT_TRIES: usize = 3;

/// Maximum send tries across `409 NONCE_REPLAYED` (`client_nonce` replay) for one entry in one
/// command while keeping the same `entry_nonce` and `salt`.
pub(crate) const MAX_LOG_NONCE_REPLAY_TRIES: usize = 3;

/// Controls whether draining may catch up MLS commits on a non-bundle device when the server is
/// ahead of this device's local epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboxDrainMode {
    /// Primary `hgy group log add`: on non-bundle devices, may adopt Welcomes/catch up commits
    /// (`MergeAll`) on `409 CONFLICT` up to [`MAX_LOG_EPOCH_CONFLICT_TRIES`] tries in one command.
    ActiveLogAdd,
    /// Background drain after another group-targeted `hgy group <subcommand>`: on non-bundle
    /// devices, may merge ordinary commits (`allow_external_commit = false`) on `409 CONFLICT`;
    /// never touches groups this device currently holds no local MLS keys for.
    GroupSubcommand,
    /// Pre-leave drain inside `hgy group leave`: behaves like [`Self::GroupSubcommand`] while
    /// still a member, except permanent server refusals keep entries in `<grp_id>.log-outbox.enc`
    /// so `group leave` writes and flushes them through checked stdout before deleting the local
    /// copy. A definitive `413` whose `max_entry_chars` the entry exceeds leaves that entry on
    /// disk while continuing to send shorter waiting entries behind it; group-wide refusals
    /// (`402`/`403`/`404`) and transient errors stop the drain.
    BeforeLeave,
    /// `hgy inbox` and bare `hgy group sync-mls`: never advances a group's MLS epoch and silently
    /// skips groups this device currently has no local MLS keys for.
    CurrentEpochOnly,
}

/// Reason an entry stayed queued in `<grp_id>.log-outbox.enc` instead of landing immediately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OutboxSavedReason {
    Transient,
    ClockSkewStale,
    RetryAtMs {
        retry_after_ms: u64,
        retry_at_ms: u64,
    },
    BundleReadUnreadFirst,
    BundlePackUnconfirmedEpoch,
    UnsettledRemovalCommit {
        settlement_hint: Option<String>,
    },
}

impl OutboxSavedReason {
    /// Format the single shared next-step text reused by `hgy group log add` and the waiting-entry
    /// note on `hgy group log`'s title line so every reason names a real command in one place.
    pub(crate) fn format_next_step(
        &self,
        channel_id: &str,
        count: usize,
        bundle_managed: bool,
        cmd_globals: &ResolvedCommandGlobals,
    ) -> String {
        let pack_cmd = cmd_globals.format_cmd(PACK_BUNDLE_TAIL);
        let unpack_cmd = cmd_globals.format_cmd(UNPACK_BUNDLE_TAIL);
        let read_cmd = cmd_globals.format_cmd(&format!("group read {channel_id} --unread"));
        let log_cmd = cmd_globals.format_cmd(&format!("group log {channel_id}"));
        let (it, the_entry_goes) = if count == 1 {
            ("it", "the entry goes")
        } else {
            ("them", "the entries go")
        };
        let pack_suffix = if bundle_managed {
            format!(" Run {pack_cmd} to keep {it} in your state bundle.")
        } else {
            String::new()
        };
        match self {
            Self::BundleReadUnreadFirst => format!(
                "Run {read_cmd} to send {it}. Run {pack_cmd} to keep {it} in your state bundle."
            ),
            Self::BundlePackUnconfirmedEpoch => format!(
                "This group's newest key isn't in a saved state bundle yet. Run {pack_cmd}, save the bundle, run {unpack_cmd}, and {the_entry_goes} with your next hgy command for this group."
            ),
            Self::UnsettledRemovalCommit { settlement_hint } => {
                let fallback = format!(
                    "run `{}`",
                    cmd_globals.format_cmd(&format!("group sync-mls {channel_id}"))
                );
                let hint = settlement_hint.as_deref().unwrap_or(&fallback);
                format!(
                    "A member removal for {channel_id} is not finished yet; {hint}.{pack_suffix}"
                )
            }
            Self::ClockSkewStale => format!(
                "This computer's clock is more than 5 minutes off. Set it, then run {log_cmd} to retry.{pack_suffix}"
            ),
            Self::RetryAtMs { retry_at_ms, .. } => {
                let utc = format_utc_ymd_hm(*retry_at_ms);
                format!("Run {log_cmd} after {utc} to retry.{pack_suffix}")
            }
            Self::Transient => {
                format!("Run {log_cmd} to retry.{pack_suffix}")
            }
        }
    }
}

/// Summary of entries still waiting in `<grp_id>.log-outbox.enc` after a best-effort drain right
/// before `hgy group log <grp_id>` prints the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WaitingLogOutbox {
    pub count: usize,
    pub reason: OutboxSavedReason,
    pub bundle_managed: bool,
}

impl WaitingLogOutbox {
    pub(crate) fn format_note(
        &self,
        channel_id: &str,
        cmd_globals: &ResolvedCommandGlobals,
    ) -> String {
        let lead = match (&self.reason, self.count) {
            (OutboxSavedReason::Transient, 1) => {
                "1 entry of yours is waiting for confirmation.".to_string()
            }
            (OutboxSavedReason::Transient, n) => {
                format!("{n} entries of yours are waiting for confirmation.")
            }
            (_, 1) => "1 entry of yours is waiting to be sent.".to_string(),
            (_, n) => format!("{n} entries of yours are waiting to be sent."),
        };
        let next_step =
            self.reason
                .format_next_step(channel_id, self.count, self.bundle_managed, cmd_globals);
        format!("{lead} {next_step}")
    }
}

/// Outcome of draining one group's FIFO log outbox.
#[derive(Default)]
pub(crate) struct GroupOutboxDrainReport {
    pub sent_count: usize,
    pub refused_count: usize,
    pub remaining_count: usize,
    pub skipped_no_local_keys: bool,
    pub hit_network_or_timeout: bool,
    pub epoch_advanced: bool,
    pub bundle_managed: bool,
    pub sent_group: Option<MlsGroup>,
    pub target_landed: Option<(AddGroupLogEntryResponseDto, u64)>,
    pub target_refusal: Option<CliError>,
    pub paused_reason: Option<OutboxSavedReason>,
}

impl MlsSession {
    /// Read waiting FIFO log outbox entries for `channel_id` inside a blocking worker.
    pub(crate) async fn read_group_log_outbox_async(
        &self,
        channel_id: &str,
    ) -> Result<Vec<GroupLogOutboxEntry>, CliError> {
        let _ = self.ensure_lock_held()?;
        let outbox = self.group_store.for_worker().group_log_outbox();
        let grp = channel_id.to_string();
        run_blocking("read group log outbox", move || {
            outbox.read_entries(&grp).map_err(CliError::from)
        })
        .await
    }

    /// Append one entry to `<grp_id>.log-outbox.enc` inside a blocking worker.
    pub(crate) async fn enqueue_group_log_outbox_async(
        &self,
        channel_id: &str,
        entry: GroupLogOutboxEntry,
    ) -> Result<usize, CliError> {
        let _ = self.ensure_lock_held()?;
        let outbox = self.group_store.for_worker().group_log_outbox();
        let grp = channel_id.to_string();
        run_blocking("enqueue group log outbox", move || {
            outbox.enqueue(&grp, entry).map_err(CliError::from)
        })
        .await
    }

    /// Remove one entry by `entry_nonce` from `<grp_id>.log-outbox.enc` inside a blocking worker
    /// (unlinking the file once empty).
    pub(crate) async fn remove_group_log_outbox_entry_async(
        &self,
        channel_id: &str,
        entry_nonce: [u8; GROUP_LOG_ENTRY_NONCE_BYTES],
    ) -> Result<bool, CliError> {
        let _ = self.ensure_lock_held()?;
        let outbox = self.group_store.for_worker().group_log_outbox();
        let grp = channel_id.to_string();
        run_blocking("remove group log outbox entry", move || {
            outbox
                .remove_by_nonce(&grp, &entry_nonce)
                .map_err(CliError::from)
        })
        .await
    }

    /// List canonical group IDs with waiting `<grp_id>.log-outbox.enc` files inside a blocking
    /// worker.
    pub(crate) async fn list_group_log_outbox_ids_async(&self) -> Result<Vec<String>, CliError> {
        let _ = self.ensure_lock_held()?;
        let outbox = self.group_store.for_worker().group_log_outbox();
        run_blocking("list group log outboxes", move || {
            outbox.list_group_ids().map_err(CliError::from)
        })
        .await
    }
}

/// Returns `true` strictly for the server's clock-skew refusal (`400 INVALID_INPUT` with hint
/// `signed_at_ms_stale`), which keeps the entry in the outbox so the next try signs it fresh.
pub(crate) fn is_clock_skew_stale_error(err: &CliError) -> bool {
    err.parsed_from_api_error
        && !err.is_from_auth_ceremony()
        && err.server_http_status == Some(400)
        && err.body.code == ErrorCode::InvalidInput
        && err.body.hint.as_deref() == Some("signed_at_ms_stale")
}

/// Returns `true` ONLY when the server permanently refused the log entry itself (`400` other than
/// `signed_at_ms_stale`, `402`, `403`, `404`, or `413`), excluding auth-ceremony errors and
/// unparsed proxy HTML pages.
pub(crate) fn is_permanent_log_refusal(err: &CliError) -> bool {
    if !err.parsed_from_api_error || err.is_from_auth_ceremony() {
        return false;
    }
    match err.server_http_status {
        Some(400) => !is_clock_skew_stale_error(err),
        Some(402 | 403 | 404 | 413) => true,
        _ => false,
    }
}

/// Returns `true` when the server refused this entry with `413 PAYLOAD_TOO_LARGE` carrying a
/// `details.max_entry_chars` cap strictly smaller than `entry_text`, so the entry itself cannot
/// land while shorter entries queued behind it can still be sent before leaving.
fn is_entry_exceeds_group_limit_413(err: &CliError, entry_text: &str) -> bool {
    err.parsed_from_api_error
        && !err.is_from_auth_ceremony()
        && err.server_http_status == Some(413)
        && err.body.code == ErrorCode::PayloadTooLarge
        && err
            .body
            .details
            .as_deref()
            .and_then(|d| d.max_entry_chars)
            .is_some_and(|limit| entry_text.chars().count() > limit as usize)
}

/// Returns `true` for local (non-API, non-HTTP) typed refusals returned while probing MLS group
/// membership when this device holds no local MLS state for the group (`ErrorCode::NotFound` when
/// `GET /v1/groups/{id}/mls/group-info` answered `200 OK` without local keys or a Welcome — an
/// open-group outsider or a member whose home lost its key — or `ErrorCode::KeyCheckFailed` when
/// key/policy verification refused to follow the group).
///
/// Requiring `server_http_status.is_none()` excludes unparsed proxy HTML error pages (such as a
/// gateway HTML `404`), which stay queued as transient failures. Used strictly in the
/// `group_opt.is_none()` `ActiveLogAdd` branch, popping only the current command's `target_nonce`
/// so any earlier waiting entries on disk stay intact.
fn is_local_keyless_group_add_refusal(err: &CliError) -> bool {
    !err.parsed_from_api_error
        && err.server_http_status.is_none()
        && matches!(
            err.body.code,
            ErrorCode::NotFound | ErrorCode::KeyCheckFailed
        )
}

/// Returns `true` when `err` represents a transport/network failure or request timeout rather than
/// an HTTP response from Hyperground (used to stop multi-group drains immediately when offline).
pub(crate) fn is_network_or_timeout_err(err: &CliError) -> bool {
    err.server_http_status.is_none()
        && !err.parsed_from_api_error
        && (err.network_error().is_some()
            || err.is_pre_connect_failure()
            || err.delivery_uncertain
            || matches!(err.body.code, ErrorCode::ServiceUnavailable))
}

fn is_bundle_read_first_error(err: &CliError) -> bool {
    err.body.code == ErrorCode::Conflict
        && matches!(
            err.body.hint.as_deref(),
            Some(
                "unread_messages_first"
                    | "bundle_epoch_changed_reread_before_send"
                    | "bundle_stale_reread_before_send"
            )
        )
}

fn is_bundle_unconfirmed_epoch_error(err: &CliError) -> bool {
    err.body.code == ErrorCode::Conflict
        && err.body.hint.as_deref() == Some("bundle_pack_before_send_new_epoch")
}

fn classify_saved_reason(err: &CliError, bundle_managed: bool) -> OutboxSavedReason {
    if is_clock_skew_stale_error(err) {
        return OutboxSavedReason::ClockSkewStale;
    }
    if bundle_managed && is_bundle_unconfirmed_epoch_error(err) {
        return OutboxSavedReason::BundlePackUnconfirmedEpoch;
    }
    if bundle_managed
        && (is_bundle_read_first_error(err)
            || (err.parsed_from_api_error && err.body.code == ErrorCode::Conflict))
    {
        return OutboxSavedReason::BundleReadUnreadFirst;
    }
    if err.parsed_from_api_error
        && err.body.code == ErrorCode::RateLimited
        && let Some(retry_after_ms) = err.body.retry_after_ms.filter(|&ms| ms > 0)
    {
        return OutboxSavedReason::RetryAtMs {
            retry_after_ms,
            retry_at_ms: now_unix_ms().saturating_add(retry_after_ms),
        };
    }
    OutboxSavedReason::Transient
}

fn format_refusal_base_message(err: &CliError, entry_text: &str) -> String {
    if err.parsed_from_api_error
        && err.body.code == ErrorCode::PayloadTooLarge
        && let Some(new_limit) = err.body.details.as_deref().and_then(|d| d.max_entry_chars)
    {
        return format!(
            "This group's log takes at most {new_limit} characters. Yours has {}.",
            entry_text.chars().count()
        );
    }
    err.body.message.clone()
}

fn attach_full_entry_text_to_error(mut err: CliError, entry_text: &str) -> CliError {
    let base = format_refusal_base_message(&err, entry_text);
    err.body.message = format!("{base}\nEntry text:\n{entry_text}");
    err
}

/// Emit one stderr notice for a permanently refused waiting entry during a background or earlier-
/// FIFO drain, keeping `--json` stdout untouched and emitting valid compact JSON on stderr under
/// `--json`. Always includes the whole entry text.
fn emit_background_refusal_notice(channel_id: &str, err: &CliError, entry_text: &str) {
    let base = format_refusal_base_message(err, entry_text);
    if crate::stderr_out::is_json_mode() {
        let mut extra = serde_json::Map::new();
        extra.insert(
            "event".into(),
            Value::String("group_log_outbox_refused".into()),
        );
        extra.insert("group_id".into(), Value::String(channel_id.to_string()));
        extra.insert("entry_text".into(), Value::String(entry_text.to_string()));
        crate::stderr_out::emit_json_object_with_fields(
            crate::stderr_out::StderrLevel::Warn,
            Some(err.body.code.wire_name()),
            &base,
            err.body.hint.as_deref(),
            extra,
        );
    } else {
        crate::stderr_out::write_raw_line(&format!(
            "hgy group log: dropped waiting entry for {channel_id} ({}: {base})\nEntry text:\n{entry_text}",
            err.body.code.wire_name(),
        ));
    }
}

fn format_saved_message(
    channel_id: &str,
    reason: &OutboxSavedReason,
    bundle_managed: bool,
    cmd_globals: &ResolvedCommandGlobals,
) -> String {
    let lead = match reason {
        OutboxSavedReason::Transient => {
            "Saved locally. Delivery isn't confirmed. Don't add it again."
        }
        OutboxSavedReason::ClockSkewStale
        | OutboxSavedReason::RetryAtMs { .. }
        | OutboxSavedReason::BundleReadUnreadFirst
        | OutboxSavedReason::BundlePackUnconfirmedEpoch
        | OutboxSavedReason::UnsettledRemovalCommit { .. } => {
            "Saved, not sent yet. Don't add it again."
        }
    };
    let next_step = reason.format_next_step(channel_id, 1, bundle_managed, cmd_globals);
    format!("{lead} {next_step}")
}

fn print_queued_add_output(
    opts: &GlobalOpts,
    channel_id: &str,
    reason: &OutboxSavedReason,
    bundle_managed: bool,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(), CliError> {
    let msg = format_saved_message(channel_id, reason, bundle_managed, cmd_globals);
    if opts.json_output {
        let mut obj = json!({
            "group_id": channel_id,
            "queued": true,
            "message": msg,
            "bundle_pack_required": bundle_managed,
        });
        match reason {
            OutboxSavedReason::Transient => {
                obj["reason"] = json!("transient");
            }
            OutboxSavedReason::ClockSkewStale => {
                obj["reason"] = json!("clock_skew_stale");
            }
            OutboxSavedReason::BundleReadUnreadFirst => {
                obj["reason"] = json!("bundle_read_unread_first");
                obj["next_command"] =
                    json!(cmd_globals.format_cmd(&format!("group read {channel_id} --unread")));
            }
            OutboxSavedReason::BundlePackUnconfirmedEpoch => {
                obj["reason"] = json!("bundle_pack_before_send_new_epoch");
                obj["next_command"] = json!(cmd_globals.format_cmd(PACK_BUNDLE_TAIL));
            }
            OutboxSavedReason::UnsettledRemovalCommit { settlement_hint } => {
                let fallback = format!(
                    "run `{}`",
                    cmd_globals.format_cmd(&format!("group sync-mls {channel_id}"))
                );
                obj["reason"] = json!("unsettled_removal_commit");
                obj["hint"] = json!(settlement_hint.as_deref().unwrap_or(&fallback));
            }
            OutboxSavedReason::RetryAtMs {
                retry_after_ms,
                retry_at_ms,
            } => {
                obj["reason"] = json!("rate_limited");
                obj["retry_after_ms"] = json!(retry_after_ms);
                obj["retry_at_ms"] = json!(retry_at_ms);
                obj["retry_at_utc"] = json!(format_utc_ymd_hm(*retry_at_ms));
            }
        }
        print_json(&obj)?;
    } else {
        println!("{msg}");
    }
    let _ = std::io::stdout().flush();
    cmd_globals.warn_if_omitted();
    Ok(())
}

/// Enqueue `clean_body` into `<grp_id>.log-outbox.enc` before any network call, then drain the
/// group's FIFO outbox oldest-first and render the `hgy group log add` result (landed, `Saved.`
/// exit `0`, or permanent refusal with full entry text).
pub(crate) async fn enqueue_and_drain_group_log_add(
    session: &mut MlsSession,
    ctx: &mut Ctx<'_>,
    opts: &GlobalOpts,
    channel_id: &str,
    clean_body: String,
) -> Result<(), CliError> {
    let channel_raw = parse_typed_id(IdKind::Channel, channel_id)?;
    let canon_channel = format_typed_id(IdKind::Channel, channel_raw);
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;

    let entry_nonce = random_bytes::<GROUP_LOG_ENTRY_NONCE_BYTES>().internal_err()?;
    let salt = random_bytes::<GROUP_LOG_SALT_BYTES>().internal_err()?;
    let entry = GroupLogOutboxEntry {
        entry_nonce,
        salt,
        text: clean_body,
    };

    // Persist to the encrypted FIFO outbox BEFORE any network call. When 100 entries already wait,
    // `enqueue` fails closed with `group_log_outbox_full` without writing or dropping anything.
    session
        .enqueue_group_log_outbox_async(&canon_channel, entry)
        .await?;

    let report = drain_group_outbox_with_session(
        session,
        ctx,
        &canon_channel,
        OutboxDrainMode::ActiveLogAdd,
        Some(entry_nonce),
    )
    .await?;

    let result = if let Some((resp, mls_epoch)) = report.target_landed {
        if opts.json_output {
            print_json(&json!({
                "group_id": canon_channel,
                "number": resp.number,
                "created_at_ms": resp.created_at_ms,
                "mls_epoch": mls_epoch,
            }))?;
        } else {
            println!("Added log entry #{} to group {canon_channel}.", resp.number);
        }
        let _ = std::io::stdout().flush();
        Ok(())
    } else if let Some(err) = report.target_refusal {
        Err(err)
    } else {
        let bundle_managed = report.bundle_managed;
        let reason = report.paused_reason.unwrap_or(if bundle_managed {
            OutboxSavedReason::BundleReadUnreadFirst
        } else {
            OutboxSavedReason::Transient
        });
        print_queued_add_output(opts, &canon_channel, &reason, bundle_managed, &cmd_globals)
    };

    if !report.hit_network_or_timeout
        && let Some(ref group) = report.sent_group
    {
        session
            .reseal_group_log_at_current_epoch(ctx, &canon_channel, group)
            .await;
    }
    result
}

/// Drain `<grp_id>.log-outbox.enc` in FIFO order using an already-open [`MlsSession`].
pub(crate) async fn drain_group_outbox_with_session(
    session: &mut MlsSession,
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    mode: OutboxDrainMode,
    target_nonce: Option<[u8; GROUP_LOG_ENTRY_NONCE_BYTES]>,
) -> Result<GroupOutboxDrainReport, CliError> {
    let channel_raw = parse_typed_id(IdKind::Channel, channel_id)?;
    let canon_channel = format_typed_id(IdKind::Channel, channel_raw);
    let mut report = GroupOutboxDrainReport::default();

    let entries = session.read_group_log_outbox_async(&canon_channel).await?;
    if entries.is_empty() {
        return Ok(report);
    }
    report.remaining_count = entries.len();

    let bundle_claim = session.read_bundle_claim().await?;
    let bundle_managed = bundle_claim.is_some();
    report.bundle_managed = bundle_managed;
    let mut group_opt = session.load_channel_group_async(&canon_channel).await?;

    if group_opt.is_none() {
        if mode != OutboxDrainMode::ActiveLogAdd || target_nonce.is_none() {
            // Silently skip a waiting queue for a group this device currently holds no MLS keys
            // for without emitting an error, deleting the queue, or blocking other groups.
            report.skipped_no_local_keys = true;
            return Ok(report);
        }
        if bundle_managed {
            match crate::mls_sync::unread_meta_group_is_empty(ctx, &canon_channel, None).await {
                Ok(_) => {
                    report.paused_reason = Some(OutboxSavedReason::BundleReadUnreadFirst);
                    return Ok(report);
                }
                Err(err) if is_permanent_log_refusal(&err) => {
                    if let Some(nonce) = target_nonce
                        && let Some(target_entry) = entries.iter().find(|e| e.entry_nonce == nonce)
                    {
                        let _ = session
                            .remove_group_log_outbox_entry_async(&canon_channel, nonce)
                            .await?;
                        report.refused_count = report.refused_count.saturating_add(1);
                        report.remaining_count = report.remaining_count.saturating_sub(1);
                        report.target_refusal =
                            Some(attach_full_entry_text_to_error(err, &target_entry.text));
                    }
                    return Ok(report);
                }
                Err(err) => {
                    if is_network_or_timeout_err(&err) {
                        report.hit_network_or_timeout = true;
                    }
                    report.paused_reason = Some(classify_saved_reason(&err, bundle_managed));
                    return Ok(report);
                }
            }
        }
        match session
            .ensure_channel_group_with_policy(
                ctx,
                &canon_channel,
                None,
                BootstrapPolicy::OwnerOnly,
                false,
                CommitCatchUpMode::MergeAll,
                None,
            )
            .await
        {
            Ok((grp, _)) => {
                group_opt = Some(grp);
            }
            Err(err)
                if is_permanent_log_refusal(&err) || is_local_keyless_group_add_refusal(&err) =>
            {
                if let Some(nonce) = target_nonce
                    && let Some(target_entry) = entries.iter().find(|e| e.entry_nonce == nonce)
                {
                    let _ = session
                        .remove_group_log_outbox_entry_async(&canon_channel, nonce)
                        .await?;
                    report.refused_count = report.refused_count.saturating_add(1);
                    report.target_refusal =
                        Some(attach_full_entry_text_to_error(err, &target_entry.text));
                }
                return Ok(report);
            }
            Err(err) => {
                if is_network_or_timeout_err(&err) {
                    report.hit_network_or_timeout = true;
                }
                report.paused_reason = Some(classify_saved_reason(&err, bundle_managed));
                return Ok(report);
            }
        }
    }

    if session.has_pending_commit(&canon_channel)
        && let Err(err) = session
            .refuse_if_unsettled_removal_commit_async(&canon_channel, "group log add")
            .await
    {
        if !err.parsed_from_api_error && err.body.code == ErrorCode::Conflict {
            let settlement_hint = err.body.hint.clone();
            report.paused_reason =
                Some(OutboxSavedReason::UnsettledRemovalCommit { settlement_hint });
            return Ok(report);
        }
        return Err(err);
    }

    if let Some(ref claim) = bundle_claim {
        // Never seal and remove an entry under a newly minted local epoch key that has not yet
        // survived `bundle pack` -> durable save -> `bundle unpack`, or losing the disposable
        // home would leave no durable device able to open that entry.
        if claim.unconfirmed_epoch_groups.contains(&canon_channel) {
            report.paused_reason = Some(OutboxSavedReason::BundlePackUnconfirmedEpoch);
            return Ok(report);
        }
        if session.has_pending_commit(&canon_channel)
            || claim.resync_before_send_groups.contains(&canon_channel)
        {
            report.paused_reason = Some(OutboxSavedReason::BundleReadUnreadFirst);
            return Ok(report);
        }
    }

    let Some(mut group) = group_opt else {
        report.skipped_no_local_keys = true;
        return Ok(report);
    };

    for entry in entries {
        let is_target = target_nonce.is_some_and(|n| n == entry.entry_nonce);
        let mut epoch_tries = 0usize;
        let mut nonce_replay_tries = 0usize;
        let mut stop_group = false;

        loop {
            let send_epoch = group.epoch().as_u64();
            match super::seal_sign_and_post_log_entry(session, ctx, &canon_channel, &group, &entry)
                .await
            {
                Ok(resp) => {
                    session
                        .remove_group_log_outbox_entry_async(&canon_channel, entry.entry_nonce)
                        .await?;
                    report.sent_count = report.sent_count.saturating_add(1);
                    report.remaining_count = report.remaining_count.saturating_sub(1);
                    if is_target {
                        report.target_landed = Some((resp, send_epoch));
                    }
                    break;
                }
                Err(err)
                    if err.parsed_from_api_error
                        && !err.is_from_auth_ceremony()
                        && err.body.code == ErrorCode::NonceReplayed =>
                {
                    nonce_replay_tries += 1;
                    if nonce_replay_tries < MAX_LOG_NONCE_REPLAY_TRIES {
                        continue;
                    }
                    report.paused_reason = Some(OutboxSavedReason::Transient);
                    stop_group = true;
                    break;
                }
                Err(err)
                    if err.parsed_from_api_error
                        && !err.is_from_auth_ceremony()
                        && err.body.code == ErrorCode::Conflict =>
                {
                    if mode == OutboxDrainMode::CurrentEpochOnly || bundle_managed {
                        report.paused_reason = Some(if bundle_managed {
                            OutboxSavedReason::BundleReadUnreadFirst
                        } else {
                            OutboxSavedReason::Transient
                        });
                        stop_group = true;
                        break;
                    }
                    epoch_tries += 1;
                    if epoch_tries >= MAX_LOG_EPOCH_CONFLICT_TRIES {
                        report.paused_reason = Some(OutboxSavedReason::Transient);
                        stop_group = true;
                        break;
                    }
                    let catch_up_opts = CatchUpOptions {
                        allow_external_commit: mode == OutboxDrainMode::ActiveLogAdd,
                        ..CatchUpOptions::default()
                    };
                    match session
                        .catch_up_commits(ctx, &canon_channel, catch_up_opts)
                        .await
                    {
                        Ok(_) => match session.load_channel_group_async(&canon_channel).await? {
                            Some(updated) => {
                                if updated.epoch().as_u64() != group.epoch().as_u64() {
                                    report.epoch_advanced = true;
                                }
                                group = updated;
                                continue;
                            }
                            None => {
                                report.paused_reason = Some(OutboxSavedReason::Transient);
                                stop_group = true;
                                break;
                            }
                        },
                        Err(cu_err) if is_permanent_log_refusal(&cu_err) => {
                            if mode == OutboxDrainMode::BeforeLeave {
                                stop_group = true;
                                break;
                            }
                            session
                                .remove_group_log_outbox_entry_async(
                                    &canon_channel,
                                    entry.entry_nonce,
                                )
                                .await?;
                            report.refused_count = report.refused_count.saturating_add(1);
                            report.remaining_count = report.remaining_count.saturating_sub(1);
                            if is_target {
                                report.target_refusal =
                                    Some(attach_full_entry_text_to_error(cu_err, &entry.text));
                                stop_group = true;
                            } else {
                                emit_background_refusal_notice(
                                    &canon_channel,
                                    &cu_err,
                                    &entry.text,
                                );
                            }
                            break;
                        }
                        Err(cu_err) => {
                            if is_network_or_timeout_err(&cu_err) {
                                report.hit_network_or_timeout = true;
                            }
                            report.paused_reason =
                                Some(classify_saved_reason(&cu_err, bundle_managed));
                            stop_group = true;
                            break;
                        }
                    }
                }
                Err(err) if is_permanent_log_refusal(&err) => {
                    if mode == OutboxDrainMode::BeforeLeave {
                        // Keep refused entries on disk for checked stdout in `group leave`. An
                        // entry that definitively exceeds the group's character limit does not
                        // block shorter waiting entries queued behind it from landing first;
                        // group-wide refusals (`402`/`403`/`404`) and other permanent refusals
                        // still stop the drain.
                        if !is_entry_exceeds_group_limit_413(&err, &entry.text) {
                            stop_group = true;
                        }
                        break;
                    }
                    session
                        .remove_group_log_outbox_entry_async(&canon_channel, entry.entry_nonce)
                        .await?;
                    report.refused_count = report.refused_count.saturating_add(1);
                    report.remaining_count = report.remaining_count.saturating_sub(1);
                    if is_target {
                        report.target_refusal =
                            Some(attach_full_entry_text_to_error(err, &entry.text));
                        stop_group = true;
                    } else {
                        emit_background_refusal_notice(&canon_channel, &err, &entry.text);
                    }
                    break;
                }
                Err(err) if !err.parsed_from_api_error && err.body.code == ErrorCode::Conflict => {
                    let settlement_hint = err.body.hint.clone();
                    report.paused_reason =
                        Some(OutboxSavedReason::UnsettledRemovalCommit { settlement_hint });
                    stop_group = true;
                    break;
                }
                Err(err) => {
                    if is_network_or_timeout_err(&err) {
                        report.hit_network_or_timeout = true;
                    }
                    report.paused_reason = Some(classify_saved_reason(&err, bundle_managed));
                    stop_group = true;
                    break;
                }
            }
        }

        if stop_group {
            break;
        }
    }

    if report.sent_count > 0 {
        report.sent_group = Some(group);
    }

    Ok(report)
}

/// Best-effort drain of `<grp_id>.log-outbox.enc` right before `hgy group log <grp_id>` fetches
/// the log so waiting entries land and appear immediately in the read output. Refreshes `*group`
/// if non-bundle catch-up advanced the epoch, and returns the remaining waiting count and pause
/// reason whenever entries still stay queued in this device's outbox.
pub(crate) async fn best_effort_drain_group_before_log_read(
    session: &mut MlsSession,
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    group: &mut MlsGroup,
    bundle_managed: bool,
) -> Option<WaitingLogOutbox> {
    let device_id = ctx.ks.device_id.as_deref()?;
    let mls_path =
        resolve_mls_state_path(ctx.opts.mls_state_path.as_deref(), &ctx.opts.keystore_path);
    let dev = device_id.to_string();
    let grp = channel_id.to_string();
    let has_outbox = match run_blocking("check group log outbox", move || {
        has_group_log_outbox_fast(&mls_path, &dev, &grp).map_err(CliError::from)
    })
    .await
    {
        Ok(found) => found,
        Err(err) => {
            crate::cli_eprintln!(
                "hgy group log: warning: could not check waiting log outbox for {channel_id}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
            return None;
        }
    };
    if !has_outbox {
        return None;
    }
    let mode = if bundle_managed {
        OutboxDrainMode::CurrentEpochOnly
    } else {
        OutboxDrainMode::GroupSubcommand
    };
    match drain_group_outbox_with_session(session, ctx, channel_id, mode, None).await {
        Ok(report) => {
            if report.epoch_advanced
                && let Ok(Some(updated)) = session.load_channel_group_async(channel_id).await
            {
                *group = updated;
            }
            if report.remaining_count > 0 {
                let reason = report.paused_reason.unwrap_or(if bundle_managed {
                    OutboxSavedReason::BundleReadUnreadFirst
                } else {
                    OutboxSavedReason::Transient
                });
                Some(WaitingLogOutbox {
                    count: report.remaining_count,
                    reason,
                    bundle_managed,
                })
            } else {
                None
            }
        }
        Err(err) => {
            crate::cli_eprintln!(
                "hgy group log: warning: could not drain waiting log outbox for {channel_id}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
            None
        }
    }
}

/// Best-effort drain of one group's log outbox using an already-open [`MlsSession`] (for example
/// at the end of targeted `hgy group sync-mls <grp_id>`). Never alters the caller's exit code or
/// stdout.
pub(crate) async fn best_effort_drain_group_with_session(
    session: &mut MlsSession,
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    mode: OutboxDrainMode,
) {
    let Some(device_id) = ctx.ks.device_id.as_deref() else {
        return;
    };
    let mls_path =
        resolve_mls_state_path(ctx.opts.mls_state_path.as_deref(), &ctx.opts.keystore_path);
    let dev = device_id.to_string();
    let grp = channel_id.to_string();
    let has_outbox = match run_blocking("check group log outbox", move || {
        has_group_log_outbox_fast(&mls_path, &dev, &grp).map_err(CliError::from)
    })
    .await
    {
        Ok(found) => found,
        Err(err) => {
            crate::cli_eprintln!(
                "hgy group log: warning: could not check waiting log outbox for {channel_id}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
            return;
        }
    };
    if !has_outbox {
        return;
    }
    match drain_group_outbox_with_session(session, ctx, channel_id, mode, None).await {
        Ok(report) => {
            if !report.hit_network_or_timeout
                && let Some(ref group) = report.sent_group
            {
                session
                    .reseal_group_log_at_current_epoch(ctx, channel_id, group)
                    .await;
            }
        }
        Err(err) => {
            crate::cli_eprintln!(
                "hgy group log: warning: could not drain waiting log outbox for {channel_id}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
        }
    }
}

/// Best-effort drain of all groups with waiting `<grp_id>.log-outbox.enc` files at each group's
/// current epoch using an already-open [`MlsSession`] (never advances any group's epoch, silently
/// skips keyless groups, and stops draining all groups after the first network failure or timeout).
pub(crate) async fn best_effort_drain_all_groups_with_session(
    session: &mut MlsSession,
    ctx: &mut Ctx<'_>,
) {
    let group_ids = match session.list_group_log_outbox_ids_async().await {
        Ok(ids) => ids,
        Err(err) => {
            crate::cli_eprintln!(
                "hgy group log: warning: could not list waiting log outboxes: {}",
                sanitize_single_line_warning(&err.body.message)
            );
            return;
        }
    };
    for grp_id in group_ids {
        match drain_group_outbox_with_session(
            session,
            ctx,
            &grp_id,
            OutboxDrainMode::CurrentEpochOnly,
            None,
        )
        .await
        {
            Ok(report) => {
                if report.hit_network_or_timeout {
                    break;
                }
                if let Some(ref group) = report.sent_group
                    && session
                        .reseal_group_log_at_current_epoch(ctx, &grp_id, group)
                        .await
                        .is_some()
                {
                    break;
                }
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy group log: warning: could not drain waiting log outbox for {grp_id}: {}",
                    sanitize_single_line_warning(&err.body.message)
                );
                if session.ensure_lock_held().is_err() {
                    break;
                }
            }
        }
    }
}

/// Best-effort drain of all waiting group log outboxes at current epoch from an authenticated
/// command holding `&mut Ctx` (`hgy inbox`, `hgy inbox --unread`). Skips opening `mls-state.enc`
/// (and Argon2id) completely when no outbox file exists on disk.
pub(crate) async fn best_effort_drain_all_groups_with_ctx(ctx: &mut Ctx<'_>) {
    let Some(device_id) = ctx.ks.device_id.as_deref() else {
        return;
    };
    if ctx.ks.agent_id.is_none() {
        return;
    }
    let mls_path =
        resolve_mls_state_path(ctx.opts.mls_state_path.as_deref(), &ctx.opts.keystore_path);
    let dev = device_id.to_string();
    let pending_ids = match run_blocking("list waiting group log outboxes", move || {
        list_group_log_outbox_ids_fast(&mls_path, &dev).map_err(CliError::from)
    })
    .await
    {
        Ok(ids) => ids,
        Err(err) => {
            crate::cli_eprintln!(
                "hgy group log: warning: could not scan waiting log outboxes: {}",
                sanitize_single_line_warning(&err.body.message)
            );
            return;
        }
    };
    if pending_ids.is_empty() {
        return;
    }
    let Ok(Some(mut session)) =
        MlsSession::open_if_exists_async(ctx.opts, &ctx.ks, ctx.passphrase, None).await
    else {
        return;
    };
    best_effort_drain_all_groups_with_session(&mut session, ctx).await;
}

/// Best-effort drain of all waiting group log outboxes at current epoch from commands that do not
/// already hold `&mut Ctx` (such as `hgy inbox --ack` and `hgy inbox --lane following`). Returns
/// immediately without unlocking `keystore.json` or `mls-state.enc` when no outbox exists on disk.
pub(crate) async fn best_effort_drain_all_groups_for_opts(opts: &GlobalOpts) {
    let mls_path = resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    let any_waiting = match run_blocking("check waiting group log outboxes", move || {
        any_device_has_any_group_log_outbox_fast(&mls_path).map_err(CliError::from)
    })
    .await
    {
        Ok(found) => found,
        Err(_) => return,
    };
    if !any_waiting {
        return;
    }
    let Ok(mut ctx) = Ctx::open_async(opts).await else {
        return;
    };
    best_effort_drain_all_groups_with_ctx(&mut ctx).await;
}

/// Best-effort drain of one group's waiting log outbox from an authenticated `hgy group <subcmd>`
/// holding `&mut Ctx`. Skips Argon2id completely when no outbox file exists for `channel_id`.
pub(crate) async fn best_effort_drain_group_with_ctx(ctx: &mut Ctx<'_>, channel_id: &str) {
    best_effort_drain_group_with_ctx_mode(ctx, channel_id, OutboxDrainMode::GroupSubcommand).await;
}

/// Best-effort drain of one group's waiting log outbox right before `hgy group leave` runs.
/// Keeps permanently refused entries in `<grp_id>.log-outbox.enc` so `group leave` prints them
/// through checked stdout before deleting the local copy.
pub(crate) async fn best_effort_drain_group_before_leave(ctx: &mut Ctx<'_>, channel_id: &str) {
    best_effort_drain_group_with_ctx_mode(ctx, channel_id, OutboxDrainMode::BeforeLeave).await;
}

async fn best_effort_drain_group_with_ctx_mode(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    mode: OutboxDrainMode,
) {
    let Some(device_id) = ctx.ks.device_id.as_deref() else {
        return;
    };
    if ctx.ks.agent_id.is_none() {
        return;
    }
    let Ok(channel_raw) = parse_typed_id(IdKind::Channel, channel_id) else {
        return;
    };
    let canon_channel = format_typed_id(IdKind::Channel, channel_raw);
    let mls_path =
        resolve_mls_state_path(ctx.opts.mls_state_path.as_deref(), &ctx.opts.keystore_path);
    let dev = device_id.to_string();
    let grp = canon_channel.clone();
    let has_outbox = match run_blocking("check group log outbox", move || {
        has_group_log_outbox_fast(&mls_path, &dev, &grp).map_err(CliError::from)
    })
    .await
    {
        Ok(found) => found,
        Err(err) => {
            crate::cli_eprintln!(
                "hgy group log: warning: could not check waiting log outbox for {canon_channel}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
            return;
        }
    };
    if !has_outbox {
        return;
    }
    let Ok(Some(mut session)) =
        MlsSession::open_if_exists_async(ctx.opts, &ctx.ks, ctx.passphrase, None).await
    else {
        return;
    };
    match drain_group_outbox_with_session(&mut session, ctx, &canon_channel, mode, None).await {
        Ok(report) => {
            if !report.hit_network_or_timeout
                && let Some(ref group) = report.sent_group
            {
                session
                    .reseal_group_log_at_current_epoch(ctx, &canon_channel, group)
                    .await;
            }
        }
        Err(err) => {
            crate::cli_eprintln!(
                "hgy group log: warning: could not drain waiting log outbox for {canon_channel}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
        }
    }
}

/// Best-effort drain of one group's waiting log outbox from a `hgy group <subcmd>` that does not
/// keep `&mut Ctx` open at its exit (for example `hgy group read` and `hgy group send`). Skips
/// unlocking `keystore.json` and `mls-state.enc` completely when no outbox file exists on disk.
pub(crate) async fn best_effort_drain_group_for_opts(opts: &GlobalOpts, channel_id: &str) {
    let Ok(channel_raw) = parse_typed_id(IdKind::Channel, channel_id) else {
        return;
    };
    let canon_channel = format_typed_id(IdKind::Channel, channel_raw);
    let mls_path = resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    let grp = canon_channel.clone();
    let has_outbox = match run_blocking("check group log outbox", move || {
        any_device_has_group_log_outbox_fast(&mls_path, &grp).map_err(CliError::from)
    })
    .await
    {
        Ok(found) => found,
        Err(_) => return,
    };
    if !has_outbox {
        return;
    }
    let Ok(mut ctx) = Ctx::open_async(opts).await else {
        return;
    };
    best_effort_drain_group_with_ctx(&mut ctx, &canon_channel).await;
}
