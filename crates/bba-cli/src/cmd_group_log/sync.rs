//! Local verified log cache async I/O, pre-epoch capture, post-epoch resealing, and broken-piece
//! repair helpers for the PQ-E2EE rolling group log (`docs/design/42-group-log.md` §5).

use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, CliError, CliResultExt as _, percent_encode};
use crate::cmd_channel::sanitize_single_line_warning;
use crate::cmd_group_log::verify::{LogEntryVerifyOutcome, verify_log_entries_batch};
use crate::ctx::Ctx;
use crate::key_check::signers::Signers;
use crate::keystore_err;
use crate::mls_state::{GroupLogCacheEntryV1, GroupLogCacheFileV1};
use crate::mls_sync::{BundleStanding, MlsSession};
use bba_crypto::{
    GroupActionContext, MlsGroup, RootIdentity, constant_time_eq_bytes, seal_group_log_entry,
    sign_request,
};
use bba_proto::{
    ErrorCode, GROUP_LOG_ENTRY_NONCE_BYTES, GROUP_LOG_MAX_ENTRIES, GROUP_LOG_MAX_PAGE_BYTES,
    GROUP_LOG_MAX_RESEAL_ENTRIES, GROUP_LOG_TEXT_DIGEST_BYTES, GroupLogEntryDto,
    GroupLogResponseDto, GroupLogUnreadEntryDto, IdKind, ResealGroupLogEntryDto,
    ResealGroupLogRequestDto, ResealGroupLogResponseDto, UnreadMetaPageDto, b64_decode, b64_encode,
    format_typed_id, parse_typed_id,
};
use http::Method;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Maximum pages scanned from `GET /v1/groups/{id}/log` in one read or capture.
pub(crate) const MAX_LOG_READ_PAGES: usize = 16;

/// Maximum pages scanned from `GET /v1/inbox/unread-meta?group_id=...&log_after=...` (at 200
/// entries per page, 6 pages comfortably cover the 1,000-entry rolling window).
const MAX_LOG_UNREAD_META_PAGES: usize = 6;

/// Maximum response body accepted for one `GET /v1/groups/{id}/log` page (3 MiB + JSON framing
/// headroom).
pub(crate) const MAX_LOG_RESPONSE_BYTES: usize = GROUP_LOG_MAX_PAGE_BYTES + 256 * 1024;

/// Conservative JSON payload budget per `PUT /v1/groups/{id}/log/sealed` request (leaving ~400 KiB
/// of headroom below the server's 3 MiB cap for the signed envelope and JSON wrapper).
const MAX_RESEAL_BATCH_JSON_BYTES: usize = 2_700_000;

/// Per-page cache of `GET /v1/inbox/unread-meta` log metadata so multi-commit catch-up pages
/// scan log metadata at most once per commit page instead of once per commit.
pub(crate) type GroupLogUnreadMetaPageCache = Option<Option<(u64, Vec<GroupLogUnreadEntryDto>)>>;

/// Verified local copy paired with the broken server entry's immutable identity fields so repair
/// seals only entries that match both the local digest invariant and the server entry's signed
/// `writer_agent_id`, `entry_nonce`, and `text_digest`.
#[derive(Debug, Clone)]
pub(crate) struct BrokenLogRepairJob {
    pub cached: GroupLogCacheEntryV1,
    pub expected_writer_agent_raw: u64,
    pub expected_entry_nonce_b64: String,
    pub expected_text_digest_b64: String,
}

enum ResealBatchOutcome {
    /// Every batch returned `200 OK` (or there were no verified candidates to send).
    Completed,
    /// Server ignored or rejected non-retryably (`402`/`403`/`404`/`405`/`409`/`501`).
    Ignored,
    /// Local deferral (unsettled removal, unconfirmed bundle epoch) or non-transport transient
    /// HTTP status (`429`/`5xx`); caller should retry on a later command.
    Deferred,
    /// Transport/network failure or request timeout on `PUT /v1/groups/{id}/log/sealed`; carries
    /// the original error so multi-group sweeps stop immediately without retrying another request.
    TransportFailed(CliError),
}

/// Fetch one page from `GET /v1/groups/{id}/log` with the bounded 3 MiB + framing headroom cap,
/// decoding JSON inside a blocking worker.
pub(crate) async fn fetch_group_log_page(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    last: Option<usize>,
    before_number: Option<u64>,
) -> Result<GroupLogResponseDto, CliError> {
    let mut path = format!("/v1/groups/{}/log", percent_encode(channel_id));
    let mut sep = '?';
    if let Some(n) = last {
        path.push(sep);
        path.push_str(&format!("last={n}"));
        sep = '&';
    }
    if let Some(before) = before_number {
        path.push(sep);
        path.push_str(&format!("before_number={before}"));
    }
    let raw = ctx
        .send(&ApiRequest::get(&path).cap(MAX_LOG_RESPONSE_BYTES))
        .await?;
    run_blocking("decode group log page", move || raw.decode_json()).await
}

fn is_non_retryable_group_log_skip(err: &CliError) -> bool {
    err.parsed_from_api_error
        && (matches!(
            err.body.code,
            ErrorCode::Forbidden
                | ErrorCode::NotFound
                | ErrorCode::PaymentRequired
                | ErrorCode::MethodNotAllowed
        ) || matches!(err.server_http_status, Some(402 | 403 | 404 | 405 | 501)))
}

fn is_ignorable_reseal_status(err: &CliError) -> bool {
    is_non_retryable_group_log_skip(err)
        || (err.parsed_from_api_error
            && (err.body.code == ErrorCode::Conflict || err.server_http_status == Some(409)))
}

/// Scan all retained group log entry metadata (`number`, `writer_agent_id`, `mls_epoch`) via
/// `GET /v1/inbox/unread-meta?group_id=<grp>&limit=1&log_after=<n>`.
///
/// Returns:
/// - `Ok(None)` when the server omits `log_newest_number` (older server, DM, or stream) or
///   answers `402`/`403`/`404`/`405`/`501`.
/// - `Ok(Some((newest, entries)))` with ascending entries (empty when `newest == 0`).
/// - `Err(err)` on retryable network / `429` / `5xx` errors so pre-epoch callers can decide
///   whether to abort before retiring epoch keys.
pub(crate) async fn fetch_group_log_unread_meta_all(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
) -> Result<Option<(u64, Vec<GroupLogUnreadEntryDto>)>, CliError> {
    let encoded_grp = percent_encode(channel_id);
    let mut after = 0u64;
    let mut newest: Option<u64> = None;
    let mut all_entries: Vec<GroupLogUnreadEntryDto> = Vec::new();

    for _ in 0..MAX_LOG_UNREAD_META_PAGES {
        let path =
            format!("/v1/inbox/unread-meta?group_id={encoded_grp}&limit=1&log_after={after}");
        let raw = match ctx.send(&ApiRequest::get(&path)).await {
            Ok(raw) => raw,
            Err(err) if is_non_retryable_group_log_skip(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        let page: UnreadMetaPageDto =
            run_blocking("decode group log unread-meta page", move || {
                raw.decode_json()
            })
            .await?;

        let Some(page_newest) = page.log_newest_number else {
            if all_entries.is_empty() && page.log_entries.is_empty() {
                return Ok(None);
            }
            break;
        };
        newest = Some(newest.map_or(page_newest, |prev| prev.max(page_newest)));

        if page.log_entries.is_empty() {
            break;
        }
        let mut last_num = after;
        for entry in page.log_entries {
            if entry.number > last_num {
                last_num = entry.number;
                all_entries.push(entry);
            }
        }
        if last_num <= after
            || last_num >= page_newest
            || all_entries.len() >= GROUP_LOG_MAX_ENTRIES
        {
            break;
        }
        after = last_num;
    }

    Ok(newest.map(|n| (n, all_entries)))
}

struct CandidateSealSpec {
    cached: GroupLogCacheEntryV1,
    expected_identity: Option<(u64, String, String)>,
}

async fn seal_and_put_group_log_batches(
    session: &MlsSession,
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    group: &MlsGroup,
    candidates: Vec<CandidateSealSpec>,
) -> Result<ResealBatchOutcome, CliError> {
    if candidates.is_empty() {
        return Ok(ResealBatchOutcome::Completed);
    }
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
    let canon = format_typed_id(IdKind::Channel, chn_raw);
    // Never derive the old group log key or transmit reseal/repair pieces while a member-removal
    // MLS commit is staged and unsettled: defer quietly until the removal settles.
    if session
        .refuse_if_unsettled_removal_commit_async(&canon, "group log reseal")
        .await
        .is_err()
    {
        return Ok(ResealBatchOutcome::Deferred);
    }
    // On a bundle-managed device, never overwrite the server's only log ciphertext under a locally
    // minted epoch that has not yet survived `hgy bundle pack` -> durable save -> `unpack` (or
    // when the bundle claim cannot be read): defer silently without marking completion so the
    // verified cache travels in the bundle and reseals on the next command after unpack.
    if !matches!(
        session.bundle_standing(&canon).await,
        Ok(BundleStanding::NoBundle | BundleStanding::UpToDate)
    ) {
        return Ok(ResealBatchOutcome::Deferred);
    }
    let mls_epoch = group.epoch().as_u64();
    let self_agent_raw = session.self_agent_raw;
    let log_key = session
        .mls()?
        .derive_group_log_key(group, chn_raw)
        .internal_err()?;
    let seed = Zeroizing::new(ctx.ks.device.signing_seed);

    let batch_payloads: Vec<Vec<u8>> =
        run_blocking("seal and sign group log reseal batches", move || {
            let mut sealed_items: Vec<(ResealGroupLogEntryDto, usize)> =
                Vec::with_capacity(candidates.len());
            for spec in candidates {
                let entry = spec.cached;
                // Re-verify `SHA-384(salt || raw_text) == text_digest` strictly before sealing
                // every piece; never transmit a piece whose local bytes fail its digest.
                if !entry.matches_text_digest() {
                    continue;
                }
                if let Some((exp_writer, exp_nonce_b64, exp_digest_b64)) = spec.expected_identity {
                    let Ok(exp_nonce_vec) = b64_decode(&exp_nonce_b64) else {
                        continue;
                    };
                    let Ok(exp_nonce): Result<[u8; GROUP_LOG_ENTRY_NONCE_BYTES], _> =
                        exp_nonce_vec.try_into()
                    else {
                        continue;
                    };
                    let Ok(exp_digest_vec) = b64_decode(&exp_digest_b64) else {
                        continue;
                    };
                    let Ok(exp_digest): Result<[u8; GROUP_LOG_TEXT_DIGEST_BYTES], _> =
                        exp_digest_vec.try_into()
                    else {
                        continue;
                    };
                    if entry.writer_agent_id != exp_writer
                        || entry.entry_nonce != exp_nonce
                        || !constant_time_eq_bytes(&entry.text_digest, &exp_digest)
                    {
                        continue;
                    }
                }
                let Ok((nonce, ciphertext)) = seal_group_log_entry(
                    &log_key,
                    chn_raw,
                    entry.writer_agent_id,
                    &entry.entry_nonce,
                    mls_epoch,
                    &entry.salt,
                    &entry.raw_text,
                ) else {
                    continue;
                };
                let dto = ResealGroupLogEntryDto {
                    number: entry.number,
                    nonce_b64: b64_encode(&nonce),
                    ciphertext_b64: b64_encode(&ciphertext),
                };
                let est_bytes = dto.nonce_b64.len() + dto.ciphertext_b64.len() + 96;
                sealed_items.push((dto, est_bytes));
            }
            if sealed_items.is_empty() {
                return Ok(Vec::new());
            }

            let signer = RootIdentity::from_seed(*seed).map_err(|e| keystore_err(e.to_string()))?;
            let action_ctx = GroupActionContext {
                agent_id: self_agent_raw,
                group_id: chn_raw,
            };

            let mut payloads: Vec<Vec<u8>> = Vec::new();
            let mut cur_batch: Vec<ResealGroupLogEntryDto> = Vec::new();
            let mut cur_est_bytes = 0usize;

            let flush_batch = |batch: Vec<ResealGroupLogEntryDto>,
                               payloads: &mut Vec<Vec<u8>>|
             -> Result<(), CliError> {
                if batch.is_empty() {
                    return Ok(());
                }
                let mut req = ResealGroupLogRequestDto {
                    mls_epoch,
                    entries: batch,
                    ..Default::default()
                };
                sign_request(&mut req, &action_ctx, &signer).internal_err()?;
                let json_bytes = serde_json::to_vec(&req).internal_err()?;
                if json_bytes.len() > GROUP_LOG_MAX_PAGE_BYTES {
                    return Err(CliError::local(
                        ErrorCode::InternalError,
                        "group log reseal batch exceeded 3 MiB cap",
                    ));
                }
                payloads.push(json_bytes);
                Ok(())
            };

            for (dto, est_bytes) in sealed_items {
                if !cur_batch.is_empty()
                    && (cur_batch.len() >= GROUP_LOG_MAX_RESEAL_ENTRIES
                        || cur_est_bytes.saturating_add(est_bytes) > MAX_RESEAL_BATCH_JSON_BYTES)
                {
                    let batch = std::mem::take(&mut cur_batch);
                    flush_batch(batch, &mut payloads)?;
                    cur_est_bytes = 0;
                }
                cur_est_bytes = cur_est_bytes.saturating_add(est_bytes);
                cur_batch.push(dto);
            }
            flush_batch(cur_batch, &mut payloads)?;
            Ok(payloads)
        })
        .await?;

    if batch_payloads.is_empty() {
        return Ok(ResealBatchOutcome::Completed);
    }

    let path = format!("/v1/groups/{}/log/sealed", percent_encode(&canon));
    for payload in batch_payloads {
        let raw = match ctx
            .send(&ApiRequest::json_bytes(Method::PUT, &path, payload))
            .await
        {
            Ok(raw) => raw,
            Err(err) if is_ignorable_reseal_status(&err) => {
                return Ok(ResealBatchOutcome::Ignored);
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy group log: warning: deferred resealing log for {canon} at epoch {mls_epoch}: {}",
                    sanitize_single_line_warning(&err.body.message)
                );
                if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                    return Ok(ResealBatchOutcome::TransportFailed(err));
                }
                return Ok(ResealBatchOutcome::Deferred);
            }
        };
        if let Err(err) = run_blocking("decode group log reseal response", move || {
            raw.decode_json::<ResealGroupLogResponseDto>()
        })
        .await
        {
            crate::cli_eprintln!(
                "hgy group log: warning: deferred resealing log for {canon} at epoch {mls_epoch}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
            return Ok(ResealBatchOutcome::Deferred);
        }
    }
    Ok(ResealBatchOutcome::Completed)
}

impl MlsSession {
    /// Returns `true` when `channel_id` is a DM backing group or a followers-only stream (neither
    /// has a group log, so log capture/reseal skips them with zero HTTP calls).
    pub(crate) fn is_dm_or_stream_channel(&self, channel_id: &str) -> bool {
        let Ok(chn_raw) = parse_typed_id(IdKind::Channel, channel_id) else {
            return true;
        };
        let canon = format_typed_id(IdKind::Channel, chn_raw);
        self.dms_by_group.contains_key(&chn_raw) || self.stream_agent_of(&canon).is_some()
    }

    /// Read `<grp_id>.log-cache.enc` inside a blocking worker.
    pub(crate) async fn read_group_log_cache_async(
        &self,
        channel_id: &str,
    ) -> Result<Option<GroupLogCacheFileV1>, CliError> {
        let store = self.group_store.for_worker();
        let grp = channel_id.to_string();
        run_blocking("read group log cache", move || {
            store.read_group_log_cache(&grp).map_err(CliError::from)
        })
        .await
    }

    /// Atomically write `<grp_id>.log-cache.enc` inside a blocking worker.
    pub(crate) async fn write_group_log_cache_async(
        &self,
        channel_id: &str,
        cache: GroupLogCacheFileV1,
    ) -> Result<(), CliError> {
        let store = self.group_store.for_worker();
        let grp = channel_id.to_string();
        run_blocking("write group log cache", move || {
            store
                .write_group_log_cache(&grp, &cache)
                .map_err(CliError::from)
        })
        .await
    }

    /// Capture missing current-epoch group log entries into `<grp_id>.log-cache.enc` strictly
    /// BEFORE retiring `group`'s epoch keys during a commit merge, External Commit resync, or
    /// local Add/Remove commit (`docs/design/42-group-log.md` §5).
    ///
    /// - Skips DMs and followers-only streams with zero HTTP calls.
    /// - Fetches ONLY entries sealed under `group.epoch()` that are not already in `.log-cache.enc`.
    /// - Never caches entries that fail cryptographic verification (`NotVerified`).
    /// - When `best_effort == false`, retryable transport/`429`/`5xx` errors propagate so outgoing
    ///   epoch keys are not retired during a transient outage; non-retryable `402`/`403`/`404`/
    ///   `405`/`501` and older servers omitting `log_newest_number` return `Ok(())`.
    /// - When `best_effort == true` (e.g. Remove commit), errors log a sanitized stderr warning
    ///   and return `Ok(())` so security removals are never blocked.
    pub(crate) async fn capture_group_log_at_current_epoch(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        best_effort: bool,
        page_meta_cache: Option<&mut GroupLogUnreadMetaPageCache>,
    ) -> Result<(), CliError> {
        if !group.is_active() || self.is_dm_or_stream_channel(channel_id) {
            return Ok(());
        }
        let chn_raw = match parse_typed_id(IdKind::Channel, channel_id) {
            Ok(id) => id,
            Err(_) => return Ok(()),
        };
        let canon = format_typed_id(IdKind::Channel, chn_raw);
        let local_epoch = group.epoch().as_u64();

        let meta_opt = if let Some(slot) = page_meta_cache {
            if slot.is_none() {
                match fetch_group_log_unread_meta_all(ctx, &canon).await {
                    Ok(opt) => *slot = Some(opt),
                    Err(err) => {
                        if best_effort {
                            crate::cli_eprintln!(
                                "hgy group log: warning: skipped pre-epoch log capture for {canon}: {}",
                                sanitize_single_line_warning(&err.body.message)
                            );
                            return Ok(());
                        }
                        return Err(err);
                    }
                }
            }
            slot.as_ref().and_then(|opt| opt.as_ref()).cloned()
        } else {
            match fetch_group_log_unread_meta_all(ctx, &canon).await {
                Ok(opt) => opt,
                Err(err) => {
                    if best_effort {
                        crate::cli_eprintln!(
                            "hgy group log: warning: skipped pre-epoch log capture for {canon}: {}",
                            sanitize_single_line_warning(&err.body.message)
                        );
                        return Ok(());
                    }
                    return Err(err);
                }
            }
        };
        let Some((newest, metas)) = meta_opt else {
            return Ok(());
        };

        let mut cache = match self.read_group_log_cache_async(&canon).await {
            Ok(opt) => opt.unwrap_or_default(),
            Err(err) => {
                if best_effort {
                    crate::cli_eprintln!(
                        "hgy group log: warning: could not read local log cache for {canon}: {}",
                        sanitize_single_line_warning(&err.body.message)
                    );
                    return Ok(());
                }
                return Err(err);
            }
        };
        let mut cache_dirty = false;

        if newest == 0 || metas.is_empty() {
            if cache.clear_entries() {
                cache_dirty = true;
            }
            if cache_dirty && let Err(err) = self.write_group_log_cache_async(&canon, cache).await {
                if best_effort {
                    crate::cli_eprintln!(
                        "hgy group log: warning: could not prune local log cache for {canon}: {}",
                        sanitize_single_line_warning(&err.body.message)
                    );
                    return Ok(());
                }
                return Err(err);
            }
            return Ok(());
        }

        let oldest_meta = metas.first().map(|m| m.number);
        if cache.prune_to_window(oldest_meta, Some(newest)) {
            cache_dirty = true;
        }
        let cache_was_empty = cache.entries.is_empty();

        let missing: BTreeSet<u64> = metas
            .iter()
            .filter(|m| m.mls_epoch == local_epoch && !cache.entries.contains_key(&m.number))
            .map(|m| m.number)
            .collect();

        if missing.is_empty() {
            if cache_dirty && let Err(err) = self.write_group_log_cache_async(&canon, cache).await {
                if best_effort {
                    crate::cli_eprintln!(
                        "hgy group log: warning: could not save pruned local log cache for {canon}: {}",
                        sanitize_single_line_warning(&err.body.message)
                    );
                    return Ok(());
                }
                return Err(err);
            }
            return Ok(());
        }

        let min_missing = *missing.first().unwrap_or(&1);
        let max_missing = *missing.last().unwrap_or(&newest);
        let mut page_upper = max_missing;
        let mut pages: Vec<Vec<GroupLogEntryDto>> = Vec::new();
        let mut fetched_oldest: Option<u64> = None;
        let mut fetched_newest: Option<u64> = None;
        let mut fetched_limit: Option<u16> = None;

        for page_idx in 0..MAX_LOG_READ_PAGES {
            if page_upper < min_missing {
                break;
            }
            let want = usize::try_from(page_upper.saturating_sub(min_missing).saturating_add(1))
                .unwrap_or(GROUP_LOG_MAX_ENTRIES)
                .clamp(1, GROUP_LOG_MAX_ENTRIES);
            let before_cursor = if page_upper < newest {
                Some(page_upper.saturating_add(1))
            } else {
                None
            };
            let page = match fetch_group_log_page(ctx, &canon, Some(want), before_cursor).await {
                Ok(p) => p,
                Err(err) if is_non_retryable_group_log_skip(&err) => return Ok(()),
                Err(err) => {
                    if best_effort {
                        crate::cli_eprintln!(
                            "hgy group log: warning: skipped pre-epoch log capture for {canon}: {}",
                            sanitize_single_line_warning(&err.body.message)
                        );
                        return Ok(());
                    }
                    return Err(err);
                }
            };
            if page_idx == 0 {
                fetched_oldest = page.oldest_number;
                fetched_newest = page.newest_number;
                fetched_limit = Some(page.max_entry_chars);
            }
            if page.items.is_empty() {
                break;
            }
            let first_num = page.items[0].number;
            pages.push(page.items);
            if !page.has_more || first_num <= min_missing || first_num > page_upper {
                break;
            }
            page_upper = first_num.saturating_sub(1);
        }

        if let Some(limit) = fetched_limit
            && cache.set_max_entry_chars(limit)
        {
            cache_dirty = true;
        }
        if (fetched_oldest.is_some() || fetched_newest.is_some())
            && cache.prune_to_window(fetched_oldest, fetched_newest)
        {
            cache_dirty = true;
        }

        pages.reverse();
        let missing_entries: Vec<GroupLogEntryDto> = pages
            .into_iter()
            .flatten()
            .filter(|e| missing.contains(&e.number))
            .collect();

        if !missing_entries.is_empty() {
            if let Err(err) = self
                .prefetch_channel_member_keys(ctx, &canon, None, false)
                .await
            {
                if best_effort {
                    crate::cli_eprintln!(
                        "hgy group log: warning: skipped pre-epoch log key prefetch for {canon}: {}",
                        sanitize_single_line_warning(&err.body.message)
                    );
                    return Ok(());
                }
                return Err(err);
            }
            if let Err(err) = self.lend_remembered_keys_async(ctx).await {
                if best_effort {
                    return Ok(());
                }
                return Err(err);
            }
            let log_key = match self
                .mls()
                .and_then(|m| m.derive_group_log_key(group, chn_raw).internal_err())
            {
                Ok(k) => k,
                Err(err) => {
                    if best_effort {
                        return Ok(());
                    }
                    return Err(err);
                }
            };
            let mut signers = Signers::default();
            let outcomes = match verify_log_entries_batch(
                ctx,
                self,
                &mut signers,
                chn_raw,
                local_epoch,
                &log_key,
                &missing_entries,
                None,
            )
            .await
            {
                Ok(o) => o,
                Err(err) => {
                    if best_effort {
                        crate::cli_eprintln!(
                            "hgy group log: warning: skipped pre-epoch log verify for {canon}: {}",
                            sanitize_single_line_warning(&err.body.message)
                        );
                        return Ok(());
                    }
                    return Err(err);
                }
            };
            for (item, outcome) in missing_entries.iter().zip(outcomes) {
                match outcome {
                    LogEntryVerifyOutcome::Verified(opened)
                    | LogEntryVerifyOutcome::WriterUnchecked(opened) => {
                        if cache.upsert_preverified_entry(GroupLogCacheEntryV1 {
                            number: item.number,
                            writer_agent_id: opened.writer_agent_raw,
                            entry_nonce: opened.entry_nonce,
                            text_digest: opened.text_digest.to_vec(),
                            salt: opened.salt,
                            raw_text: opened.raw_text,
                        }) {
                            cache_dirty = true;
                        }
                    }
                    _ => {}
                }
            }
        }

        // If the cache started empty, every captured entry was opened at `local_epoch` so
        // `last_resealed_epoch = Some(local_epoch)`: if the upcoming epoch transition fails before
        // advancing, `bundle pack` sees nothing outstanding at `local_epoch`, whereas once the
        // epoch advances to `local_epoch + 1`, `Some(local_epoch) != Some(local_epoch + 1)`
        // accurately marks resealing outstanding.
        if cache_was_empty
            && !cache.entries.is_empty()
            && cache.last_resealed_epoch != Some(local_epoch)
        {
            cache.last_resealed_epoch = Some(local_epoch);
            cache_dirty = true;
        }

        if cache_dirty && let Err(err) = self.write_group_log_cache_async(&canon, cache).await {
            if best_effort {
                crate::cli_eprintln!(
                    "hgy group log: warning: could not save pre-epoch log cache for {canon}: {}",
                    sanitize_single_line_warning(&err.body.message)
                );
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    /// Best-effort resealing of older-epoch group log entries (`mls_epoch < group.epoch()`) for
    /// which this device holds verified copies in `<grp_id>.log-cache.enc`
    /// (`docs/design/42-group-log.md` §5).
    ///
    /// - Zero HTTP calls when the channel is a DM/stream, when `.log-cache.enc` is absent/empty,
    ///   or when `last_resealed_epoch == Some(group.epoch())`.
    /// - Sends ONLY entries whose server `mls_epoch < group.epoch()` (never current-epoch entries).
    /// - Records `last_resealed_epoch = Some(group.epoch())` once all locally held older entries
    ///   are resealed (including when another member already resealed them all, so a second member
    ///   sends zero pieces and stops re-scanning until the next epoch change).
    /// - Silently ignores `402`/`403`/`404`/`405`/`409`/`501`.
    /// - Returns `Some(err)` when `unread-meta` or `PUT /log/sealed` hit a transport/network
    ///   failure or request timeout (`is_network_or_timeout_err`), preserving the actual error so
    ///   multi-group sweeps stop immediately without issuing another stalled request; returns
    ///   `None` otherwise (including on local deferrals and HTTP `4xx`/`5xx` replies).
    pub(crate) async fn reseal_group_log_at_current_epoch(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
    ) -> Option<CliError> {
        if !group.is_active() || self.is_dm_or_stream_channel(channel_id) {
            return None;
        }
        let Ok(chn_raw) = parse_typed_id(IdKind::Channel, channel_id) else {
            return None;
        };
        let canon = format_typed_id(IdKind::Channel, chn_raw);
        let local_epoch = group.epoch().as_u64();

        let Ok(Some(mut cache)) = self.read_group_log_cache_async(&canon).await else {
            return None;
        };
        if !cache.has_outstanding_reseal(local_epoch) {
            return None;
        }
        // Defer silently with zero HTTP traffic while a member-removal commit is still unsettled.
        if self
            .refuse_if_unsettled_removal_commit_async(&canon, "group log reseal")
            .await
            .is_err()
        {
            return None;
        }
        // Defer silently with zero HTTP traffic while a locally minted epoch on a bundle-managed
        // device is still unconfirmed (or if the bundle claim cannot be read).
        if !matches!(
            self.bundle_standing(&canon).await,
            Ok(BundleStanding::NoBundle | BundleStanding::UpToDate)
        ) {
            return None;
        }

        let (newest, metas) = match fetch_group_log_unread_meta_all(ctx, &canon).await {
            Ok(Some(data)) => data,
            Ok(None) => return None,
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy group log: warning: deferred resealing log for {canon} at epoch {local_epoch}: {}",
                    sanitize_single_line_warning(&err.body.message)
                );
                return crate::cmd_group_log::outbox::is_network_or_timeout_err(&err)
                    .then_some(err);
            }
        };
        let mut cache_dirty = false;
        if newest == 0 || metas.is_empty() {
            if cache.clear_entries() {
                cache_dirty = true;
            }
            if cache_dirty {
                let _ = self.write_group_log_cache_async(&canon, cache).await;
            }
            return None;
        }
        let oldest_meta = metas.first().map(|m| m.number);
        if cache.prune_to_window(oldest_meta, Some(newest)) {
            cache_dirty = true;
        }

        let mut candidates: Vec<CandidateSealSpec> = Vec::new();
        for meta in &metas {
            if meta.mls_epoch >= local_epoch {
                continue;
            }
            let Ok(writer_raw) = parse_typed_id(IdKind::Agent, &meta.writer_agent_id) else {
                continue;
            };
            if let Some(cached) = cache.entries.get(&meta.number)
                && cached.writer_agent_id == writer_raw
            {
                candidates.push(CandidateSealSpec {
                    cached: cached.clone(),
                    expected_identity: None,
                });
            }
        }

        let mut transport_err = None;
        let outcome =
            match seal_and_put_group_log_batches(self, ctx, &canon, group, candidates).await {
                Ok(ResealBatchOutcome::TransportFailed(err)) => {
                    transport_err = Some(err);
                    ResealBatchOutcome::Deferred
                }
                Ok(outcome) => outcome,
                Err(err) => {
                    crate::cli_eprintln!(
                        "hgy group log: warning: skipped resealing log for {canon}: {}",
                        sanitize_single_line_warning(&err.body.message)
                    );
                    if crate::cmd_group_log::outbox::is_network_or_timeout_err(&err) {
                        transport_err = Some(err);
                    }
                    ResealBatchOutcome::Deferred
                }
            };

        if matches!(outcome, ResealBatchOutcome::Completed)
            && cache.last_resealed_epoch != Some(local_epoch)
        {
            cache.last_resealed_epoch = Some(local_epoch);
            cache_dirty = true;
        }
        if cache_dirty && let Err(err) = self.write_group_log_cache_async(&canon, cache).await {
            crate::cli_eprintln!(
                "hgy group log: warning: could not save log cache reseal marker for {canon}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
        }
        transport_err
    }

    /// Retry outstanding group log resealing for `channel_id` at its current local epoch without
    /// advancing MLS state or mutating bundle claims.
    ///
    /// Performs zero group-state load and zero HTTP traffic when `channel_id` is a DM/stream or
    /// `<grp>.log-cache.enc` is absent/empty, and zero HTTP traffic when `last_resealed_epoch`
    /// already equals the group's epoch or an unsettled member-removal commit is staged.
    ///
    /// Returns `Some(err)` when resealing hit a transport/network failure or request timeout.
    pub(crate) async fn best_effort_reseal_group_log_if_outstanding(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Option<CliError> {
        if self.is_dm_or_stream_channel(channel_id) {
            return None;
        }
        let Ok(Some(cache)) = self.read_group_log_cache_async(channel_id).await else {
            return None;
        };
        if cache.entries.is_empty() {
            return None;
        }
        let Ok(Some(group)) = self.load_channel_group_async(channel_id).await else {
            return None;
        };
        if !group.is_active() || !cache.has_outstanding_reseal(group.epoch().as_u64()) {
            return None;
        }
        self.reseal_group_log_at_current_epoch(ctx, channel_id, &group)
            .await
    }

    /// Best-effort repair of broken current-epoch group log pieces (`PUT /v1/groups/{id}/log/sealed`)
    /// from locally verified copies.
    ///
    /// Callers MUST invoke this strictly AFTER printing and flushing `not verified · hg says
    /// @<who> sealed this entry last` so the damaging sealer is attributed before this device's
    /// repair overwrites `sealed_by_device_id`.
    pub(crate) async fn repair_group_log_entries_at_current_epoch(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        jobs: Vec<BrokenLogRepairJob>,
    ) {
        if jobs.is_empty() || !group.is_active() || self.is_dm_or_stream_channel(channel_id) {
            return;
        }
        let candidates: Vec<CandidateSealSpec> = jobs
            .into_iter()
            .map(|job| CandidateSealSpec {
                cached: job.cached,
                expected_identity: Some((
                    job.expected_writer_agent_raw,
                    job.expected_entry_nonce_b64,
                    job.expected_text_digest_b64,
                )),
            })
            .collect();
        if let Err(err) =
            seal_and_put_group_log_batches(self, ctx, channel_id, group, candidates).await
        {
            crate::cli_eprintln!(
                "hgy group log: warning: could not repair broken log entries for {channel_id}: {}",
                sanitize_single_line_warning(&err.body.message)
            );
        }
    }
}
