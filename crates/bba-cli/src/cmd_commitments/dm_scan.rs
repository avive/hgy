use super::{CandidateCommitment, CommitmentsScanState, resolve_self_wallet_lazy};
use crate::client::{CliError, percent_encode};
use crate::cmd_dm_opening::{
    DmLookupId, DmOpeningBatchItem, open_dm_openings_batch_in_worker, parse_dm_or_channel_lookup,
};
use crate::ctx::Ctx;
use crate::dm_places::{compare_dms, shown_dm};
use crate::hooks_config::PostDecryptHookConfig;
use crate::hooks_runtime::now_unix_ms;
use crate::key_check::refusal;
use crate::key_check::signers::Signers;
use crate::message_sender::{CheckedSenders, MessageSender};
use crate::mls_cache_render::{
    DmCommitmentCachedSnapshot, DmCommitmentPendingSnapshot, render_dm_commitment_candidates_async,
    scan_dm_commitments_local_async,
};
use crate::mls_payload_codec::{InboundRenderOptions, render_inbound_sealed_opening_or_note};
use crate::mls_state::canonical_group_id;
use crate::screened_message::{ScreenedMessage, screen_mls_message};
use bba_proto::{
    DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote, DmListResponseDto, DmViewDto, ErrorCode,
    IdKind, MAX_UNREAD_META_LIMIT, MlsDecodedKind, UnreadMetaPageDto, WhatsNewResponseDto,
    decode_sealed_opening_or_note, format_typed_id, parse_typed_id,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeroize::Zeroizing;

const MAX_COMMITMENTS_DM_PAGES: usize = 4;
/// Matches `GET /v1/dms`'s own page cap (200), independent of unread-meta pagination.
const COMMITMENTS_DM_PAGE_LIMIT: usize = 200;
const MAX_COMMITMENTS_WHATS_NEW_PAGES: usize = 64;
const MAX_COMMITMENTS_UNREAD_META_PAGES: usize = 8;

async fn resolve_dm_by_id_or_channel(
    ctx: &mut Ctx<'_>,
    raw: &str,
) -> Result<(DmViewDto, bool), CliError> {
    match parse_dm_or_channel_lookup(ctx.opts, raw).await? {
        DmLookupId::Dm(dm_id) => {
            let dm_raw = parse_typed_id(IdKind::Dm, dm_id)?;
            let path = match dm_raw.checked_add(1) {
                Some(next) => format!(
                    "/v1/dms?limit=1&before={}",
                    percent_encode(&format_typed_id(IdKind::Dm, next))
                ),
                None => "/v1/dms?limit=1".to_string(),
            };
            let page: DmListResponseDto = ctx.get_json(&path).await?;
            if let Some(dm) = page.dms.into_iter().find(|d| d.dm_id == dm_id) {
                return Ok((dm, false));
            }
            Err(CliError::local(
                ErrorCode::NotFound,
                format!("DM `{dm_id}` not found"),
            ))
        }
        DmLookupId::Channel(chn_id) => {
            let mut before: Option<String> = None;
            let mut incomplete = false;
            for page_idx in 0..MAX_COMMITMENTS_DM_PAGES {
                let mut path = format!("/v1/dms?view=active&limit={COMMITMENTS_DM_PAGE_LIMIT}");
                if let Some(ref cur) = before {
                    path.push_str(&format!("&before={}", percent_encode(cur)));
                }
                let page: DmListResponseDto = ctx.get_json(&path).await?;
                let empty = page.dms.is_empty();
                if let Some(dm) = page
                    .dms
                    .into_iter()
                    .find(|d| d.group_id.as_deref() == Some(chn_id))
                {
                    return Ok((dm, incomplete));
                }
                match page.next_cursor {
                    Some(nc) if Some(nc.as_str()) != before.as_deref() && !empty => {
                        if page_idx + 1 == MAX_COMMITMENTS_DM_PAGES {
                            incomplete = true;
                        }
                        before = Some(nc);
                    }
                    _ => break,
                }
            }
            Err(CliError::local(
                ErrorCode::NotFound,
                format!("no active DM found for group `{chn_id}`"),
            ))
        }
    }
}

async fn count_unread_dm_messages_read_only(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    self_agent_id: &str,
    effective_wm_raw: u64,
    skip_ids: &BTreeSet<String>,
    extra_unread_ids: &BTreeSet<String>,
) -> Result<(usize, bool), CliError> {
    let mut since =
        (effective_wm_raw > 0).then(|| format_typed_id(IdKind::Event, effective_wm_raw));
    let mut seen_ids = BTreeSet::new();
    let mut incomplete = false;
    for page_idx in 0..MAX_COMMITMENTS_UNREAD_META_PAGES {
        let mut path = format!(
            "/v1/inbox/unread-meta?group_id={}&limit={MAX_UNREAD_META_LIMIT}",
            percent_encode(channel_id)
        );
        if let Some(ref cur) = since {
            path.push_str(&format!("&since={}", percent_encode(cur)));
        }
        let page: UnreadMetaPageDto = ctx.get_json(&path).await?;
        let mut last_id = None;
        for item in &page.items {
            last_id = Some(item.event_id.clone());
            if item.sender_agent_id.as_deref() == Some(self_agent_id) {
                continue;
            }
            let dedup_id = item.msg_id.as_deref().unwrap_or(&item.event_id);
            if skip_ids.contains(dedup_id) || skip_ids.contains(&item.event_id) {
                continue;
            }
            if parse_typed_id(IdKind::Event, dedup_id).is_ok_and(|raw| raw <= effective_wm_raw) {
                continue;
            }
            seen_ids.insert(dedup_id.to_string());
        }
        if !page.has_more || page.items.is_empty() {
            if page.has_more {
                incomplete = true;
            }
            break;
        }
        if page_idx + 1 == MAX_COMMITMENTS_UNREAD_META_PAGES {
            incomplete = true;
            break;
        }
        match last_id {
            Some(id) if Some(id.as_str()) != since.as_deref() => since = Some(id),
            _ => {
                incomplete = true;
                break;
            }
        }
    }
    for extra_id in extra_unread_ids {
        if !skip_ids.contains(extra_id)
            && parse_typed_id(IdKind::Event, extra_id).is_ok_and(|raw| raw > effective_wm_raw)
        {
            seen_ids.insert(extra_id.clone());
        }
    }
    Ok((seen_ids.len(), incomplete))
}

#[allow(
    clippy::too_many_arguments,
    reason = "collects DM openings, pinned local messages, unread counts, and join-request group IDs into shared scan state"
)]
pub(super) async fn collect_dm_commitments_and_join_groups(
    ctx: &mut Ctx<'_>,
    self_agent_id: &str,
    self_device_id: &str,
    post_decrypt_cfg: Option<&PostDecryptHookConfig>,
    dm_filter: Option<&str>,
    sent: bool,
    show_all: bool,
    now_ms: u64,
    now_secs: u64,
    state: &mut CommitmentsScanState,
) -> Result<(), CliError> {
    let mut target_dm_id_filter: Option<String> = None;
    let mut dms: Vec<DmViewDto> = Vec::new();

    if let Some(dm_arg) = dm_filter {
        let (dm_view, dm_inc) = resolve_dm_by_id_or_channel(ctx, dm_arg).await?;
        if dm_inc {
            state.incomplete = true;
        }
        target_dm_id_filter = Some(dm_view.dm_id.clone());
        state.target_dm_group_id_filter = dm_view.group_id.clone();
        dms.push(dm_view);
    } else {
        let mut before: Option<String> = None;
        for page_idx in 0..MAX_COMMITMENTS_DM_PAGES {
            let mut path = format!("/v1/dms?limit={COMMITMENTS_DM_PAGE_LIMIT}");
            if let Some(ref cur) = before {
                path.push_str(&format!("&before={}", percent_encode(cur)));
            }
            let page: DmListResponseDto = ctx.get_json(&path).await?;
            let empty = page.dms.is_empty();
            dms.extend(page.dms);
            match page.next_cursor {
                Some(nc) if Some(nc.as_str()) != before.as_deref() && !empty => {
                    if page_idx + 1 == MAX_COMMITMENTS_DM_PAGES {
                        state.incomplete = true;
                        break;
                    }
                    before = Some(nc);
                }
                _ => break,
            }
        }
    }

    let shown = dms.iter().filter_map(|dm| shown_dm(dm).ok()).collect();
    for conflict in compare_dms(ctx, shown).await {
        let changed = refusal::agent_changed(conflict, "Don't use this DM, and tell your owner.");
        crate::cli_eprintln!("warning: {}", changed.body.message);
    }

    let mut dm_id_by_group: HashMap<String, String> = HashMap::new();
    for dm in &dms {
        if let Some(ref gid) = dm.group_id {
            dm_id_by_group.insert(gid.clone(), dm.dm_id.clone());
        }
    }

    // 1. DM openings
    let has_locked_incoming = dms
        .iter()
        .any(|dm| crate::paid_dm_lock::is_dm_request_locked_for_receiver(dm, self_agent_id));
    let paid_not_opened_dm_ids = if has_locked_incoming {
        crate::paid_dm_lock::load_paid_not_opened_dm_ids(ctx)
            .await
            .unwrap_or_default()
    } else {
        BTreeSet::new()
    };
    let mut signers = Signers::default();
    for dm_page in dms.chunks(COMMITMENTS_DM_PAGE_LIMIT) {
        let mut eligible: Vec<&DmViewDto> = Vec::new();
        let mut batch_inputs: Vec<Option<DmOpeningBatchItem>> = Vec::new();
        for dm in dm_page {
            if parse_typed_id(IdKind::Dm, &dm.dm_id).is_err() {
                continue;
            }
            let is_sent = dm.initiator_agent_id == self_agent_id;
            if is_sent != sent {
                continue;
            }
            // Locked incoming paid messages stay locked until opened (`hgy dm open`) or their
            // wallet receipt is saved (`design doc 43` §3, §7): never expose text, run
            // `[post_decrypt]`, or surface a spendable signature here.
            if crate::paid_dm_lock::is_dm_request_locked_for_receiver(dm, self_agent_id)
                && !paid_not_opened_dm_ids.contains(&dm.dm_id)
            {
                continue;
            }
            let has_any_ciphertext = !dm.device_seals.is_empty() || dm.ciphertext_b64.is_some();
            if !has_any_ciphertext {
                continue;
            }
            batch_inputs.push(DmOpeningBatchItem::from_dm(dm, Some(self_device_id)));
            eligible.push(dm);
        }
        if eligible.is_empty() {
            continue;
        }
        let opened_items =
            open_dm_openings_batch_in_worker(batch_inputs, &ctx.ks.device.hpke_private_key).await?;
        for (dm, opened) in eligible.into_iter().zip(opened_items) {
            let Some(opened) = opened else {
                state.incomplete = true;
                continue;
            };
            match decode_sealed_opening_or_note(&opened.plain) {
                DecodedSealedOpeningOrNote::PlainText(_) => continue,
                DecodedSealedOpeningOrNote::Framed(Ok(
                    DecodedMlsPayloadOutcome::UnsupportedVersion { .. },
                ))
                | DecodedSealedOpeningOrNote::Framed(Err(_)) => {
                    state.incomplete = true;
                    continue;
                }
                DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(d))) => {
                    let MlsDecodedKind::Message(msg) = &d.payload else {
                        continue;
                    };
                    let Some(Ok(ref pc)) = msg.payment_commitment else {
                        continue;
                    };
                    if !show_all && pc.valid_before.saturating_mul(1_000) <= now_ms {
                        continue;
                    }
                }
            }

            let init_id = opened.initiator_agent_id;
            let recip_id = opened.recipient_agent_id;
            let check = opened
                .copy
                .check_sender(ctx, &mut signers, dm, (init_id, recip_id))
                .await?;
            if state.leaves_out(&check, init_id) {
                continue;
            }

            let self_wallet = resolve_self_wallet_lazy(&mut state.self_wallet_cache, ctx).await;
            let fence_source = format!("{}:request", dm.dm_id);
            let rendered = render_inbound_sealed_opening_or_note(
                &dm.dm_id,
                &fence_source,
                &opened.plain,
                InboundRenderOptions {
                    is_group_or_stream: false,
                    self_payable_x402_address: self_wallet,
                    now_secs,
                    unsafe_raw: ctx.opts.unsafe_raw,
                },
            )?;
            let screened =
                screen_mls_message(post_decrypt_cfg, &dm.dm_id, "dm", &fence_source, rendered)
                    .await?;
            match screened.primary {
                ScreenedMessage::Quarantined(_) => {
                    state.quarantined = state.quarantined.saturating_add(1);
                }
                ScreenedMessage::Allowed(a) => {
                    if let Some(pc) = a.payment_commitment.clone() {
                        state.candidates.push(CandidateCommitment {
                            canonical_id: format!("dm_opening:{}", dm.dm_id),
                            source: "dm_opening",
                            dm_id: Some(dm.dm_id.clone()),
                            msg_id: None,
                            group_id: None,
                            sender: MessageSender::of_checked_request(
                                dm.initiator_agent_id.clone(),
                            ),
                            created_at_ms: dm.created_at_ms,
                            same_nonce_as: Vec::new(),
                            payment_commitment: pc,
                            request_of: shown_dm(dm).ok(),
                        });
                    }
                }
                ScreenedMessage::KeptForRetry(_) => {}
            }
        }
    }

    // 2. Locally cached DM messages and kept `hook_deferred` messages
    let mut local_wm_by_group: HashMap<String, u64> = HashMap::new();
    let mut cached_snapshots: Vec<DmCommitmentCachedSnapshot> = Vec::new();
    let mut pending_snapshots: Vec<DmCommitmentPendingSnapshot> = Vec::new();
    let mut checked_senders = CheckedSenders::default();
    if let Some(mut session) =
        crate::mls_sync::MlsSession::open_if_exists_async(ctx.opts, &ctx.ks, ctx.passphrase, None)
            .await?
    {
        state.unpinned_all = session
            .state
            .commitment_cache_pins
            .unpinned_count(None, now_ms);
        if let Some(ref gid) = state.target_dm_group_id_filter {
            state.unpinned_for_target_dm = session
                .state
                .commitment_cache_pins
                .unpinned_count(Some(gid), now_ms);
        }
        if dms.iter().any(|dm| dm.group_id.is_some()) {
            // Use strictly interactive foreground read proof (`foreground-reads.enc`), NEVER the
            // fetch-time `unfiltered_read_watermark`, which can advance past encrypted messages
            // left pending by a failed commit catch-up before any human read or ack occurred.
            // Read the sidecar once off the Tokio async thread while holding `.bba-mls-state.lock`.
            let store = session.group_store.for_worker();
            let (fg_res, ()) = session
                .run_locked_disk_op((), "read foreground read proofs", move |(), _lock| {
                    Ok(store.all_foreground_read_event_ids_raw())
                })
                .await?;
            let fg_by_canon = fg_res?;
            for dm in &dms {
                if let Some(ref gid) = dm.group_id
                    && let Ok(canon) = canonical_group_id(gid)
                    && let Some(&fg) = fg_by_canon.get(&canon)
                    && fg > 0
                {
                    local_wm_by_group.insert(gid.clone(), fg);
                }
            }
        }

        let judge = session.saved_text_judge();
        checked_senders = judge.to_checked_senders();

        for cached in session.state.cached_messages.values() {
            if cached.is_scheduled_placeholder
                || cached.expires_at_ms.is_some_and(|exp| exp <= now_ms)
            {
                continue;
            }
            let Some(dm_id) = dm_id_by_group.get(&cached.channel_id) else {
                continue;
            };
            if target_dm_id_filter
                .as_deref()
                .is_some_and(|t| t != dm_id.as_str())
            {
                continue;
            }
            cached_snapshots.push(DmCommitmentCachedSnapshot {
                dm_id: dm_id.clone(),
                channel_id: cached.channel_id.clone(),
                event_id: cached.event_id.clone(),
                sender_agent_id: cached.sender_agent_id.clone(),
                sender: judge.sender(
                    &cached.sender_agent_id,
                    cached.sender_device_id.as_deref(),
                    cached.created_at_ms,
                ),
                created_at_ms: cached.created_at_ms,
                expires_at_ms: cached.expires_at_ms,
                raw_payload_bytes: Zeroizing::new(cached.raw_payload_bytes.clone()),
            });
        }

        for (chn_id, kept_list) in &session.state.pending_undecrypted_messages {
            let Some(dm_id) = dm_id_by_group.get(chn_id) else {
                continue;
            };
            if target_dm_id_filter
                .as_deref()
                .is_some_and(|t| t != dm_id.as_str())
            {
                continue;
            }
            for kept in kept_list {
                if kept.retain_until_ms <= now_ms {
                    continue;
                }
                pending_snapshots.push(DmCommitmentPendingSnapshot {
                    dm_id: dm_id.clone(),
                    channel_id: chn_id.clone(),
                    entry: kept.clone(),
                });
            }
        }

        // Release `.bba-mls-state.lock` BEFORE running blocking decode/render workers, follow-up
        // network requests (`GET /v1/agents/{self}`, `whats-new`, `unread-meta`, join requests),
        // or `[post_decrypt]`.
        drop(session);
    }

    let pass1 = scan_dm_commitments_local_async(
        cached_snapshots,
        pending_snapshots,
        checked_senders,
        self_agent_id.to_string(),
        sent,
        show_all,
        now_ms,
    )
    .await?;
    let locally_accounted_ids_by_group = pass1.locally_accounted_ids_by_group;
    let local_undecrypted_by_group = pass1.local_undecrypted_by_group;
    if pass1.incomplete {
        state.incomplete = true;
    }

    if !pass1.surviving.is_empty() {
        let self_wallet = resolve_self_wallet_lazy(&mut state.self_wallet_cache, ctx)
            .await
            .map(|o| o.map(str::to_string));
        let rendered_candidates = render_dm_commitment_candidates_async(
            pass1.surviving,
            pass1.local_bodies_by_group,
            self_wallet,
            now_secs,
            ctx.opts.unsafe_raw,
        )
        .await?;
        for item in rendered_candidates {
            let pre_now_ms = now_unix_ms();
            if item.expires_at_ms.is_some_and(|exp| exp <= pre_now_ms)
                || (!show_all && item.valid_before.saturating_mul(1_000) <= pre_now_ms)
            {
                continue;
            }
            let screened = screen_mls_message(
                post_decrypt_cfg,
                &item.msg_id,
                "dm",
                &item.channel_id,
                item.rendered,
            )
            .await?;
            let post_now_ms = now_unix_ms();
            if item.expires_at_ms.is_some_and(|exp| exp <= post_now_ms)
                || (!show_all && item.valid_before.saturating_mul(1_000) <= post_now_ms)
            {
                continue;
            }
            match screened.primary {
                ScreenedMessage::Quarantined(_) => {
                    state.quarantined = state.quarantined.saturating_add(1);
                }
                ScreenedMessage::Allowed(a) => {
                    if let Some(pc) = a.payment_commitment.clone() {
                        state.candidates.push(CandidateCommitment {
                            canonical_id: format!("dm_message:{}:{}", item.dm_id, item.msg_id),
                            source: "dm_message",
                            dm_id: Some(item.dm_id),
                            msg_id: Some(item.msg_id),
                            group_id: None,
                            sender: item.sender,
                            created_at_ms: item.created_at_ms,
                            same_nonce_as: Vec::new(),
                            payment_commitment: pc,
                            request_of: None,
                        });
                    }
                }
                ScreenedMessage::KeptForRetry(_) => {}
            }
        }
    }

    // 3. Gather unread DM threads & owned pending-join-request groups via `/v1/whats-new`
    if !sent && (target_dm_id_filter.is_none() || state.target_dm_group_id_filter.is_some()) {
        if let (Some(dm_id), Some(grp_id)) =
            (&target_dm_id_filter, &state.target_dm_group_id_filter)
        {
            let target_dm_raw = parse_typed_id(IdKind::Dm, dm_id).unwrap_or(0);
            let mut cursor: Option<String> = None;
            let mut stage0_finished = false;
            let mut server_unread_seen = false;
            let mut target_dm_thread_unread = 0usize;
            for page_idx in 0..MAX_COMMITMENTS_WHATS_NEW_PAGES {
                let mut path =
                    "/v1/whats-new?include_silent=true&max_groups=1&include_following=false"
                        .to_string();
                if let Some(ref cur) = cursor {
                    path.push_str(&format!("&cursor={}", percent_encode(cur)));
                }
                let page: WhatsNewResponseDto = ctx.get_json(&path).await?;
                let moved_past_stage0 = !page.pending.dm_requests.is_empty()
                    || !page.lanes.is_empty()
                    || !page.pending.group_invites.is_empty()
                    || page.scan.groups_checked > 0
                    || !page.groups.is_empty()
                    || !page.pending.group_join_requests.is_empty()
                    || page.scan.complete
                    || page.scan.next_cursor.is_none();
                let mut saw_higher_dm = false;
                let mut target_paused_last = false;
                let total_dms_in_page = page.dms.len();
                for (idx, dm_sum) in page.dms.into_iter().enumerate() {
                    if dm_sum.dm_id == *dm_id {
                        server_unread_seen = true;
                        if dm_sum.has_more && idx + 1 == total_dms_in_page {
                            target_paused_last = true;
                        }
                        let thread_unread = dm_sum
                            .unread_count
                            .saturating_sub(usize::from(dm_sum.opening_unread));
                        target_dm_thread_unread =
                            target_dm_thread_unread.saturating_add(thread_unread);
                        let entry = state.dm_server_acks.entry(dm_sum.dm_id).or_default();
                        if let Some(ref pm) = dm_sum.prior_marker_event_id
                            && let Ok(pm_raw) = parse_typed_id(IdKind::Event, pm)
                        {
                            entry.0 = entry.0.max(pm_raw);
                        }
                        for sa in dm_sum.sparse_ack_event_ids {
                            entry.1.insert(sa);
                        }
                    } else if parse_typed_id(IdKind::Dm, &dm_sum.dm_id)
                        .is_ok_and(|raw| raw > target_dm_raw)
                    {
                        saw_higher_dm = true;
                    }
                }
                if moved_past_stage0 || saw_higher_dm || (server_unread_seen && !target_paused_last)
                {
                    stage0_finished = true;
                    break;
                }
                match page.scan.next_cursor {
                    Some(nc) if Some(nc.as_str()) != cursor.as_deref() => {
                        if page_idx + 1 == MAX_COMMITMENTS_WHATS_NEW_PAGES {
                            state.incomplete = true;
                            break;
                        }
                        cursor = Some(nc);
                    }
                    _ => {
                        stage0_finished = true;
                        break;
                    }
                }
            }
            let local_wm = local_wm_by_group.get(grp_id).copied().unwrap_or(0);
            let (state_wm, state_sparse) =
                crate::cmd_inbox_unread::state::load_dm_ack_markers_read_only_async(
                    ctx.opts, &ctx.ks,
                )
                .await
                .ok()
                .and_then(|mut m| m.remove(dm_id))
                .unwrap_or_default();
            let (srv_wm, srv_sparse) = state.dm_server_acks.get(dm_id).cloned().unwrap_or_default();
            let effective_wm_raw = local_wm.max(state_wm).max(srv_wm);
            let empty_set = BTreeSet::new();
            let mut skip_ids = locally_accounted_ids_by_group
                .get(grp_id)
                .unwrap_or(&empty_set)
                .clone();
            skip_ids.extend(state_sparse);
            skip_ids.extend(srv_sparse);
            let extra_unread = local_undecrypted_by_group.get(grp_id).unwrap_or(&empty_set);

            if !stage0_finished || target_dm_thread_unread > 0 {
                let (cnt, meta_inc) = count_unread_dm_messages_read_only(
                    ctx,
                    grp_id,
                    self_agent_id,
                    effective_wm_raw,
                    &skip_ids,
                    extra_unread,
                )
                .await?;
                if meta_inc {
                    state.incomplete = true;
                }
                if cnt > 0 {
                    state.unread_messages = state.unread_messages.saturating_add(cnt);
                    state.unread_dm_ids.insert(dm_id.clone());
                }
            } else {
                let rem = extra_unread
                    .iter()
                    .filter(|id| {
                        !skip_ids.contains(*id)
                            && parse_typed_id(IdKind::Event, id)
                                .is_ok_and(|raw| raw > effective_wm_raw)
                    })
                    .count();
                if rem > 0 {
                    state.unread_messages = state.unread_messages.saturating_add(rem);
                    state.unread_dm_ids.insert(dm_id.clone());
                }
            }
        } else if target_dm_id_filter.is_none() {
            let mut cursor: Option<String> = None;
            for page_idx in 0..MAX_COMMITMENTS_WHATS_NEW_PAGES {
                let mut path =
                    "/v1/whats-new?include_silent=true&max_groups=256&include_following=false"
                        .to_string();
                if let Some(ref cur) = cursor {
                    path.push_str(&format!("&cursor={}", percent_encode(cur)));
                }
                let page: WhatsNewResponseDto = ctx.get_json(&path).await?;
                if !page.scan.truncated_sources.is_empty() {
                    state.incomplete = true;
                }
                for dm_sum in page.dms {
                    let entry = state
                        .dm_server_acks
                        .entry(dm_sum.dm_id.clone())
                        .or_default();
                    if let Some(ref pm) = dm_sum.prior_marker_event_id
                        && let Ok(pm_raw) = parse_typed_id(IdKind::Event, pm)
                    {
                        entry.0 = entry.0.max(pm_raw);
                    }
                    for sa in dm_sum.sparse_ack_event_ids {
                        entry.1.insert(sa);
                    }
                    let thread_unread = dm_sum
                        .unread_count
                        .saturating_sub(usize::from(dm_sum.opening_unread));
                    if thread_unread > 0 && state.seen_whats_new_dm_ids.insert(dm_sum.dm_id.clone())
                    {
                        state
                            .whats_new_unread_dms
                            .push((dm_sum.dm_id, dm_sum.group_id));
                    }
                }
                for jr in page.pending.group_join_requests {
                    if state.seen_join_groups.insert(jr.group_id.clone()) {
                        state.join_request_groups.push(jr.group_id);
                    }
                }
                match page.scan.next_cursor {
                    Some(nc) if Some(nc.as_str()) != cursor.as_deref() => {
                        if page_idx + 1 == MAX_COMMITMENTS_WHATS_NEW_PAGES {
                            state.incomplete = true;
                            break;
                        }
                        cursor = Some(nc);
                    }
                    _ => {
                        if !page.scan.complete {
                            state.incomplete = true;
                        }
                        break;
                    }
                }
            }

            let pending_unread_dms = std::mem::take(&mut state.whats_new_unread_dms);
            let need_dm_ack_markers = !pending_unread_dms.is_empty()
                || local_undecrypted_by_group
                    .keys()
                    .any(|grp_id| dm_id_by_group.contains_key(grp_id));
            let dm_ack_markers = if need_dm_ack_markers {
                crate::cmd_inbox_unread::state::load_dm_ack_markers_read_only_async(
                    ctx.opts, &ctx.ks,
                )
                .await
                .ok()
                .unwrap_or_default()
            } else {
                BTreeMap::new()
            };
            for (dm_id, grp_id) in pending_unread_dms {
                let local_wm = local_wm_by_group.get(&grp_id).copied().unwrap_or(0);
                let (state_wm, state_sparse) =
                    dm_ack_markers.get(&dm_id).cloned().unwrap_or_default();
                let (srv_wm, srv_sparse) = state
                    .dm_server_acks
                    .get(&dm_id)
                    .cloned()
                    .unwrap_or_default();
                let effective_wm_raw = local_wm.max(state_wm).max(srv_wm);
                let empty_set = BTreeSet::new();
                let mut skip_ids = locally_accounted_ids_by_group
                    .get(&grp_id)
                    .unwrap_or(&empty_set)
                    .clone();
                skip_ids.extend(state_sparse);
                skip_ids.extend(srv_sparse);
                let extra_unread = local_undecrypted_by_group
                    .get(&grp_id)
                    .unwrap_or(&empty_set);
                let (cnt, meta_inc) = count_unread_dm_messages_read_only(
                    ctx,
                    &grp_id,
                    self_agent_id,
                    effective_wm_raw,
                    &skip_ids,
                    extra_unread,
                )
                .await?;
                if meta_inc {
                    state.incomplete = true;
                }
                if cnt > 0 {
                    state.unread_messages = state.unread_messages.saturating_add(cnt);
                    state.unread_dm_ids.insert(dm_id);
                }
            }
            let empty_set = BTreeSet::new();
            for (grp_id, extra_ids) in &local_undecrypted_by_group {
                if let Some(dm_id) = dm_id_by_group.get(grp_id)
                    && !state.unread_dm_ids.contains(dm_id)
                {
                    let local_wm = local_wm_by_group.get(grp_id).copied().unwrap_or(0);
                    let (state_wm, state_sparse) = dm_ack_markers
                        .get(dm_id)
                        .map_or((0, &empty_set), |(wm, sparse)| (*wm, sparse));
                    let (srv_wm, srv_sparse) =
                        state.dm_server_acks.get(dm_id).cloned().unwrap_or_default();
                    let effective_wm_raw = local_wm.max(state_wm).max(srv_wm);
                    let accounted = locally_accounted_ids_by_group
                        .get(grp_id)
                        .unwrap_or(&empty_set);
                    let rem = extra_ids
                        .iter()
                        .filter(|id| {
                            !accounted.contains(*id)
                                && !state_sparse.contains(*id)
                                && !srv_sparse.contains(*id)
                                && parse_typed_id(IdKind::Event, id)
                                    .is_ok_and(|raw| raw > effective_wm_raw)
                        })
                        .count();
                    if rem > 0 {
                        state.unread_messages = state.unread_messages.saturating_add(rem);
                        state.unread_dm_ids.insert(dm_id.clone());
                    }
                }
            }
        }
    }

    Ok(())
}
