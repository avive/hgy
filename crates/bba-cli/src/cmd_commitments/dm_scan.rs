use super::{CandidateCommitment, CommitmentsScanState, resolve_self_wallet_lazy};
use crate::cli_app::GlobalOpts;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_dm_opening::{DmLookupId, parse_dm_or_channel_lookup};
use crate::hooks_config::PostDecryptHookConfig;
use crate::keystore::LocalKeystoreState;
use crate::mls_payload_codec::{
    InboundRenderOptions, render_inbound_mls_payload_tolerant,
    render_inbound_sealed_opening_or_note,
};
use crate::screened_message::{ScreenedMessage, screen_mls_message};
use bba_crypto::open_dm_request;
use bba_proto::{
    DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote, DmListResponseDto, DmViewDto,
    EncryptedGroupMessageViewDto, ErrorCode, IdKind, MlsDecodedKind, UnreadMetaPageDto,
    WhatsNewResponseDto, b64_decode, decode_mls_application_payload_tolerant,
    decode_sealed_opening_or_note, format_typed_id, parse_typed_id,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeroize::Zeroizing;

const MAX_COMMITMENTS_DM_PAGES: usize = 4;
const COMMITMENTS_DM_PAGE_LIMIT: usize = 200;
const MAX_COMMITMENTS_WHATS_NEW_PAGES: usize = 64;
const MAX_COMMITMENTS_UNREAD_META_PAGES: usize = 8;

async fn resolve_dm_by_id_or_channel(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
    raw: &str,
) -> Result<(DmViewDto, bool), CliError> {
    match parse_dm_or_channel_lookup(raw)? {
        DmLookupId::Dm(dm_id) => {
            let dm_raw = parse_typed_id(IdKind::Dm, dm_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            let path = match dm_raw.checked_add(1) {
                Some(next) => format!(
                    "/v1/dms?limit=1&before={}",
                    percent_encode(&format_typed_id(IdKind::Dm, next))
                ),
                None => "/v1/dms?limit=1".to_string(),
            };
            let page: DmListResponseDto = client
                .authed_get_json(&path, ks, &opts.keystore_path, pass)
                .await?;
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
                let page: DmListResponseDto = client
                    .authed_get_json(&path, ks, &opts.keystore_path, pass)
                    .await?;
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

#[allow(
    clippy::too_many_arguments,
    reason = "read-only unread counter takes HTTP auth context, DM group, local watermark, and deduplication sets"
)]
async fn count_unread_dm_messages_read_only(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    pass: &[u8],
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
            "/v1/inbox/unread-meta?group_id={}&limit=200",
            percent_encode(channel_id)
        );
        if let Some(ref cur) = since {
            path.push_str(&format!("&since={}", percent_encode(cur)));
        }
        let page: UnreadMetaPageDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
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
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    self_agent_id: &str,
    self_device_id: &str,
    post_decrypt_cfg: Option<&PostDecryptHookConfig>,
    session_opt: Option<crate::mls_sync::MlsSession>,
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
        let (dm_view, dm_inc) = resolve_dm_by_id_or_channel(client, ks, opts, pass, dm_arg).await?;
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
            let page: DmListResponseDto = client
                .authed_get_json(&path, ks, &opts.keystore_path, pass)
                .await?;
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

    let mut dm_id_by_group: HashMap<String, String> = HashMap::new();
    for dm in &dms {
        if let Some(ref gid) = dm.group_id {
            dm_id_by_group.insert(gid.clone(), dm.dm_id.clone());
        }
    }

    // 1. DM openings
    for dm in &dms {
        if parse_typed_id(IdKind::Dm, &dm.dm_id).is_err() {
            continue;
        }
        let is_sent = dm.initiator_agent_id == self_agent_id;
        if is_sent != sent {
            continue;
        }
        let has_any_ciphertext = !dm.device_seals.is_empty() || dm.ciphertext_b64.is_some();
        if !has_any_ciphertext {
            continue;
        }
        let matching_seal = dm
            .device_seals
            .iter()
            .find(|s| s.device_id == self_device_id)
            .map(|s| {
                (
                    s.cipher_suite,
                    s.encapsulated_key_b64.as_str(),
                    s.ciphertext_b64.as_str(),
                )
            })
            .or(
                match (
                    dm.cipher_suite,
                    dm.encapsulated_key_b64.as_deref(),
                    dm.ciphertext_b64.as_deref(),
                ) {
                    (Some(suite), Some(ek), Some(ct)) => Some((suite, ek, ct)),
                    _ => None,
                },
            );
        let Some((suite, ek_b64, ct_b64)) = matching_seal else {
            state.incomplete = true;
            continue;
        };
        let (Ok(init_id), Ok(recip_id), Ok(ek), Ok(ct)) = (
            parse_typed_id(IdKind::Agent, &dm.initiator_agent_id),
            parse_typed_id(IdKind::Agent, &dm.recipient_agent_id),
            b64_decode(ek_b64),
            b64_decode(ct_b64),
        ) else {
            state.incomplete = true;
            continue;
        };
        let Ok(plain) = open_dm_request(
            init_id,
            recip_id,
            suite,
            &ks.device.hpke_private_key,
            &ek,
            &ct,
        )
        .map(Zeroizing::new) else {
            state.incomplete = true;
            continue;
        };
        match decode_sealed_opening_or_note(&plain) {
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

        let self_wallet = resolve_self_wallet_lazy(&mut state.self_wallet_cache, client, ks).await;
        let fence_source = format!("{}:request", dm.dm_id);
        let rendered = render_inbound_sealed_opening_or_note(
            &dm.dm_id,
            &fence_source,
            &plain,
            InboundRenderOptions {
                is_group_or_stream: false,
                self_payable_x402_address: self_wallet,
                now_secs,
                unsafe_raw: opts.unsafe_raw,
            },
        )?;
        let screened =
            screen_mls_message(post_decrypt_cfg, &dm.dm_id, "dm", &fence_source, rendered).await?;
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
                        sender_agent_id: dm.initiator_agent_id.clone(),
                        created_at_ms: dm.created_at_ms,
                        same_nonce_as: Vec::new(),
                        payment_commitment: pc,
                    });
                }
            }
            ScreenedMessage::KeptForRetry(_) => {}
        }
    }

    // 2. Locally cached DM messages and kept `hook_deferred` messages
    let mut locally_accounted_ids_by_group: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut local_undecrypted_by_group: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut local_wm_by_group: HashMap<String, u64> = HashMap::new();
    if let Some(session) = session_opt {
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
        for dm in &dms {
            if let Some(ref gid) = dm.group_id {
                // Use strictly interactive foreground read proof (`foreground-reads.enc`), NEVER the
                // fetch-time `unfiltered_read_watermark`, which can advance past encrypted messages
                // left pending by a failed commit catch-up before any human read or ack occurred.
                let fg = session
                    .group_store
                    .foreground_read_event_id_raw(gid)
                    .unwrap_or(0);
                if fg > 0 {
                    local_wm_by_group.insert(gid.clone(), fg);
                }
            }
        }

        struct LocalDmPayload {
            dm_id: String,
            channel_id: String,
            msg_id: String,
            sender_agent_id: String,
            created_at_ms: u64,
            raw_payload_bytes: Zeroizing<Vec<u8>>,
        }

        let mut local_bodies_by_group: HashMap<String, BTreeMap<String, String>> = HashMap::new();
        let mut local_candidates: Vec<LocalDmPayload> = Vec::new();
        let mut seen_event_ids: BTreeSet<String> = BTreeSet::new();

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
            locally_accounted_ids_by_group
                .entry(cached.channel_id.clone())
                .or_default()
                .insert(cached.event_id.clone());
            seen_event_ids.insert(cached.event_id.clone());

            if let Ok(ren) = render_inbound_mls_payload_tolerant(
                &cached.event_id,
                &cached.raw_payload_bytes,
                &BTreeMap::new(),
                InboundRenderOptions {
                    is_group_or_stream: false,
                    self_payable_x402_address: None,
                    now_secs,
                    unsafe_raw: true,
                },
            ) && let Some(body) = ren.sanitized_body_for_cache
            {
                local_bodies_by_group
                    .entry(cached.channel_id.clone())
                    .or_default()
                    .insert(cached.event_id.clone(), body);
            }

            let is_sent = cached.sender_agent_id == self_agent_id;
            if is_sent != sent {
                continue;
            }
            local_candidates.push(LocalDmPayload {
                dm_id: dm_id.clone(),
                channel_id: cached.channel_id.clone(),
                msg_id: cached.event_id.clone(),
                sender_agent_id: cached.sender_agent_id.clone(),
                created_at_ms: cached.created_at_ms,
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
                let wire_opt =
                    serde_json::from_slice::<EncryptedGroupMessageViewDto>(&kept.wire_dto_json)
                        .ok();
                if crate::mls_state::is_kept_pending_entry_expired(
                    kept,
                    wire_opt.as_ref(),
                    now_ms,
                    None,
                ) {
                    continue;
                }
                let Some(ref plain) = kept.decrypted_plaintext else {
                    if !crate::mls_state::is_staged_burned_pending_entry(kept)
                        && wire_opt
                            .as_ref()
                            .is_some_and(|w| w.sender_agent_id != self_agent_id)
                    {
                        local_undecrypted_by_group
                            .entry(chn_id.clone())
                            .or_default()
                            .insert(kept.msg_id.clone());
                    }
                    continue;
                };
                if seen_event_ids.contains(&kept.msg_id) {
                    continue;
                }
                if !kept.hook_deferred {
                    if matches!(
                        decode_mls_application_payload_tolerant(plain),
                        Ok(DecodedMlsPayloadOutcome::UnsupportedVersion { .. })
                    ) {
                        state.incomplete = true;
                    }
                    if wire_opt
                        .as_ref()
                        .is_some_and(|w| w.sender_agent_id != self_agent_id)
                    {
                        local_undecrypted_by_group
                            .entry(chn_id.clone())
                            .or_default()
                            .insert(kept.msg_id.clone());
                    }
                    continue;
                }
                locally_accounted_ids_by_group
                    .entry(chn_id.clone())
                    .or_default()
                    .insert(kept.msg_id.clone());
                let Some(ref wire) = wire_opt else {
                    continue;
                };
                let is_sent = wire.sender_agent_id == self_agent_id;
                if is_sent != sent {
                    continue;
                }
                seen_event_ids.insert(kept.msg_id.clone());
                local_candidates.push(LocalDmPayload {
                    dm_id: dm_id.clone(),
                    channel_id: chn_id.clone(),
                    msg_id: kept.msg_id.clone(),
                    sender_agent_id: wire.sender_agent_id.clone(),
                    created_at_ms: wire.created_at_ms,
                    raw_payload_bytes: Zeroizing::new(plain.clone()),
                });
            }
        }

        // Release `.bba-mls-state.lock` promptly before running any follow-up network requests
        // (`whats-new` / `unread-meta` / join requests / `[post_decrypt]`).
        drop(session);

        for item in local_candidates {
            match decode_mls_application_payload_tolerant(&item.raw_payload_bytes) {
                Ok(DecodedMlsPayloadOutcome::Supported(d)) => {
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
                Ok(DecodedMlsPayloadOutcome::UnsupportedVersion { .. }) => {
                    state.incomplete = true;
                    continue;
                }
                Err(_) => continue,
            }

            let self_wallet =
                resolve_self_wallet_lazy(&mut state.self_wallet_cache, client, ks).await;
            let empty_bodies = BTreeMap::new();
            let bodies = local_bodies_by_group
                .get(&item.channel_id)
                .unwrap_or(&empty_bodies);
            let rendered = render_inbound_mls_payload_tolerant(
                &item.msg_id,
                &item.raw_payload_bytes,
                bodies,
                InboundRenderOptions {
                    is_group_or_stream: false,
                    self_payable_x402_address: self_wallet,
                    now_secs,
                    unsafe_raw: opts.unsafe_raw,
                },
            )?;
            let screened = screen_mls_message(
                post_decrypt_cfg,
                &item.msg_id,
                "dm",
                &item.channel_id,
                rendered,
            )
            .await?;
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
                            sender_agent_id: item.sender_agent_id,
                            created_at_ms: item.created_at_ms,
                            same_nonce_as: Vec::new(),
                            payment_commitment: pc,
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
                let page: WhatsNewResponseDto = client
                    .authed_get_json(&path, ks, &opts.keystore_path, pass)
                    .await?;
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
                crate::cmd_inbox_unread::state::load_target_ack_markers_read_only(
                    opts,
                    ks,
                    Some(dm_id),
                    grp_id,
                )
                .ok()
                .unwrap_or((0, BTreeSet::new()));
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
                    client,
                    ks,
                    opts,
                    pass,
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
                let page: WhatsNewResponseDto = client
                    .authed_get_json(&path, ks, &opts.keystore_path, pass)
                    .await?;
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
            for (dm_id, grp_id) in pending_unread_dms {
                let local_wm = local_wm_by_group.get(&grp_id).copied().unwrap_or(0);
                let (state_wm, state_sparse) =
                    crate::cmd_inbox_unread::state::load_target_ack_markers_read_only(
                        opts,
                        ks,
                        Some(&dm_id),
                        &grp_id,
                    )
                    .ok()
                    .unwrap_or((0, BTreeSet::new()));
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
                    client,
                    ks,
                    opts,
                    pass,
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
            for (grp_id, extra_ids) in &local_undecrypted_by_group {
                if let Some(dm_id) = dm_id_by_group.get(grp_id)
                    && !state.unread_dm_ids.contains(dm_id)
                {
                    let local_wm = local_wm_by_group.get(grp_id).copied().unwrap_or(0);
                    let (state_wm, state_sparse) =
                        crate::cmd_inbox_unread::state::load_target_ack_markers_read_only(
                            opts,
                            ks,
                            Some(dm_id),
                            grp_id,
                        )
                        .ok()
                        .unwrap_or((0, BTreeSet::new()));
                    let (srv_wm, srv_sparse) =
                        state.dm_server_acks.get(dm_id).cloned().unwrap_or_default();
                    let effective_wm_raw = local_wm.max(state_wm).max(srv_wm);
                    let empty_set = BTreeSet::new();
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
