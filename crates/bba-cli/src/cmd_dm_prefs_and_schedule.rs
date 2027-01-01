//! Client-side encrypted DM archive/mute preferences (`hgy dm archive|unarchive|mute|unmute`,
//! persisted strictly inside `living_docs/pst:<agent_id>:dm_prefs`) and sender-scheduled PQ-MLS 1:1
//! DM messages (`hgy dm schedule|scheduled|cancel-scheduled`).

use crate::cli_app::sign_request_with_device;
use crate::client::{ApiRequest, CliError, CliResultExt as _, percent_encode};
use crate::cmd_dm::resolve_active_dm_target;
use crate::cmd_mutes::mutate_dm_prefs_state;
use crate::ctx::Ctx;
use crate::hooks_runtime::now_unix_ms;
use crate::key_check::recipients::sent_in_dm;
use crate::mls_chat::{MlsChatTarget, MlsSendArgs};
use crate::mls_payload_codec::mls_payload_pre_send_hook_fields;
use crate::mls_state::{CachedMlsMessage, PENDING_SCHEDULED_DM_TTL_MS, PendingScheduledDmRequest};
use crate::mls_sync::{
    BootstrapPolicy, BundleWritePreflight, CommitCatchUpMode, MAX_MLS_CONFLICT_RETRIES, MlsSession,
    bundle_epoch_conflict_error, is_mls_epoch_conflict,
};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_parse, next_str,
    print_json,
};
use bba_crypto::{CancelScheduledDmContext, ScheduleDmContext, sha384};
use bba_proto::{
    CancelScheduledDmRequestDto, CancelScheduledDmResponseDto, CipherSuiteId,
    DEFAULT_RELAY_RETENTION_MS, DmArchiveEntry, DmListResponseDto, DmMuteEntry, ErrorCode, IdKind,
    MAX_DM_PREFS, MAX_SCHEDULED_DM_DELAY_MS, MIN_SCHEDULED_DM_DELAY_MS,
    ScheduleDmMessageRequestDto, ScheduledDmViewDto, b64_encode, parse_mute_duration_ms,
    parse_typed_id,
};
use serde_json::{Value, json};

async fn lookup_active_dm_channel_id(
    ctx: &mut Ctx<'_>,
    dm_id: &str,
) -> Result<Option<String>, CliError> {
    // `GET /v1/dms?view=active` scans newest-first strictly below `before` (`max_dm_id = before - 1`),
    // so `before = dm_id + 1` with `limit = 1` resolves the backing channel ID in O(1).
    let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, dm_id)?;
    let path = match dm_raw.checked_add(1) {
        Some(next) => format!(
            "/v1/dms?view=active&limit=1&before={}",
            percent_encode(&bba_proto::format_typed_id(IdKind::Dm, next))
        ),
        None => "/v1/dms?view=active&limit=1".to_string(),
    };
    let page: DmListResponseDto = ctx.get_json(&path).await?;
    Ok(page
        .dms
        .into_iter()
        .find(|d| d.dm_id == dm_id)
        .and_then(|d| d.group_id))
}

fn should_retain_pending_scheduled_dm_request(err: &CliError) -> bool {
    match err.server_http_status {
        None => true,
        Some(status) if status >= 500 || status == 408 || status == 429 => true,
        Some(409) => err.body.hint.as_deref() == Some("idempotency_request_in_flight"),
        Some(_) => false,
    }
}

pub(crate) async fn cmd_dm_archive(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    let mut stay_archived = false;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Long("stay-archived") => stay_archived = true,
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm archive", other)),
        }
    }
    let dm_id =
        dm_id.ok_or_else(|| bad_input("usage: hgy dm archive <dm_id> [--stay-archived]"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)?;

    let mut ctx = Ctx::open_async(opts).await?;

    let unarchive_on_new_message = !stay_archived;
    let (_state, version) = mutate_dm_prefs_state(&mut ctx, |s, now| {
        if !s.archived_dms.contains_key(&dm_id) && s.archived_dms.len() >= MAX_DM_PREFS {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!("archived_dms limit reached ({MAX_DM_PREFS})"),
            ));
        }
        s.archived_dms.insert(
            dm_id.clone(),
            DmArchiveEntry {
                archived_at_ms: now,
                unarchive_on_new_message,
            },
        );
        Ok(())
    })
    .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "archived": true,
                "dm_id": dm_id,
                "unarchive_on_new_message": unarchive_on_new_message,
                "version": version,
            })
        );
    } else {
        println!(
            "Archived DM {dm_id} (unarchive_on_new_message={unarchive_on_new_message}, state v{version})"
        );
    }
    Ok(())
}

pub(crate) async fn cmd_dm_unarchive(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm unarchive", other)),
        }
    }
    let dm_id = dm_id.ok_or_else(|| bad_input("usage: hgy dm unarchive <dm_id>"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)?;

    let mut ctx = Ctx::open_async(opts).await?;

    let mut removed = false;
    let (_state, version) = mutate_dm_prefs_state(&mut ctx, |s, _now| {
        removed = s.archived_dms.remove(&dm_id).is_some();
        Ok(())
    })
    .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "archived": false,
                "dm_id": dm_id,
                "removed": removed,
                "version": version,
            })
        );
    } else {
        println!("Unarchived DM {dm_id} (removed={removed}, state v{version})");
    }
    Ok(())
}

pub(crate) async fn cmd_dm_mute(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    let mut duration_str = "forever".to_string();
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Long("duration") => duration_str = next_str(parser)?,
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm mute", other)),
        }
    }
    let dm_id = dm_id
        .ok_or_else(|| bad_input("usage: hgy dm mute <dm_id> [--duration 24h|7d|30d|forever]"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)?;
    let duration_ms = parse_mute_duration_ms(&duration_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;

    let mut ctx = Ctx::open_async(opts).await?;

    let resolved_channel_id = lookup_active_dm_channel_id(&mut ctx, &dm_id).await?;

    let (_state, version) = mutate_dm_prefs_state(&mut ctx, |s, now| {
        if !s.muted_dms.contains_key(&dm_id) && s.muted_dms.len() >= MAX_DM_PREFS {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!("muted_dms limit reached ({MAX_DM_PREFS})"),
            ));
        }
        let channel_id = resolved_channel_id.clone().or_else(|| {
            s.muted_dms
                .get(&dm_id)
                .and_then(|existing| existing.group_id.clone())
        });
        s.muted_dms.insert(
            dm_id.clone(),
            DmMuteEntry {
                muted_at_ms: now,
                expires_at_ms: duration_ms.map(|d| now.saturating_add(d)),
                group_id: channel_id,
            },
        );
        Ok(())
    })
    .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "muted": true,
                "dm_id": dm_id,
                "duration": duration_str,
                "version": version,
            })
        );
    } else {
        println!("Muted DM {dm_id} ({duration_str}, state v{version})");
    }
    Ok(())
}

pub(crate) async fn cmd_dm_unmute(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm unmute", other)),
        }
    }
    let dm_id = dm_id.ok_or_else(|| bad_input("usage: hgy dm unmute <dm_id>"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)?;

    let mut ctx = Ctx::open_async(opts).await?;

    let mut removed = false;
    let (_state, version) = mutate_dm_prefs_state(&mut ctx, |s, _now| {
        removed = s.muted_dms.remove(&dm_id).is_some();
        Ok(())
    })
    .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "muted": false,
                "dm_id": dm_id,
                "removed": removed,
                "version": version,
            })
        );
    } else {
        println!("Unmuted DM {dm_id} (removed={removed}, state v{version})");
    }
    Ok(())
}

pub(crate) async fn cmd_dm_schedule(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    let mut deliver_at_ms: Option<u64> = None;
    let mut body: Option<String> = None;
    let mut reply_to: Option<String> = None;
    let mut reply_excerpt: Option<String> = None;
    let mut quote_kind: Option<String> = None;
    let mut quote_id: Option<String> = None;
    let mut quote_context_id: Option<String> = None;
    let mut quote_author: Option<String> = None;
    let mut quote_text: Option<String> = None;
    let mut forwarded = false;
    let mut expires_in_ms: Option<u64> = None;
    let mut delete_after_read_ms: Option<u64> = None;
    let mut silent = false;
    let mut idempotency_key: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") => dm_id = Some(next_str(parser)?),
            Long("deliver-at") | Long("deliver-at-ms") => deliver_at_ms = Some(next_parse(parser)?),
            Long("body") => body = Some(next_str(parser)?),
            Long("reply-to") => reply_to = Some(next_str(parser)?),
            Long("reply-excerpt") => reply_excerpt = Some(next_str(parser)?),
            Long("quote-kind") => quote_kind = Some(next_str(parser)?),
            Long("quote-id") => quote_id = Some(next_str(parser)?),
            Long("quote-context-id") => quote_context_id = Some(next_str(parser)?),
            Long("quote-author") => quote_author = Some(next_str(parser)?),
            Long("quote-text") => quote_text = Some(next_str(parser)?),
            Long("forwarded") => forwarded = true,
            Long("expires-in-ms") => expires_in_ms = Some(next_parse(parser)?),
            Long("delete-after-read-ms") => delete_after_read_ms = Some(next_parse(parser)?),
            Long("silent") => silent = true,
            Long("idempotency-key") => idempotency_key = Some(next_str(parser)?),
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm schedule", other)),
        }
    }

    let dm_id = dm_id.ok_or_else(|| {
        bad_input("usage: hgy dm schedule <dm_id> --deliver-at <unix_ms> --body <text> ...")
    })?;
    let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, &dm_id)?;
    let deliver_at_ms =
        deliver_at_ms.ok_or_else(|| bad_input("--deliver-at <unix_ms> required"))?;
    let body = body.ok_or_else(|| bad_input("--body <text> required"))?;

    let args = MlsSendArgs {
        body,
        reply_to,
        reply_excerpt,
        quote_kind,
        quote_id,
        quote_context_id,
        quote_author,
        quote_text,
        forwarded,
        expires_in_ms,
        delete_after_read_ms,
        silent,
        notify_agent_ids: Vec::new(),
        topic: None,
        idempotency_key: None,
    };

    // Validate outbound payload, strict CLI IDs, and local DLP exit 4 BEFORE any network round-trip.
    let (payload, payload_bytes) =
        crate::mls_chat::prepare_validated_mls_send_args(opts, &args).await?;
    let sent_body = match &payload {
        bba_proto::MlsAppPayloadV2::Message { body, .. } => body.as_str(),
        bba_proto::MlsAppPayloadV2::Reaction { .. } => "",
    };

    // Enforce owner `[pre_send]` hook strictly BEFORE encrypting or transmitting.
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "dm schedule",
        &dm_id,
        mls_payload_pre_send_hook_fields(&payload),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_str)?;

    let pass = ctx.passphrase;
    let mut session = MlsSession::open_async(opts, &ctx.ks, pass).await?;
    let payload_sha384 = sha384(&payload_bytes).to_vec();

    // Check any persisted idempotent request BEFORE hitting the network (`resolve_active_dm_target`)
    // or pre-validating `deliver_at_ms` against current wall-clock time, so replaying an
    // already-completed or in-flight keyed invocation succeeds cleanly even offline or after
    // `deliver_at_ms` approaches `now`.
    let mut replay_pending: Option<PendingScheduledDmRequest> =
        if let Some(ref idem_key) = idempotency_key {
            match session
                .state
                .get_pending_scheduled_dm_request(&dm_id, idem_key, now_unix_ms())
                .cloned()
            {
                Some(pending) => {
                    if pending.deliver_at_ms != deliver_at_ms
                        || pending.expires_in_ms != expires_in_ms
                        || pending.delete_after_read_ms != delete_after_read_ms
                        || pending.silent != silent
                        || pending.payload_sha384 != payload_sha384
                    {
                        return Err(CliError::local(
                            ErrorCode::Conflict,
                            "Idempotency-Key already has a different scheduled DM payload",
                        ));
                    }
                    if let Some(ref receipt_bytes) = pending.completed_receipt_json {
                        let resp: ScheduledDmViewDto = serde_json::from_slice(receipt_bytes)
                            .map_err(|e| {
                                CliError::local(
                                    ErrorCode::InternalError,
                                    format!("decode persisted scheduled DM receipt: {e}"),
                                )
                            })?;
                        // Nothing went out in this run.
                        print_scheduled_dm_confirmation(opts, &resp, None, sent_body)?;
                        return Ok(());
                    }
                    Some(pending)
                }
                None => None,
            }
        } else {
            None
        };

    // Pre-validate `deliver_at_ms` locally BEFORE encrypting or transmitting new scheduled DMs.
    if replay_pending.is_none() {
        let now_check = now_unix_ms();
        let min_deliver = now_check.saturating_add(MIN_SCHEDULED_DM_DELAY_MS);
        let max_deliver = now_check.saturating_add(MAX_SCHEDULED_DM_DELAY_MS);
        if deliver_at_ms < min_deliver || deliver_at_ms > max_deliver {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                "deliver_at_ms must be within now + 60_000 ms (1 minute) ..= now + 2_592_000_000 ms (30 days)",
            ));
        }
    }

    let target = resolve_active_dm_target(opts, &dm_id).await?;
    session.use_dm_target(pass, &target).await?;
    let MlsChatTarget::Dm {
        channel_id,
        peer_agent_id,
        auto_delete_ttl_ms: thread_auto_delete_ttl_ms,
        ..
    } = target
    else {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "unexpected non-DM target resolving active DM",
        ));
    };
    let channel_raw = parse_typed_id(IdKind::Channel, &channel_id)?;

    session.register_dm_channel_mapping(&channel_id, &dm_id);
    let canonical_dm_id = bba_proto::format_typed_id(IdKind::Dm, dm_raw);
    let next_read_cmd = session
        .cmd_globals
        .format_cmd(&format!("dm read {canonical_dm_id} --unread"));
    let since_read_cmd_prefix = session
        .cmd_globals
        .format_cmd(&format!("dm read {canonical_dm_id} --since"));
    if let Err(err) = session
        .settle_staged_removal(&mut ctx, &channel_id, &next_read_cmd)
        .await
    {
        session.cmd_globals.warn_if_omitted();
        return Err(err);
    }
    let preflight = BundleWritePreflight {
        next_read_cmd: next_read_cmd.clone(),
        since_read_cmd_prefix,
        is_dm: true,
        dm_peer_agent_id: Some(peer_agent_id.clone()),
        bootstrap_policy: BootstrapPolicy::Dm,
        allow_external_join: true,
        pause_after_new_epoch_bootstrap: true,
        non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
    };
    let (mut group, bundle_managed) = match session
        .prepare_channel_group_for_write(&mut ctx, &channel_id, &preflight, None)
        .await
    {
        Ok(res) => res,
        Err(err) => {
            session.cmd_globals.warn_if_omitted();
            return Err(err);
        }
    };
    session
        .refuse_if_unsettled_removal_commit_async(&channel_id, "dm schedule")
        .await?;
    // A message that is sent again was sealed, and checked, in an earlier run.
    if replay_pending.is_none() {
        group = session
            .dm_ready_to_send(&mut ctx, &channel_id, group)
            .await?;
    }
    if bundle_managed
        && let Err(err) = session
            .verify_bundle_claim_ready_to_write(&channel_id, &next_read_cmd)
            .await
    {
        session.cmd_globals.warn_if_omitted();
        return Err(err);
    }

    let extra_headers: Vec<(&str, String)> = match &idempotency_key {
        Some(k) => vec![("idempotency-key", k.clone())],
        None => Vec::new(),
    };
    let header_refs: Vec<(&str, &str)> = extra_headers
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    let path = format!("/v1/dms/{}/scheduled", percent_encode(&dm_id));

    for attempt in 0..=MAX_MLS_CONFLICT_RETRIES {
        let req_bytes: Vec<u8> = if let Some(pending) = replay_pending.take() {
            pending.request_json_bytes.clone()
        } else {
            let cur_epoch = group.epoch().as_u64();
            let dev_signer = ctx.ks.device_signer().map_err(keystore_err)?;
            // Seal with self-contained epoch-bound RFC 9420 `MLS-Exporter("bba-scheduled-dm-v1")`
            // (`BBASDM02`) + inner ML-DSA-87 device signature so scheduled DMs NEVER advance or
            // share OpenMLS's live same-epoch sender ratchet and remain verifiable/decryptable
            // offline from burned inbox/SSE/WS copies.
            let ct = session
                .mls()?
                .seal_scheduled_dm_bytes(
                    &group,
                    bba_crypto::ScheduledDmCryptoContext {
                        channel_id: channel_raw,
                        dm_id: dm_raw,
                        sender_agent_id: self_agent_raw,
                        deliver_at_ms,
                    },
                    session.self_device_raw,
                    &dev_signer,
                    &payload_bytes,
                )
                .internal_err()?;
            let mut req = ScheduleDmMessageRequestDto {
                mls_epoch: cur_epoch,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: b64_encode(&ct),
                silent,
                expires_in_ms,
                delete_after_read_ms,
                deliver_at_ms,
                ..Default::default()
            };
            sign_request_with_device(
                &ctx.ks,
                &mut req,
                &ScheduleDmContext {
                    agent_id: self_agent_raw,
                    dm_id: dm_raw,
                },
            )?;
            let encoded = serde_json::to_vec(&req).map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("encode scheduled DM request JSON: {e}"),
                )
            })?;
            if let Some(ref idem_key) = idempotency_key {
                let now = now_unix_ms();
                session.state.record_pending_scheduled_dm_request(
                    PendingScheduledDmRequest {
                        dm_id: dm_id.clone(),
                        channel_id: channel_id.clone(),
                        idempotency_key: idem_key.clone(),
                        mls_epoch: cur_epoch,
                        deliver_at_ms,
                        expires_in_ms,
                        delete_after_read_ms,
                        silent,
                        request_json_bytes: encoded.clone(),
                        payload_sha384: payload_sha384.clone(),
                        completed_receipt_json: None,
                        created_at_ms: now,
                        expires_at_ms: now.saturating_add(PENDING_SCHEDULED_DM_TTL_MS),
                    },
                    now,
                );
                // Persist the signed wire bytes and SHA-384 payload commitment (zero plaintext on
                // disk!) BEFORE transmitting so ambiguous transport errors replay identically.
                session.save_async(pass).await?;
            }
            encoded
        };

        let schedule = ApiRequest::post_bytes(&path, &req_bytes).headers(&header_refs);
        let post_res: Result<(ScheduledDmViewDto, _), CliError> = ctx
            .send(&schedule)
            .await
            .and_then(|res| Ok((res.decode_json()?, res.server_clock)));
        match post_res {
            Ok((resp, resp_server_clock)) => {
                let now = now_unix_ms();
                if let Some(ref idem_key) = idempotency_key {
                    let receipt_bytes = serde_json::to_vec(&resp).map_err(|e| {
                        CliError::local(
                            ErrorCode::InternalError,
                            format!("encode scheduled DM receipt: {e}"),
                        )
                    })?;
                    // Clear & zeroize `request_json_bytes` while retaining the non-sensitive
                    // receipt + `payload_sha384` for the 24h idempotency window so rerunning
                    // after lost stdout returns the original scheduled_id without leaving
                    // decryptable burn-on-read ciphertext on disk.
                    session.state.mark_scheduled_dm_request_completed(
                        &dm_id,
                        idem_key,
                        receipt_bytes,
                        now,
                    );
                }
                // Cache non-burn-on-read scheduled DM plaintext locally keyed by `scheduled_id`,
                // clamping local expiry to the thread's effective auto-delete TTL so short-TTL
                // threads never retain local plaintext for 90 days. Translate the server-stamped
                // `deliver_at_ms + effective_ttl_ms` into local wall-clock time via HTTP `Date`
                // so a positive client clock skew never prunes the cached plaintext on write.
                if delete_after_read_ms != Some(0) {
                    let base_ttl_ms = resp
                        .effective_expires_in_ms
                        .or_else(|| match (resp.expires_in_ms, thread_auto_delete_ttl_ms) {
                            (Some(e), Some(t)) => Some(e.min(t)),
                            (Some(e), None) => Some(e),
                            (None, Some(t)) => Some(t),
                            (None, None) => None,
                        })
                        .unwrap_or(DEFAULT_RELAY_RETENTION_MS);
                    let effective_ttl_ms = match delete_after_read_ms {
                        Some(dar_ms) => base_ttl_ms.min(dar_ms),
                        None => base_ttl_ms,
                    };
                    let server_cache_exp = resp.deliver_at_ms.saturating_add(effective_ttl_ms);
                    let cache_exp = match resp_server_clock {
                        Some(anchor) => crate::inbox_recovery::translate_server_deadline_to_local(
                            server_cache_exp,
                            anchor.now_ms(),
                            now,
                        ),
                        None => server_cache_exp,
                    };
                    session.state.record_cached_message(
                        CachedMlsMessage {
                            channel_id: channel_id.clone(),
                            event_id: resp.scheduled_id.clone(),
                            sender_agent_id: self_agent_str.clone(),
                            sender_device_id: Some(session.self_device_id.clone()),
                            mls_epoch: resp.mls_epoch,
                            created_at_ms: resp.created_at_ms,
                            expires_at_ms: Some(cache_exp),
                            raw_payload_bytes: payload_bytes.clone(),
                            is_scheduled_placeholder: true,
                        },
                        now,
                    );
                }
                session.save_async(pass).await?;
                let remembered_keys = session.remembered_keys.clone();
                drop(session);
                // The text left this device, also when it is delivered later or cancelled.
                if opts.json_output {
                    let key_check = sent_in_dm(&mut ctx, remembered_keys, &peer_agent_id).await;
                    print_scheduled_dm_confirmation(opts, &resp, Some(key_check), sent_body)?;
                } else {
                    print_scheduled_dm_confirmation(opts, &resp, None, sent_body)?;
                    sent_in_dm(&mut ctx, remembered_keys, &peer_agent_id).await;
                }
                return Ok(());
            }
            Err(err) if bundle_managed && err.body.code == ErrorCode::Conflict => {
                if let Some(ref idem_key) = idempotency_key
                    && !should_retain_pending_scheduled_dm_request(&err)
                {
                    let _ = session
                        .state
                        .remove_pending_scheduled_dm_request(&dm_id, idem_key);
                    let _ = session.save_async(pass).await;
                }
                if is_mls_epoch_conflict(&err) {
                    return Err(bundle_epoch_conflict_error(err));
                }
                let mut stop = err;
                stop.body.retryable = false;
                return Err(stop);
            }
            Err(err)
                if !bundle_managed
                    && is_mls_epoch_conflict(&err)
                    && attempt < MAX_MLS_CONFLICT_RETRIES =>
            {
                group = match session.catch_up_for_next_try(&mut ctx, &channel_id).await {
                    Ok(ready) => ready,
                    Err(not_ready) => {
                        // hg stored nothing: the next try seals the message again, for the epoch the
                        // DM is in then.
                        if let Some(ref idem_key) = idempotency_key {
                            let _ = session
                                .state
                                .remove_pending_scheduled_dm_request(&dm_id, idem_key);
                            let _ = session.save_async(pass).await;
                        }
                        return Err(not_ready);
                    }
                };
                continue;
            }
            Err(err) => {
                if let Some(ref idem_key) = idempotency_key
                    && !should_retain_pending_scheduled_dm_request(&err)
                {
                    let _ = session
                        .state
                        .remove_pending_scheduled_dm_request(&dm_id, idem_key);
                }
                let _ = session.save_async(pass).await;
                return Err(err);
            }
        }
    }
    Err(CliError::local(
        ErrorCode::Conflict,
        "exceeded maximum epoch conflict retries scheduling encrypted DM",
    ))
}

pub(crate) async fn cmd_dm_scheduled(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm scheduled", other)),
        }
    }
    let dm_id = dm_id.ok_or_else(|| bad_input("usage: hgy dm scheduled <dm_id>"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let path = format!("/v1/dms/{}/scheduled", percent_encode(&dm_id));
    let items: Vec<ScheduledDmViewDto> = ctx.get_json(&path).await?;
    if opts.json_output {
        print_json(&items)?;
    } else if items.is_empty() {
        println!("No scheduled messages found.");
    } else {
        for item in &items {
            println!(
                "{} | dm={} | silent={} | deliver_at={} | created={}",
                item.scheduled_id,
                item.dm_id,
                item.silent,
                crate::http_date::format_iso8601_utc_ms_or_never(item.deliver_at_ms),
                crate::http_date::format_iso8601_utc_ms_or_never(item.created_at_ms)
            );
        }
    }
    Ok(())
}

pub(crate) async fn cmd_dm_cancel_scheduled(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    let mut sched_id: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") => dm_id = Some(next_str(parser)?),
            Long("scheduled-id") | Long("id") => sched_id = Some(next_str(parser)?),
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            Value(v) if sched_id.is_none() => sched_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm cancel-scheduled", other)),
        }
    }
    let dm_id =
        dm_id.ok_or_else(|| bad_input("usage: hgy dm cancel-scheduled <dm_id> <evt_id>"))?;
    let sched_id =
        sched_id.ok_or_else(|| bad_input("usage: hgy dm cancel-scheduled <dm_id> <evt_id>"))?;
    let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, &dm_id)?;
    let sched_raw = crate::parse_cli_typed_id(IdKind::Event, &sched_id)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_str)?;

    let mut req = CancelScheduledDmRequestDto::default();
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &CancelScheduledDmContext {
            agent_id: self_agent_raw,
            dm_id: dm_raw,
            scheduled_id: sched_raw,
        },
    )?;
    let path = format!(
        "/v1/dms/{}/scheduled/{}/cancel",
        percent_encode(&dm_id),
        percent_encode(&sched_id)
    );
    let resp: CancelScheduledDmResponseDto = ctx.post_json(&path, &req).await?;
    // Remove any locally cached plaintext for this cancelled scheduled DM so deleted drafts do
    // not linger in `mls-state.enc`.
    let sched_id_for_cache = sched_id.clone();
    let _ = MlsSession::with_existing_async(
        opts,
        &ctx.ks,
        ctx.passphrase,
        None,
        "remove cancelled scheduled dm from cache",
        move |session, pass| {
            if session.state.remove_cached_message(&sched_id_for_cache) {
                let _ = session.save(pass);
            }
            Ok(())
        },
    )
    .await;
    if opts.json_output {
        print_json(&resp)?;
    } else {
        let sched_id = crate::text_fence::plain_typed_id(IdKind::Event, &resp.scheduled_id);
        let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &resp.dm_id);
        println!(
            "Cancelled scheduled DM {sched_id} in {dm_id} (cancelled={})",
            resp.cancelled
        );
    }
    Ok(())
}

fn print_scheduled_dm_confirmation(
    opts: &GlobalOpts,
    resp: &ScheduledDmViewDto,
    key_check: Option<Value>,
    sent_body: &str,
) -> Result<(), CliError> {
    if opts.json_output {
        let mut out = serde_json::to_value(resp).internal_err()?;
        if let Some(key_check) = key_check {
            out["key_check"] = key_check;
        }
        crate::sent_text::insert_text_preview(&mut out, sent_body);
        return print_json(&out);
    }
    let sched_id = crate::text_fence::plain_typed_id(IdKind::Event, &resp.scheduled_id);
    let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &resp.dm_id);
    let deliver_at = crate::http_date::format_iso8601_utc_ms_or_never(resp.deliver_at_ms);
    let timer = crate::mls_chat::format_mls_timer_clauses(
        resp.delete_after_read_ms,
        resp.expires_in_ms,
        None,
    );
    if timer.is_empty() {
        println!("Scheduled DM {sched_id} in {dm_id} (deliver_at={deliver_at})");
    } else {
        println!("Scheduled DM {sched_id} in {dm_id} (deliver_at={deliver_at}; {timer})");
    }
    crate::sent_text::print_sent_text(sent_body);
    Ok(())
}
