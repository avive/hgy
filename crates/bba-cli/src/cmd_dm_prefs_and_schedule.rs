//! Client-side encrypted DM archive/mute preferences (`hgy dm archive|unarchive|mute|unmute`,
//! persisted strictly inside `living_docs/pst:<agent_id>:dm_prefs`) and sender-scheduled PQ-MLS 1:1
//! DM messages (`hgy dm schedule|scheduled|cancel-scheduled`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_dm::resolve_active_dm_target;
use crate::cmd_mutes::mutate_dm_prefs_state;
use crate::hooks_runtime::now_unix_ms;
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::mls_chat::{MlsChatTarget, MlsSendArgs};
use crate::mls_payload_codec::mls_payload_pre_send_hook_fields;
use crate::mls_state::{CachedMlsMessage, PENDING_SCHEDULED_DM_TTL_MS, PendingScheduledDmRequest};
use crate::mls_sync::{
    BootstrapPolicy, BundleWritePreflight, CatchUpOptions, CommitCatchUpMode,
    MAX_MLS_CONFLICT_RETRIES, MlsSession, bundle_epoch_conflict_error, fresh_v2_nonce,
    is_mls_epoch_conflict,
};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{
    DmScheduleCancelV2SignInput, DmScheduleV2SignInput, canonical_dm_schedule_cancel_v2_bytes,
    canonical_dm_schedule_v2_bytes, sha384,
};
use bba_proto::{
    CancelScheduledDmRequestDto, CancelScheduledDmResponseDto, CipherSuiteId,
    DEFAULT_RELAY_RETENTION_MS, DmArchiveEntry, DmListResponseDto, DmMuteEntry, ErrorCode, IdKind,
    MAX_DM_PREFS, MAX_SCHEDULED_DM_DELAY_MS, MIN_SCHEDULED_DM_DELAY_MS,
    ScheduleDmMessageRequestDto, ScheduledDmViewDto, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    parse_mute_duration_ms, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;
use std::path::Path;

async fn lookup_active_dm_channel_id(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    dm_id: &str,
) -> Result<Option<String>, CliError> {
    // `GET /v1/dms?view=active` scans newest-first strictly below `before` (`max_dm_id = before - 1`),
    // so `before = dm_id + 1` with `limit = 1` resolves the backing channel ID in O(1).
    let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, dm_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let path = match dm_raw.checked_add(1) {
        Some(next) => format!(
            "/v1/dms?view=active&limit=1&before={}",
            percent_encode(&bba_proto::format_typed_id(IdKind::Dm, next))
        ),
        None => "/v1/dms?view=active&limit=1".to_string(),
    };
    let page: DmListResponseDto = client.authed_get_json(&path, ks, ks_path, pass).await?;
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Long("stay-archived") => stay_archived = true,
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm archive", other)),
        }
    }
    let dm_id =
        dm_id.ok_or_else(|| bad_input("usage: hgy dm archive <dm_id> [--stay-archived]"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let unarchive_on_new_message = !stay_archived;
    let (_state, version) =
        mutate_dm_prefs_state(&client, &mut ks, &opts.keystore_path, pass, |s, now| {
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm unarchive", other)),
        }
    }
    let dm_id = dm_id.ok_or_else(|| bad_input("usage: hgy dm unarchive <dm_id>"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let mut removed = false;
    let (_state, version) =
        mutate_dm_prefs_state(&client, &mut ks, &opts.keystore_path, pass, |s, _now| {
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Long("duration") => duration_str = next_str(parser)?,
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm mute", other)),
        }
    }
    let dm_id = dm_id
        .ok_or_else(|| bad_input("usage: hgy dm mute <dm_id> [--duration 24h|7d|30d|forever]"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let duration_ms = parse_mute_duration_ms(&duration_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let resolved_channel_id =
        lookup_active_dm_channel_id(&client, &mut ks, &opts.keystore_path, pass, &dm_id).await?;

    let (_state, version) =
        mutate_dm_prefs_state(&client, &mut ks, &opts.keystore_path, pass, |s, now| {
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm unmute", other)),
        }
    }
    let dm_id = dm_id.ok_or_else(|| bad_input("usage: hgy dm unmute <dm_id>"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let mut removed = false;
    let (_state, version) =
        mutate_dm_prefs_state(&client, &mut ks, &opts.keystore_path, pass, |s, _now| {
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
    let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, &dm_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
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
    let (payload, payload_bytes) = crate::mls_chat::prepare_validated_mls_send_args(&args)?;

    // Enforce owner `[pre_send]` hook strictly BEFORE encrypting or transmitting.
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "dm schedule",
        &dm_id,
        mls_payload_pre_send_hook_fields(&payload),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let mut session = MlsSession::open(opts, &ks, pass)?;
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
                        print_scheduled_dm_confirmation(opts, &resp);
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
    let channel_raw = parse_typed_id(IdKind::Channel, &channel_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let peer_raw = parse_typed_id(IdKind::Agent, &peer_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    session.register_dm_channel_mapping(&channel_id, &dm_id);
    let next_read_cmd = format!("hgy dm read {dm_id} --unread");
    let preflight = BundleWritePreflight {
        next_read_cmd: next_read_cmd.clone(),
        since_read_cmd_prefix: format!("hgy dm read {dm_id} --since"),
        is_dm: true,
        dm_peer_agent_id: Some(peer_agent_id.clone()),
        bootstrap_policy: BootstrapPolicy::Allow,
        allow_external_join: true,
        pause_after_new_epoch_bootstrap: true,
        non_bundle_catch_up_mode: CommitCatchUpMode::MergeAll,
    };
    let (mut group, bundle_managed) = session
        .prepare_channel_group_for_write(
            &client,
            &mut ks,
            opts,
            pass,
            &channel_id,
            &preflight,
            None,
        )
        .await?;
    session.refuse_if_unsettled_removal_commit(&channel_id, "dm schedule")?;

    if !MlsSession::group_has_agent_leaf(&group, peer_raw) {
        let _ = session
            .commit_add_agents(
                &client,
                &mut ks,
                opts,
                pass,
                &channel_id,
                std::slice::from_ref(&peer_agent_id),
                true,
            )
            .await?;
        group = session.load_channel_group(&channel_id)?.ok_or_else(|| {
            CliError::local(ErrorCode::InternalError, "missing DM group after peer add")
        })?;
        if !MlsSession::group_has_agent_leaf(&group, peer_raw) {
            return Err(CliError::local(
                ErrorCode::Conflict,
                "cannot schedule encrypted DM without a verified counterparty device leaf in the MLS group",
            ));
        }
    }
    if bundle_managed {
        session.verify_bundle_claim_ready_to_write(&channel_id, &next_read_cmd)?;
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
            if !MlsSession::group_has_agent_leaf(&group, peer_raw) {
                return Err(CliError::local(
                    ErrorCode::Conflict,
                    "cannot schedule encrypted DM without a verified counterparty device leaf in the MLS group",
                ));
            }
            let cur_epoch = group.epoch().as_u64();
            let dev_signer = ks.device_signer().map_err(keystore_err)?;
            // Seal with self-contained epoch-bound RFC 9420 `MLS-Exporter("bba-scheduled-dm-v1")`
            // (`BBASDM02`) + inner ML-DSA-87 device signature so scheduled DMs NEVER advance or
            // share OpenMLS's live same-epoch sender ratchet and remain verifiable/decryptable
            // offline from burned inbox/SSE/WS copies.
            let ct = session
                .mls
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
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let ts = now_unix_ms();
            let nonce = fresh_v2_nonce()?;
            let sign_bytes = canonical_dm_schedule_v2_bytes(&DmScheduleV2SignInput {
                suite: CipherSuiteId::MlDsa87,
                agent_id: self_agent_raw,
                dm_id: dm_raw,
                mls_epoch: cur_epoch,
                msg_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext: &ct,
                silent,
                expires_in_ms,
                delete_after_read_ms,
                deliver_at_ms,
                signed_at_ms: ts,
                client_nonce: &nonce,
            });
            let sig = dev_signer
                .sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

            let req = ScheduleDmMessageRequestDto {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                mls_epoch: cur_epoch,
                cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                ciphertext_b64: b64_encode(&ct),
                silent,
                expires_in_ms,
                delete_after_read_ms,
                deliver_at_ms,
                signed_at_ms: ts,
                client_nonce_b64: b64_encode(&nonce),
                signature_b64: b64_encode(&sig),
            };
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
                session.save(pass)?;
            }
            encoded
        };

        let post_res: Result<(ScheduledDmViewDto, _, _), CliError> = client
            .authed_post_raw_json_bytes_with_headers_response_and_clock(
                &path,
                &req_bytes,
                &header_refs,
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await;
        match post_res {
            Ok((resp, _resp_headers, resp_server_clock)) => {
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
                session.save(pass)?;
                print_scheduled_dm_confirmation(opts, &resp);
                return Ok(());
            }
            Err(err) if bundle_managed && err.body.code == ErrorCode::Conflict => {
                if let Some(ref idem_key) = idempotency_key
                    && !should_retain_pending_scheduled_dm_request(&err)
                {
                    let _ = session
                        .state
                        .remove_pending_scheduled_dm_request(&dm_id, idem_key);
                    let _ = session.save(pass);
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
                if let Err(catch_err) = session
                    .catch_up_commits(
                        &client,
                        &mut ks,
                        opts,
                        pass,
                        &channel_id,
                        Some(peer_raw),
                        CatchUpOptions::default(),
                    )
                    .await
                {
                    // hg stored nothing: the next try seals the message again, for the epoch the
                    // DM is in then.
                    if let Some(ref idem_key) = idempotency_key {
                        let _ = session
                            .state
                            .remove_pending_scheduled_dm_request(&dm_id, idem_key);
                        let _ = session.save(pass);
                    }
                    return Err(catch_err);
                }
                group = session.load_channel_group(&channel_id)?.ok_or_else(|| {
                    CliError::local(
                        ErrorCode::InternalError,
                        "missing group after epoch catch-up",
                    )
                })?;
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
                let _ = session.save(pass);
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("dm") | Long("id") => dm_id = Some(next_str(parser)?),
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm scheduled", other)),
        }
    }
    let dm_id = dm_id.ok_or_else(|| bad_input("usage: hgy dm scheduled <dm_id>"))?;
    crate::parse_cli_typed_id(IdKind::Dm, &dm_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let path = format!("/v1/dms/{}/scheduled", percent_encode(&dm_id));
    let items: Vec<ScheduledDmViewDto> = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&items).unwrap_or_default()
        );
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
    let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, &dm_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let sched_raw = crate::parse_cli_typed_id(IdKind::Event, &sched_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_dm_schedule_cancel_v2_bytes(&DmScheduleCancelV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: self_agent_raw,
        dm_id: dm_raw,
        sched_id: sched_raw,
        signed_at_ms: ts,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = CancelScheduledDmRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms: ts,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let path = format!(
        "/v1/dms/{}/scheduled/{}/cancel",
        percent_encode(&dm_id),
        percent_encode(&sched_id)
    );
    let resp: CancelScheduledDmResponseDto = client
        .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    // Remove any locally cached plaintext for this cancelled scheduled DM so deleted drafts do
    // not linger in `mls-state.enc`.
    if let Ok(Some(mut session)) = MlsSession::open_if_exists(opts, &ks, pass)
        && session.state.remove_cached_message(&sched_id)
    {
        let _ = session.save(pass);
    }
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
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

fn print_scheduled_dm_confirmation(opts: &GlobalOpts, resp: &ScheduledDmViewDto) {
    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(resp).unwrap_or_default());
    } else {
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
    }
}
