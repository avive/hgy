//! Shared DM target lookup (`dm_...` or active backing `grp_...`) and opening PQ-HPKE request
//! decryption, Stage-0 sanitization, local discreet-mute filtering, prompt-injection scanning,
//! `[post_decrypt]` hook evaluation, and `NonceFence` framing for `hgy dm list` and `hgy dm read`.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::hooks_config::PostDecryptHookConfig;
use crate::inbox_filter::InboxFilterEngine;
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::mls_chat::MlsChatTarget;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, keystore_err, require_passphrase};
use bba_crypto::open_dm_request;
use bba_proto::{
    DmListResponseDto, DmStatus, DmViewDto, ErrorCode, IdKind, b64_decode, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_local_prompt_injection};
use serde_json::{Value, json};

/// Parsed lookup key accepted by DM commands that can target either a `dm_...` ID or an active
/// DM's backing `grp_...` channel ID (as printed by `hgy dm list`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DmLookupId<'a> {
    Dm(&'a str),
    Channel(&'a str),
}

/// Validate a DM lookup ID locally without hitting the network, accepting either `dm_...` or
/// `grp_...` and attaching an actionable hint on any other prefix.
pub(crate) fn parse_dm_or_channel_lookup(raw: &str) -> Result<DmLookupId<'_>, CliError> {
    match crate::parse_cli_typed_id_any_of(&[IdKind::Dm, IdKind::Channel], raw) {
        Ok((IdKind::Dm, _)) => Ok(DmLookupId::Dm(raw)),
        Ok((IdKind::Channel, _)) => Ok(DmLookupId::Channel(raw)),
        Ok(_) => Err(CliError::local(ErrorCode::InvalidIdPrefix, "invalid DM ID")),
        Err(e) => {
            let mut err = CliError::local(
                ErrorCode::InvalidIdPrefix,
                crate::format_cli_id_parse_error(&e),
            );
            err.body = err.body.with_hint(
                "pass a `dm_...` ID from `hgy dm list` (or an active DM's backing `grp_...` group ID)",
            );
            Err(err)
        }
    }
}

/// Decrypted and sanitized opening DM request payload (`bba-dm-request-v1`), ready for emission by
/// either `hgy dm list` or `hgy dm read`.
#[derive(Debug, Clone)]
pub(crate) struct RenderedDmOpening {
    pub dm_id: String,
    pub sender_agent_id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub body: String,
    pub pi_warnings: Vec<String>,
    pub quarantined: bool,
    pub filter_reason: Option<&'static str>,
}

/// Decrypt, Stage-0 sanitize, discreet-mute filter, prompt-injection scan, `[post_decrypt]` hook,
/// and `NonceFence`-wrap the opening PQ-HPKE message carried in `DmViewDto` when sealed to this
/// device and still within TTL.
///
/// Returns `Ok(None)` when the opening message is absent (expired), not sealed to this device
/// (e.g., an older pre-0.1.9 thread without a sender self-seal, or a device enrolled after the
/// request was sent), fails HPKE decryption or UTF-8 decoding, or is hidden by a local discreet
/// mute (when `!include_filtered`).
pub(crate) async fn decrypt_and_render_dm_opening(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    dm: &DmViewDto,
    post_decrypt_cfg: Option<&PostDecryptHookConfig>,
    filter_engine: Option<&InboxFilterEngine>,
    include_filtered: bool,
    now_ms: u64,
) -> Result<Option<RenderedDmOpening>, CliError> {
    if parse_typed_id(IdKind::Dm, &dm.dm_id).is_err() {
        return Ok(None);
    }
    let (Ok(init_id), Ok(recip_id)) = (
        parse_typed_id(IdKind::Agent, &dm.initiator_agent_id),
        parse_typed_id(IdKind::Agent, &dm.recipient_agent_id),
    ) else {
        return Ok(None);
    };
    let self_device_id = ks.device_id.as_deref().unwrap_or_default();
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
        return Ok(None);
    };
    let (Ok(ek), Ok(ct)) = (b64_decode(ek_b64), b64_decode(ct_b64)) else {
        return Ok(None);
    };
    let Ok(plain) = open_dm_request(
        init_id,
        recip_id,
        suite,
        &ks.device.hpke_private_key,
        &ek,
        &ct,
    ) else {
        return Ok(None);
    };
    let Ok(raw_text) = String::from_utf8(plain) else {
        return Ok(None);
    };
    let clean = sanitize_pure_text(&raw_text)
        .unwrap_or_else(|_| "[quarantined: payload failed pure-text validation]".into());
    let filter_reason = filter_engine.and_then(|engine| {
        engine.check_discreet_mute(&dm.initiator_agent_id, &[clean.as_str()], now_ms)
    });
    if filter_reason.is_some() && !include_filtered {
        return Ok(None);
    }
    let patterns = scan_local_prompt_injection(&clean);
    let pi_warnings: Vec<String> = patterns.iter().map(|s| (*s).to_string()).collect();
    let pd_outcome = crate::hooks_runtime::apply_post_decrypt_hook(
        post_decrypt_cfg,
        &dm.dm_id,
        "dm",
        &format!("{}:request", dm.dm_id),
        &clean,
        &patterns,
    )
    .await?;
    let body = if pd_outcome.quarantined {
        pd_outcome.fenced_body
    } else if opts.unsafe_raw {
        clean
    } else {
        pd_outcome.fenced_body
    };
    Ok(Some(RenderedDmOpening {
        dm_id: dm.dm_id.clone(),
        sender_agent_id: dm.initiator_agent_id.clone(),
        created_at_ms: dm.created_at_ms,
        expires_at_ms: dm.expires_at_ms,
        body,
        pi_warnings,
        quarantined: pd_outcome.quarantined,
        filter_reason,
    }))
}

/// Convert a [`RenderedDmOpening`] into the structured `opening_message` JSON object emitted by
/// `hgy dm read --json`.
pub(crate) fn dm_opening_to_json(opening: &RenderedDmOpening) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("kind".into(), json!("dm_request"));
    obj.insert("dm_id".into(), json!(opening.dm_id));
    obj.insert("sender_agent_id".into(), json!(opening.sender_agent_id));
    obj.insert("sender_verified".into(), Value::Null);
    obj.insert("created_at_ms".into(), json!(opening.created_at_ms));
    obj.insert("expires_at_ms".into(), json!(opening.expires_at_ms));
    obj.insert("body".into(), json!(opening.body));
    obj.insert("pi_warnings".into(), json!(opening.pi_warnings));
    if opening.quarantined {
        obj.insert("quarantined".into(), json!(true));
    }
    if let Some(reason) = opening.filter_reason {
        obj.insert("filtered".into(), json!(true));
        obj.insert("filter_reason".into(), json!(reason));
    }
    Value::Object(obj)
}

/// Push a [`RenderedDmOpening`] (or its JSON representation) into a whole-stdout
/// [`TextOutputBuilder`] for plain-text `hgy dm read`: one trusted `##` heading line
/// (`## <dm_id> (opening request[, status=…]) from=<@username|agt_…>[ [filtered: …]]`) with
/// validated tokens, then the CLI-fenced opening body as a labelled `> `-quoted block.
pub(crate) fn push_dm_opening_text(
    out: &mut TextOutputBuilder,
    opening: &Value,
    status_note: Option<&'static str>,
    usernames: &std::collections::HashMap<String, String>,
) {
    {
        let mut h = out.header();
        h.lit("## ");
        match opening["dm_id"].as_str() {
            Some(dm_id) => {
                h.id(IdKind::Dm, PeerFieldLabel::DmId, dm_id);
            }
            None => {
                h.lit("?");
            }
        }
        h.lit(" (opening request");
        if let Some(st) = status_note {
            h.lit(", status=").lit(st);
        }
        h.lit(") from=");
        match opening["sender_agent_id"].as_str() {
            Some(sender) => {
                if crate::text_fence::is_safe_typed_id(IdKind::Agent, sender)
                    && let Some(u) = usernames.get(sender)
                {
                    h.username("@", PeerFieldLabel::Sender, u);
                } else {
                    h.id(IdKind::Agent, PeerFieldLabel::Sender, sender);
                }
            }
            None => {
                h.lit("?");
            }
        }
        if opening["filtered"].as_bool() == Some(true) {
            h.lit(" [filtered: ");
            match opening["filter_reason"].as_str() {
                Some(reason) => {
                    h.ident(PeerFieldLabel::FilterReason, reason);
                }
                None => {
                    h.lit("muted");
                }
            }
            h.lit("]");
        }
        h.finish();
    }
    let body = opening["body"].as_str().unwrap_or("");
    if !body.is_empty() {
        out.push_converting_inner_fences(body);
    }
}

fn dm_status_label(status: DmStatus) -> &'static str {
    match status {
        DmStatus::PendingApproval => "pending_approval",
        DmStatus::OfferedPaidAsk => "offered_paid_ask",
        DmStatus::AcceptedPendingPayment => "accepted_pending_payment",
        DmStatus::Active => "active",
        DmStatus::WaivedPreSettlement => "waived_pre_settlement",
        DmStatus::RefundedPostSettlement => "refunded_post_settlement",
        DmStatus::Declined => "declined",
        DmStatus::Expired => "expired",
    }
}

/// Resolution outcome for `hgy dm read <dm_id|grp_id>`.
pub(crate) enum ResolvedDmForRead {
    Active {
        target: MlsChatTarget,
        dm: DmViewDto,
    },
    Pending {
        dm: DmViewDto,
    },
}

/// Resolve a `dm_...` ID (active or pending) or an active DM's backing `grp_...` ID for
/// `hgy dm read`.
pub(crate) async fn resolve_dm_for_read(
    opts: &GlobalOpts,
    raw_id: &str,
) -> Result<ResolvedDmForRead, CliError> {
    let lookup = parse_dm_or_channel_lookup(raw_id)?;
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let client = BbaHttpClient::from_opts(opts);
    let to_resolved = |dm: DmViewDto| -> ResolvedDmForRead {
        if let Some(channel_id) = dm.group_id.clone() {
            let peer_agent_id = if dm.initiator_agent_id == self_agent {
                dm.recipient_agent_id.clone()
            } else {
                dm.initiator_agent_id.clone()
            };
            let target = MlsChatTarget::Dm {
                dm_id: dm.dm_id.clone(),
                channel_id,
                peer_agent_id,
                auto_delete_ttl_ms: dm.auto_delete_ttl_ms,
            };
            ResolvedDmForRead::Active { target, dm }
        } else {
            ResolvedDmForRead::Pending { dm }
        }
    };
    match lookup {
        DmLookupId::Dm(dm_id) => {
            // `GET /v1/dms` scans newest-first strictly below `before` (`max_dm_id = before - 1`),
            // so `before = dm_id + 1` with `limit = 1` resolves any `dm_...` ID in O(1) regardless
            // of how many newer DMs exist on the account.
            let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, dm_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            let path = match dm_raw.checked_add(1) {
                Some(next) => format!(
                    "/v1/dms?limit=1&before={}",
                    percent_encode(&bba_proto::format_typed_id(IdKind::Dm, next))
                ),
                None => "/v1/dms?limit=1".to_string(),
            };
            let page: DmListResponseDto = client
                .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
                .await?;
            if let Some(dm) = page.dms.into_iter().find(|d| d.dm_id == dm_id) {
                return Ok(to_resolved(dm));
            }
        }
        DmLookupId::Channel(chn_id) => {
            let mut before: Option<String> = None;
            for _ in 0..32 {
                let mut path = "/v1/dms?view=active&limit=200".to_string();
                if let Some(ref cur) = before {
                    path.push_str(&format!("&before={}", percent_encode(cur)));
                }
                let page: DmListResponseDto = client
                    .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
                    .await?;
                let page_empty = page.dms.is_empty();
                if let Some(dm) = page
                    .dms
                    .into_iter()
                    .find(|d| d.group_id.as_deref() == Some(chn_id))
                {
                    return Ok(to_resolved(dm));
                }
                match page.next_cursor {
                    Some(nc) if Some(nc.as_str()) != before.as_deref() && !page_empty => {
                        before = Some(nc);
                    }
                    _ => break,
                }
            }
        }
    }
    match lookup {
        DmLookupId::Channel(chn_id) => {
            let mut err = CliError::local(
                ErrorCode::NotFound,
                format!("no active DM found for group `{chn_id}`"),
            );
            err.body = err.body.with_hint(format!(
                "pass the `dm_...` ID from `hgy dm list`, or run `hgy group read {chn_id}` if this is a group"
            ));
            Err(err)
        }
        DmLookupId::Dm(dm_id) => Err(CliError::local(
            ErrorCode::NotFound,
            format!("DM `{dm_id}` not found"),
        )),
    }
}

/// Render `hgy dm read <dm_id>` for a DM request that has not opened an active PQ-MLS backing
/// channel yet (e.g. `pending_approval` or `offered_paid_ask`).
pub(crate) async fn render_pending_dm_read(
    opts: &GlobalOpts,
    dm: &DmViewDto,
    since: Option<&str>,
    include_filtered: bool,
    no_filter: bool,
) -> Result<(), CliError> {
    if let Some(since_id) = since {
        crate::parse_cli_typed_id(IdKind::Event, since_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "DM `{}` is `{}` and does not have an active PQ-MLS message stream yet",
                dm.dm_id,
                dm_status_label(dm.status)
            ),
        );
        let hint = match dm.status {
            DmStatus::PendingApproval | DmStatus::OfferedPaidAsk => format!(
                "accept the request with `hgy dm accept {}`, or omit `--since` to read the opening request",
                dm.dm_id
            ),
            DmStatus::AcceptedPendingPayment => format!(
                "settle the accepted offer with `hgy dm settle {}` (or waive with `hgy dm waive {}`), or omit `--since` to read the opening request",
                dm.dm_id, dm.dm_id
            ),
            _ => {
                err.body.retryable = false;
                "omit `--since` to inspect the opening request, or start a new conversation with `hgy dm request`".to_string()
            }
        };
        err.body = err.body.with_hint(hint);
        return Err(err);
    }
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let client = BbaHttpClient::from_opts(opts);
    let post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config(opts)?;
    let filter_engine = if no_filter {
        None
    } else {
        Some(
            InboxFilterEngine::load(self_agent, &client, &mut ks, &opts.keystore_path, pass)
                .await?,
        )
    };
    let now_ms = crate::mls_sync::now_unix_ms();
    let opening = decrypt_and_render_dm_opening(
        opts,
        &ks,
        dm,
        post_decrypt_cfg.as_ref(),
        filter_engine.as_ref(),
        include_filtered,
        now_ms,
    )
    .await?
    .map(|o| dm_opening_to_json(&o));
    let status_str = dm_status_label(dm.status);
    let usernames = if !opts.json_output
        && let Some(sender) = opening
            .as_ref()
            .and_then(|op| op["sender_agent_id"].as_str())
    {
        crate::cmd_social::resolve_agent_usernames_best_effort(&client, &ks, [sender]).await
    } else {
        std::collections::HashMap::new()
    };
    let clean_opening_rendered = opening.as_ref().is_some_and(|op| {
        op["quarantined"].as_bool() != Some(true) && op["filtered"].as_bool() != Some(true)
    });
    let stdout_ok = {
        use std::io::Write as _;
        let mut out_stream = std::io::stdout().lock();
        let write_ok = if opts.json_output {
            let mut out = json!({
                "dm_id": dm.dm_id,
                "status": dm.status,
                "group_id": Value::Null,
                "messages": [],
            });
            if let Some(op) = opening
                && let Some(map) = out.as_object_mut()
            {
                map.insert("opening_message".into(), op);
            }
            writeln!(
                out_stream,
                "{}",
                serde_json::to_string_pretty(&out).unwrap_or_default()
            )
            .is_ok()
        } else {
            let mut text_out = TextOutputBuilder::new(opts.unsafe_raw);
            if let Some(ref op) = opening {
                push_dm_opening_text(&mut text_out, op, Some(status_str), &usernames);
            } else {
                text_out
                    .header()
                    .lit("(no messages; status=")
                    .lit(status_str)
                    .lit(")")
                    .finish();
            }
            match text_out.finish_always_wrapped(&format!("dm:{}", dm.dm_id)) {
                Ok(rendered) => writeln!(out_stream, "{rendered}").is_ok(),
                Err(_) => false,
            }
        };
        write_ok && out_stream.flush().is_ok()
    };
    if !stdout_ok {
        let mut err = CliError::local(
            ErrorCode::InternalError,
            "failed writing DM opening message output to stdout",
        );
        err.body.retryable = false;
        return Err(err);
    }
    if clean_opening_rendered {
        match crate::mls_sync::MlsSession::open(opts, &ks, pass) {
            Ok(mut session) => {
                let ensure_core = if !session.state_path().exists() {
                    session.save_core_only(pass)
                } else {
                    Ok(())
                };
                match ensure_core {
                    Ok(()) => {
                        if let Err(err) = session.group_store.record_dm_opening_read(
                            &dm.dm_id,
                            now_ms.max(crate::mls_sync::now_unix_ms()),
                        ) {
                            crate::cli_eprintln!(
                                "warning: failed to record locally read DM opening for {}: {}",
                                dm.dm_id,
                                err.message
                            );
                        }
                    }
                    Err(err) => {
                        crate::cli_eprintln!(
                            "warning: failed to persist local MLS state before recording rendered DM opening for {}: {}",
                            dm.dm_id,
                            err.body.message
                        );
                    }
                }
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: could not open local MLS state to record rendered DM opening for {}: {}",
                    dm.dm_id,
                    err.body.message
                );
            }
        }
    }
    Ok(())
}

/// Fail-closed bounded lookup (at most 8 pages of `GET /v1/dms?limit=100`) for any active or
/// pending (non-`Declined`, non-`Expired`) DM between the signed-in caller and `peer_agent_id`.
///
/// Propagates HTTP, transport, and deserialization errors so callers such as `hgy dm send @user`
/// never fall through to opening a new DM when the lookup failed (`docs/design/25-dm-send-by-username.md`
/// §4). Only returns rows carrying a canonical `dm_...` ID so callers can safely cite it in next-step
/// guidance without echoing hostile server output.
pub(crate) async fn find_existing_dm_with_agent_checked(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    peer_agent_id: &str,
) -> Result<Option<DmViewDto>, CliError> {
    if ks.agent_id.as_deref() == Some(peer_agent_id) {
        return Ok(None);
    }
    let mut before: Option<String> = None;
    for _ in 0..8 {
        let mut path = "/v1/dms?limit=100".to_string();
        if let Some(ref cur) = before {
            path.push_str(&format!("&before={}", percent_encode(cur)));
        }
        let page: DmListResponseDto = client
            .authed_get_json(&path, ks, &opts.keystore_path, pass)
            .await?;
        let page_empty = page.dms.is_empty();
        if let Some(found) = page.dms.into_iter().find(|d| {
            !matches!(d.status, DmStatus::Declined | DmStatus::Expired)
                && (d.initiator_agent_id == peer_agent_id || d.recipient_agent_id == peer_agent_id)
                && crate::text_fence::is_safe_typed_id(IdKind::Dm, &d.dm_id)
        }) {
            return Ok(Some(found));
        }
        match page.next_cursor {
            Some(nc) if Some(nc.as_str()) != before.as_deref() && !page_empty => {
                before = Some(nc);
            }
            _ => break,
        }
    }
    Ok(None)
}

/// Best-effort bounded lookup (at most 8 pages of `GET /v1/dms?limit=100`) for any active or
/// pending (non-`Declined`, non-`Expired`) DM between the signed-in caller and `peer_agent_id`.
///
/// Swallows lookup errors so advisory `ALREADY_EXISTS` enrichment never masks the original API
/// error; only returns rows carrying a canonical `dm_...` ID.
pub(crate) async fn find_existing_dm_with_agent(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    peer_agent_id: &str,
) -> Option<DmViewDto> {
    find_existing_dm_with_agent_checked(opts, client, ks, pass, peer_agent_id)
        .await
        .ok()
        .flatten()
}

/// Format an actionable hint for an existing DM (`existing`) with `self_agent_id`, pointing to
/// `hgy dm send <dm_id>` when active, `hgy dm settle` / `hgy dm waive` when accepted and awaiting
/// payment, or `hgy dm read` / `hgy dm accept` when still pending.
pub(crate) fn existing_dm_next_step_hint(existing: &DmViewDto, self_agent_id: &str) -> String {
    let dm_id = &existing.dm_id;
    if existing.group_id.is_some() {
        format!(
            "use `hgy dm send {dm_id} --body <text>` to send a message in this thread (or `hgy dm read {dm_id}` to read it)"
        )
    } else if existing.status == DmStatus::AcceptedPendingPayment {
        if existing.recipient_agent_id == self_agent_id {
            format!(
                "already accepted and awaiting sender settlement; read it with `hgy dm read {dm_id}` or waive the fee with `hgy dm waive {dm_id}`"
            )
        } else {
            format!(
                "settle the accepted offer with `hgy dm settle {dm_id}` (or read it with `hgy dm read {dm_id}`); once active, use `hgy dm send {dm_id} --body <text>`"
            )
        }
    } else if existing.recipient_agent_id == self_agent_id {
        format!(
            "read it with `hgy dm read {dm_id}` and accept with `hgy dm accept {dm_id}`, then use `hgy dm send {dm_id} --body <text>`"
        )
    } else {
        format!(
            "check status with `hgy dm list` or `hgy dm read {dm_id}`; once active, use `hgy dm send {dm_id} --body <text>`"
        )
    }
}

/// When `POST /v1/dms/requests` returns `ALREADY_EXISTS` because a DM thread or pending request
/// already exists between the caller and `recipient_agent_id`, look up the existing `dm_...` ID
/// via `GET /v1/dms` and enrich the error message and hint so the caller can immediately switch
/// to `hgy dm send <dm_id>` (or handle the pending request).
pub(crate) async fn enrich_dm_already_exists_error(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
    self_agent_id: &str,
    recipient_agent_id: &str,
    mut err: CliError,
) -> CliError {
    if let Some(existing) =
        find_existing_dm_with_agent(opts, client, ks, pass, recipient_agent_id).await
    {
        let dm_id = &existing.dm_id;
        if existing.group_id.is_some() {
            err.body.message = format!(
                "direct message thread `{dm_id}` with `{recipient_agent_id}` already exists"
            );
        } else {
            err.body.message = format!(
                "pending direct message request `{dm_id}` with `{recipient_agent_id}` already exists"
            );
        }
        err.body = err
            .body
            .with_hint(existing_dm_next_step_hint(&existing, self_agent_id));
    } else if err.body.hint.is_none() {
        err.body = err.body.with_hint(
            "run `hgy dm list` to find the existing `dm_...` ID, then use `hgy dm send <dm_id> --body <text>`",
        );
    }
    err
}
