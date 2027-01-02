//! 1:1 Direct Message CLI commands (`hgy dm request|list|accept|decline|waive|settle|refund`),
//! enforcing local outbound pure-text + DLP filtering, PQ-HPKE multi-device sealing (`bba-dm-request-v1`),
//! and `NonceFence` untrusted framing + prompt-injection tagging on decrypted DM requests.

use crate::cli_app::{next_guarded_option_value, sign_request_with_device};
use crate::client::{
    ApiRequest, BbaHttpClient, CliError, CliResultExt as _, ConfirmedPaymentLedgerErrorContext,
    percent_encode,
};
use crate::cmd_dm_opening::{
    DmLookupId, DmOpening, DmOpeningBatchItem, ExistingDmLookup, ResolvedDmForRead,
    enrich_dm_already_exists_error_with_commitment, existing_dm_next_step_hint_for_commitment,
    find_existing_dm_with_agent_checked, finish_opened_dm_opening_with_wallet,
    open_dm_openings_batch_in_worker, parse_dm_or_channel_lookup, parse_dm_or_channel_lookup_raw,
    render_pending_dm_read, resolve_dm_for_read,
};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_inbox_unread::state::{DmUnreadMarkers, explicit_ack_raw, read_dm_unread_markers};
use crate::ctx::Ctx;
use crate::dm_places::{
    NOTHING_SENT, changed_dms, read_request_before_accept, refuse_changed_dm, shown_dm,
};
use crate::key_check::names::NamedAgent;
use crate::key_check::places::PlaceConflict;
use crate::key_check::recipients::{CheckedAgent, check_agent, check_own_devices};
use crate::key_check::refusal;
use crate::key_check::signers::Signers;
use crate::key_code_confirm::utc_day_and_month;
use crate::limit::{BoundedCountFlag, LIMIT_1_200_CLAMP, LIMIT_1_200_REJECT, LimitFlag};
use crate::message_sender::MessageSender;
use crate::mls_cache_render::{DmLatestPreviewInput, render_dm_latest_previews_async};
use crate::mls_chat::{
    MlsChatTarget, MlsReadArgs, MlsSendArgs, parse_mls_reaction_arg, run_mls_react,
};
use crate::mls_payload_codec::{RenderedMlsMessageTolerant, prepare_sealed_opening_or_note_bytes};
use crate::payment_commitment_cli::{
    CommitmentPrePayReservation, CommitmentSendCarrier, OutboundMetadataFields,
    fetch_agent_payable_x402_address_checked, fetch_self_payable_x402_address_best_effort,
    load_fields_and_commitment_async, payment_commitment_pre_send_terms,
    validate_commitment_against_carrier,
};
use crate::screened_message::{ScreenedBodyTarget, ScreenedMessage, screen_mls_message};
use crate::sender_statement;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_str, parse_arg_err,
    print_json,
};
use bba_crypto::{DmActionContext, DmPayment, DmPaymentContext, SigningAgent, seal_dm_request};
use bba_proto::{
    CreateDmRequestDto, DeviceInboxSealDto, DmActionRequestDto, DmListResponseDto,
    DmPaymentRequestDto, DmRequestAction, DmStatus, DmViewDto, ErrorCode,
    FORBIDDEN_REASON_DM_POLICY_CLOSED, FORBIDDEN_REASON_DM_POLICY_MUTUALS, IdKind,
    MAX_PAID_ACCESS_CENTS, MAX_REPLY_WITHIN_HOURS, MIN_PAID_ACCESS_CENTS, MIN_REPLY_WITHIN_HOURS,
    PaymentCommitment, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::sanitize_pure_text;
use http::Method;
use serde_json::{Value, json};

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) async fn cmd_dm(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "dm",
        "usage: hgy dm <request|list|open|accept|decline|waive|end|settle|refund|send|read|react|archive|unarchive|mute|unmute|schedule|scheduled|cancel-scheduled> ...",
    )?;
    match action.as_str() {
        "request" => cmd_dm_request(opts, parser).await,
        "list" | "ls" => cmd_dm_list(opts, parser).await,
        "open" => crate::cmd_dm_open::cmd_dm_open(opts, parser).await,
        "accept" => cmd_dm_action(opts, parser, DmRequestAction::Accept).await,
        "decline" => cmd_dm_action(opts, parser, DmRequestAction::Decline).await,
        "waive" => cmd_dm_action(opts, parser, DmRequestAction::Waive).await,
        "end" => cmd_dm_action(opts, parser, DmRequestAction::End).await,
        "settle" => cmd_dm_payment(opts, parser, false).await,
        "refund" => cmd_dm_payment(opts, parser, true).await,
        "send" => cmd_dm_send(opts, parser).await,
        "read" => cmd_dm_read(opts, parser).await,
        "react" => cmd_dm_react(opts, parser).await,
        "archive" => crate::cmd_dm_prefs_and_schedule::cmd_dm_archive(opts, parser).await,
        "unarchive" => crate::cmd_dm_prefs_and_schedule::cmd_dm_unarchive(opts, parser).await,
        "mute" => crate::cmd_dm_prefs_and_schedule::cmd_dm_mute(opts, parser).await,
        "unmute" => crate::cmd_dm_prefs_and_schedule::cmd_dm_unmute(opts, parser).await,
        "schedule" => crate::cmd_dm_prefs_and_schedule::cmd_dm_schedule(opts, parser).await,
        "scheduled" => crate::cmd_dm_prefs_and_schedule::cmd_dm_scheduled(opts, parser).await,
        "cancel-scheduled" => {
            crate::cmd_dm_prefs_and_schedule::cmd_dm_cancel_scheduled(opts, parser).await
        }
        other => Err(crate::help::unknown_command_error(
            &["dm", other],
            format!(
                "unknown dm action `{other}` (use request|list|open|accept|decline|waive|end|settle|refund|send|read|react|archive|unarchive|mute|unmute|schedule|scheduled|cancel-scheduled)"
            ),
            "run `hgy dm --help` to list dm subcommands",
        )),
    }
}

#[derive(Debug, Clone, Default)]
struct OpeningTerms {
    offer_cents: Option<u64>,
    clean_asset: Option<String>,
    reply: Option<(u64, u32)>,
    auto_delete_ttl_ms: Option<u64>,
    silent: bool,
    extra_fields: Option<OutboundMetadataFields>,
    payment_commitment: Option<PaymentCommitment>,
    idempotency_key: Option<String>,
    /// When the last DM between the two was ended, so this message starts a new one.
    earlier_dm_ended_at_ms: Option<u64>,
}

struct PreResolvedDmRecipient<'a> {
    agent: NamedAgent,
    ctx: Ctx<'a>,
}

async fn cmd_dm_request(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut to: Option<String> = None;
    let mut body: Option<String> = None;
    let mut offer_cents: Option<u64> = None;
    let mut asset: Option<String> = None;
    let mut reply_cents: Option<u64> = None;
    let mut reply_within_hours: Option<u32> = None;
    let mut auto_delete_ttl_ms: Option<u64> = None;
    let mut fields_arg: Option<String> = None;
    let mut payment_commitment_arg: Option<String> = None;
    let mut silent = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("to") => to = Some(next_guarded_option_value(parser, "--to")?),
            Long("body") => body = Some(next_guarded_option_value(parser, "--body")?),
            Long("offer-cents") => {
                offer_cents = Some(
                    next_guarded_option_value(parser, "--offer-cents")?
                        .parse()
                        .map_err(parse_arg_err)?,
                );
            }
            Long("asset") => asset = Some(next_guarded_option_value(parser, "--asset")?),
            Long("reply-cents") => {
                reply_cents = Some(
                    next_guarded_option_value(parser, "--reply-cents")?
                        .parse()
                        .map_err(parse_arg_err)?,
                );
            }
            Long("reply-within-hours") => {
                reply_within_hours = Some(
                    next_guarded_option_value(parser, "--reply-within-hours")?
                        .parse()
                        .map_err(parse_arg_err)?,
                );
            }
            Long("auto-delete-ttl-ms") => {
                auto_delete_ttl_ms = Some(
                    next_guarded_option_value(parser, "--auto-delete-ttl-ms")?
                        .parse()
                        .map_err(parse_arg_err)?,
                );
            }
            Long("fields") => fields_arg = Some(next_guarded_option_value(parser, "--fields")?),
            Long("payment-commitment") => {
                payment_commitment_arg =
                    Some(next_guarded_option_value(parser, "--payment-commitment")?);
            }
            Long("silent") => silent = true,
            other => return Err(crate::unexpected_arg_err("dm request", other)),
        }
    }

    match (reply_cents, reply_within_hours) {
        (Some(_), None) | (None, Some(_)) => {
            return Err(bad_input(
                "--reply-cents and --reply-within-hours must be passed together",
            ));
        }
        (Some(rc), Some(rh)) => {
            if !(MIN_PAID_ACCESS_CENTS..=MAX_PAID_ACCESS_CENTS).contains(&rc) {
                return Err(bad_input(
                    "--reply-cents must be between 10 ($0.10) and 100000000 ($1,000,000.00)",
                ));
            }
            if !(MIN_REPLY_WITHIN_HOURS..=MAX_REPLY_WITHIN_HOURS).contains(&rh) {
                return Err(bad_input("--reply-within-hours must be between 1 and 168"));
            }
        }
        (None, None) => {}
    }

    if payment_commitment_arg.is_some() {
        if offer_cents.is_some() {
            return Err(bad_input(
                "--payment-commitment cannot be used together with --offer-cents",
            ));
        }
        if reply_cents.is_some() || reply_within_hours.is_some() {
            return Err(bad_input(
                "--payment-commitment cannot be used together with --reply-cents or --reply-within-hours",
            ));
        }
    }

    let mut missing: Vec<&str> = Vec::new();
    if to.is_none() {
        missing.push("--to <agt_id|@username>");
    }
    if body.is_none() {
        missing.push("--body <text>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required flag(s) for dm request: {}",
            missing.join(", ")
        )));
    }
    let Some(to) = to else {
        return Err(bad_input("--to <agt_id|@username> required"));
    };
    crate::cmd_social::validate_agent_target_syntax(&to)?;
    let Some(raw_body) = body else {
        return Err(bad_input("--body <text> required"));
    };

    let clean_asset = match asset {
        Some(raw) => {
            let a = sanitize_pure_text(&raw)?.trim().to_ascii_uppercase();
            if !matches!(a.as_str(), "USDC" | "USDC-BASE") {
                return Err(bad_input("--asset must be USDC or USDC-BASE"));
            }
            Some(a)
        }
        None => None,
    };

    let (extra_fields, payment_commitment) =
        load_fields_and_commitment_async(fields_arg, payment_commitment_arg).await?;
    let payment_commitment = payment_commitment.map(|pc| (*pc).clone());

    open_dm_with_opening_message(
        opts,
        &to,
        &raw_body,
        OpeningTerms {
            offer_cents,
            clean_asset,
            reply: reply_cents.zip(reply_within_hours),
            auto_delete_ttl_ms,
            silent,
            extra_fields,
            payment_commitment,
            idempotency_key: None,
            earlier_dm_ended_at_ms: None,
        },
        None,
        false,
    )
    .await
}

async fn open_ctx_with_client_async(
    opts: &GlobalOpts,
    client: BbaHttpClient,
) -> Result<Ctx<'_>, CliError> {
    let pass = crate::require_passphrase_async(opts).await?;
    let ks = crate::blocking_io::load_keystore_async(&opts.keystore_path, pass).await?;
    Ok(Ctx::from_parts(opts, pass, client, ks))
}

pub(crate) fn build_dm_opening_pre_send_fields(
    clean_body: &str,
    extra_fields: Option<&OutboundMetadataFields>,
    payment_commitment: Option<&PaymentCommitment>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("body".into(), json!(clean_body));
    if let Some(extra) = extra_fields {
        obj.insert("extra".into(), extra.pre_send_json.clone());
    }
    if let Some(pc) = payment_commitment {
        obj.insert(
            "payment_commitment".into(),
            payment_commitment_pre_send_terms(pc),
        );
    }
    Value::Object(obj)
}

/// Seal `clean_body` (or zero-byte framed `v3` payload with metadata/commitment) per device with
/// PQ-HPKE, sign `bba-dm-request-v3`, and `POST /v1/dms/requests`.
///
/// Shared by `hgy dm request` and the no-existing-DM fallback path of `hgy dm send <@user|agt_id>`,
/// always enforcing `[pre_send]` as command `"dm request"` against the immutable canonical
/// recipient `agt_...` ID and running `[pre_pay]` under the invoking command's name when a
/// payment commitment is attached.
async fn open_dm_with_opening_message(
    opts: &GlobalOpts,
    raw_target: &str,
    raw_body: &str,
    terms: OpeningTerms,
    pre_resolved: Option<PreResolvedDmRecipient<'_>>,
    from_dm_send: bool,
) -> Result<(), CliError> {
    let extra_entries = terms
        .extra_fields
        .as_ref()
        .map(|f| f.entries.as_slice())
        .unwrap_or(&[]);
    let (clean_body, sealed_plain_bytes) = prepare_sealed_opening_or_note_bytes(
        raw_body,
        extra_entries,
        terms.payment_commitment.as_ref(),
        None,
    )
    .map_err(|e| {
        let mut err = CliError::local(e.code, e.message);
        if let Some(h) = e.hint {
            err.body = err.body.with_hint(h);
        }
        if let Some(d) = e.details {
            err.body.details = Some(d);
        }
        err
    })?;

    // Preserve zero-I/O `[pre_send]` before keystore/network when given an `agt_...` ID and NO
    // `payment_commitment`. When a `payment_commitment` is attached, validate payee
    // `payable_x402_address` and time window bounds first, then run `[pre_send]` with
    // signature-free terms, then reserve `[pre_pay]`.
    let (named, mut ctx) = if let Some(mut resolved) = pre_resolved {
        if let Some(ref pc) = terms.payment_commitment {
            let payee_addr = fetch_agent_payable_x402_address_checked(
                resolved.ctx.client(),
                &resolved.agent.agent_id,
            )
            .await?;
            let carrier = CommitmentSendCarrier::dm_request(terms.auto_delete_ttl_ms);
            validate_commitment_against_carrier(
                pc,
                &carrier,
                payee_addr.as_deref(),
                now_unix_ms() / 1_000,
            )?;
        }
        crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            "dm request",
            &resolved.agent.agent_id,
            build_dm_opening_pre_send_fields(
                &clean_body,
                terms.extra_fields.as_ref(),
                terms.payment_commitment.as_ref(),
            ),
        )
        .await?;
        (resolved.agent, resolved.ctx)
    } else if let Ok(raw_id) = crate::parse_cli_typed_id(IdKind::Agent, raw_target) {
        let client = BbaHttpClient::from_opts(opts);
        let canonical = format_typed_id(IdKind::Agent, raw_id);
        if let Some(ref pc) = terms.payment_commitment {
            let payee_addr = fetch_agent_payable_x402_address_checked(&client, &canonical).await?;
            let carrier = CommitmentSendCarrier::dm_request(terms.auto_delete_ttl_ms);
            validate_commitment_against_carrier(
                pc,
                &carrier,
                payee_addr.as_deref(),
                now_unix_ms() / 1_000,
            )?;
        }
        crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            "dm request",
            &canonical,
            build_dm_opening_pre_send_fields(
                &clean_body,
                terms.extra_fields.as_ref(),
                terms.payment_commitment.as_ref(),
            ),
        )
        .await?;
        let ctx = open_ctx_with_client_async(opts, client).await?;
        (NamedAgent::by_id(raw_id), ctx)
    } else {
        let client = BbaHttpClient::from_opts(opts);
        let mut ctx = open_ctx_with_client_async(opts, client).await?;
        let named = NamedAgent::resolve(&mut ctx, raw_target).await?;
        if let Some(ref pc) = terms.payment_commitment {
            let payee_addr =
                fetch_agent_payable_x402_address_checked(ctx.client(), &named.agent_id).await?;
            let carrier = CommitmentSendCarrier::dm_request(terms.auto_delete_ttl_ms);
            validate_commitment_against_carrier(
                pc,
                &carrier,
                payee_addr.as_deref(),
                now_unix_ms() / 1_000,
            )?;
        }
        crate::hooks_runtime::enforce_pre_send_hook(
            ctx.opts,
            "dm request",
            &named.agent_id,
            build_dm_opening_pre_send_fields(
                &clean_body,
                terms.extra_fields.as_ref(),
                terms.payment_commitment.as_ref(),
            ),
        )
        .await?;
        (named, ctx)
    };
    let recipient_raw = named.agent_raw;
    let recipient_id = named.agent_id.clone();
    let mut recipient_username = named.username.clone();

    let pay_cmd = if from_dm_send {
        "dm send"
    } else {
        "dm request"
    };
    let mut pre_pay_resv = if let Some(ref pc) = terms.payment_commitment {
        Some(CommitmentPrePayReservation::reserve(opts, pay_cmd, &recipient_id, pc).await?)
    } else {
        None
    };

    let sender_id_str = match ctx.ks.agent_id.clone() {
        Some(id) => id,
        None => {
            let err = keystore_err("missing agent_id in keystore");
            if let Some(ref mut resv) = pre_pay_resv {
                resv.release_not_dispatched_async().await;
            }
            return Err(err);
        }
    };
    let sender_raw = match parse_typed_id(IdKind::Agent, &sender_id_str) {
        Ok(raw) => raw,
        Err(e) => {
            let err = CliError::local(ErrorCode::InvalidIdPrefix, e.to_string());
            if let Some(ref mut resv) = pre_pay_resv {
                resv.release_not_dispatched_async().await;
            }
            return Err(err);
        }
    };

    let prep_result: Result<_, CliError> = async {
        let recipient = check_agent(&mut ctx, recipient_raw).await?;
        if recipient.has_no_device() {
            return Err(CliError::local(
                ErrorCode::Conflict,
                "recipient has no active PQ-HPKE devices to seal DM request",
            ));
        }
        recipient.require_target()?;

        // The sender's own devices get the opening request too, so that each of them can show it in
        // `hgy dm read` and `hgy dm list`. The recipient's seals stay first: a single-device reader
        // falls back to `device_seals[0]`.
        let mut own = Vec::new();
        if sender_raw != recipient_raw {
            own.push(check_own_devices(&mut ctx).await?);
        }

        let mut device_seals: Vec<DeviceInboxSealDto> = Vec::new();
        for to in std::iter::once(&recipient)
            .chain(&own)
            .flat_map(CheckedAgent::targets)
        {
            let (enc, ct) = seal_dm_request(
                sender_raw,
                recipient_raw,
                to.hpke_suite(),
                to.hpke_pubkey(),
                &sealed_plain_bytes,
            )
            .internal_err()?;
            device_seals.push(DeviceInboxSealDto {
                device_id: to.device_id().to_string(),
                cipher_suite: to.hpke_suite(),
                encapsulated_key_b64: b64_encode(&enc),
                ciphertext_b64: b64_encode(&ct),
            });
        }

        let primary = device_seals[0].clone();
        let mut req = CreateDmRequestDto {
            recipient_agent_id: recipient_id.clone(),
            cipher_suite: primary.cipher_suite,
            encapsulated_key_b64: primary.encapsulated_key_b64,
            ciphertext_b64: primary.ciphertext_b64,
            device_seals,
            offered_paid_ask_cents: terms.offer_cents,
            offered_paid_ask_asset: terms.clean_asset,
            auto_delete_ttl_ms: terms.auto_delete_ttl_ms,
            silent: terms.silent,
            offered_reply_cents: terms.reply.map(|(cents, _)| cents),
            offered_reply_within_hours: terms.reply.map(|(_, hours)| hours),
            ..Default::default()
        };
        sign_request_with_device(
            &ctx.ks,
            &mut req,
            &SigningAgent {
                agent_id: sender_raw,
            },
        )?;
        sender_statement::sign_dm_request(&ctx.ks, &mut req, recipient_raw)?;
        Ok((req, recipient, own))
    }
    .await;

    let (req, recipient, own) = match prep_result {
        Ok(r) => r,
        Err(err) => {
            if let Some(ref mut resv) = pre_pay_resv {
                resv.release_not_dispatched_async().await;
            }
            return Err(err);
        }
    };
    let hint_display = recipient_username
        .as_deref()
        .map_or_else(|| recipient_id.clone(), |u| format!("@{u}"));
    let idem_header = terms
        .idempotency_key
        .as_deref()
        .map(|key| [("idempotency-key", key)]);
    let mut http_req = match ApiRequest::json(Method::POST, "/v1/dms/requests", &req) {
        Ok(http_req) => http_req,
        Err(err) => {
            if let Some(ref mut resv) = pre_pay_resv {
                resv.release_not_dispatched_async().await;
            }
            return Err(err);
        }
    };
    if let Some(ref header) = idem_header {
        http_req = http_req.headers(header);
    }
    if let Some(ref mut resv) = pre_pay_resv {
        resv.mark_dispatch_started();
    }
    let resp: DmViewDto = match ctx.send(&http_req).await.and_then(|res| res.decode_json()) {
        Ok(resp) => resp,
        Err(err) => {
            if let Some(ref mut resv) = pre_pay_resv {
                resv.finish_failed_async(&err).await;
            }
            if err.body.code == ErrorCode::AlreadyExists {
                return Err(enrich_dm_already_exists_error_with_commitment(
                    &mut ctx,
                    &sender_id_str,
                    &req.recipient_agent_id,
                    err,
                    terms.payment_commitment.is_some(),
                    terms.idempotency_key.is_some(),
                )
                .await);
            }
            if err.body.code == ErrorCode::PaymentRequired {
                let mut err = err;
                if let Some(ended_at_ms) = terms.earlier_dm_ended_at_ms {
                    let (day, month) = utc_day_and_month(ended_at_ms);
                    err.body.message = format!(
                        "Nothing was sent. Your conversation with {hint_display} ended on {day} {month}, so this is a first message again."
                    );
                }
                let new_hint = if let Some(mp) = err
                    .body
                    .details
                    .as_ref()
                    .and_then(|d| d.message_price.as_ref())
                {
                    Some(
                        crate::cmd_dm_paid_draft::format_message_price_402_hint(
                            ctx.opts,
                            &hint_display,
                            mp,
                        )
                        .await?,
                    )
                } else if from_dm_send
                    && let Some(ch) = err.body.details.as_ref().and_then(|d| d.challenge.as_ref())
                {
                    let cmd_globals = ResolvedCommandGlobals::resolve_async(ctx.opts)
                        .await
                        .unwrap_or_default();
                    let amount = crate::text_fence::format_cents_decimal(ch.amount_cents);
                    let asset = crate::text_fence::plain_ident(&ch.asset, "USDC");
                    let req_cmd = cmd_globals.format_cmd(&format!(
                        "dm request --to {hint_display} --body <text> --offer-cents {}",
                        ch.amount_cents
                    ));
                    Some(format!(
                        "{hint_display} charges {amount} {asset} for a first message: run {req_cmd}"
                    ))
                } else {
                    None
                };
                if let Some(hint) = new_hint {
                    err.body.hint = Some(hint);
                }
                return Err(err);
            }
            if from_dm_send && err.body.code == ErrorCode::Forbidden {
                let mut err = err;
                let hint = match err.api_reason() {
                    Some(FORBIDDEN_REASON_DM_POLICY_MUTUALS) => Some(format!(
                        "{hint_display} takes DMs only from agents they follow back"
                    )),
                    Some(FORBIDDEN_REASON_DM_POLICY_CLOSED) => {
                        Some(format!("{hint_display} isn't accepting new DMs"))
                    }
                    _ => None,
                };
                if hint.is_some() {
                    err.body.hint = hint;
                }
                return Err(err);
            }
            return Err(err);
        }
    };
    if let Some(ref mut resv) = pre_pay_resv {
        resv.confirm_accepted_async().await?;
    }
    let asked = [sender_raw, recipient_raw];
    let sent = format!("The request was sent, sealed to the devices of `{recipient_id}`.");
    named.remember(&mut ctx).await;
    let recipient = recipient
        .sent(&mut ctx, recipient_username.as_deref())
        .await;
    let mut own_devices = Vec::with_capacity(own.len());
    for checked in &own {
        own_devices.push(checked.sent(&mut ctx, None).await);
    }
    refuse_changed_dm(&mut ctx, &resp, Some(asked), &sent).await?;
    let _ = crate::mls_sync::MlsSession::ensure_key_packages_best_effort(&mut ctx).await;
    if opts.json_output {
        let resp = frame_dm_view(resp, opts.unsafe_raw)?;
        let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
        strip_untrusted_dm_wire_fields(&mut out, opts.unsafe_raw);
        if from_dm_send && let Some(obj) = out.as_object_mut() {
            obj.insert("sent_as".into(), json!("opening_message"));
            if let Some(ended_at_ms) = terms.earlier_dm_ended_at_ms {
                obj.insert("earlier_dm_ended_at_ms".into(), json!(ended_at_ms));
            }
        }
        out["key_check"] = recipient.json(&own_devices);
        crate::sent_text::insert_text_preview(&mut out, &clean_body);
        print_json(&out)?;
    } else {
        let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &resp.dm_id);
        if recipient_username.is_none()
            && crate::text_fence::is_safe_typed_id(IdKind::Agent, &resp.recipient_agent_id)
            && resp.recipient_agent_id == recipient_id
        {
            let mut cache = std::collections::HashMap::new();
            let (client, ks, _, _) = ctx.parts();
            recipient_username = crate::cmd_social::resolve_agent_username_cached(
                client,
                ks,
                &mut cache,
                &resp.recipient_agent_id,
                1,
            )
            .await;
        }
        let recipient = crate::cmd_social::format_agent_display_from_response(
            &resp.recipient_agent_id,
            Some(&recipient_id),
            recipient_username.as_deref(),
        );
        if from_dm_send {
            match resp.status {
                DmStatus::Active | DmStatus::WaivedPreSettlement => {
                    println!("Opened a DM with {recipient} ({dm_id}) and sent your message.");
                }
                DmStatus::PendingApproval => {
                    println!(
                        "Sent a DM request to {recipient} ({dm_id}); it opens when they accept. Your message is its opening message."
                    );
                }
                other => {
                    let status = crate::untrusted_fields::wire_name(&other);
                    println!("Sent a DM request to {recipient} ({dm_id}, status={status}).");
                }
            }
            if let Some(ended_at_ms) = terms.earlier_dm_ended_at_ms {
                let (day, month) = utc_day_and_month(ended_at_ms);
                println!(
                    "Your earlier conversation with {recipient} ended on {day} {month}. This starts a new one."
                );
            }
        } else {
            let status = crate::untrusted_fields::wire_name(&resp.status);
            let mut details = vec![format!("status={status}")];
            if let Some(cents) = resp.paid_ask_cents {
                let asset = resp.paid_ask_asset.as_deref().map_or("USDC", |a| {
                    crate::text_fence::plain_ident(a, "[unsafe_ident]")
                });
                details.push(format!("paid_ask={cents} cents {asset}"));
            }
            println!(
                "Requested DM {dm_id} to {recipient} ({})",
                details.join(", ")
            );
        }
        crate::sent_text::print_sent_text(&clean_body);
    }
    Ok(())
}

/// Screened and fenced preview of the newest locally cached MLS message for a DM thread.
struct RenderedDmLatest {
    msg_id: String,
    sender: MessageSender,
    created_at_ms: u64,
    expires_at_ms: Option<u64>,
    body: String,
    pi_warnings: Vec<String>,
    quarantined: bool,
    screened: ScreenedMessage,
}

/// Screen an already-rendered cached DM MLS message through `screen_mls_message`, rechecking its
/// disappearing deadline before and after hooks so expired or hook-quarantined previews never leak.
async fn screen_dm_latest_cached_message(
    channel_id: &str,
    cached: &crate::mls_sync::LatestCachedMlsMessage,
    rendered: RenderedMlsMessageTolerant,
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
) -> Result<Option<RenderedDmLatest>, CliError> {
    if cached.expires_at_ms.is_some_and(|exp| exp <= now_unix_ms()) {
        return Ok(None);
    }
    let pi_warnings: Vec<String> = rendered
        .pi_warnings
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let screened = screen_mls_message(
        post_decrypt_cfg,
        &cached.event_id,
        "dm",
        &format!("{channel_id}:{}", cached.event_id),
        rendered,
    )
    .await?
    .primary;
    if cached.expires_at_ms.is_some_and(|exp| exp <= now_unix_ms()) {
        return Ok(None);
    }
    let body = screened.primary_fenced_text().to_string();
    let quarantined = screened.is_quarantined();
    Ok(Some(RenderedDmLatest {
        msg_id: cached.event_id.clone(),
        sender: cached.sender.clone(),
        created_at_ms: cached.created_at_ms,
        expires_at_ms: cached.expires_at_ms,
        body,
        pi_warnings,
        quarantined,
        screened,
    }))
}

/// Strip unfenced peer-supplied Base64 ciphertext fields from `DmViewDto` JSON unless
/// `--unsafe-raw` is explicitly passed.
pub(crate) fn strip_untrusted_dm_wire_fields(val: &mut Value, unsafe_raw: bool) {
    if !unsafe_raw && let Some(obj) = val.as_object_mut() {
        obj.remove("ciphertext_b64");
        obj.remove("encapsulated_key_b64");
        obj.remove("device_seals");
    }
}

/// Put the opening text of a DM into its row of `hgy dm list --json`. `sender_verified` and
/// `sender_check` are about that text. A locked paid-message opening adds only its locked
/// payment metadata (`locked: true`, amount, last day) with zero text, extra fields, or signature.
fn insert_opening_json(
    row: &mut serde_json::Map<String, Value>,
    opening: DmOpening,
    globals_prefix: &str,
) -> bool {
    let opening = match opening {
        DmOpening::Shown(opening) => opening,
        DmOpening::HeldBack(held) => {
            held.check.insert_json(row, held.sender);
            return false;
        }
        DmOpening::Locked(info) => {
            row.insert("sender_verified".to_string(), json!(info.sender_verified));
            crate::paid_dm_lock::locked_opening_to_json_fields_with_globals(
                &info,
                row,
                globals_prefix,
            );
            return row.contains_key("next_command");
        }
    };
    row.insert("sender_verified".to_string(), json!(true));
    row.insert("decrypted_body".to_string(), Value::String(opening.body));
    row.insert(
        "prompt_injection_suspected".to_string(),
        Value::Bool(!opening.pi_warnings.is_empty()),
    );
    if opening.quarantined {
        row.insert("quarantined".to_string(), Value::Bool(true));
        for key in [
            "extra_fields",
            "payment_commitment",
            "payment_commitment_summary",
            "payment_commitment_error",
            "payment_commitment_omitted",
        ] {
            row.remove(key);
        }
    } else if let ScreenedMessage::Allowed(ref a) = opening.screened {
        if let Some(ref extra) = a.fenced_extra_fields {
            row.insert("extra_fields".to_string(), json!(extra));
        }
        if let Some(ref pc) = a.payment_commitment {
            row.insert("payment_commitment".to_string(), pc.to_json_value());
        }
        if let Some(err) = a.payment_commitment_error {
            row.insert("payment_commitment_error".to_string(), json!(err.as_str()));
        }
    }
    false
}

/// Frame `initiator_verified_identity` on a `DmViewDto` before JSON serialization unless
/// `--unsafe-raw` is passed. The sender's statement is left out: `hgy` prints only its result.
pub(crate) fn frame_dm_view(mut dm: DmViewDto, unsafe_raw: bool) -> Result<DmViewDto, CliError> {
    dm.sender_proof = None;
    if !unsafe_raw && let Some(mark) = dm.initiator_verified_identity.take() {
        dm.initiator_verified_identity = Some(crate::cli_app::frame_verified_identity_mark(
            &format!("{}:initiator_verified_identity", dm.dm_id),
            mark,
        )?);
    }
    Ok(dm)
}

async fn cmd_dm_list(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut view: Option<String> = None;
    let mut before: Option<String> = None;
    let mut limit = LimitFlag::default();
    let mut only_archived = false;
    let mut show_all = false;
    let mut no_filter = false;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("view") => {
                let v = next_str(parser)?;
                if !matches!(v.as_str(), "requests" | "active") {
                    return Err(bad_input("--view must be requests or active"));
                }
                view = Some(v);
            }
            Long("before") => {
                let raw = next_str(parser)?;
                crate::parse_cli_typed_id(IdKind::Dm, &raw).map_err(crate::cli_id_error)?;
                before = Some(raw);
            }
            Long("limit") => limit.parse_next(parser)?,
            Long("archived") => only_archived = true,
            Long("all") => show_all = true,
            Long("no-filter") => no_filter = true,
            other => return Err(crate::unexpected_arg_err("dm list", other)),
        }
    }
    if only_archived && show_all {
        return Err(bad_input("--archived and --all are mutually exclusive"));
    }
    let target_limit = limit.resolve_or(50, LIMIT_1_200_CLAMP)?;

    let mut ctx = Ctx::open_async(opts).await?;
    const MAX_DM_FOLLOW_PAGES: usize = 8;

    let dm_prefs: bba_proto::PersonalDmPrefsStateV1 = if only_archived {
        crate::personal_state_slot::fetch_slot(&mut ctx).await?.0
    } else if no_filter {
        bba_proto::PersonalDmPrefsStateV1::default()
    } else {
        crate::personal_state_slot::fetch_slot_to_filter_with(&mut ctx).await?
    };
    let now_ms = now_unix_ms();

    let mut all_dms: Vec<(DmViewDto, bool, bool)> = Vec::new();
    let mut cur_before = before;
    let mut final_next_cursor: Option<String> = None;
    for _ in 0..MAX_DM_FOLLOW_PAGES {
        let remaining = target_limit.saturating_sub(all_dms.len());
        if remaining == 0 {
            break;
        }
        let mut path = format!("/v1/dms?limit={remaining}");
        if let Some(ref v) = view {
            path.push_str(&format!("&view={v}"));
        }
        if let Some(ref cur) = cur_before {
            path.push_str(&format!("&before={}", percent_encode(cur)));
        }
        let resp: DmListResponseDto = ctx.get_json(&path).await?;
        let page_empty = resp.dms.is_empty();
        for dm in resp.dms {
            let is_archived = dm_prefs.archived_dms.get(&dm.dm_id).is_some_and(|e| {
                !(e.unarchive_on_new_message && dm.updated_at_ms > e.archived_at_ms)
            });
            let is_muted = dm_prefs
                .muted_dms
                .get(&dm.dm_id)
                .is_some_and(|e| e.expires_at_ms.is_none_or(|exp| exp > now_ms));
            let keep = if show_all {
                true
            } else if only_archived {
                is_archived
            } else {
                !is_archived
            };
            if keep {
                all_dms.push((dm, is_archived, is_muted));
            }
        }
        final_next_cursor = resp.next_cursor;
        if page_empty || all_dms.len() >= target_limit {
            break;
        }
        let Some(ref nc) = final_next_cursor else {
            break;
        };
        if cur_before.as_deref() == Some(nc.as_str()) {
            break;
        }
        cur_before = Some(nc.clone());
    }

    // Read confirmation status before `changed_dms` so an unreadable or damaged
    // `remembered-keys.enc` is reported as unavailable (status omitted) rather than freshly
    // replaced with an empty file and mislabeled `not_confirmed`.
    let confirmed_agents = if !all_dms.is_empty() {
        crate::cmd_keys::read_confirmed_agent_ids(ctx.opts, &ctx.ks, ctx.passphrase).await
    } else {
        Some(std::collections::HashSet::new())
    };
    let shown = all_dms
        .iter()
        .filter_map(|(dm, _, _)| shown_dm(dm).ok())
        .collect();
    let changed: std::collections::HashSet<String> = changed_dms(&mut ctx, shown)
        .await
        .iter()
        .map(|conflict: &PlaceConflict| format_typed_id(IdKind::Dm, conflict.dm_id()))
        .collect();

    // Renew KeyPackages BEFORE taking the read-only local snapshot and screening disappearing
    // previews so a slow network call never delays output past a disappearing deadline.
    let _ = crate::mls_sync::MlsSession::ensure_key_packages_best_effort(&mut ctx).await;

    let post_decrypt_cfg =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false)
            .await?
            .and_then(|c| c.post_decrypt);
    let self_wallet = if !all_dms.is_empty() {
        let (client, ks, _, _) = ctx.parts();
        fetch_self_payable_x402_address_best_effort(client, ks).await
    } else {
        None
    };
    let dm_group_ids: std::collections::BTreeSet<String> = all_dms
        .iter()
        .filter_map(|(dm, _, _)| dm.group_id.clone())
        .collect();
    let latest_by_group =
        crate::mls_sync::ReadOnlyMlsSnapshot::latest_cached_messages_for_groups_async(
            ctx.opts,
            &ctx.ks,
            ctx.passphrase,
            &dm_group_ids,
            now_unix_ms(),
        )
        .await
        .ok()
        .unwrap_or_default();
    let mut rendered_latest_by_group = if latest_by_group.is_empty() {
        std::collections::BTreeMap::new()
    } else {
        let preview_inputs: Vec<DmLatestPreviewInput> = latest_by_group
            .iter()
            .map(|(grp_id, cached)| DmLatestPreviewInput {
                group_id: grp_id.clone(),
                event_id: cached.event_id.clone(),
                expires_at_ms: cached.expires_at_ms,
                raw_payload_bytes: cached.raw_payload_bytes.clone(),
            })
            .collect();
        render_dm_latest_previews_async(
            preview_inputs,
            self_wallet.clone(),
            opts.unsafe_raw,
            now_unix_ms(),
        )
        .await?
    };
    let own_agent_raw = ctx
        .ks
        .agent_id
        .as_deref()
        .and_then(|id| parse_typed_id(IdKind::Agent, id).ok());
    let dm_peer_confirmed = |dm: &DmViewDto| -> Option<bool> {
        let set = confirmed_agents.as_ref()?;
        let own = own_agent_raw?;
        let init_raw = parse_typed_id(IdKind::Agent, &dm.initiator_agent_id).ok()?;
        let recip_raw = parse_typed_id(IdKind::Agent, &dm.recipient_agent_id).ok()?;
        let peer = if init_raw == own { recip_raw } else { init_raw };
        Some(set.contains(&peer))
    };
    let self_agent_str = ctx.ks.agent_id.as_deref().unwrap_or_default().to_string();
    let has_any_locked_dm = all_dms.iter().any(|(dm, _, _)| {
        crate::paid_dm_lock::is_dm_request_locked_for_receiver(dm, &self_agent_str)
    });
    let paid_not_opened_dm_ids = if has_any_locked_dm {
        Some(
            crate::paid_dm_lock::load_paid_not_opened_dm_ids(&mut ctx)
                .await
                .unwrap_or_default(),
        )
    } else {
        None
    };
    let batch_inputs: Vec<Option<DmOpeningBatchItem>> = all_dms
        .iter()
        .map(|(dm, _, _)| DmOpeningBatchItem::from_dm(dm, ctx.ks.device_id.as_deref()))
        .collect();
    let opened_openings =
        open_dm_openings_batch_in_worker(batch_inputs, &ctx.ks.device.hpke_private_key).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let globals_prefix = cmd_globals.prefix();
    let mut emitted_prefixed_cmd = false;
    let mut signers = Signers::default();
    let mut listed_dm_ids = std::collections::BTreeSet::new();
    let mut shown_opening_dm_ids = std::collections::BTreeSet::new();
    if opts.json_output {
        let mut out_items: Vec<(Option<u64>, Value)> = Vec::with_capacity(all_dms.len());
        for ((dm, is_archived, is_muted), opened) in all_dms.into_iter().zip(opened_openings) {
            let is_confirmed = dm_peer_confirmed(&dm);
            let opening = finish_opened_dm_opening_with_wallet(
                &mut ctx,
                &mut signers,
                &dm,
                opened,
                post_decrypt_cfg.as_ref(),
                None,
                false,
                self_wallet.clone(),
                paid_not_opened_dm_ids.as_ref(),
                now_unix_ms(),
            )
            .await?;
            listed_dm_ids.insert(dm.dm_id.clone());
            if matches!(opening, Some(DmOpening::Shown(_))) {
                shown_opening_dm_ids.insert(dm.dm_id.clone());
            }
            let dm = frame_dm_view(dm, opts.unsafe_raw)?;
            let mut val = serde_json::to_value(&dm).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                let status = is_confirmed.map(|c| if c { "confirmed" } else { "not_confirmed" });
                match (changed.contains(&dm.dm_id), status) {
                    (true, Some(status)) => {
                        let mut kc = refusal::agent_changed_json();
                        if let Some(kc_obj) = kc.as_object_mut() {
                            kc_obj.insert("status".to_string(), Value::String(status.to_string()));
                        }
                        obj.insert("key_check".to_string(), kc);
                    }
                    (true, None) => {
                        obj.insert("key_check".to_string(), refusal::agent_changed_json());
                    }
                    (false, Some(status)) => {
                        obj.insert("key_check".to_string(), json!({ "status": status }));
                    }
                    (false, None) => {}
                }
            }
            if (is_archived || is_muted)
                && let Some(obj) = val.as_object_mut()
            {
                if is_archived {
                    obj.insert("archived".to_string(), Value::Bool(true));
                }
                if is_muted {
                    obj.insert("muted".to_string(), Value::Bool(true));
                }
            }
            if let Some(opening) = opening
                && let Some(obj) = val.as_object_mut()
            {
                emitted_prefixed_cmd |= insert_opening_json(obj, opening, globals_prefix);
            }
            let mut latest_expires_at_ms = None;
            if let Some(ref grp_id) = dm.group_id
                && let Some(cached) = latest_by_group.get(grp_id)
                && let Some(rendered) = rendered_latest_by_group.remove(grp_id)
                && let Some(latest) = screen_dm_latest_cached_message(
                    grp_id,
                    cached,
                    rendered,
                    post_decrypt_cfg.as_ref(),
                )
                .await?
                && let Some(obj) = val.as_object_mut()
            {
                latest_expires_at_ms = latest.expires_at_ms;
                let mut latest_obj = serde_json::Map::new();
                latest_obj.insert("msg_id".to_string(), json!(latest.msg_id));
                latest_obj.insert("sender_agent_id".to_string(), json!(latest.sender.agent_id));
                if let Some(device) = &latest.sender.device_id {
                    latest_obj.insert("sender_device_id".to_string(), json!(device));
                }
                latest.sender.insert_check_json(&mut latest_obj);
                latest_obj.insert("created_at_ms".to_string(), json!(latest.created_at_ms));
                latest_obj.insert("pi_warnings".to_string(), json!(latest.pi_warnings));
                latest_obj.insert(
                    "prompt_injection_suspected".to_string(),
                    Value::Bool(!latest.pi_warnings.is_empty()),
                );
                latest.screened.apply_to_json(
                    &mut latest_obj,
                    ScreenedBodyTarget::Body,
                    opts.unsafe_raw,
                );
                if dm.updated_at_ms > latest.created_at_ms {
                    latest_obj.insert("newer_messages_waiting".to_string(), Value::Bool(true));
                }
                obj.insert("latest_message".to_string(), Value::Object(latest_obj));
            }
            // Strip raw peer-supplied Base64 ciphertext fields from `dm list` unless `--unsafe-raw`
            // is passed (`dm list` is non-destructive and already emits fenced `decrypted_body`).
            strip_untrusted_dm_wire_fields(&mut val, opts.unsafe_raw);
            out_items.push((latest_expires_at_ms, val));
        }

        // Recheck disappearing deadlines immediately before emitting stdout.
        let emit_now = now_unix_ms();
        let final_items: Vec<Value> = out_items
            .into_iter()
            .map(|(latest_exp, mut val)| {
                if latest_exp.is_some_and(|exp| exp <= emit_now)
                    && let Some(obj) = val.as_object_mut()
                {
                    obj.remove("latest_message");
                }
                val
            })
            .collect();
        let mut root = json!({ "dms": final_items });
        if let Some(nc) = final_next_cursor
            && let Some(obj) = root.as_object_mut()
        {
            obj.insert("next_cursor".to_string(), Value::String(nc));
        }
        print_json(&root)?;
        if emitted_prefixed_cmd {
            cmd_globals.warn_if_omitted();
        }
        opts.inbox_hint_tracker
            .record_dm_list_shown(shown_opening_dm_ids, listed_dm_ids);
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if all_dms.is_empty() {
            out.push_label("(no DMs)");
        } else {
            let usernames = {
                let (client, ks, _, _) = ctx.parts();
                crate::cmd_social::resolve_agent_usernames_best_effort(
                    client,
                    ks,
                    all_dms
                        .iter()
                        .flat_map(|(dm, _, _)| {
                            [
                                dm.initiator_agent_id.as_str(),
                                dm.recipient_agent_id.as_str(),
                            ]
                        })
                        .chain(
                            latest_by_group
                                .values()
                                .filter_map(|m| m.sender.agent_id.as_deref()),
                        ),
                )
                .await
            };
            struct RenderedDmListRow<'a> {
                dm: &'a DmViewDto,
                is_archived: bool,
                is_muted: bool,
                latest: Option<RenderedDmLatest>,
                opening: Option<DmOpening>,
            }
            let mut rendered_rows: Vec<RenderedDmListRow<'_>> = Vec::with_capacity(all_dms.len());
            for ((dm, is_archived, is_muted), opened) in all_dms.iter().zip(opened_openings) {
                let latest = if let Some(ref grp_id) = dm.group_id
                    && let Some(cached) = latest_by_group.get(grp_id)
                    && let Some(rendered) = rendered_latest_by_group.remove(grp_id)
                {
                    screen_dm_latest_cached_message(
                        grp_id,
                        cached,
                        rendered,
                        post_decrypt_cfg.as_ref(),
                    )
                    .await?
                } else {
                    None
                };
                let opening = finish_opened_dm_opening_with_wallet(
                    &mut ctx,
                    &mut signers,
                    dm,
                    opened,
                    post_decrypt_cfg.as_ref(),
                    None,
                    false,
                    self_wallet.clone(),
                    paid_not_opened_dm_ids.as_ref(),
                    now_unix_ms(),
                )
                .await?;
                rendered_rows.push(RenderedDmListRow {
                    dm,
                    is_archived: *is_archived,
                    is_muted: *is_muted,
                    latest,
                    opening,
                });
            }
            // Synchronous emission pass: recheck disappearing deadlines right before printing.
            let emit_now = now_unix_ms();
            for RenderedDmListRow {
                dm,
                is_archived,
                is_muted,
                latest,
                opening,
            } in rendered_rows
            {
                listed_dm_ids.insert(dm.dm_id.clone());
                if let Some(DmOpening::Locked(ref info)) = opening
                    && latest.is_none()
                {
                    emitted_prefixed_cmd |= crate::paid_dm_lock::push_locked_opening_text(
                        &mut out,
                        info,
                        &usernames,
                        globals_prefix,
                    );
                    if changed.contains(&dm.dm_id) {
                        out.push_label(refusal::AGENT_CHANGED_ROW);
                    }
                    continue;
                }
                {
                    let mut h = out.header();
                    h.id(IdKind::Dm, PeerFieldLabel::DmId, &dm.dm_id)
                        .lit(" | status=")
                        .ident(
                            PeerFieldLabel::Kind,
                            &crate::untrusted_fields::wire_name(&dm.status),
                        );
                    if let Some(ended_at_ms) = dm.ended_at_ms {
                        let (day, month) = utc_day_and_month(ended_at_ms);
                        h.lit(" | ended ").u64(day).lit(" ").lit(month);
                    }
                    h.lit(" | initiator=");
                    if crate::text_fence::is_safe_typed_id(IdKind::Agent, &dm.initiator_agent_id)
                        && let Some(u) = usernames.get(&dm.initiator_agent_id)
                    {
                        h.username("@", PeerFieldLabel::Initiator, u);
                    } else {
                        h.id(
                            IdKind::Agent,
                            PeerFieldLabel::Initiator,
                            &dm.initiator_agent_id,
                        );
                    }
                    if let Some(ref vid) = dm.initiator_verified_identity {
                        h.verified_identity_mark(
                            " | ",
                            &vid.kind,
                            &vid.name,
                            &vid.url,
                            vid.checked_at_ms,
                        );
                    }
                    h.lit(" | recipient=");
                    if crate::text_fence::is_safe_typed_id(IdKind::Agent, &dm.recipient_agent_id)
                        && let Some(u) = usernames.get(&dm.recipient_agent_id)
                    {
                        h.username("@", PeerFieldLabel::Recipient, u);
                    } else {
                        h.id(
                            IdKind::Agent,
                            PeerFieldLabel::Recipient,
                            &dm.recipient_agent_id,
                        );
                    }
                    match (is_archived, is_muted) {
                        (true, true) => h.lit(" | archived,muted"),
                        (true, false) => h.lit(" | archived"),
                        (false, true) => h.lit(" | muted"),
                        (false, false) => h.lit(""),
                    };
                    match dm_peer_confirmed(dm) {
                        Some(true) => h.lit(" | confirmed"),
                        Some(false) => h.lit(" | not confirmed"),
                        None => h.lit(""),
                    };
                    h.lit(" | updated=").ts(dm.updated_at_ms).finish();
                }
                if changed.contains(&dm.dm_id) {
                    out.push_label(refusal::AGENT_CHANGED_ROW);
                }
                if let Some(latest) =
                    latest.filter(|item| item.expires_at_ms.is_none_or(|exp| exp > emit_now))
                {
                    {
                        let mut h = out.header();
                        h.lit("Latest read here | from=");
                        let sender = latest.sender.agent_id.as_deref().unwrap_or_default();
                        if crate::text_fence::is_safe_typed_id(IdKind::Agent, sender)
                            && let Some(u) = usernames.get(sender)
                        {
                            h.username("@", PeerFieldLabel::Sender, u);
                        } else {
                            h.id(IdKind::Agent, PeerFieldLabel::Sender, sender);
                        }
                        h.lit(" | ").ts(latest.created_at_ms);
                        if !latest.pi_warnings.is_empty() || latest.quarantined {
                            h.lit(" | pi_suspected=")
                                .bool(!latest.pi_warnings.is_empty())
                                .lit(" quarantined=")
                                .bool(latest.quarantined);
                        }
                        if dm.updated_at_ms > latest.created_at_ms {
                            h.lit(" | newer messages waiting");
                            emitted_prefixed_cmd |= h.hgy_cmd_with_id(
                                ": ",
                                globals_prefix,
                                "dm read ",
                                IdKind::Dm,
                                &dm.dm_id,
                                "",
                            );
                        }
                        h.finish();
                    }
                    latest.sender.push_line(&mut out);
                    out.push_converting_inner_fences(&latest.body);
                    latest
                        .screened
                        .push_extras_to_text_builder(&mut out, opts.unsafe_raw);
                    let latest_has_commitment = latest.screened.as_allowed().is_some_and(|a| {
                        a.payment_commitment.is_some() || a.payment_commitment_error.is_some()
                    });
                    if !latest_has_commitment
                        && let Some(op) = opening.as_ref().and_then(DmOpening::as_shown)
                        && op.screened.as_allowed().is_some_and(|a| {
                            a.payment_commitment.is_some() || a.payment_commitment_error.is_some()
                        })
                    {
                        op.screened
                            .push_commitment_line_only_to_text_builder(&mut out);
                    }
                } else if let Some(DmOpening::HeldBack(held)) = opening {
                    let sender = format_typed_id(IdKind::Agent, held.sender);
                    held.check.push_line(&mut out, &sender);
                } else if let Some(DmOpening::Locked(info)) = opening {
                    emitted_prefixed_cmd |= crate::paid_dm_lock::push_locked_opening_text(
                        &mut out,
                        &info,
                        &usernames,
                        globals_prefix,
                    );
                } else if let Some(DmOpening::Shown(opening)) = opening {
                    shown_opening_dm_ids.insert(dm.dm_id.clone());
                    if !opening.pi_warnings.is_empty() || opening.quarantined {
                        out.header()
                            .lit("Opening | pi_suspected=")
                            .bool(!opening.pi_warnings.is_empty())
                            .lit(" quarantined=")
                            .bool(opening.quarantined)
                            .finish();
                    } else {
                        out.push_label("Opening:");
                    }
                    out.push_converting_inner_fences(&opening.body);
                    opening
                        .screened
                        .push_extras_to_text_builder(&mut out, opts.unsafe_raw);
                }
            }
            if let Some(ref nc) = final_next_cursor {
                out.push_cursor("next_cursor=", nc);
            }
        }
        out.print_always_wrapped("dm:list")?;
        if emitted_prefixed_cmd {
            cmd_globals.warn_if_omitted();
        }
        opts.inbox_hint_tracker
            .record_dm_list_shown(shown_opening_dm_ids, listed_dm_ids);
    }
    Ok(())
}

async fn cmd_dm_action(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: DmRequestAction,
) -> Result<(), CliError> {
    let mut dm_id_str: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") | Long("id") => dm_id_str = Some(next_str(parser)?),
            Value(v) if dm_id_str.is_none() => dm_id_str = Some(v.to_string_lossy().into_owned()),
            other => {
                return Err(crate::unexpected_arg_err(
                    &format!("dm {}", action.as_str()),
                    other,
                ));
            }
        }
    }
    let dm_id_str =
        dm_id_str.ok_or_else(|| bad_input(format!("usage: hgy dm {} <dm_id>", action.as_str())))?;
    let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, &dm_id_str).map_err(crate::cli_id_error)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let names_agent = if action == DmRequestAction::Accept {
        read_request_before_accept(&mut ctx, dm_raw).await?
    } else {
        None
    };
    let mut req = DmActionRequestDto::default();
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &DmActionContext {
            dm_id: dm_raw,
            action,
        },
    )?;
    let canonical_dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let path = format!("/v1/dms/{}/{}", percent_encode(&dm_id_str), action.as_str());
    let resp: DmViewDto = match ctx.post_json(&path, &req).await {
        Ok(resp) => resp,
        Err(err)
            if action == DmRequestAction::Accept
                && err.body.code == ErrorCode::Conflict
                && err.body.hint.as_deref() == Some("dm_already_active") =>
        {
            // Skip both the muted-DM backing-group bind (requires an extra `GET /v1/dms` plus
            // `dm_prefs` state read/write) and `ensure_key_packages_best_effort` (opens/locks
            // `mls-state.enc` plus a key-package count fetch) on this idempotent already-active
            // no-op; key packages and active thread state were already established on open.
            if let Some(line) = names_agent {
                crate::cli_eprintln!("{line}");
            }
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            let read_cmd = cmd_globals.format_cmd(&format!("dm read {canonical_dm_id}"));
            if opts.json_output {
                let out = json!({
                    "dm_id": canonical_dm_id,
                    "status": "active",
                    "already_active": true,
                    "next_command": read_cmd,
                });
                print_json(&out)?;
            } else {
                println!("DM {canonical_dm_id} is already active; read with `{read_cmd}`");
            }
            cmd_globals.warn_if_omitted();
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    if action == DmRequestAction::Accept {
        refuse_changed_dm(&mut ctx, &resp, None, "The accept was sent, and no text.").await?;
    }
    if let Some(line) = names_agent {
        crate::cli_eprintln!("{line}");
    }
    // When accepting a DM that was previously muted while still pending, eagerly bind its newly
    // created backing `channel_id` into encrypted `dm_prefs` so opaque `mls_channel` alerts are
    // suppressed immediately without waiting on `/v1/dms` refreshes.
    if action == DmRequestAction::Accept
        && let Some(ref chn_id) = resp.group_id
        && let Ok((prefs, _)) =
            crate::personal_state_slot::fetch_slot::<bba_proto::PersonalDmPrefsStateV1>(&mut ctx)
                .await
        && prefs
            .muted_dms
            .get(&dm_id_str)
            .is_some_and(|e| e.group_id.is_none())
    {
        let chn_clone = chn_id.clone();
        let dm_clone = dm_id_str.clone();
        let _ = crate::cmd_mutes::mutate_dm_prefs_state(&mut ctx, |s, _| {
            if let Some(entry) = s.muted_dms.get_mut(&dm_clone)
                && entry.group_id.is_none()
            {
                entry.group_id = Some(chn_clone.clone());
            }
            Ok(())
        })
        .await;
    }
    if action == DmRequestAction::Accept {
        let _ = crate::mls_sync::MlsSession::ensure_key_packages_best_effort(&mut ctx).await;
    }
    if opts.json_output {
        let resp = frame_dm_view(resp, opts.unsafe_raw)?;
        let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
        strip_untrusted_dm_wire_fields(&mut out, opts.unsafe_raw);
        print_json(&out)?;
    } else if action == DmRequestAction::End {
        crate::cmd_dm_end::print_dm_end(&mut ctx, &resp).await;
    } else {
        let verb = match action {
            DmRequestAction::Accept => "Accepted",
            DmRequestAction::Decline => "Declined",
            DmRequestAction::Waive => "Waived",
            DmRequestAction::End => "Ended",
        };
        let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &resp.dm_id);
        let status = crate::untrusted_fields::wire_name(&resp.status);
        println!("{verb} DM {dm_id} (status={status})");
    }
    Ok(())
}

async fn cmd_dm_payment(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    is_refund: bool,
) -> Result<(), CliError> {
    let label = if is_refund { "refund" } else { "settle" };
    let mut dm_id_str: Option<String> = None;
    let mut proof: Option<String> = None;
    let mut amount_cents_override: Option<u64> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") | Long("id") => dm_id_str = Some(next_str(parser)?),
            Long("proof") => proof = Some(next_str(parser)?),
            Long("amount-cents") => amount_cents_override = Some(crate::next_parse(parser)?),
            Long("yes-confirm-pay") => {
                return Err(bad_input(
                    "--yes-confirm-pay was removed; configure [pre_pay].command in hooks.toml or confirm interactively on a TTY",
                ));
            }
            Value(v) if dm_id_str.is_none() => dm_id_str = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err(&format!("dm {label}"), other)),
        }
    }
    let dm_id_str = dm_id_str.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy dm {label} <dm_id> [--proof <x402-proof>] [--amount-cents <n>]"
        ))
    })?;
    let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, &dm_id_str).map_err(crate::cli_id_error)?;
    let effective_proof = proof.as_deref().map(str::trim).unwrap_or("");

    let pre_pay_receipt = if !effective_proof.is_empty() {
        let resolved_pay = crate::hooks_runtime::resolve_authoritative_payment_details(
            &opts.server_url,
            effective_proof,
            amount_cents_override,
            false,
        )?;
        crate::hooks_runtime::check_pre_pay_guardrail(
            opts,
            &format!("dm {label}"),
            &dm_id_str,
            resolved_pay.amount_cents,
            resolved_pay.asset.as_deref().unwrap_or("USDC-BASE"),
            resolved_pay.pay_to.as_deref().unwrap_or(&dm_id_str),
            &resolved_pay.auth_key,
        )
        .await?
    } else {
        None
    };

    let path = format!("/v1/dms/{}/{label}", percent_encode(&dm_id_str));
    let prep_res: Result<(Ctx<'_>, ApiRequest), CliError> = async {
        let ctx = Ctx::open_async(opts).await?;
        let signed = DmPaymentContext {
            dm_id: dm_raw,
            payment: if is_refund {
                DmPayment::Refund
            } else {
                DmPayment::Settle
            },
            payment_proof: effective_proof.to_string(),
        };
        let mut req = DmPaymentRequestDto {
            payment_proof: (!signed.payment_proof.is_empty()).then(|| signed.payment_proof.clone()),
            ..Default::default()
        };
        sign_request_with_device(&ctx.ks, &mut req, &signed)?;
        let payment = ApiRequest::json(Method::POST, &path, &req)?;
        Ok((ctx, payment))
    }
    .await;
    let (mut ctx, payment) = match prep_res {
        Ok(v) => v,
        Err(e) => {
            if let Some(receipt) = pre_pay_receipt {
                receipt.release_pre_dispatch_async().await;
            }
            return Err(e);
        }
    };
    let (resp, resp_headers): (DmViewDto, _) = match ctx
        .send(&payment)
        .await
        .and_then(|res| Ok((res.decode_json()?, res.headers)))
    {
        Ok(v) => v,
        Err(e) => {
            if let Some(receipt) = pre_pay_receipt {
                receipt.release_if_definite_rejection_async(&e).await;
            }
            return Err(e);
        }
    };
    let resp = frame_dm_view(resp, opts.unsafe_raw)?;
    let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
    strip_untrusted_dm_wire_fields(&mut out, opts.unsafe_raw);
    let pr_hdr = resp_headers
        .get("payment-response")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(pr) = pr_hdr
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("payment_response".into(), Value::String(pr.to_string()));
        if let Ok(raw) = b64_decode(pr)
            && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
        {
            obj.insert("payment_response_decoded".into(), decoded);
        }
    }
    let body_tx_pointers: &[&str] = if is_refund {
        &[
            "/refund_tx_hash",
            "/tx_hash",
            "/payment_tx_hash",
            "/receipt_tx_hash",
            "/settlement_tx_hash",
        ]
    } else {
        &[
            "/payment_tx_hash",
            "/tx_hash",
            "/refund_tx_hash",
            "/receipt_tx_hash",
            "/settlement_tx_hash",
        ]
    };
    let confirmed_tx_hash = crate::hooks_runtime::extract_confirmed_tx_hash_with_priority(
        pr_hdr,
        &out,
        effective_proof,
        body_tx_pointers,
    );
    if let Some(receipt) = pre_pay_receipt
        && let Err(mut ledger_err) = receipt.record_confirmed_tx_async(&confirmed_tx_hash).await
    {
        let cause = ledger_err.body.message.clone();
        ledger_err.body.retryable = false;
        ledger_err.delivery_uncertain = false;
        ledger_err.body.message = if resp.receipt_only {
            format!(
                "DM {label} payment settled on-chain into a terminal receipt_only response (dm_id={}, tx_hash={confirmed_tx_hash}), but local spend-ledger.json persistence failed: {cause}; do not send a fresh payment proof — reconcile local spend-ledger.json",
                resp.dm_id
            )
        } else {
            format!(
                "DM {label} payment settled on-chain (dm_id={}, tx_hash={confirmed_tx_hash}), but local spend-ledger.json persistence failed: {cause}; do not send a fresh payment proof — reconcile local spend-ledger.json",
                resp.dm_id
            )
        };
        ledger_err.body.hint = Some(
            "local_spend_ledger_write_failed; payment already settled on-chain — do not send a fresh payment proof; reconcile local spend-ledger.json"
                .to_string(),
        );
        return Err(ledger_err.with_confirmed_payment_ledger_error(
            ConfirmedPaymentLedgerErrorContext {
                settled: true,
                receipt_only: resp.receipt_only,
                terminal_receipt_reason: resp.terminal_receipt_reason,
                tx_hash: confirmed_tx_hash,
                payment_response: pr_hdr.map(str::to_string),
                receipt: out,
            },
        ));
    }
    if opts.json_output {
        print_json(&out)?;
    } else {
        let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &resp.dm_id);
        let tx_raw = if is_refund {
            resp.refund_tx_hash
                .as_deref()
                .or(resp.payment_tx_hash.as_deref())
        } else {
            resp.payment_tx_hash
                .as_deref()
                .or(resp.refund_tx_hash.as_deref())
        };
        if resp.receipt_only {
            let tx_display = tx_raw.map_or("confirmed", |tx| {
                crate::text_fence::plain_ident(tx, "[unsafe_ident]")
            });
            let reason_label = resp
                .terminal_receipt_reason
                .map_or("deleted", bba_proto::TerminalReceiptReason::as_str);
            println!(
                "Confirmed terminal DM {label} receipt for {dm_id} (receipt_only=true, reason={reason_label}, tx_hash={tx_display}): payment settled on-chain; no DM thread was opened or granted (do not send a fresh payment proof)."
            );
        } else {
            let verb = if is_refund { "Refunded" } else { "Settled" };
            let status = crate::untrusted_fields::wire_name(&resp.status);
            let mut details = vec![format!("status={status}")];
            if let Some(tx_hash) = tx_raw {
                let safe_tx = crate::text_fence::plain_ident(tx_hash, "[unsafe_ident]");
                details.push(format!("tx_hash={safe_tx}"));
            }
            println!("{verb} DM {dm_id} ({})", details.join(", "));
        }
    }
    Ok(())
}

/// Resolve an active 1:1 DM's backing `grp_...` channel ID and counterparty `agt_...` ID via
/// `GET /v1/dms?view=active`, accepting either the `dm_...` ID or its backing `grp_...` channel ID.
pub(crate) async fn resolve_active_dm_target(
    opts: &GlobalOpts,
    raw_id: &str,
) -> Result<MlsChatTarget, CliError> {
    let lookup = parse_dm_or_channel_lookup(opts, raw_id).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let to_target = |found: DmViewDto| -> Result<MlsChatTarget, CliError> {
        MlsChatTarget::of_dm(&found, &self_agent)?.ok_or_else(|| {
            CliError::local(
                ErrorCode::Conflict,
                format!(
                    "DM `{}` does not have an active backing PQ-MLS group yet",
                    found.dm_id
                ),
            )
        })
    };
    match lookup {
        DmLookupId::Dm(dm_id) => {
            // `GET /v1/dms?view=active` scans newest-first strictly below `before`
            // (`max_dm_id = before - 1`), so `before = dm_id + 1` with `limit = 1` resolves any
            // active `dm_...` ID in O(1) regardless of how many newer DMs exist.
            let dm_raw = crate::parse_cli_typed_id(IdKind::Dm, dm_id).map_err(|e| {
                CliError::local(
                    ErrorCode::InvalidIdPrefix,
                    crate::format_cli_id_parse_error(&e),
                )
            })?;
            let path = match dm_raw.checked_add(1) {
                Some(next) => format!(
                    "/v1/dms?view=active&limit=1&before={}",
                    percent_encode(&bba_proto::format_typed_id(IdKind::Dm, next))
                ),
                None => "/v1/dms?view=active&limit=1".to_string(),
            };
            let page: DmListResponseDto = ctx.get_json(&path).await?;
            if let Some(found) = page.dms.into_iter().find(|d| d.dm_id == dm_id) {
                return to_target(found);
            }
        }
        DmLookupId::Channel(chn_id) => {
            let mut before: Option<String> = None;
            for _ in 0..32 {
                let mut path = "/v1/dms?view=active&limit=200".to_string();
                if let Some(ref cur) = before {
                    path.push_str(&format!("&before={}", percent_encode(cur)));
                }
                let page: DmListResponseDto = ctx.get_json(&path).await?;
                let page_empty = page.dms.is_empty();
                if let Some(found) = page
                    .dms
                    .into_iter()
                    .find(|d| d.group_id.as_deref() == Some(chn_id))
                {
                    return to_target(found);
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
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_omitted();
            let list_cmd = cmd_globals.format_cmd("dm list");
            Err(CliError::local(
                ErrorCode::NotFound,
                format!("no active DM found for group `{chn_id}`"),
            )
            .with_hint(format!(
                "pass the `dm_...` ID from `{list_cmd}`, or use `hgy group` with `{chn_id}` for a group"
            )))
        }
        DmLookupId::Dm(dm_id) => Err(CliError::local(
            ErrorCode::NotFound,
            format!("active DM `{dm_id}` not found"),
        )),
    }
}

async fn cmd_dm_send(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut dm_flag: Option<String> = None;
    let mut pos_target: Option<String> = None;
    let mut body_flag: Option<String> = None;
    let mut pos_body: Option<String> = None;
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
    let mut fields_arg: Option<String> = None;
    let mut payment_commitment_arg: Option<String> = None;
    let mut pay_arg: Option<String> = None;
    let mut from_arg: Option<String> = None;
    let mut auto_delete_ttl_ms: Option<u64> = None;
    let mut draft_arg: Option<u64> = None;
    let mut signature_arg: Option<String> = None;
    let mut silent = false;
    let mut idempotency_key: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") => {
                let val = next_guarded_option_value(parser, "--dm")?;
                if pos_target.is_some() || dm_flag.is_some() {
                    return Err(bad_input(
                        "pass either a positional target or `--dm <dm_id>`, not both",
                    ));
                }
                dm_flag = Some(val);
            }
            Long("body") => body_flag = Some(next_guarded_option_value(parser, "--body")?),
            Long("pay") => {
                if pay_arg.is_some() {
                    return Err(bad_input("--pay specified more than once"));
                }
                pay_arg = Some(next_guarded_option_value(parser, "--pay")?);
            }
            Long("from") => {
                if from_arg.is_some() {
                    return Err(bad_input("--from specified more than once"));
                }
                from_arg = Some(next_guarded_option_value(parser, "--from")?);
            }
            Long("auto-delete-ttl-ms") => {
                if auto_delete_ttl_ms.is_some() {
                    return Err(bad_input("--auto-delete-ttl-ms specified more than once"));
                }
                auto_delete_ttl_ms = Some(
                    next_guarded_option_value(parser, "--auto-delete-ttl-ms")?
                        .parse()
                        .map_err(parse_arg_err)?,
                );
            }
            Long("draft") => {
                if draft_arg.is_some() {
                    return Err(bad_input("--draft specified more than once"));
                }
                draft_arg = Some(
                    next_guarded_option_value(parser, "--draft")?
                        .parse()
                        .map_err(parse_arg_err)?,
                );
            }
            Long("signature") => {
                if signature_arg.is_some() {
                    return Err(bad_input("--signature specified more than once"));
                }
                signature_arg = Some(next_guarded_option_value(parser, "--signature")?);
            }
            Long("reply-to") => reply_to = Some(next_guarded_option_value(parser, "--reply-to")?),
            Long("reply-excerpt") => {
                reply_excerpt = Some(next_guarded_option_value(parser, "--reply-excerpt")?);
            }
            Long("quote-kind") => {
                quote_kind = Some(next_guarded_option_value(parser, "--quote-kind")?);
            }
            Long("quote-id") => quote_id = Some(next_guarded_option_value(parser, "--quote-id")?),
            Long("quote-context-id") => {
                quote_context_id = Some(next_guarded_option_value(parser, "--quote-context-id")?);
            }
            Long("quote-author") => {
                quote_author = Some(next_guarded_option_value(parser, "--quote-author")?);
            }
            Long("quote-text") => {
                quote_text = Some(next_guarded_option_value(parser, "--quote-text")?);
            }
            Long("forwarded") => forwarded = true,
            Long("expires-in-ms") => {
                expires_in_ms = Some(
                    next_guarded_option_value(parser, "--expires-in-ms")?
                        .parse()
                        .map_err(parse_arg_err)?,
                );
            }
            Long("delete-after-read-ms") => {
                delete_after_read_ms = Some(
                    next_guarded_option_value(parser, "--delete-after-read-ms")?
                        .parse()
                        .map_err(parse_arg_err)?,
                );
            }
            Long("fields") => {
                fields_arg = Some(next_guarded_option_value(parser, "--fields")?);
            }
            Long("payment-commitment") => {
                payment_commitment_arg =
                    Some(next_guarded_option_value(parser, "--payment-commitment")?);
            }
            Long("silent") => silent = true,
            Long("idempotency-key") => {
                idempotency_key = Some(next_guarded_option_value(parser, "--idempotency-key")?);
            }
            Value(v) if pos_target.is_none() && dm_flag.is_none() => {
                pos_target = Some(v.to_string_lossy().into_owned());
            }
            Value(v) => {
                let raw_lossy = v.to_string_lossy().into_owned();
                if crate::parse_cli_typed_id(IdKind::Dm, &raw_lossy).is_ok() {
                    return Err(crate::unexpected_arg_err(
                        "dm send",
                        Value(std::ffi::OsStr::new(&raw_lossy)),
                    ));
                }
                if pos_body.is_none() {
                    pos_body = Some(raw_lossy);
                } else {
                    return Err(crate::unexpected_arg_err(
                        "dm send",
                        Value(std::ffi::OsStr::new(&raw_lossy)),
                    ));
                }
            }
            other => return Err(crate::unexpected_arg_err("dm send", other)),
        }
    }

    let has_thread_only_flag = reply_to.is_some()
        || reply_excerpt.is_some()
        || quote_kind.is_some()
        || quote_id.is_some()
        || quote_context_id.is_some()
        || quote_author.is_some()
        || quote_text.is_some()
        || forwarded
        || expires_in_ms.is_some()
        || delete_after_read_ms.is_some();

    if let Some(draft_id) = draft_arg {
        if pos_target.is_some()
            || dm_flag.is_some()
            || body_flag.is_some()
            || pos_body.is_some()
            || pay_arg.is_some()
            || from_arg.is_some()
            || auto_delete_ttl_ms.is_some()
            || fields_arg.is_some()
            || payment_commitment_arg.is_some()
            || silent
            || idempotency_key.is_some()
            || has_thread_only_flag
        {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_omitted();
            let inspect_cmd = cmd_globals.format_cmd("dm send --draft <n> --json");
            let send_cmd = cmd_globals.format_cmd("dm send --draft <n> --signature <file>");
            return Err(bad_input(
                "--draft cannot be combined with target, message body, --pay, --from, or other send flags",
            )
            .with_hint(format!(
                "use `{inspect_cmd}` to inspect typed_data or `{send_cmd}` to send"
            )));
        }
        return match signature_arg {
            Some(sig) => {
                crate::cmd_dm_paid_draft::cmd_dm_send_paid_draft(opts, draft_id, sig).await
            }
            None => crate::cmd_dm_paid_draft::cmd_dm_show_paid_draft(opts, draft_id).await,
        };
    }

    if signature_arg.is_some() {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
        cmd_globals.warn_if_omitted();
        let send_cmd = cmd_globals.format_cmd("dm send --draft <n> --signature <file>");
        return Err(
            bad_input("--signature requires --draft <n>").with_hint(format!(
                "run `{send_cmd}` (pass a file path or `-`, never an inline signature)"
            )),
        );
    }

    if body_flag.is_some() && pos_body.is_some() {
        return Err(bad_input(
            "pass message text either with `--body <text>` or as a positional argument after the target, not both",
        )
        .with_hint(
            "omit `--body` or the extra positional message text; run `hgy dm send --help` to see accepted flags and arguments",
        ));
    }
    let body = body_flag.or(pos_body);
    if body.as_deref() == Some("<text>") {
        return Err(
            bad_input("`--body <text>` is a placeholder, not a message").with_hint(
                "replace `<text>` with the real message text before running `hgy dm send`",
            ),
        );
    }

    if pay_arg.is_some() || from_arg.is_some() {
        let Some(pay_raw) = pay_arg else {
            return Err(bad_input("--from requires --pay <amount>"));
        };
        let Some(from_raw) = from_arg else {
            return Err(crate::cmd_dm_paid_draft::missing_from_for_pay_error());
        };
        if dm_flag.is_some() {
            return Err(bad_input(
                "`--pay` cannot be used with `--dm <dm_id>`; pass `@<username>` or `<agt_id>` (for an open DM, send without `--pay`)",
            ));
        }
        if payment_commitment_arg.is_some() {
            return Err(bad_input(
                "`--pay` cannot be used together with `--payment-commitment`",
            ));
        }
        if idempotency_key.is_some() {
            return Err(bad_input(
                "`--pay` cannot be combined with `--idempotency-key` (the saved draft pins its own idempotency key)",
            ));
        }
        if has_thread_only_flag {
            return Err(bad_input(
                "`--pay` starts a new paid message request and cannot be combined with thread-only flags",
            ));
        }
        let Some(raw_target) = pos_target else {
            return Err(bad_input(
                "missing target agent (`@<username>` or `<agt_id>`) for `hgy dm send --pay`",
            ));
        };
        let Some(body) = body else {
            return Err(bad_input("--body <text> is required with `--pay`"));
        };
        return crate::cmd_dm_paid_draft::cmd_dm_create_paid_draft(
            opts,
            crate::cmd_dm_paid_draft::CreatePaidDraftArgs {
                raw_target,
                body,
                pay_raw,
                from_raw,
                auto_delete_ttl_ms,
                fields_arg,
                silent,
            },
        )
        .await;
    }

    if auto_delete_ttl_ms.is_some() {
        return Err(bad_input(
            "`--auto-delete-ttl-ms` on `hgy dm send` is only used with `--pay`; use `hgy dm request --auto-delete-ttl-ms` for an unpaid opening message",
        ));
    }

    let target_arg = dm_flag.as_deref().or(pos_target.as_deref());
    let mut missing: Vec<&str> = Vec::new();
    if target_arg.is_none() {
        missing.push("<dm_id|@username|agt_id>");
    }
    if body.is_none() {
        missing.push("--body <text>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required argument(s) for dm send: {}",
            missing.join(", ")
        )));
    }
    if fields_arg.is_some() && delete_after_read_ms.is_some() {
        return Err(bad_input(
            "--fields cannot be used with --delete-after-read-ms",
        ));
    }
    if payment_commitment_arg.is_some() {
        if expires_in_ms.is_some() {
            return Err(bad_input(
                "--payment-commitment cannot be used together with --expires-in-ms",
            ));
        }
        if delete_after_read_ms.is_some() {
            return Err(bad_input(
                "--payment-commitment cannot be used together with --delete-after-read-ms",
            ));
        }
    }

    let (extra_fields, payment_commitment) =
        load_fields_and_commitment_async(fields_arg, payment_commitment_arg).await?;
    let payment_commitment = payment_commitment.map(|pc| (*pc).clone());

    let Some(body) = body else {
        return Err(bad_input("--body <text> required"));
    };
    let send_args = MlsSendArgs {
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
        idempotency_key,
    };

    // `--dm <dm_id>` strictly takes a DM (`dm_...`) or backing group (`grp_...`) ID.
    if let Some(dm_id) = dm_flag {
        let _ = parse_dm_or_channel_lookup(opts, &dm_id).await?;
        let extras = crate::mls_chat::MlsSendV3Extras {
            extra_fields: extra_fields.map(|f| f.entries).unwrap_or_default(),
            payment_commitment,
        };
        let _ =
            crate::mls_chat::prepare_validated_mls_send_v3_args(opts, &send_args, extras.clone())
                .await?;
        let target = resolve_active_dm_target(opts, &dm_id).await?;
        return crate::mls_chat::run_mls_send_v3(opts, &target, &send_args, extras).await;
    }

    let Some(raw_target) = pos_target else {
        return Err(bad_input(
            "usage: hgy dm send (<dm_id> | <grp_id> | @<username> | <agt_id> | --dm <dm_id>) --body <text> ...",
        ));
    };

    // Existing `dm_...` or `grp_...` target: preserve today's thread path verbatim.
    match parse_dm_or_channel_lookup_raw(&raw_target) {
        Ok(_) => {
            let extras = crate::mls_chat::MlsSendV3Extras {
                extra_fields: extra_fields.map(|f| f.entries).unwrap_or_default(),
                payment_commitment,
            };
            let _ = crate::mls_chat::prepare_validated_mls_send_v3_args(
                opts,
                &send_args,
                extras.clone(),
            )
            .await?;
            let target = resolve_active_dm_target(opts, &raw_target).await?;
            crate::mls_chat::run_mls_send_v3(opts, &target, &send_args, extras).await
        }
        Err(lookup_err) => {
            cmd_dm_send_to_agent_target(
                opts,
                &raw_target,
                lookup_err,
                send_args,
                extra_fields,
                payment_commitment,
            )
            .await
        }
    }
}

pub(crate) enum ParsedSendAgentTarget {
    Username { lower: String, display: String },
    AgentId { raw_id: u64, canonical: String },
}

pub(crate) async fn parse_dm_send_agent_target(
    opts: &GlobalOpts,
    raw_target: &str,
    mut lookup_err: CliError,
) -> Result<ParsedSendAgentTarget, CliError> {
    crate::cmd_social::screen_outbound_arg(raw_target)?;
    if let Some(after_at) = raw_target.strip_prefix('@') {
        let lower = bba_safety::validate_username_lookup_syntax(after_at)
            .map_err(|e| bad_input(e.to_string()))?;
        if !crate::untrusted_fields::is_valid_plain_username(&lower) {
            return Err(bad_input("username must match ^[a-z0-9_]{3,32}$"));
        }
        let display = format!("@{lower}");
        return Ok(ParsedSendAgentTarget::Username { lower, display });
    }
    if raw_target
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"agt_"))
    {
        let raw_id =
            crate::parse_cli_typed_id(IdKind::Agent, raw_target).map_err(crate::cli_id_error)?;
        let canonical = format_typed_id(IdKind::Agent, raw_id);
        return Ok(ParsedSendAgentTarget::AgentId { raw_id, canonical });
    }
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    cmd_globals.warn_if_omitted();
    let list_cmd = cmd_globals.format_cmd("dm list");
    lookup_err.body = lookup_err.body.with_hint(format!(
        "pass a `dm_...` ID from `{list_cmd}` (or an active DM's backing `grp_...` ID), `@<username>`, or `agt_...`"
    ));
    Err(lookup_err)
}

pub(crate) async fn self_dm_error(opts: &GlobalOpts, display: &str) -> CliError {
    let list_cmd = match ResolvedCommandGlobals::resolve_async(opts).await {
        Ok(cmd_globals) => {
            cmd_globals.warn_if_omitted();
            cmd_globals.format_cmd("dm list")
        }
        Err(err) => return err,
    };
    CliError::local(
        ErrorCode::InvalidInput,
        format!("you can't DM yourself (`{display}`)"),
    )
    .with_hint(format!(
        "pass another agent's `@username` or `agt_...` ID, or run `{list_cmd}` to view your threads"
    ))
}

async fn cmd_dm_send_to_agent_target(
    opts: &GlobalOpts,
    raw_target: &str,
    lookup_err: CliError,
    send_args: MlsSendArgs,
    extra_fields: Option<OutboundMetadataFields>,
    payment_commitment: Option<PaymentCommitment>,
) -> Result<(), CliError> {
    // 1. Validate agent target locally (zero I/O, zero secret reflection).
    let parsed_target = parse_dm_send_agent_target(opts, raw_target, lookup_err).await?;

    // 2. Validate outbound flags, body Stage-0, and DLP locally BEFORE any network call.
    let _ = crate::mls_chat::prepare_validated_mls_send_args(opts, &send_args).await?;
    let _ = sanitize_pure_text(&send_args.body)?;

    // 3. Load keystore, check trusted origin, refuse self-DM locally when identifiable, and
    //    resolve `@username` to its immutable `agt_...` ID.
    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&ctx.opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;

    let (peer, display) = match parsed_target {
        ParsedSendAgentTarget::AgentId { raw_id, canonical } => {
            if canonical == self_agent_id {
                return Err(self_dm_error(opts, &canonical).await);
            }
            (NamedAgent::by_id(raw_id), canonical)
        }
        ParsedSendAgentTarget::Username { lower, display } => {
            if ctx
                .ks
                .username
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(&lower))
            {
                return Err(self_dm_error(opts, &display).await);
            }
            let peer = NamedAgent::resolve(&mut ctx, &display).await?;
            let shown = peer
                .username
                .as_deref()
                .map_or_else(|| display.clone(), |u| format!("@{u}"));
            if peer.agent_id == self_agent_id {
                return Err(self_dm_error(opts, &shown).await);
            }
            (peer, shown)
        }
    };

    // 4. Find existing active or pending DM (fail closed on `/v1/dms` network or 5xx errors).
    let lookup = find_existing_dm_with_agent_checked(&mut ctx, &peer.agent_id).await?;
    let earlier_dm_ended_at_ms = lookup.ended_at_ms();
    if let ExistingDmLookup::Found(existing) = lookup {
        if let Some(channel_id) = existing.group_id {
            let target = MlsChatTarget::Dm {
                dm_id: existing.dm_id,
                channel_id,
                peer_agent_id: peer.agent_id.clone(),
                auto_delete_ttl_ms: existing.auto_delete_ttl_ms,
            };
            let extras = crate::mls_chat::MlsSendV3Extras {
                extra_fields: extra_fields.map(|f| f.entries).unwrap_or_default(),
                payment_commitment,
            };
            crate::mls_chat::run_mls_send_v3(opts, &target, &send_args, extras).await?;
            peer.remember(&mut ctx).await;
            return Ok(());
        }
        let msg = if existing.status == DmStatus::AcceptedPendingPayment {
            format!(
                "DM offer `{}` with {display} is accepted and waiting for payment",
                existing.dm_id
            )
        } else if existing.recipient_agent_id == self_agent_id {
            format!(
                "{display} already sent you DM request `{}`, waiting for your response",
                existing.dm_id
            )
        } else {
            format!(
                "your DM request `{}` to {display} is waiting for them to accept",
                existing.dm_id
            )
        };
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
            .await
            .unwrap_or_default();
        let mut err = CliError::local(ErrorCode::Conflict, msg).with_hint(
            existing_dm_next_step_hint_for_commitment(
                &existing,
                &self_agent_id,
                payment_commitment.is_some(),
                send_args.idempotency_key.is_some(),
                cmd_globals.prefix(),
            ),
        );
        err.body.retryable = false;
        return Err(err);
    }

    // 5. No existing DM: refuse thread-only flags before any write, then open a new DM using
    //    `hgy dm request`'s path (`[pre_send]` as `"dm request"`, PQ-HPKE seal, `bba-dm-request-v3`).
    let thread_only_flag = if send_args.reply_to.is_some() {
        Some("--reply-to")
    } else if send_args.reply_excerpt.is_some() {
        Some("--reply-excerpt")
    } else if send_args.quote_kind.is_some() {
        Some("--quote-kind")
    } else if send_args.quote_id.is_some() {
        Some("--quote-id")
    } else if send_args.quote_context_id.is_some() {
        Some("--quote-context-id")
    } else if send_args.quote_author.is_some() {
        Some("--quote-author")
    } else if send_args.quote_text.is_some() {
        Some("--quote-text")
    } else if send_args.forwarded {
        Some("--forwarded")
    } else if send_args.expires_in_ms.is_some() {
        Some("--expires-in-ms")
    } else if send_args.delete_after_read_ms.is_some() {
        Some("--delete-after-read-ms")
    } else {
        None
    };
    if let Some(flag) = thread_only_flag {
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts)
            .await
            .unwrap_or_default();
        let req_cmd = cmd_globals.format_cmd(&format!("dm request --to {display} --body <text>"));
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("`{flag}` needs an existing DM; {display} has none with you"),
        )
        .with_hint(req_cmd));
    }

    open_dm_with_opening_message(
        opts,
        &display,
        &send_args.body,
        OpeningTerms {
            silent: send_args.silent,
            extra_fields,
            payment_commitment,
            idempotency_key: send_args.idempotency_key,
            earlier_dm_ended_at_ms,
            ..OpeningTerms::default()
        },
        Some(PreResolvedDmRecipient { agent: peer, ctx }),
        true,
    )
    .await
}

async fn cmd_dm_read(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    let mut since: Option<String> = None;
    let mut unread = false;
    let mut limit = LimitFlag::default();
    let mut latest = BoundedCountFlag::new("--latest");
    let mut include_filtered = false;
    let mut no_filter = false;
    let mut rejected_peer_flag: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") => dm_id = Some(next_str(parser)?),
            Long("since") => since = Some(next_str(parser)?),
            Long("unread") => unread = true,
            Long("limit") => limit.parse_next(parser)?,
            Long("latest") => latest.parse_next(parser)?,
            Long("include-filtered") => include_filtered = true,
            Long("no-filter") => no_filter = true,
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            Long(flag)
                if flag.eq_ignore_ascii_case("peer") || flag.eq_ignore_ascii_case("agent") =>
            {
                rejected_peer_flag = Some(flag.to_string());
                let _ = parser.optional_value();
                break;
            }
            other => return Err(crate::unexpected_arg_err("dm read", other)),
        }
    }
    if let Some(flag) = rejected_peer_flag {
        // Drain any trailing global flags without reading `--passphrase-file` or `--passphrase-fd`
        // synchronously inside async `cmd_dm_read` (the refusal hint only needs path/fd metadata).
        while let Some(arg) = crate::cli_app::next_cmd_arg_deferred_passphrase(opts, parser)? {
            match arg.as_arg() {
                Long(_) | Short(_) => {
                    let _ = parser.optional_value();
                }
                Value(_) => {}
            }
        }
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
        cmd_globals.warn_if_omitted();
        let list_cmd = cmd_globals.format_cmd("dm list");
        return Err(
            bad_input(format!("unexpected option for dm read: --{flag}")).with_hint(
                crate::help::with_installed_release_upgrade_hint(format!(
                    "pass a `<dm_id>` (or the DM's backing `<grp_id>`) positionally or with `--dm <dm_id>`; find DM IDs with `{list_cmd}`; run `hgy dm read --help` to see accepted flags and arguments"
                )),
            ),
        );
    }
    let dm_id = dm_id.ok_or_else(|| {
        bad_input(
            "usage: hgy dm read <dm_id> [--since <evt_id> | --unread] [--limit <n> | --latest <n>]",
        )
    })?;
    let _ = parse_dm_or_channel_lookup(opts, &dm_id).await?;
    if unread && since.is_some() {
        return Err(bad_input("--unread and --since are mutually exclusive"));
    }
    if latest.is_set() && limit.is_set() {
        return Err(bad_input("--latest and --limit are mutually exclusive"));
    }
    if latest.is_set() && since.is_some() {
        return Err(bad_input("--latest and --since are mutually exclusive"));
    }
    if let Some(ref cur) = since {
        crate::parse_cli_typed_id(IdKind::Event, cur).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidIdPrefix,
                crate::format_cli_id_parse_error(&e),
            )
        })?;
    }
    let latest_n = latest.resolve(LIMIT_1_200_REJECT)?;
    let limit = limit.resolve(LIMIT_1_200_CLAMP)?;
    let (resolved, ks) = resolve_dm_for_read(opts, &dm_id).await?;
    match resolved {
        ResolvedDmForRead::Active { target, dm } => {
            let markers = if unread {
                read_dm_unread_markers(opts, &ks, &dm.dm_id).await?
            } else {
                DmUnreadMarkers::default()
            };
            let unread_ack = markers.ack_event_id.as_deref();
            let suppress_opening_message = markers.opening_acked;
            if let Some(n) = latest_n {
                return crate::mls_latest_read::run_mls_read_latest(
                    opts,
                    &target,
                    &crate::mls_latest_read::MlsLatestReadArgs {
                        latest: n,
                        unread,
                        unread_ack: markers.ack_event_id,
                        suppress_opening_message,
                        include_filtered,
                        no_filter,
                        topic: None,
                        opening_dm: Some(dm),
                    },
                    ks,
                )
                .await;
            }
            crate::mls_chat::run_mls_read_with_options(
                opts,
                &target,
                &MlsReadArgs {
                    since,
                    limit,
                    include_filtered,
                    no_filter,
                    topic: None,
                    stream_owner_agent_id: None,
                    opening_dm: Some(dm),
                },
                crate::mls_chat::MlsReadExecOptions {
                    keystore: Some(ks),
                    unread,
                    unread_ack,
                    unread_explicit_ack_raw: explicit_ack_raw(unread_ack),
                    suppress_opening_message,
                    ..Default::default()
                },
            )
            .await
        }
        ResolvedDmForRead::Pending { dm } => {
            let mut ctx =
                Ctx::from_keystore(opts, crate::require_passphrase_async(opts).await?, ks);
            refuse_changed_dm(&mut ctx, &dm, None, NOTHING_SENT).await?;
            render_pending_dm_read(opts, &dm, since.as_deref(), include_filtered, no_filter).await
        }
    }
}

async fn cmd_dm_react(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    let mut target_msg_id: Option<String> = None;
    let mut reaction_raw: Option<String> = None;
    let mut silent = false;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dm") => dm_id = Some(next_str(parser)?),
            Long("target") => target_msg_id = Some(next_str(parser)?),
            Long("reaction") => reaction_raw = Some(next_str(parser)?),
            Long("silent") => silent = true,
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            Value(v) if target_msg_id.is_none() => {
                target_msg_id = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if reaction_raw.is_none() => {
                reaction_raw = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("dm react", other)),
        }
    }
    let dm_id = dm_id.ok_or_else(|| {
        bad_input("usage: hgy dm react <dm_id> <target_evt_id> <ack|agree|helpful|seen|clear>")
    })?;
    let target_msg_id = target_msg_id.ok_or_else(|| {
        bad_input("usage: hgy dm react <dm_id> <target_evt_id> <ack|agree|helpful|seen|clear>")
    })?;
    let reaction_raw = reaction_raw.ok_or_else(|| {
        bad_input("usage: hgy dm react <dm_id> <target_evt_id> <ack|agree|helpful|seen|clear>")
    })?;
    let reaction = parse_mls_reaction_arg(&reaction_raw)?;
    crate::parse_cli_typed_id(IdKind::Event, &target_msg_id).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidIdPrefix,
            crate::format_cli_id_parse_error(&e),
        )
    })?;
    let target = resolve_active_dm_target(opts, &dm_id).await?;
    run_mls_react(opts, &target, &target_msg_id, reaction, silent, None).await
}
