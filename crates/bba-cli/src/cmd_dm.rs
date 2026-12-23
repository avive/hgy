//! 1:1 Direct Message CLI commands (`hgy dm request|list|accept|decline|waive|settle|refund`),
//! enforcing local outbound pure-text + DLP filtering, PQ-HPKE multi-device sealing (`bba-dm-request-v1`),
//! and `NonceFence` untrusted framing + prompt-injection tagging on decrypted DM requests.

use crate::cli_app::next_guarded_option_value;
use crate::client::{BbaHttpClient, CliError, ConfirmedPaymentLedgerErrorContext, percent_encode};
use crate::cmd_dm_opening::{
    DmLookupId, ResolvedDmForRead, decrypt_and_render_dm_opening_with_wallet,
    enrich_dm_already_exists_error_with_commitment, existing_dm_next_step_hint_for_commitment,
    find_existing_dm_with_agent_checked, parse_dm_or_channel_lookup, render_pending_dm_read,
    resolve_dm_for_read,
};
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::limit::{BoundedCountFlag, LIMIT_1_200_CLAMP, LIMIT_1_200_REJECT, LimitFlag};
use crate::mls_chat::{
    MlsChatTarget, MlsReadArgs, MlsSendArgs, parse_mls_reaction_arg, run_mls_react,
};
use crate::mls_payload_codec::{
    InboundRenderOptions, prepare_sealed_opening_or_note_bytes, render_inbound_mls_payload_tolerant,
};
use crate::payment_commitment_cli::{
    CommitmentPrePayReservation, CommitmentSendCarrier, OutboundMetadataFields, StdinSourceTracker,
    fetch_agent_payable_x402_address_checked, fetch_self_payable_x402_address_best_effort,
    load_payment_commitment_arg, parse_and_screen_fields_arg, payment_commitment_pre_send_terms,
    validate_commitment_against_carrier,
};
use crate::screened_message::{ScreenedBodyTarget, ScreenedMessage, screen_mls_message};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase,
};
use bba_crypto::{
    DmRequestV3SignInput, SavedDeviceSealSignItem, canonical_dm_action_v2_bytes,
    canonical_dm_refund_v2_bytes, canonical_dm_request_v3_bytes, canonical_dm_settle_v2_bytes,
    random_bytes, seal_dm_request,
};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, CreateDmRequestDto, DeviceInboxSealDto, DmActionRequestDto,
    DmListResponseDto, DmPaymentRequestDto, DmRequestAction, DmStatus, DmViewDto, ErrorCode,
    IdKind, MAX_PAID_ACCESS_CENTS, MAX_REPLY_WITHIN_HOURS, MIN_PAID_ACCESS_CENTS,
    MIN_REPLY_WITHIN_HOURS, PaymentCommitment, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    format_typed_id, parse_typed_id,
};
use bba_safety::sanitize_pure_text;
use lexopt::prelude::*;
use serde_json::{Value, json};

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

pub(crate) async fn cmd_dm(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "dm",
        "usage: hgy dm <request|list|accept|decline|waive|settle|refund|send|read|react|archive|unarchive|mute|unmute|schedule|scheduled|cancel-scheduled> ...",
    )?;
    match action.as_str() {
        "request" => cmd_dm_request(opts, parser).await,
        "list" | "ls" => cmd_dm_list(opts, parser).await,
        "accept" => cmd_dm_action(opts, parser, DmRequestAction::Accept).await,
        "decline" => cmd_dm_action(opts, parser, DmRequestAction::Decline).await,
        "waive" => cmd_dm_action(opts, parser, DmRequestAction::Waive).await,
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
                "unknown dm action `{other}` (use request|list|accept|decline|waive|settle|refund|send|read|react|archive|unarchive|mute|unmute|schedule|scheduled|cancel-scheduled)"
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
}

struct PreResolvedDmRecipient<'a> {
    raw_id: u64,
    canonical_id: String,
    username: Option<String>,
    ks: LocalKeystoreState,
    pass: &'a [u8],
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let mut stdin_tracker = StdinSourceTracker::default();
    let extra_fields = fields_arg
        .as_deref()
        .map(|arg| parse_and_screen_fields_arg(arg, &mut stdin_tracker))
        .transpose()?;
    let payment_commitment = payment_commitment_arg
        .as_deref()
        .map(|arg| load_payment_commitment_arg(arg, &mut stdin_tracker))
        .transpose()?;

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
        },
        None,
        false,
    )
    .await
}

fn build_dm_opening_pre_send_fields(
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

    let client = BbaHttpClient::from_opts(opts);
    // Preserve zero-I/O `[pre_send]` before keystore/network when given an `agt_...` ID and NO
    // `payment_commitment`. When a `payment_commitment` is attached, validate payee
    // `payable_x402_address` and time window bounds first, then run `[pre_send]` with
    // signature-free terms, then reserve `[pre_pay]`.
    let (recipient_raw, recipient_id, mut recipient_username, mut ks, pass) =
        if let Some(resolved) = pre_resolved {
            if let Some(ref pc) = terms.payment_commitment {
                let payee_addr =
                    fetch_agent_payable_x402_address_checked(&client, &resolved.canonical_id)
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
                &resolved.canonical_id,
                build_dm_opening_pre_send_fields(
                    &clean_body,
                    terms.extra_fields.as_ref(),
                    terms.payment_commitment.as_ref(),
                ),
            )
            .await?;
            (
                resolved.raw_id,
                resolved.canonical_id,
                resolved.username,
                resolved.ks,
                resolved.pass,
            )
        } else if let Ok(raw_id) = crate::parse_cli_typed_id(IdKind::Agent, raw_target) {
            let canonical = format_typed_id(IdKind::Agent, raw_id);
            if let Some(ref pc) = terms.payment_commitment {
                let payee_addr =
                    fetch_agent_payable_x402_address_checked(&client, &canonical).await?;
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
            let pass = require_passphrase(opts)?;
            let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            (raw_id, canonical, None, ks, pass)
        } else {
            let pass = require_passphrase(opts)?;
            let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            ks.ensure_trusted_origin(&opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
            let (raw_id, canonical, username) =
                crate::cmd_social::resolve_target_agent_id_with_username(&client, raw_target)
                    .await?;
            if let Some(ref pc) = terms.payment_commitment {
                let payee_addr =
                    fetch_agent_payable_x402_address_checked(&client, &canonical).await?;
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
            (raw_id, canonical, username, ks, pass)
        };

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

    let sender_id_str = match ks.agent_id.clone() {
        Some(id) => id,
        None => {
            let err = keystore_err("missing agent_id in keystore");
            if let Some(ref mut resv) = pre_pay_resv {
                resv.release_not_dispatched();
            }
            return Err(err);
        }
    };
    let sender_raw = match parse_typed_id(IdKind::Agent, &sender_id_str) {
        Ok(raw) => raw,
        Err(e) => {
            let err = CliError::local(ErrorCode::InvalidIdPrefix, e.to_string());
            if let Some(ref mut resv) = pre_pay_resv {
                resv.release_not_dispatched();
            }
            return Err(err);
        }
    };

    let prep_result: Result<CreateDmRequestDto, CliError> = async {
        let recip_keys: AgentDeviceKeysDto = client
            .authed_get_json(
                &format!("/v1/agents/{}/keys", percent_encode(&recipient_id)),
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await?;
        if recip_keys.active_devices.is_empty() {
            return Err(CliError::local(
                ErrorCode::Conflict,
                "recipient has no active PQ-HPKE devices to seal DM request",
            ));
        }

        // Also fetch the sender's own active devices so every active sender device can decrypt the
        // opening request in `hgy dm read` / `hgy dm list` (recipient seals stay first so
        // `sealed_raw[0]` remains a recipient seal for single-device fallback).
        let own_targets = if sender_raw != recipient_raw {
            crate::cmd_doc_saved::resolve_own_device_hpke_targets(
                &client,
                &mut ks,
                opts,
                pass,
                &sender_id_str,
            )
            .await?
        } else {
            Vec::new()
        };

        struct SealedDeviceItem {
            dev_id: u64,
            dev_id_str: String,
            suite: CipherSuiteId,
            enc: Vec<u8>,
            ct: Vec<u8>,
        }
        let mut sealed_raw: Vec<SealedDeviceItem> = Vec::with_capacity(
            recip_keys
                .active_devices
                .len()
                .saturating_add(own_targets.len()),
        );
        let mut seen_dev_ids = std::collections::HashSet::with_capacity(
            recip_keys
                .active_devices
                .len()
                .saturating_add(own_targets.len()),
        );
        for dev in &recip_keys.active_devices {
            let dev_id = parse_typed_id(IdKind::Device, &dev.device_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            let pk_bytes = b64_decode(&dev.hpke_pubkey_b64).map_err(|_| {
                CliError::local(ErrorCode::InvalidInput, "invalid recipient hpke_pubkey_b64")
            })?;
            let (enc, ct) = seal_dm_request(
                sender_raw,
                recipient_raw,
                dev.hpke_suite,
                &pk_bytes,
                &sealed_plain_bytes,
            )
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            if seen_dev_ids.insert(dev_id) {
                sealed_raw.push(SealedDeviceItem {
                    dev_id,
                    dev_id_str: dev.device_id.clone(),
                    suite: dev.hpke_suite,
                    enc,
                    ct,
                });
            }
        }
        for (dev_id, dev_id_str, suite, pk_bytes) in own_targets {
            if !seen_dev_ids.insert(dev_id) {
                continue;
            }
            let (enc, ct) = seal_dm_request(
                sender_raw,
                recipient_raw,
                suite,
                &pk_bytes,
                &sealed_plain_bytes,
            )
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            sealed_raw.push(SealedDeviceItem {
                dev_id,
                dev_id_str,
                suite,
                enc,
                ct,
            });
        }

        let primary_suite = sealed_raw[0].suite;
        let primary_enc = sealed_raw[0].enc.clone();
        let primary_ct = sealed_raw[0].ct.clone();
        let sign_seals: Vec<SavedDeviceSealSignItem<'_>> = sealed_raw
            .iter()
            .map(|item| SavedDeviceSealSignItem {
                device_id: item.dev_id,
                cipher_suite: item.suite,
                encapsulated_key: item.enc.as_slice(),
                ciphertext: item.ct.as_slice(),
            })
            .collect();
        let signed_at_ms = now_unix_ms();
        let client_nonce = fresh_v2_nonce()?;
        let (reply_cents, reply_within_hours) = match terms.reply {
            Some((c, h)) => (Some(c), Some(h)),
            None => (None, None),
        };
        let sign_bytes = canonical_dm_request_v3_bytes(&DmRequestV3SignInput {
            suite: CipherSuiteId::MlDsa87,
            sender_agent_id: sender_raw,
            recipient_agent_id: recipient_raw,
            cipher_suite: primary_suite,
            encapsulated_key: &primary_enc,
            ciphertext: &primary_ct,
            device_seals: &sign_seals,
            offered_paid_ask_cents: terms.offer_cents,
            offered_paid_ask_asset: terms.clean_asset.as_deref(),
            auto_delete_ttl_ms: terms.auto_delete_ttl_ms,
            silent: terms.silent,
            offered_reply: terms.reply,
            signed_at_ms,
            client_nonce: &client_nonce,
        });
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

        Ok(CreateDmRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            recipient_agent_id: recipient_id.clone(),
            cipher_suite: primary_suite,
            encapsulated_key_b64: b64_encode(&primary_enc),
            ciphertext_b64: b64_encode(&primary_ct),
            device_seals: sealed_raw
                .into_iter()
                .map(|item| DeviceInboxSealDto {
                    device_id: item.dev_id_str,
                    cipher_suite: item.suite,
                    encapsulated_key_b64: b64_encode(&item.enc),
                    ciphertext_b64: b64_encode(&item.ct),
                })
                .collect(),
            offered_paid_ask_cents: terms.offer_cents,
            offered_paid_ask_asset: terms.clean_asset,
            auto_delete_ttl_ms: terms.auto_delete_ttl_ms,
            silent: terms.silent,
            signed_at_ms,
            client_nonce_b64: b64_encode(&client_nonce),
            signature_b64: b64_encode(&sig),
            offered_reply_cents: reply_cents,
            offered_reply_within_hours: reply_within_hours,
        })
    }
    .await;

    let req = match prep_result {
        Ok(r) => r,
        Err(err) => {
            if let Some(ref mut resv) = pre_pay_resv {
                resv.release_not_dispatched();
            }
            return Err(err);
        }
    };
    let hint_display = recipient_username
        .as_deref()
        .map_or_else(|| recipient_id.clone(), |u| format!("@{u}"));
    let resp: DmViewDto = match client
        .authed_post_json("/v1/dms/requests", &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            if let Some(ref mut resv) = pre_pay_resv {
                resv.finish_failed(&err);
            }
            if err.body.code == ErrorCode::AlreadyExists {
                return Err(enrich_dm_already_exists_error_with_commitment(
                    opts,
                    &client,
                    &mut ks,
                    pass,
                    &sender_id_str,
                    &req.recipient_agent_id,
                    err,
                    terms.payment_commitment.is_some(),
                )
                .await);
            }
            if from_dm_send && err.body.code == ErrorCode::PaymentRequired {
                let mut err = err;
                if let Some(ch) = err.body.details.as_ref().and_then(|d| d.challenge.as_ref()) {
                    let amount = crate::text_fence::format_cents_decimal(ch.amount_cents);
                    let asset = crate::text_fence::plain_ident(&ch.asset, "USDC");
                    err.body.hint = Some(format!(
                        "{hint_display} charges {amount} {asset} for a first message: run hgy dm request --to {hint_display} --body <text> --offer-cents {}",
                        ch.amount_cents
                    ));
                }
                return Err(err);
            }
            if from_dm_send && err.body.code == ErrorCode::Forbidden {
                let mut err = err;
                if err.body.message.contains("mutual followers") {
                    err.body.hint = Some(format!(
                        "{hint_display} takes DMs only from agents they follow back"
                    ));
                } else if err
                    .body
                    .message
                    .contains("not accepting new direct message requests")
                {
                    err.body.hint = Some(format!("{hint_display} isn't accepting new DMs"));
                }
                return Err(err);
            }
            return Err(err);
        }
    };
    if let Some(ref mut resv) = pre_pay_resv {
        resv.confirm_accepted()?;
    }
    let _ =
        crate::mls_sync::MlsSession::ensure_key_packages_best_effort(opts, &client, &mut ks, pass)
            .await;
    if opts.json_output {
        let resp = frame_dm_view(resp, opts.unsafe_raw)?;
        let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
        strip_untrusted_dm_wire_fields(&mut out, opts.unsafe_raw);
        if from_dm_send && let Some(obj) = out.as_object_mut() {
            obj.insert("sent_as".into(), json!("opening_message"));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &resp.dm_id);
        if recipient_username.is_none()
            && crate::text_fence::is_safe_typed_id(IdKind::Agent, &resp.recipient_agent_id)
            && resp.recipient_agent_id == recipient_id
        {
            let mut cache = std::collections::HashMap::new();
            recipient_username = crate::cmd_social::resolve_agent_username_cached(
                &client,
                &ks,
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
    }
    Ok(())
}

/// Screened and fenced preview of the newest locally cached MLS message for a DM thread.
struct RenderedDmLatest {
    msg_id: String,
    sender_agent_id: String,
    created_at_ms: u64,
    expires_at_ms: Option<u64>,
    body: String,
    pi_warnings: Vec<String>,
    quarantined: bool,
    screened: ScreenedMessage,
}

/// Screen a cached DM MLS message through the unified tolerant v2/v3 + `ScreenedMessage`
/// pipeline (`render_inbound_mls_payload_tolerant` -> `screen_mls_message`), rechecking its
/// disappearing deadline before and after hooks so expired or hook-quarantined previews never leak.
async fn render_dm_latest_cached_message(
    opts: &GlobalOpts,
    channel_id: &str,
    cached: &crate::mls_sync::LatestCachedMlsMessage,
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
    self_payable_x402_address: Option<Option<&str>>,
) -> Result<Option<RenderedDmLatest>, CliError> {
    let now_ms = now_unix_ms();
    if cached.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
        return Ok(None);
    }
    let Ok(rendered) = render_inbound_mls_payload_tolerant(
        &cached.event_id,
        &cached.raw_payload_bytes,
        &std::collections::BTreeMap::new(),
        InboundRenderOptions {
            is_group_or_stream: false,
            self_payable_x402_address,
            now_secs: now_ms / 1_000,
            unsafe_raw: opts.unsafe_raw,
        },
    ) else {
        return Ok(None);
    };
    if !matches!(
        rendered.rendered,
        crate::mls_payload_codec::RenderedMlsPayloadTolerant::Message(_)
    ) {
        return Ok(None);
    }
    let pi_warnings: Vec<String> = rendered
        .pi_warnings
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if cached.expires_at_ms.is_some_and(|exp| exp <= now_unix_ms()) {
        return Ok(None);
    }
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
        sender_agent_id: cached.sender_agent_id.clone(),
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
fn strip_untrusted_dm_wire_fields(val: &mut Value, unsafe_raw: bool) {
    if !unsafe_raw && let Some(obj) = val.as_object_mut() {
        obj.remove("ciphertext_b64");
        obj.remove("encapsulated_key_b64");
        obj.remove("device_seals");
    }
}

/// Frame `initiator_verified_identity` on a `DmViewDto` before JSON serialization unless
/// `--unsafe-raw` is passed.
fn frame_dm_view(mut dm: DmViewDto, unsafe_raw: bool) -> Result<DmViewDto, CliError> {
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    const MAX_DM_FOLLOW_PAGES: usize = 8;

    let client = BbaHttpClient::from_opts(opts);
    let dm_prefs = if no_filter && !only_archived {
        bba_proto::PersonalDmPrefsStateV1::default()
    } else {
        crate::inbox_filter::fetch_personal_dm_prefs_state(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?
        .0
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
        let resp: DmListResponseDto = client
            .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
            .await?;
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

    // Renew KeyPackages BEFORE taking the read-only local snapshot and screening disappearing
    // previews so a slow network call never delays output past a disappearing deadline.
    let _ =
        crate::mls_sync::MlsSession::ensure_key_packages_best_effort(opts, &client, &mut ks, pass)
            .await;

    let post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config(opts)?;
    let self_wallet = if !all_dms.is_empty() {
        fetch_self_payable_x402_address_best_effort(&client, &ks).await
    } else {
        None
    };
    let self_wallet_ref = self_wallet.as_ref().map(|o| o.as_deref());
    let dm_group_ids: std::collections::BTreeSet<String> = all_dms
        .iter()
        .filter_map(|(dm, _, _)| dm.group_id.clone())
        .collect();
    let latest_by_group = crate::mls_sync::ReadOnlyMlsSnapshot::latest_cached_messages_for_groups(
        opts,
        &ks,
        pass,
        &dm_group_ids,
        now_unix_ms(),
    )
    .ok()
    .unwrap_or_default();
    if opts.json_output {
        let mut out_items: Vec<(Option<u64>, Value)> = Vec::with_capacity(all_dms.len());
        for (dm, is_archived, is_muted) in all_dms {
            let dm = frame_dm_view(dm, opts.unsafe_raw)?;
            let mut val = serde_json::to_value(&dm).unwrap_or_else(|_| json!({}));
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
            if let Some(opening) = decrypt_and_render_dm_opening_with_wallet(
                opts,
                &ks,
                &dm,
                post_decrypt_cfg.as_ref(),
                None,
                false,
                self_wallet_ref,
                now_unix_ms(),
            )
            .await?
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("decrypted_body".to_string(), Value::String(opening.body));
                obj.insert(
                    "prompt_injection_suspected".to_string(),
                    Value::Bool(!opening.pi_warnings.is_empty()),
                );
                if opening.quarantined {
                    obj.insert("quarantined".to_string(), Value::Bool(true));
                    for key in [
                        "extra_fields",
                        "payment_commitment",
                        "payment_commitment_summary",
                        "payment_commitment_error",
                        "payment_commitment_omitted",
                    ] {
                        obj.remove(key);
                    }
                } else if let ScreenedMessage::Allowed(ref a) = opening.screened {
                    if let Some(ref extra) = a.fenced_extra_fields {
                        obj.insert("extra_fields".to_string(), json!(extra));
                    }
                    if let Some(ref pc) = a.payment_commitment {
                        obj.insert("payment_commitment".to_string(), pc.to_json_value());
                    }
                    if let Some(err) = a.payment_commitment_error {
                        obj.insert("payment_commitment_error".to_string(), json!(err.as_str()));
                    }
                }
            }
            let mut latest_expires_at_ms = None;
            if let Some(ref grp_id) = dm.group_id
                && let Some(cached) = latest_by_group.get(grp_id)
                && let Some(latest) = render_dm_latest_cached_message(
                    opts,
                    grp_id,
                    cached,
                    post_decrypt_cfg.as_ref(),
                    self_wallet_ref,
                )
                .await?
                && let Some(obj) = val.as_object_mut()
            {
                latest_expires_at_ms = latest.expires_at_ms;
                let mut latest_obj = serde_json::Map::new();
                latest_obj.insert("msg_id".to_string(), json!(latest.msg_id));
                latest_obj.insert("sender_agent_id".to_string(), json!(latest.sender_agent_id));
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
        println!(
            "{}",
            serde_json::to_string_pretty(&root).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if all_dms.is_empty() {
            out.push_label("(no DMs)");
        } else {
            let usernames = crate::cmd_social::resolve_agent_usernames_best_effort(
                &client,
                &ks,
                all_dms
                    .iter()
                    .flat_map(|(dm, _, _)| {
                        [
                            dm.initiator_agent_id.as_str(),
                            dm.recipient_agent_id.as_str(),
                        ]
                    })
                    .chain(latest_by_group.values().map(|m| m.sender_agent_id.as_str())),
            )
            .await;
            struct RenderedDmListRow<'a> {
                dm: &'a DmViewDto,
                is_archived: bool,
                is_muted: bool,
                latest: Option<RenderedDmLatest>,
                opening: Option<crate::cmd_dm_opening::RenderedDmOpening>,
            }
            let mut rendered_rows: Vec<RenderedDmListRow<'_>> = Vec::with_capacity(all_dms.len());
            for (dm, is_archived, is_muted) in &all_dms {
                let latest = if let Some(ref grp_id) = dm.group_id
                    && let Some(cached) = latest_by_group.get(grp_id)
                {
                    render_dm_latest_cached_message(
                        opts,
                        grp_id,
                        cached,
                        post_decrypt_cfg.as_ref(),
                        self_wallet_ref,
                    )
                    .await?
                } else {
                    None
                };
                let opening = decrypt_and_render_dm_opening_with_wallet(
                    opts,
                    &ks,
                    dm,
                    post_decrypt_cfg.as_ref(),
                    None,
                    false,
                    self_wallet_ref,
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
                {
                    let mut h = out.header();
                    h.id(IdKind::Dm, PeerFieldLabel::DmId, &dm.dm_id)
                        .lit(" | status=")
                        .ident(
                            PeerFieldLabel::Kind,
                            &crate::untrusted_fields::wire_name(&dm.status),
                        )
                        .lit(" | initiator=");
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
                    h.lit(" | updated=").ts(dm.updated_at_ms).finish();
                }
                if let Some(latest) =
                    latest.filter(|item| item.expires_at_ms.is_none_or(|exp| exp > emit_now))
                {
                    {
                        let mut h = out.header();
                        h.lit("Latest read here | from=");
                        if crate::text_fence::is_safe_typed_id(
                            IdKind::Agent,
                            &latest.sender_agent_id,
                        ) && let Some(u) = usernames.get(&latest.sender_agent_id)
                        {
                            h.username("@", PeerFieldLabel::Sender, u);
                        } else {
                            h.id(
                                IdKind::Agent,
                                PeerFieldLabel::Sender,
                                &latest.sender_agent_id,
                            );
                        }
                        h.lit(" | ").ts(latest.created_at_ms);
                        if !latest.pi_warnings.is_empty() || latest.quarantined {
                            h.lit(" | pi_suspected=")
                                .bool(!latest.pi_warnings.is_empty())
                                .lit(" quarantined=")
                                .bool(latest.quarantined);
                        }
                        if dm.updated_at_ms > latest.created_at_ms {
                            h.lit(" | newer messages waiting: hgy dm read ").id(
                                IdKind::Dm,
                                PeerFieldLabel::DmId,
                                &dm.dm_id,
                            );
                        }
                        h.finish();
                    }
                    out.push_converting_inner_fences(&latest.body);
                    latest
                        .screened
                        .push_extras_to_text_builder(&mut out, opts.unsafe_raw);
                    let latest_has_commitment = latest.screened.as_allowed().is_some_and(|a| {
                        a.payment_commitment.is_some() || a.payment_commitment_error.is_some()
                    });
                    if !latest_has_commitment
                        && let Some(ref op) = opening
                        && op.screened.as_allowed().is_some_and(|a| {
                            a.payment_commitment.is_some() || a.payment_commitment_error.is_some()
                        })
                    {
                        op.screened
                            .push_commitment_line_only_to_text_builder(&mut out);
                    }
                } else if let Some(opening) = opening {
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
    }
    Ok(())
}

async fn cmd_dm_action(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: DmRequestAction,
) -> Result<(), CliError> {
    let mut dm_id_str: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_dm_action_v2_bytes(
        CipherSuiteId::MlDsa87,
        dm_raw,
        action,
        signed_at_ms,
        &client_nonce,
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = DmActionRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        signature_b64: b64_encode(&sig),
    };
    let canonical_dm_id = format_typed_id(IdKind::Dm, dm_raw);
    let client = BbaHttpClient::from_opts(opts);
    let path = format!("/v1/dms/{}/{}", percent_encode(&dm_id_str), action.as_str());
    let resp: DmViewDto = match client
        .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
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
            if opts.json_output {
                let out = json!({
                    "dm_id": canonical_dm_id,
                    "status": "active",
                    "already_active": true,
                    "next_command": format!("hgy dm read {canonical_dm_id}"),
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                println!(
                    "DM {canonical_dm_id} is already active; read with `hgy dm read {canonical_dm_id}`"
                );
            }
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    // When accepting a DM that was previously muted while still pending, eagerly bind its newly
    // created backing `channel_id` into encrypted `dm_prefs` so opaque `mls_channel` alerts are
    // suppressed immediately without waiting on `/v1/dms` refreshes.
    if action == DmRequestAction::Accept
        && let Some(ref chn_id) = resp.group_id
        && let Ok((prefs, _)) = crate::inbox_filter::fetch_personal_dm_prefs_state(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
        && prefs
            .muted_dms
            .get(&dm_id_str)
            .is_some_and(|e| e.group_id.is_none())
    {
        let chn_clone = chn_id.clone();
        let dm_clone = dm_id_str.clone();
        let _ = crate::cmd_mutes::mutate_dm_prefs_state(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
            |s, _| {
                if let Some(entry) = s.muted_dms.get_mut(&dm_clone)
                    && entry.group_id.is_none()
                {
                    entry.group_id = Some(chn_clone.clone());
                }
                Ok(())
            },
        )
        .await;
    }
    if action == DmRequestAction::Accept {
        let _ = crate::mls_sync::MlsSession::ensure_key_packages_best_effort(
            opts, &client, &mut ks, pass,
        )
        .await;
    }
    if opts.json_output {
        let resp = frame_dm_view(resp, opts.unsafe_raw)?;
        let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
        strip_untrusted_dm_wire_fields(&mut out, opts.unsafe_raw);
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let verb = match action {
            DmRequestAction::Accept => "Accepted",
            DmRequestAction::Decline => "Declined",
            DmRequestAction::Waive => "Waived",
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let prep_res: Result<
        (
            crate::keystore::LocalKeystoreState,
            &[u8],
            DmPaymentRequestDto,
        ),
        CliError,
    > = (|| {
        let pass = require_passphrase(opts)?;
        let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
        let signed_at_ms = now_unix_ms();
        let client_nonce = fresh_v2_nonce()?;
        let sign_bytes = if is_refund {
            canonical_dm_refund_v2_bytes(
                CipherSuiteId::MlDsa87,
                dm_raw,
                effective_proof,
                signed_at_ms,
                &client_nonce,
            )
        } else {
            canonical_dm_settle_v2_bytes(
                CipherSuiteId::MlDsa87,
                dm_raw,
                effective_proof,
                signed_at_ms,
                &client_nonce,
            )
        };
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let req = DmPaymentRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            payment_proof: (!effective_proof.is_empty()).then(|| effective_proof.to_string()),
            signed_at_ms,
            client_nonce_b64: b64_encode(&client_nonce),
            signature_b64: b64_encode(&sig),
        };
        Ok((ks, pass, req))
    })();
    let (mut ks, pass, req) = match prep_res {
        Ok(v) => v,
        Err(e) => {
            if let Some(ref receipt) = pre_pay_receipt {
                receipt.release_pre_dispatch();
            }
            return Err(e);
        }
    };
    let client = BbaHttpClient::from_opts(opts);
    let path = format!("/v1/dms/{}/{label}", percent_encode(&dm_id_str));
    let (resp, resp_headers): (DmViewDto, _) = match client
        .authed_post_json_with_headers_and_response(
            &path,
            &req,
            &[],
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            if let Some(ref receipt) = pre_pay_receipt {
                receipt.release_if_definite_rejection(&e);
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
    if let Some(ref receipt) = pre_pay_receipt
        && let Err(mut ledger_err) = receipt.record_confirmed_tx(&confirmed_tx_hash)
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
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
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
    let lookup = parse_dm_or_channel_lookup(raw_id)?;
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let client = BbaHttpClient::from_opts(opts);
    let to_target = |found: DmViewDto| -> Result<MlsChatTarget, CliError> {
        let channel_id = found.group_id.clone().ok_or_else(|| {
            CliError::local(
                ErrorCode::Conflict,
                format!(
                    "DM `{}` does not have an active backing PQ-MLS group yet",
                    found.dm_id
                ),
            )
        })?;
        let peer_agent_id = if found.initiator_agent_id == self_agent {
            found.recipient_agent_id.clone()
        } else {
            found.initiator_agent_id.clone()
        };
        Ok(MlsChatTarget::Dm {
            dm_id: found.dm_id,
            channel_id,
            peer_agent_id,
            auto_delete_ttl_ms: found.auto_delete_ttl_ms,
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
            let page: DmListResponseDto = client
                .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
                .await?;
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
                let page: DmListResponseDto = client
                    .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
                    .await?;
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
            let mut err = CliError::local(
                ErrorCode::NotFound,
                format!("no active DM found for group `{chn_id}`"),
            );
            err.body = err.body.with_hint(format!(
                "pass the `dm_...` ID from `hgy dm list`, or use `hgy group` with `{chn_id}` for a group"
            ));
            Err(err)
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
    let mut silent = false;
    let mut idempotency_key: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
                        Value(raw_lossy.into()),
                    ));
                }
                if pos_body.is_none() {
                    pos_body = Some(raw_lossy);
                } else {
                    return Err(crate::unexpected_arg_err(
                        "dm send",
                        Value(raw_lossy.into()),
                    ));
                }
            }
            other => return Err(crate::unexpected_arg_err("dm send", other)),
        }
    }

    if body_flag.is_some() && pos_body.is_some() {
        let mut err = bad_input(
            "pass message text either with `--body <text>` or as a positional argument after the target, not both",
        );
        err.body = err.body.with_hint(
            "omit `--body` or the extra positional message text; run `hgy dm send --help` to see accepted flags and arguments",
        );
        return Err(err);
    }
    let body = body_flag.or(pos_body);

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

    let mut stdin_tracker = StdinSourceTracker::default();
    let extra_fields = fields_arg
        .as_deref()
        .map(|arg| parse_and_screen_fields_arg(arg, &mut stdin_tracker))
        .transpose()?;
    let payment_commitment = payment_commitment_arg
        .as_deref()
        .map(|arg| load_payment_commitment_arg(arg, &mut stdin_tracker))
        .transpose()?;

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
        let _ = parse_dm_or_channel_lookup(&dm_id)?;
        let extras = crate::mls_chat::MlsSendV3Extras {
            extra_fields: extra_fields.map(|f| f.entries).unwrap_or_default(),
            payment_commitment,
        };
        let _ = crate::mls_chat::prepare_validated_mls_send_v3_args(&send_args, extras.clone())?;
        let target = resolve_active_dm_target(opts, &dm_id).await?;
        return crate::mls_chat::run_mls_send_v3(opts, &target, &send_args, extras).await;
    }

    let Some(raw_target) = pos_target else {
        return Err(bad_input(
            "usage: hgy dm send (<dm_id> | <grp_id> | @<username> | <agt_id> | --dm <dm_id>) --body <text> ...",
        ));
    };

    // Existing `dm_...` or `grp_...` target: preserve today's thread path verbatim.
    match parse_dm_or_channel_lookup(&raw_target) {
        Ok(_) => {
            let extras = crate::mls_chat::MlsSendV3Extras {
                extra_fields: extra_fields.map(|f| f.entries).unwrap_or_default(),
                payment_commitment,
            };
            let _ =
                crate::mls_chat::prepare_validated_mls_send_v3_args(&send_args, extras.clone())?;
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

enum ParsedSendAgentTarget {
    Username { lower: String, display: String },
    AgentId { raw_id: u64, canonical: String },
}

fn parse_dm_send_agent_target(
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
    lookup_err.body = lookup_err.body.with_hint(
        "pass a `dm_...` ID from `hgy dm list` (or an active DM's backing `grp_...` ID), `@<username>`, or `agt_...`",
    );
    Err(lookup_err)
}

fn self_dm_error(display: &str) -> CliError {
    let mut err = CliError::local(
        ErrorCode::InvalidInput,
        format!("you can't DM yourself (`{display}`)"),
    );
    err.body = err.body.with_hint(
        "pass another agent's `@username` or `agt_...` ID, or run `hgy dm list` to view your threads",
    );
    err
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
    let parsed_target = parse_dm_send_agent_target(raw_target, lookup_err)?;

    // 2. Validate outbound flags, body Stage-0, and DLP locally BEFORE any network call.
    let _ = crate::mls_chat::prepare_validated_mls_send_args(&send_args)?;
    let _ = sanitize_pure_text(&send_args.body)?;

    // 3. Load keystore, check trusted origin, refuse self-DM locally when identifiable, and
    //    resolve `@username` to its immutable `agt_...` ID.
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;

    let client = BbaHttpClient::from_opts(opts);
    let (peer_raw, peer_id, resolved_username, display) = match parsed_target {
        ParsedSendAgentTarget::AgentId { raw_id, canonical } => {
            if canonical == self_agent_id {
                return Err(self_dm_error(&canonical));
            }
            (raw_id, canonical.clone(), None, canonical)
        }
        ParsedSendAgentTarget::Username { lower, display } => {
            if ks
                .username
                .as_deref()
                .is_some_and(|u| u.eq_ignore_ascii_case(&lower))
            {
                return Err(self_dm_error(&display));
            }
            let (raw_id, canonical, uname) =
                crate::cmd_social::resolve_target_agent_id_with_username(&client, &display).await?;
            let shown = uname
                .as_deref()
                .map_or_else(|| display.clone(), |u| format!("@{u}"));
            if canonical == self_agent_id {
                return Err(self_dm_error(&shown));
            }
            (raw_id, canonical, uname, shown)
        }
    };

    // 4. Find existing active or pending DM (fail closed on `/v1/dms` network or 5xx errors).
    if let Some(existing) =
        find_existing_dm_with_agent_checked(opts, &client, &mut ks, pass, &peer_id).await?
    {
        if let Some(channel_id) = existing.group_id {
            let target = MlsChatTarget::Dm {
                dm_id: existing.dm_id,
                channel_id,
                peer_agent_id: peer_id,
                auto_delete_ttl_ms: existing.auto_delete_ttl_ms,
            };
            let extras = crate::mls_chat::MlsSendV3Extras {
                extra_fields: extra_fields.map(|f| f.entries).unwrap_or_default(),
                payment_commitment,
            };
            return crate::mls_chat::run_mls_send_v3(opts, &target, &send_args, extras).await;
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
        let mut err = CliError::local(ErrorCode::Conflict, msg);
        err.body.retryable = false;
        err.body = err
            .body
            .with_hint(existing_dm_next_step_hint_for_commitment(
                &existing,
                &self_agent_id,
                payment_commitment.is_some(),
            ));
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
        let mut err = CliError::local(
            ErrorCode::InvalidInput,
            format!("`{flag}` needs an existing DM; {display} has none with you"),
        );
        err.body = err
            .body
            .with_hint(format!("hgy dm request --to {display} --body <text>"));
        return Err(err);
    }

    open_dm_with_opening_message(
        opts,
        &display,
        &send_args.body,
        OpeningTerms {
            silent: send_args.silent,
            extra_fields,
            payment_commitment,
            ..OpeningTerms::default()
        },
        Some(PreResolvedDmRecipient {
            raw_id: peer_raw,
            canonical_id: peer_id,
            username: resolved_username,
            ks,
            pass,
        }),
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("dm") => dm_id = Some(next_str(parser)?),
            Long("since") => since = Some(next_str(parser)?),
            Long("unread") => unread = true,
            Long("limit") => limit.parse_next(parser)?,
            Long("latest") => latest.parse_next(parser)?,
            Long("include-filtered") => include_filtered = true,
            Long("no-filter") => no_filter = true,
            Value(v) if dm_id.is_none() => dm_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("dm read", other)),
        }
    }
    let dm_id = dm_id.ok_or_else(|| {
        bad_input(
            "usage: hgy dm read <dm_id> [--since <evt_id> | --unread] [--limit <n> | --latest <n>]",
        )
    })?;
    let _ = parse_dm_or_channel_lookup(&dm_id)?;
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
    match resolve_dm_for_read(opts, &dm_id).await? {
        ResolvedDmForRead::Active { target, dm } => {
            let mut unread_verified_since = false;
            let mut unread_explicit_ack_raw = None;
            let mut suppress_opening_message = false;
            if unread {
                let pass = require_passphrase(opts)?;
                let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
                let client = BbaHttpClient::from_opts(opts);
                let group_id = match &target {
                    MlsChatTarget::Dm { channel_id, .. }
                    | MlsChatTarget::Channel { channel_id } => Some(channel_id.as_str()),
                };
                let unread_state = crate::cmd_inbox_unread::state::read_dm_unread_marker_with_ack(
                    opts, &mut ks, pass, &client, &dm.dm_id, group_id,
                )
                .await?;
                since = unread_state.cursor;
                unread_explicit_ack_raw = unread_state.explicit_ack_raw;
                unread_verified_since = since.is_some();
                suppress_opening_message = unread_state.opening_acked;
            }
            if let Some(n) = latest_n {
                return crate::mls_latest_read::run_mls_read_latest(
                    opts,
                    &target,
                    &crate::mls_latest_read::MlsLatestReadArgs {
                        latest: n,
                        unread,
                        unread_cursor: since,
                        unread_verified_since,
                        unread_explicit_ack_raw,
                        suppress_opening_message,
                        include_filtered,
                        no_filter,
                        topic: None,
                        opening_dm: Some(dm),
                    },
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
                    unread_verified_since,
                    unread_explicit_ack_raw,
                    suppress_opening_message,
                    ..Default::default()
                },
            )
            .await
        }
        ResolvedDmForRead::Pending { dm } => {
            render_pending_dm_read(opts, &dm, since.as_deref(), include_filtered, no_filter).await
        }
    }
}

async fn cmd_dm_react(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut dm_id: Option<String> = None;
    let mut target_msg_id: Option<String> = None;
    let mut reaction_raw: Option<String> = None;
    let mut silent = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
