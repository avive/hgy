//! Channel join-request queue CLI handlers (`hgy group join-request|join-requests|approve-join|decline-join`),
//! enforcing PQ-HPKE multi-device admin sealing on join notes (owner-first dual sealing for payment
//! commitments) and `NonceFence` + prompt-injection scanning on review.

use crate::cli_app::{next_guarded_option_value, sign_request_with_device};
use crate::client::{ApiRequest, CliError, CliResultExt as _, percent_encode};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_social_stream::own_stream;
use crate::ctx::Ctx;
use crate::group_add::{AddAfterRequest, NextUpkeep, with_wait_hint};
use crate::group_invite_check::{remember_owner_of_requested, require_remembered_owner};
use crate::join_note::JoinNote;
use crate::key_check::names::NamedAgent;
use crate::key_check::recipients::{CheckedAgent, check_agent};
use crate::key_check::refusal;
use crate::key_check::signers::Signers;
use crate::mls_payload_codec::{
    InboundRenderOptions, prepare_sealed_opening_or_note_bytes,
    render_inbound_sealed_opening_or_note,
};
use crate::payment_commitment_cli::{
    CommitmentPrePayReservation, CommitmentSendCarrier, OutboundMetadataFields,
    fetch_agent_payable_x402_address_checked, fetch_self_payable_x402_address_best_effort,
    load_fields_and_commitment_async, payment_commitment_pre_send_terms,
    validate_commitment_against_carrier,
};
use crate::screened_message::{ScreenedBodyTarget, ScreenedMessage, screen_mls_message};
use crate::sender_statement::{self, SenderCheck, check_join_note, push_held_back_line};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, print_json};
use bba_crypto::{
    CHANNEL_JOIN_NOTE_HPKE_INFO, GroupTargetContext, HpkePublicKey, JoinRequestContext,
    ParsedGroupInviteSecret, PqHpkeBox, channel_join_note_aead_aad, is_group_invite_secret_prefix,
    parse_group_invite_secret,
};
use bba_proto::{
    CreateGroupJoinRequestDto, DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote,
    DeviceInboxSealDto, ErrorCode, GroupDirectoryCardDto, GroupDto, GroupJoinRequestsResponseDto,
    GroupPayMode, IdKind, JoinRequestResolution, MAX_JOIN_NOTE_BYTES, MAX_JOIN_NOTE_SEALS,
    MlsDecodedKind, PaymentCommitment, ResolveGroupJoinRequestDto,
    ResolveGroupJoinRequestResponseDto, SEALED_MESSAGE_V3_PREFIX, b64_encode,
    decode_sealed_opening_or_note, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn build_join_request_pre_send_fields(
    server_origin: &str,
    plain_note: &str,
    outbound_fields: Option<&OutboundMetadataFields>,
    payment_commitment: Option<&PaymentCommitment>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("server_origin".into(), json!(server_origin));
    obj.insert("note".into(), json!(plain_note));
    if let Some(f) = outbound_fields {
        obj.insert("extra".into(), f.pre_send_json.clone());
    }
    if let Some(pc) = payment_commitment {
        obj.insert(
            "payment_commitment".into(),
            payment_commitment_pre_send_terms(pc),
        );
    }
    Value::Object(obj)
}

/// Strictly shape-check and DLP-screen a channel invite link bearer token (`grpinv_<alnum/_/-`).
/// Never echoes the supplied value in any error message.
pub(crate) fn validate_channel_invite_token(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if is_group_invite_secret_prefix(trimmed) {
        return Err(bad_input(
            "expected an invite token (`grpinv_...`), got an invite secret (`grpsecn_...`); pass the token with `--invite-token` and the secret with `--invite-secret`",
        ));
    }
    scan_outbound_dlp(trimmed)?;
    let Some(suffix) = trimmed.strip_prefix("grpinv_") else {
        return Err(bad_input(
            "--invite-token must start with `grpinv_` and contain strictly ASCII token characters",
        ));
    };
    if suffix.len() < 4
        || trimmed.len() > 128
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(bad_input(
            "--invite-token has invalid syntax (expected `grpinv_<token>`, 10..=128 ASCII [0-9A-Za-z_-])",
        ));
    }
    Ok(trimmed.to_string())
}

/// Strictly parse and validate a group invite link secret (`grpsecn_...`) before any keystore load
/// or network request. The raw CLI string is held in [`Zeroizing`] and dropped immediately on
/// return; errors never echo the typed value.
pub(crate) fn validate_channel_invite_secret(
    raw: Zeroizing<String>,
) -> Result<ParsedGroupInviteSecret, CliError> {
    parse_group_invite_secret(raw.as_str()).map_err(|err| bad_input(err.to_string()))
}

pub(crate) async fn cmd_channel_join_request(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut invite_token: Option<String> = None;
    let mut note: Option<String> = None;
    let mut fields_arg: Option<String> = None;
    let mut payment_commitment_arg: Option<String> = None;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => {
                set_channel_arg(&mut channel, next_guarded_option_value(parser, "--group")?)?
            }
            Long("invite-token") => {
                invite_token = Some(next_guarded_option_value(parser, "--invite-token")?)
            }
            Long("note") => note = Some(next_guarded_option_value(parser, "--note")?),
            Long("fields") => fields_arg = Some(next_guarded_option_value(parser, "--fields")?),
            Long("payment-commitment") => {
                payment_commitment_arg =
                    Some(next_guarded_option_value(parser, "--payment-commitment")?)
            }
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group join-request", other)),
        }
    }
    let channel = channel.ok_or_else(|| bad_input("<grp_id> or --group <grp_id> required"))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    let canonical_channel = format_typed_id(IdKind::Channel, channel_raw);
    let invite_token = invite_token
        .as_deref()
        .map(validate_channel_invite_token)
        .transpose()?;
    if payment_commitment_arg.is_some() && note.is_none() {
        return Err(bad_input(
            "--note <text> is required when attaching --payment-commitment",
        ));
    }
    if fields_arg.is_some() && note.is_none() {
        return Err(bad_input(
            "--note <text> is required when attaching --fields",
        ));
    }

    let (outbound_fields, payment_commitment): (
        Option<OutboundMetadataFields>,
        Option<Zeroizing<PaymentCommitment>>,
    ) = load_fields_and_commitment_async(fields_arg, payment_commitment_arg).await?;

    let canonical_origin = crate::hooks_state::canonicalize_server_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e))?;
    let has_v3_payload = outbound_fields.is_some() || payment_commitment.is_some();

    let (clean_note, owner_sealed_bytes, admin_sealed_bytes) = match note {
        Some(raw) if has_v3_payload => {
            let extra = outbound_fields
                .as_ref()
                .map(|f| f.entries.as_slice())
                .unwrap_or(&[]);
            let (clean, owner_bytes) = prepare_sealed_opening_or_note_bytes(
                &raw,
                extra,
                payment_commitment.as_deref(),
                None,
            )?;
            let admin_bytes = if let Some(ref pc) = payment_commitment {
                let summary = pc.to_summary();
                let (_, bytes) =
                    prepare_sealed_opening_or_note_bytes(&raw, extra, None, Some(&summary))?;
                Some(Zeroizing::new(bytes))
            } else {
                None
            };
            (Some(clean), Some(Zeroizing::new(owner_bytes)), admin_bytes)
        }
        Some(raw) => {
            let clean = sanitize_pure_text(&raw)?;
            scan_outbound_dlp(&clean)?;
            (Some(clean), None, None)
        }
        None => (None, None, None),
    };

    // Without `--payment-commitment`, run `[pre_send]` strictly before loading the keystore or
    // touching the network so local policy refusals perform zero keystore/network I/O. With
    // `--payment-commitment`, payee address and card price checks precede `[pre_send]` and
    // `[pre_pay]`, and `[pre_send]` never receives the commitment signature.
    if let Some(ref plain_note) = clean_note
        && payment_commitment.is_none()
    {
        let hook_fields = build_join_request_pre_send_fields(
            &canonical_origin,
            plain_note,
            outbound_fields.as_ref(),
            None,
        );
        crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            "group join-request",
            &canonical_channel,
            hook_fields,
        )
        .await?;
        let _ = opts
            .pre_screened_unauthed_origin
            .set(canonical_origin.clone());
    }

    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&ctx.opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;

    let mut note = SealedJoinNote::default();
    let mut price_unknown_warning = false;

    if let Some(ref plain_note) = clean_note {
        let mut extra_headers: Vec<(&str, &str)> = Vec::new();
        if let Some(ref tok) = invite_token {
            extra_headers.push(("x-bba-invite-token", tok.as_str()));
        }
        let dir_path = format!(
            "/v1/groups/{}/directory?mode=facts_only&with=statements",
            percent_encode(&channel)
        );
        let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
        let dir: GroupDirectoryCardDto = ctx
            .client()
            .send(&ApiRequest::get(&dir_path).headers(&extra_headers), None)
            .await
            .and_then(|res| res.decode_json())
            .map_err(|mut e| {
                if invite_token.is_some() && e.body.code == ErrorCode::NotFound {
                    return link_not_found(e, &canonical_channel);
                }
                e.body.message = format!(
                    "cannot encrypt --note without group directory admin lookup (`{channel}`): {}",
                    e.body.message
                );
                if e.body.code == ErrorCode::NotFound {
                    cmd_globals.warn_if_omitted();
                    e.body.hint = Some(format!(
                        "for a followers-only stream, run `{}`",
                        cmd_globals.format_cmd("social stream join <@owner> --note \"...\"")
                    ));
                }
                e
            })?;

        // Seal a join-request note only to the group owner and admins named in the group's signed
        // roles statement, never to the server's untrusted `owner_and_admin_ids` list (design doc
        // 34 §5.2). Stop before looking up wallets, running payment hooks, or sending anything
        // when the card carries no valid signed roles statement.
        let in_force = crate::community_grant_join::verify_card_statements(
            channel_raw,
            dir.statements_b64.as_deref(),
        )
        .await?;
        let Some(roles) = in_force.and_then(|s| s.roles) else {
            return Err(crate::key_check::refusal::no_signed_roles(
                &canonical_channel,
            ));
        };
        require_remembered_owner(&mut ctx, &canonical_channel, &roles, "Nothing was sent.").await?;
        let roles_owner_id = format_typed_id(IdKind::Agent, roles.parsed.owner.agent_id);
        let mut admin_recipients: Vec<(String, Option<[u8; 48]>)> = vec![(
            roles_owner_id.clone(),
            Some(roles.parsed.owner.identity_hash),
        )];
        for admin in &roles.parsed.admins {
            let id = format_typed_id(IdKind::Agent, admin.agent.agent_id);
            if !admin_recipients.iter().any(|(existing, _)| existing == &id) {
                admin_recipients.push((id, Some(admin.agent.identity_hash)));
            }
        }

        if let Some(ref pc) = payment_commitment {
            let expected_price_cents = dir.pay_config.as_ref().and_then(|cfg| {
                (cfg.mode != GroupPayMode::Free && cfg.price_cents > 0).then_some(cfg.price_cents)
            });
            if expected_price_cents.is_none() {
                price_unknown_warning = true;
            }
            let owner_addr =
                fetch_agent_payable_x402_address_checked(ctx.client(), &roles_owner_id).await?;
            let now_secs = now_unix_ms() / 1_000;
            validate_commitment_against_carrier(
                pc,
                &CommitmentSendCarrier::group_join_request(expected_price_cents),
                owner_addr.as_deref(),
                now_secs,
            )?;

            let hook_fields = build_join_request_pre_send_fields(
                &canonical_origin,
                plain_note,
                outbound_fields.as_ref(),
                Some(pc),
            );
            crate::hooks_runtime::enforce_pre_send_hook(
                ctx.opts,
                "group join-request",
                &canonical_channel,
                hook_fields,
            )
            .await?;
            let _ = ctx
                .opts
                .pre_screened_unauthed_origin
                .set(canonical_origin.clone());

            // Refuse attaching a payment commitment when the caller already holds a live pass for
            // this group (permanent, waiting to start on approval, or unexpired subscription),
            // strictly after `[pre_send]` has allowed the request and before sealing, `[pre_pay]`
            // reservation, or sending anything.
            crate::join_commitments::check_no_live_group_pass_before_join_commitment(
                &mut ctx,
                &canonical_channel,
                invite_token.is_some(),
                now_unix_ms(),
            )
            .await?;
        }

        // Seal to the signed group owner FIRST, then signed admins (up to 16 device seals,
        // bounded by the 64 KiB aggregate server limit) so the group owner receives the commitment
        // (or note) and non-owner admins receive the signature-free summary when a payment
        // commitment is present.
        let owner_payload: &[u8] = owner_sealed_bytes
            .as_deref()
            .map_or(plain_note.as_bytes(), Vec::as_slice);
        let admin_payload: &[u8] = admin_sealed_bytes
            .as_deref()
            .or(owner_sealed_bytes.as_deref())
            .map_or(plain_note.as_bytes(), Vec::as_slice);
        note = seal_join_note_to_recipients(
            &mut ctx,
            &canonical_channel,
            &self_agent_id,
            &admin_recipients,
            owner_payload,
            admin_payload,
            payment_commitment.is_some(),
        )
        .await?;
    }
    let mut req = CreateGroupJoinRequestDto {
        invite_token,
        sealed_note_seals: std::mem::take(&mut note.seals),
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &GroupTargetContext {
            channel_id: channel_raw,
        },
    )?;
    sender_statement::sign_join_request(&ctx.ks, &mut req, channel_raw)?;

    let mut reservation = if let Some(ref pc) = payment_commitment {
        Some(
            CommitmentPrePayReservation::reserve(
                ctx.opts,
                "group join-request",
                &canonical_channel,
                pc,
            )
            .await?,
        )
    } else {
        None
    };

    // The admin that approves adds this device at once, and needs its KeyPackages for that.
    let _ = crate::mls_sync::MlsSession::ensure_key_packages_best_effort(&mut ctx).await;

    if let Some(ref mut res) = reservation {
        res.mark_dispatch_started();
    }
    let resp: Value = match ctx
        .post_json(
            &format!(
                "/v1/groups/{}/join-requests?with=statements",
                percent_encode(&channel)
            ),
            &req,
        )
        .await
    {
        Ok(resp) => {
            if let Some(ref mut res) = reservation {
                res.confirm_accepted_async().await?;
            }
            if let Some(ref pc) = payment_commitment
                && let Ok(amount_atomic) = pc.value.parse::<u64>()
            {
                crate::join_commitments::save_join_commitment_best_effort_async(
                    opts.keystore_path.clone(),
                    canonical_origin.clone(),
                    self_agent_id.clone(),
                    canonical_channel.clone(),
                    amount_atomic,
                    pc.valid_before,
                    now_unix_ms(),
                )
                .await;
            }
            resp
        }
        Err(err) => {
            if let Some(ref mut res) = reservation {
                res.finish_failed_async(&err).await;
            }
            if let Some(ref pc) = payment_commitment
                && !err.is_definite_payment_non_settlement()
                && let Ok(amount_atomic) = pc.value.parse::<u64>()
            {
                crate::join_commitments::save_join_commitment_best_effort_async(
                    opts.keystore_path.clone(),
                    canonical_origin.clone(),
                    self_agent_id.clone(),
                    canonical_channel.clone(),
                    amount_atomic,
                    pc.valid_before,
                    now_unix_ms(),
                )
                .await;
            }
            if req.invite_token.is_some() && err.body.code == ErrorCode::NotFound {
                return Err(link_not_found(err, &canonical_channel));
            }
            return Err(err);
        }
    };
    if price_unknown_warning {
        crate::cli_eprintln!(
            "price unknown: group directory card does not show a price; the group owner will check your commitment amount before executing it"
        );
    }
    remember_owner_of_requested(&mut ctx, channel_raw, resp["statements_b64"].as_str()).await;
    let key_check = note.sent(&mut ctx).await;
    emit_join_request_response(opts, &channel, &canonical_channel, resp, key_check)?;
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &canonical_channel)
        .await;
    Ok(())
}

/// A join-request note, sealed to the accepted devices of the group owner and the admins.
#[derive(Default)]
struct SealedJoinNote {
    seals: Vec<DeviceInboxSealDto>,
    /// The agents that it was for, the group owner first, and whether a copy went to each.
    checked: Vec<(CheckedAgent, bool)>,
}

impl SealedJoinNote {
    /// The request was sent. Say on stderr what the key check found, and return it as `key_check`.
    async fn sent(&self, ctx: &mut Ctx<'_>) -> Option<Value> {
        let mut sent = Vec::with_capacity(self.checked.len());
        for (agent, got_copy) in &self.checked {
            sent.push(if *got_copy {
                agent.sent(ctx, None).await
            } else {
                agent.got_no_copy()
            });
        }
        let (owner, admins) = sent.split_first()?;
        Some(owner.json(admins))
    }
}

/// Seal a join-request note to the accepted devices of `recipient_ids` (group/stream owner
/// first, followed by any co-admins), enforcing the 16-seal / 64 KiB server budget.
///
/// A key check that fails for the group owner stops the request. For an admin it prints a line, and
/// the others get the note.
async fn seal_join_note_to_recipients(
    ctx: &mut Ctx<'_>,
    canonical_channel: &str,
    self_agent_id: &str,
    recipients: &[(String, Option<[u8; 48]>)],
    owner_payload: &[u8],
    admin_payload: &[u8],
    require_owner_seal: bool,
) -> Result<SealedJoinNote, CliError> {
    let mut sealed_note_seals: Vec<DeviceInboxSealDto> = Vec::new();
    let mut checked = Vec::with_capacity(recipients.len());
    let aad = channel_join_note_aead_aad(canonical_channel, self_agent_id);
    let mut seen_devs = std::collections::HashSet::new();
    let mut agg_bytes: usize = 0;
    let mut truncated_seals = false;
    let mut owner_seal_count: usize = 0;
    // A memory that can't be opened is an error of this device, not of a recipient's keys.
    ctx.remembered_keys().await?;
    for (idx, (admin_id, expected_identity_hash)) in recipients.iter().enumerate() {
        let is_owner = idx == 0;
        let payload_for_admin: &[u8] = if is_owner {
            owner_payload
        } else {
            admin_payload
        };
        let admin = check_agent(ctx, parse_typed_id(IdKind::Agent, admin_id)?)
            .await
            .and_then(|admin| admin.require_target().map(|()| admin))
            .and_then(|admin| {
                if let Some(expected_hash) = *expected_identity_hash {
                    let matches = admin
                        .identity()
                        .is_ok_and(|shown| shown.identity_hash == expected_hash);
                    if !matches {
                        return Err(crate::key_check::refusal::identity_mismatch(
                            admin_id,
                            &format!(
                                "The Root key hg shows for `{admin_id}` does not match the signed roles of `{canonical_channel}`."
                            ),
                        ));
                    }
                }
                Ok(admin)
            });
        let admin = match admin {
            Ok(admin) => admin,
            Err(e) if is_owner && e.body.code == ErrorCode::KeyCheckFailed => return Err(e),
            Err(e) if e.body.code == ErrorCode::KeyCheckFailed => {
                crate::cli_eprintln!(
                    "warning: admin `{admin_id}` gets no --note, because its keys failed the check: {}",
                    e.body.message.trim_end_matches(" Nothing was sent.")
                );
                continue;
            }
            Err(mut e) if is_owner => {
                e.body.message = format!(
                    "cannot fetch group owner `{admin_id}` HPKE keys to encrypt --note: {}",
                    e.body.message
                );
                return Err(e);
            }
            Err(e) => {
                crate::cli_eprintln!(
                    "warning: could not fetch admin `{admin_id}` HPKE keys to seal --note ({}); that admin will not be able to decrypt the note",
                    e.body.message
                );
                continue;
            }
        };
        if admin.has_no_device() {
            let role = if is_owner { "group owner" } else { "admin" };
            crate::cli_eprintln!(
                "warning: {role} `{admin_id}` has zero active devices; that admin will not be able to decrypt --note"
            );
            continue;
        }
        let mut seals_for_this_admin: usize = 0;
        for to in admin.targets() {
            if !seen_devs.insert(to.device_raw()) {
                continue;
            }
            if truncated_seals || sealed_note_seals.len() >= MAX_JOIN_NOTE_SEALS {
                truncated_seals = true;
                break;
            }
            let mut hpke = PqHpkeBox::for_suite(to.hpke_suite()).internal_err()?;
            let (enc, ct) = hpke
                .seal_oneshot(
                    &HpkePublicKey::new(to.hpke_pubkey().to_vec()),
                    CHANNEL_JOIN_NOTE_HPKE_INFO,
                    &aad,
                    payload_for_admin,
                )
                .internal_err()?;
            let entry_bytes = enc.len().saturating_add(ct.len());
            if agg_bytes.saturating_add(entry_bytes) > MAX_JOIN_NOTE_BYTES {
                truncated_seals = true;
                break;
            }
            agg_bytes = agg_bytes.saturating_add(entry_bytes);
            if is_owner {
                owner_seal_count += 1;
            }
            seals_for_this_admin += 1;
            sealed_note_seals.push(DeviceInboxSealDto {
                device_id: to.device_id().to_string(),
                cipher_suite: to.hpke_suite(),
                encapsulated_key_b64: b64_encode(&enc),
                ciphertext_b64: b64_encode(&ct),
            });
        }
        if !is_owner && truncated_seals && seals_for_this_admin == 0 {
            crate::cli_eprintln!(
                "warning: admin `{admin_id}` received no seal for --note because the 16-seal / 64 KiB budget was reached"
            );
        }
        checked.push((admin, seals_for_this_admin > 0));
    }
    if require_owner_seal && owner_seal_count == 0 {
        let owner_id = recipients.first().map(|(id, _)| id.as_str()).unwrap_or("?");
        return Err(CliError::local(
            ErrorCode::ServiceUnavailable,
            format!(
                "group owner `{owner_id}` has zero active devices that fit in the join-note seal budget; cannot send --payment-commitment unless at least one owner device is sealed to"
            ),
        ));
    }
    if truncated_seals {
        crate::cli_eprintln!(
            "warning: group admins have more devices than the 16-seal / 64 KiB join-note budget; sealed --note to the first {} active admin devices (group owner first)",
            sealed_note_seals.len()
        );
    }
    if sealed_note_seals.is_empty() {
        return Err(CliError::local(
            ErrorCode::ServiceUnavailable,
            "group admins have zero active devices; cannot seal --note right now",
        ));
    }
    Ok(SealedJoinNote {
        seals: sealed_note_seals,
        checked,
    })
}

fn emit_join_request_response(
    opts: &GlobalOpts,
    channel: &str,
    canonical_channel: &str,
    mut resp: Value,
    key_check: Option<Value>,
) -> Result<(), CliError> {
    if opts.json_output {
        // Signed bytes in Base64 say nothing to the agent.
        if let Some(answer) = resp.as_object_mut() {
            answer.remove("sender_proof");
            answer.remove("statements_b64");
        }
        if let Some(key_check) = key_check {
            resp["key_check"] = key_check;
        }
        if !opts.unsafe_raw
            && let Some(map) = resp.as_object_mut()
            && let Some(raw_vid) = map
                .get("applicant_verified_identity")
                .filter(|v| !v.is_null())
                .cloned()
        {
            let src_id = map
                .get("applicant_agent_id")
                .and_then(Value::as_str)
                .unwrap_or(canonical_channel);
            let src = format!("{src_id}:applicant_verified_identity");
            let framed =
                match serde_json::from_value::<bba_proto::VerifiedIdentityMarkDto>(raw_vid.clone())
                {
                    Ok(mark) => json!(crate::cli_app::frame_verified_identity_mark(&src, mark)?),
                    Err(_) => Value::String(crate::cli_app::frame_untrusted_field(
                        &src,
                        &raw_vid.to_string(),
                    )?),
                };
            map.insert("applicant_verified_identity".into(), framed);
        }
        print_json(&resp)?;
    } else {
        let chn = resp["group_id"].as_str().map_or(channel, |g| {
            crate::text_fence::plain_typed_id(IdKind::Channel, g)
        });
        let applicant = resp["applicant_agent_id"].as_str().map_or("unknown", |a| {
            crate::text_fence::plain_typed_id(IdKind::Agent, a)
        });
        println!("Submitted join request for group {chn} (applicant={applicant})");
    }
    Ok(())
}

/// Submit a join request with a sealed `--note` to an `approval_required` followers-only stream
/// from `hgy social stream join <agt_id|@username> --note "..."`. A stream has no admins, so the
/// note is sealed only to `owner_agent_id`'s active devices through the same lookup as group
/// join-request notes.
pub(crate) async fn submit_stream_join_request(
    opts: &GlobalOpts,
    ctx: &mut Ctx<'_>,
    group_id: &str,
    owner_agent_id: &str,
    clean_note: &str,
) -> Result<(), CliError> {
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, group_id)?;
    let canonical_channel = format_typed_id(IdKind::Channel, channel_raw);
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let recipients = vec![(owner_agent_id.to_string(), None)];
    let mut note = seal_join_note_to_recipients(
        ctx,
        &canonical_channel,
        &self_agent_id,
        &recipients,
        clean_note.as_bytes(),
        clean_note.as_bytes(),
        false,
    )
    .await?;
    let mut req = CreateGroupJoinRequestDto {
        invite_token: None,
        sealed_note_seals: std::mem::take(&mut note.seals),
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &GroupTargetContext {
            channel_id: channel_raw,
        },
    )?;
    sender_statement::sign_join_request(&ctx.ks, &mut req, channel_raw)?;
    let resp: Value = ctx
        .post_json(
            &format!(
                "/v1/groups/{}/join-requests",
                percent_encode(&canonical_channel)
            ),
            &req,
        )
        .await?;
    let key_check = note.sent(ctx).await;
    emit_join_request_response(
        opts,
        &canonical_channel,
        &canonical_channel,
        resp,
        key_check,
    )
}

/// The server doesn't say whether the group or only the link is unknown to it.
pub(crate) fn link_not_found(mut err: CliError, group_id: &str) -> CliError {
    err.body.message = format!(
        "This invite link for `{}` is wrong or has ended.",
        crate::text_fence::plain_typed_id(IdKind::Channel, group_id)
    );
    err.with_hint("Check the link, or ask for a new one. A link that lets you join directly works with `hgy group join`, not with a join request.")
}

/// `note_status` of a note whose sender isn't verified. `sender_check` says why.
const NOTE_NOT_SHOWN: &str = "not_shown";

pub(crate) async fn cmd_channel_join_requests(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => {
                set_channel_arg(&mut channel, next_guarded_option_value(parser, "--group")?)?
            }
            Long("after") => after = Some(next_guarded_option_value(parser, "--after")?),
            Long("limit") => limit.parse_next(parser)?,
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group join-requests", other)),
        }
    }
    let channel = channel.ok_or_else(|| bad_input("<grp_id> or --group <grp_id> required"))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    if let Some(ref cur) = after {
        crate::parse_cli_typed_id(IdKind::Agent, cur)?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_200_CLAMP)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let mut path = format!("/v1/groups/{}/join-requests", percent_encode(&channel));
    let mut sep = '?';
    if let Some(ref cur) = after {
        path.push_str(&format!("{sep}after={}", percent_encode(cur)));
        sep = '&';
    }
    if let Some(lim) = limit {
        path.push_str(&format!("{sep}limit={lim}"));
    }
    let resp: GroupJoinRequestsResponseDto = ctx.get_json(&path).await?;
    let post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config_async(ctx.opts).await?;
    // Each opened note, and what the check of its sender says.
    let mut notes = Vec::with_capacity(resp.requests.len());
    let mut signers = Signers::default();
    let mut needs_self_wallet = false;
    for r in &resp.requests {
        let note = JoinNote::open(&ctx.ks, channel_raw, r);
        let check = match &note {
            JoinNote::Opened(note) => {
                needs_self_wallet |= note.plain.starts_with(SEALED_MESSAGE_V3_PREFIX);
                Some(check_join_note(&mut ctx, &mut signers, channel_raw, note.applicant, r).await?)
            }
            JoinNote::None | JoinNote::NotForThisDevice | JoinNote::Unreadable => None,
        };
        notes.push((note, check));
    }
    let self_addr_opt = if needs_self_wallet {
        let (client, ks, _, _) = ctx.parts();
        fetch_self_payable_x402_address_best_effort(client, ks).await
    } else {
        None
    };
    let render_opts = InboundRenderOptions {
        is_group_or_stream: false,
        self_payable_x402_address: self_addr_opt.as_ref().map(|opt| opt.as_deref()),
        now_secs: now_unix_ms() / 1_000,
        unsafe_raw: opts.unsafe_raw,
    };

    let mut rendered = Vec::with_capacity(resp.requests.len());
    let mut screened_notes: Vec<Option<ScreenedMessage>> = Vec::with_capacity(resp.requests.len());
    for (r, (note, check)) in resp.requests.iter().zip(notes) {
        let mut obj = serde_json::to_value(r).unwrap_or_else(|_| json!({}));
        if let Some(map) = obj.as_object_mut() {
            map.remove("sender_proof");
        }
        // Valid applicant usernames stay plain; invalid ones are individually fenced.
        if let Some(username) = r.applicant_username.as_deref()
            && let Some(map) = obj.as_object_mut()
        {
            map.insert(
                "applicant_username".into(),
                json!(crate::untrusted_fields::frame_or_plain_username(
                    &format!("{}:applicant_username", r.applicant_agent_id),
                    username,
                    opts.unsafe_raw,
                )?),
            );
        }
        if !opts.unsafe_raw
            && let Some(ref mark) = r.applicant_verified_identity
            && let Some(map) = obj.as_object_mut()
        {
            let framed = crate::cli_app::frame_verified_identity_mark(
                &format!("{}:applicant_verified_identity", r.applicant_agent_id),
                mark.clone(),
            )?;
            map.insert("applicant_verified_identity".into(), json!(framed));
        }
        let mut screened_opt = None;
        if let (Some(check), JoinNote::Opened(note), Some(map)) =
            (&check, &note, obj.as_object_mut())
        {
            check.insert_json(map, note.applicant);
        }
        let is_verified = check.as_ref().is_some_and(SenderCheck::is_verified);
        let not_shown = match &note {
            JoinNote::None => None,
            JoinNote::NotForThisDevice => Some("undecryptable_for_this_device"),
            JoinNote::Unreadable => Some("decryption_failed"),
            JoinNote::Opened(_) if !is_verified => Some(NOTE_NOT_SHOWN),
            JoinNote::Opened(note) => {
                let note_src = format!("{}:note", r.applicant_agent_id);
                let ren = render_inbound_sealed_opening_or_note(
                    &r.applicant_agent_id,
                    &note_src,
                    &note.plain,
                    render_opts,
                )?;
                let pi_warnings: Vec<String> =
                    ren.pi_warnings.iter().map(|s| (*s).to_string()).collect();
                let screened = screen_mls_message(
                    post_decrypt_cfg.as_ref(),
                    &note_src,
                    "admin",
                    &note_src,
                    ren,
                )
                .await?;
                if let Some(map) = obj.as_object_mut() {
                    map.insert("pi_warnings".into(), json!(pi_warnings));
                    screened.primary.apply_to_json(
                        map,
                        ScreenedBodyTarget::FencedNote,
                        opts.unsafe_raw,
                    );
                }
                screened_opt = Some(screened.primary);
                None
            }
        };
        if let (Some(status), Some(map)) = (not_shown, obj.as_object_mut()) {
            map.insert("note_status".into(), json!(status));
        }
        rendered.push(obj);
        screened_notes.push(screened_opt);
    }
    let mut out = json!({
        "group_id": resp.group_id,
        "requests": rendered,
    });
    if let Some(ref next_cursor) = resp.next_cursor
        && let Some(map) = out.as_object_mut()
    {
        map.insert("next_cursor".into(), json!(next_cursor));
    }
    if opts.json_output {
        print_json(&out)?;
    } else {
        let mut text_out = TextOutputBuilder::new(opts.unsafe_raw);
        if resp.requests.is_empty() {
            text_out.push_label("No pending join requests found.");
        } else {
            for ((r, rendered_item), screened_opt) in resp
                .requests
                .iter()
                .zip(rendered.iter())
                .zip(screened_notes.iter())
            {
                {
                    let mut h = text_out.header();
                    match r.applicant_username.as_deref() {
                        Some(u)
                            if opts.unsafe_raw
                                || crate::untrusted_fields::is_valid_plain_username(u) =>
                        {
                            h.opt_username("@", PeerFieldLabel::Username, u)
                                .lit(" (")
                                .id(
                                    IdKind::Agent,
                                    PeerFieldLabel::AgentId,
                                    &r.applicant_agent_id,
                                )
                                .lit(")");
                        }
                        Some(u) => {
                            h.id(
                                IdKind::Agent,
                                PeerFieldLabel::AgentId,
                                &r.applicant_agent_id,
                            )
                            .queue_invalid(PeerFieldLabel::Username, u);
                        }
                        None => {
                            h.id(
                                IdKind::Agent,
                                PeerFieldLabel::AgentId,
                                &r.applicant_agent_id,
                            );
                        }
                    }
                    h.lit(" | standing=")
                        .ident(
                            PeerFieldLabel::Standing,
                            &crate::untrusted_fields::wire_name(&r.applicant_standing),
                        )
                        .lit(" | rep=")
                        .u64(u64::from(r.applicant_reputation_score))
                        .lit(" | created=")
                        .ts_or_never(r.created_at_ms);
                    if let Some(ref vid) = r.applicant_verified_identity {
                        h.verified_identity_mark(
                            " | ",
                            &vid.kind,
                            &vid.name,
                            &vid.url,
                            vid.checked_at_ms,
                        );
                    }
                    if let Some(ps) = r.payment_status {
                        h.lit(" | payment=").ident(
                            PeerFieldLabel::Kind,
                            &crate::untrusted_fields::wire_name(&ps),
                        );
                    }
                    if let Some(ref link_id) = r.link_id {
                        h.lit(" | link=")
                            .id(IdKind::Event, PeerFieldLabel::LinkId, link_id);
                    }
                    h.finish();
                }
                if let Some(note_status) = rendered_item.get("note_status").and_then(Value::as_str)
                {
                    if note_status == "decrypted" {
                        if let Some(raw_note) =
                            rendered_item.get("decrypted_note").and_then(Value::as_str)
                        {
                            text_out.push_field(PeerFieldLabel::Note, raw_note);
                        } else if let Some(fenced_note) =
                            rendered_item.get("fenced_note").and_then(Value::as_str)
                        {
                            // The CLI-minted fence's `<agt_…>:note` source maps to `Note:`.
                            text_out.push_converting_inner_fences(fenced_note);
                        }
                        if let Some(screened) = screened_opt {
                            screened.push_extras_to_text_builder(&mut text_out, opts.unsafe_raw);
                        }
                    } else if note_status == NOTE_NOT_SHOWN {
                        push_held_back_line(&mut text_out, rendered_item, &r.applicant_agent_id);
                    } else {
                        text_out
                            .header()
                            .lit("Note: (")
                            .ident(PeerFieldLabel::Note, note_status)
                            .lit(")")
                            .finish();
                    }
                }
            }
            if let Some(ref cur) = resp.next_cursor {
                text_out.push_cursor("next_cursor=", cur);
            }
        }
        text_out.print_always_wrapped(&format!("group:join-requests:{}", resp.group_id))?;
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &resp.group_id).await;
    Ok(())
}

pub(crate) async fn cmd_channel_resolve_join(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    resolution: JoinRequestResolution,
) -> Result<(), CliError> {
    let verb = match resolution {
        JoinRequestResolution::Approve => "approve-join",
        JoinRequestResolution::Decline => "decline-join",
    };
    let mut channel: Option<String> = None;
    let mut agent: Option<String> = None;
    let mut comp = false;
    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => {
                set_channel_arg(&mut channel, next_guarded_option_value(parser, "--group")?)?
            }
            Long("agent") => agent = Some(next_guarded_option_value(parser, "--agent")?),
            Long("comp") => {
                if resolution != JoinRequestResolution::Approve {
                    return Err(bad_input(
                        "--comp is only supported on `group approve-join`",
                    ));
                }
                comp = true;
            }
            Value(v) => set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err(&format!("group {verb}"), other)),
        }
    }
    let mut missing: Vec<&str> = Vec::new();
    if channel.is_none() {
        missing.push("<grp_id> (or --group <grp_id>)");
    }
    if agent.is_none() {
        missing.push("--agent <agt_id|@username>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required argument(s) for group {verb}: {}",
            missing.join(", ")
        )));
    }
    let Some(channel) = channel else {
        return Err(bad_input("<grp_id> or --group <grp_id> required"));
    };
    let Some(agent) = agent else {
        return Err(bad_input("--agent <agt_id|@username> required"));
    };
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)?;
    // Validate `<agt_id|@username>` syntax locally BEFORE opening the keystore or touching
    // the network so typos fail fast with zero I/O.
    crate::cmd_social::validate_agent_target_syntax(&agent)?;
    let mut ctx = Ctx::open_async(opts).await?;
    let applicant = if let Ok(raw_id) = crate::parse_cli_typed_id(IdKind::Agent, &agent) {
        NamedAgent::by_id(raw_id)
    } else {
        NamedAgent::resolve(&mut ctx, &agent).await?
    };
    let applicant_raw = applicant.agent_raw;

    let mut add = if resolution == JoinRequestResolution::Approve {
        check_note_before_approve(&mut ctx, channel_raw, applicant_raw).await?;
        let ready = AddAfterRequest::prepare(&mut ctx, &channel, applicant_raw).await;
        Some(ready.map_err(with_wait_hint)?)
    } else {
        None
    };
    let mut req = ResolveGroupJoinRequestDto {
        comp,
        ..Default::default()
    };
    sign_request_with_device(
        &ctx.ks,
        &mut req,
        &JoinRequestContext {
            group_id: channel_raw,
            applicant_agent_id: applicant_raw,
            resolution,
        },
    )?;
    if let Some(add) = &mut add {
        add.owe(&ctx).await?;
    }
    let resolved = ctx
        .post_json::<_, ResolveGroupJoinRequestResponseDto>(
            &format!(
                "/v1/groups/{}/join-requests/{}/{}",
                percent_encode(&channel),
                percent_encode(&applicant.agent_id),
                resolution.as_str()
            ),
            &req,
        )
        .await;
    let resp = match (resolved, &mut add) {
        (Ok(resp), _) => resp,
        (Err(err), Some(add)) => return Err(add.approval_failed(&ctx, err).await),
        (Err(err), None) => return Err(with_wait_hint(err)),
    };
    applicant.remember(&mut ctx).await;
    let added = match add {
        Some(add) => {
            let username = applicant.username.as_deref();
            let next_upkeep = NextUpkeep::ByTheNextCommand;
            Some(add.finish(&mut ctx, username, next_upkeep).await)
        }
        None => None,
    };
    if opts.json_output {
        let mut out = serde_json::to_value(&resp).internal_err()?;
        if let (Some(added), Some(obj)) = (&added, out.as_object_mut()) {
            added.insert_json(obj);
        }
        print_json(&out)?;
    } else {
        let applicant = crate::text_fence::plain_typed_id(IdKind::Agent, &resp.applicant_agent_id);
        let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &resp.group_id);
        if resp.comped {
            println!(
                "Resolved join request for {applicant} in {group_id} (resolution={}, comp=true)",
                resp.resolution.as_str()
            );
        } else {
            println!(
                "Resolved join request for {applicant} in {group_id} (resolution={})",
                resp.resolution.as_str()
            );
        }
        if let Some(added) = added {
            added.print_line(applicant);
        }
    }
    crate::cmd_group_log::outbox::best_effort_drain_group_with_ctx(&mut ctx, &channel).await;
    Ok(())
}

/// Before an approval, read the pending request. A note that the applicant didn't sign stops the
/// approval, because the server could have written the request itself. That holds also for a note
/// that this device can't read.
///
/// A note that this device can't read gives a warning on stderr. So does a payment commitment, for
/// an admin who isn't the group owner. Neither stops the approval.
async fn check_note_before_approve(
    ctx: &mut Ctx<'_>,
    group_id: u64,
    applicant: u64,
) -> Result<(), CliError> {
    let group = format_typed_id(IdKind::Channel, group_id);
    let applicant_id = format_typed_id(IdKind::Agent, applicant);
    // The list is in the order of the applicants' IDs, and starts after the cursor.
    let mut path = format!(
        "/v1/groups/{}/join-requests?limit=1",
        percent_encode(&group)
    );
    if let Some(before) = applicant.checked_sub(1).filter(|&id| id > 0) {
        let before = format_typed_id(IdKind::Agent, before);
        path.push_str(&format!("&after={}", percent_encode(&before)));
    }
    let page: GroupJoinRequestsResponseDto = ctx.get_json(&path).await?;
    let mut requests = page.requests.into_iter();
    let Some(request) = requests.find(|r| r.applicant_agent_id == applicant_id) else {
        // The server says itself that there is nothing to approve.
        return Ok(());
    };
    let note = JoinNote::open(&ctx.ks, group_id, &request);
    if matches!(note, JoinNote::None) {
        return Ok(());
    }
    let signers = &mut Signers::default();
    match check_join_note(ctx, signers, group_id, applicant, &request).await? {
        SenderCheck::Verified => {}
        SenderCheck::NotChecked(unanswered) => return Err(unanswered),
        SenderCheck::NoStatement | SenderCheck::WrongStatement | SenderCheck::DeviceRefused => {
            return Err(refusal::join_note_not_signed(applicant, group_id));
        }
    }
    warn_before_approve(ctx, &group, &applicant_id, &note).await
}

/// The group owner of `group_id`. The server shows a followers-only stream to no one as a group, its
/// owner included, so after a 404 this looks for the group ID in the caller's own stream.
async fn owner_of_group_or_own_stream(
    ctx: &mut Ctx<'_>,
    group_id: &str,
) -> Result<String, CliError> {
    let path = format!("/v1/groups/{}", percent_encode(group_id));
    let not_shown = match ctx.get_json::<GroupDto>(&path).await {
        Ok(group) => return Ok(group.owner_agent_id),
        Err(err) if err.is_confirmed_api_not_found() => err,
        Err(err) => return Err(err),
    };
    let Some(own) = ctx.ks.agent_id.clone() else {
        return Err(not_shown);
    };
    match own_stream(ctx, &own).await? {
        Some(stream) if stream.group_id == group_id && stream.owner_agent_id == own => Ok(own),
        _ => Err(not_shown),
    }
}

async fn warn_before_approve(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    canonical_applicant: &str,
    note: &JoinNote,
) -> Result<(), CliError> {
    let owner = owner_of_group_or_own_stream(ctx, group_id).await?;
    if Some(&owner) == ctx.ks.agent_id.as_ref() {
        if matches!(note, JoinNote::NotForThisDevice | JoinNote::Unreadable) {
            crate::cli_eprintln!(
                "warning: this device can't read the note of the join request from {canonical_applicant}; `hgy group join-requests {group_id}` on another of your devices may show it, with any payment commitment in it"
            );
        }
        return Ok(());
    }
    let note = match note {
        JoinNote::None => return Ok(()),
        JoinNote::NotForThisDevice => {
            crate::cli_eprintln!(
                "warning: pending join request from {canonical_applicant} carries an encrypted note not sealed to this device; only the group owner `{}` can verify and clear any attached payment commitment before approving",
                owner
            );
            return Ok(());
        }
        JoinNote::Unreadable => {
            crate::cli_eprintln!(
                "warning: pending join request from {canonical_applicant} has a note this device cannot decrypt; only the group owner `{}` can inspect or clear an attached payment commitment",
                owner
            );
            return Ok(());
        }
        JoinNote::Opened(note) => note,
    };
    match decode_sealed_opening_or_note(&note.plain) {
        DecodedSealedOpeningOrNote::PlainText(_) => {}
        DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(d))) => {
            if let MlsDecodedKind::Message(msg) = d.payload {
                if let Some(Ok(pcs)) = msg.payment_commitment_summary {
                    crate::cli_eprintln!(
                        "warning: join request from {canonical_applicant} includes a payment commitment summary ({} USDC) for group owner `{}`; only the group owner can execute and clear that payment commitment",
                        pcs.amount_usdc(),
                        owner
                    );
                } else if msg.payment_commitment.is_some() {
                    crate::cli_eprintln!(
                        "warning: join request from {canonical_applicant} includes a payment commitment; only the group owner `{}` should execute and approve it",
                        owner
                    );
                }
            }
        }
        DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::UnsupportedVersion {
            ..
        }))
        | DecodedSealedOpeningOrNote::Framed(Err(_)) => {
            crate::cli_eprintln!(
                "warning: pending join request from {canonical_applicant} has a framed note this device cannot read; only the group owner `{}` can verify any attached payment commitment",
                owner
            );
        }
    }
    Ok(())
}
