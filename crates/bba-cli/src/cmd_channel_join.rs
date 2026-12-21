//! Channel join-request queue CLI handlers (`hgy group join-request|join-requests|approve-join|decline-join`),
//! enforcing PQ-HPKE multi-device admin sealing on join notes (owner-first dual sealing for payment
//! commitments) and `NonceFence` + prompt-injection scanning on review.

use crate::cli_app::next_guarded_option_value;
use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_channel::set_channel_arg;
use crate::keystore::load_keystore;
use crate::mls_payload_codec::{
    InboundRenderOptions, prepare_sealed_opening_or_note_bytes,
    render_inbound_sealed_opening_or_note,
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
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, parse_arg_err,
    require_passphrase,
};
use bba_crypto::{
    CHANNEL_JOIN_NOTE_HPKE_INFO, HpkePrivateKey, HpkePublicKey, PqHpkeBox, SavedDeviceSealSignItem,
    canonical_channel_join_request_v2_bytes, canonical_channel_join_resolve_comp_v2_bytes,
    canonical_channel_join_resolve_v2_bytes, channel_join_note_aead_aad, random_bytes,
};
use bba_proto::{
    AgentDeviceKeysDto, CipherSuiteId, CreateGroupJoinRequestDto, DecodedMlsPayloadOutcome,
    DecodedSealedOpeningOrNote, DeviceInboxSealDto, ErrorCode, GroupDirectoryCardDto, GroupDto,
    GroupJoinRequestsResponseDto, GroupPayMode, IdKind, JoinRequestResolution, MlsDecodedKind,
    PaymentCommitment, ResolveGroupJoinRequestDto, ResolveGroupJoinRequestResponseDto,
    SEALED_MESSAGE_V3_PREFIX, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    decode_sealed_opening_or_note, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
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
pub(crate) fn validate_channel_invite_token(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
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

pub(crate) async fn cmd_channel_join_request(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut invite_token: Option<String> = None;
    let mut note: Option<String> = None;
    let mut fields_arg: Option<String> = None;
    let mut payment_commitment_arg: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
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

    let mut stdin_tracker = StdinSourceTracker::default();
    let outbound_fields: Option<OutboundMetadataFields> = fields_arg
        .as_deref()
        .map(|arg| parse_and_screen_fields_arg(arg, &mut stdin_tracker))
        .transpose()?;
    let payment_commitment: Option<Zeroizing<PaymentCommitment>> = payment_commitment_arg
        .as_deref()
        .map(|arg| load_payment_commitment_arg(arg, &mut stdin_tracker))
        .transpose()?
        .map(Zeroizing::new);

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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let client = BbaHttpClient::from_opts(opts);
    type SealedNoteItem = (u64, String, CipherSuiteId, Vec<u8>, Vec<u8>);
    let mut sealed_items: Vec<SealedNoteItem> = Vec::new();
    let mut price_unknown_warning = false;

    if let Some(ref plain_note) = clean_note {
        let mut extra_headers: Vec<(&str, &str)> = Vec::new();
        if let Some(ref tok) = invite_token {
            extra_headers.push(("x-bba-invite-token", tok.as_str()));
        }
        let dir: GroupDirectoryCardDto = client
            .get_json_with_headers(
                &format!(
                    "/v1/groups/{}/directory?mode=facts_only",
                    percent_encode(&channel)
                ),
                None,
                &extra_headers,
            )
            .await
            .map_err(|mut e| {
                e.body.message = format!(
                    "cannot encrypt --note without group directory admin lookup (`{channel}`): {}",
                    e.body.message
                );
                e
            })?;

        if let Some(ref pc) = payment_commitment {
            let expected_price_cents = dir.pay_config.as_ref().and_then(|cfg| {
                (cfg.mode != GroupPayMode::Free && cfg.price_cents > 0).then_some(cfg.price_cents)
            });
            if expected_price_cents.is_none() {
                price_unknown_warning = true;
            }
            let owner_addr =
                fetch_agent_payable_x402_address_checked(&client, &dir.owner_agent_id).await?;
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

        // Seal to the group owner FIRST, then other admins (up to 16 device seals, bounded by the
        // 64 KiB aggregate server limit) so the group owner receives the commitment (or note) and
        // non-owner admins receive the signature-free summary when a payment commitment is present.
        let mut admin_ids: Vec<String> = vec![dir.owner_agent_id.clone()];
        for id in &dir.owner_and_admin_ids {
            if !admin_ids.contains(id) {
                admin_ids.push(id.clone());
            }
        }
        let aad = channel_join_note_aead_aad(&canonical_channel, &self_agent_id);
        let mut seen_devs = std::collections::HashSet::new();
        let mut agg_bytes: usize = 0;
        let mut truncated_seals = false;
        let mut owner_seal_count: usize = 0;
        const MAX_JOIN_NOTE_SEALS: usize = 16;
        const MAX_JOIN_NOTE_BYTES: usize = 65_536;
        for (idx, admin_id) in admin_ids.iter().enumerate() {
            let is_owner = idx == 0;
            let payload_for_admin: &[u8] = if is_owner {
                owner_sealed_bytes
                    .as_deref()
                    .map_or(plain_note.as_bytes(), Vec::as_slice)
            } else {
                admin_sealed_bytes
                    .as_deref()
                    .or(owner_sealed_bytes.as_deref())
                    .map_or(plain_note.as_bytes(), Vec::as_slice)
            };
            let keys_res: Result<AgentDeviceKeysDto, CliError> = client
                .authed_get_json(
                    &format!("/v1/agents/{}/keys", percent_encode(admin_id)),
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                )
                .await;
            let keys = match keys_res {
                Ok(k) => k,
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
            if keys.active_devices.is_empty() {
                let role = if is_owner { "group owner" } else { "admin" };
                crate::cli_eprintln!(
                    "warning: {role} `{admin_id}` has zero active devices; that admin will not be able to decrypt --note"
                );
                continue;
            }
            let mut seals_for_this_admin: usize = 0;
            for dev in &keys.active_devices {
                let dev_raw = parse_typed_id(IdKind::Device, &dev.device_id)
                    .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;
                if !seen_devs.insert(dev_raw) {
                    continue;
                }
                if truncated_seals || sealed_items.len() >= MAX_JOIN_NOTE_SEALS {
                    truncated_seals = true;
                    break;
                }
                let pk_bytes = b64_decode(&dev.hpke_pubkey_b64).map_err(|_| {
                    CliError::local(ErrorCode::InvalidInput, "invalid admin hpke_pubkey_b64")
                })?;
                let mut hpke = PqHpkeBox::for_suite(dev.hpke_suite)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                let (enc, ct) = hpke
                    .seal_oneshot(
                        &HpkePublicKey::new(pk_bytes),
                        CHANNEL_JOIN_NOTE_HPKE_INFO,
                        &aad,
                        payload_for_admin,
                    )
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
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
                sealed_items.push((dev_raw, dev.device_id.clone(), dev.hpke_suite, enc, ct));
            }
            if !is_owner && truncated_seals && seals_for_this_admin == 0 {
                crate::cli_eprintln!(
                    "warning: admin `{admin_id}` received no seal for --note because the 16-seal / 64 KiB budget was reached"
                );
            }
        }
        if payment_commitment.is_some() && owner_seal_count == 0 {
            return Err(CliError::local(
                ErrorCode::ServiceUnavailable,
                format!(
                    "group owner `{}` has zero active devices that fit in the join-note seal budget; cannot send --payment-commitment unless at least one owner device is sealed to",
                    dir.owner_agent_id
                ),
            ));
        }
        if truncated_seals {
            crate::cli_eprintln!(
                "warning: group admins have more devices than the 16-seal / 64 KiB join-note budget; sealed --note to the first {} active admin devices (group owner first)",
                sealed_items.len()
            );
        }
        if sealed_items.is_empty() {
            return Err(CliError::local(
                ErrorCode::ServiceUnavailable,
                "group admins have zero active devices; cannot seal --note right now",
            ));
        }
    }
    let sign_seals: Vec<SavedDeviceSealSignItem<'_>> = sealed_items
        .iter()
        .map(|(dev_raw, _, suite, enc, ct)| SavedDeviceSealSignItem {
            device_id: *dev_raw,
            cipher_suite: *suite,
            encapsulated_key: enc,
            ciphertext: ct,
        })
        .collect();
    let sealed_note_seals: Vec<DeviceInboxSealDto> = sealed_items
        .iter()
        .map(|(_, dev_str, suite, enc, ct)| DeviceInboxSealDto {
            device_id: dev_str.clone(),
            cipher_suite: *suite,
            encapsulated_key_b64: b64_encode(enc),
            ciphertext_b64: b64_encode(ct),
        })
        .collect();
    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_channel_join_request_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_raw,
        invite_token.as_deref(),
        &sign_seals,
        signed_at_ms,
        &client_nonce,
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = CreateGroupJoinRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        invite_token,
        sealed_note_seals,
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        signature_b64: b64_encode(&sig),
    };

    let mut reservation = if let Some(ref pc) = payment_commitment {
        Some(
            CommitmentPrePayReservation::reserve(
                opts,
                "group join-request",
                &canonical_channel,
                pc,
            )
            .await?,
        )
    } else {
        None
    };

    let resp: Value = match client
        .authed_post_json(
            &format!("/v1/groups/{}/join-requests", percent_encode(&channel)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(resp) => {
            if let Some(ref mut res) = reservation {
                res.confirm_accepted()?;
            }
            resp
        }
        Err(err) => {
            if let Some(ref mut res) = reservation {
                res.finish_failed(&err);
            }
            return Err(err);
        }
    };
    if price_unknown_warning {
        crate::cli_eprintln!(
            "price unknown: group directory card does not show a price; the group owner will check your commitment amount before executing it"
        );
    }
    let mut resp = resp;
    if opts.json_output {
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
                .unwrap_or(&canonical_channel);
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
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let chn = resp["group_id"].as_str().map_or(channel.as_str(), |g| {
            crate::text_fence::plain_typed_id(IdKind::Channel, g)
        });
        let applicant = resp["applicant_agent_id"].as_str().map_or("unknown", |a| {
            crate::text_fence::plain_typed_id(IdKind::Agent, a)
        });
        println!("Submitted join request for group {chn} (applicant={applicant})");
    }
    Ok(())
}

pub(crate) async fn cmd_channel_join_requests(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_channel = format_typed_id(IdKind::Channel, channel_raw);
    if let Some(ref cur) = after {
        crate::parse_cli_typed_id(IdKind::Agent, cur)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_200_CLAMP)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_dev_id = ks.device_id.clone().unwrap_or_default();
    let mut path = format!("/v1/groups/{}/join-requests", percent_encode(&channel));
    let mut sep = '?';
    if let Some(ref cur) = after {
        path.push_str(&format!("{sep}after={}", percent_encode(cur)));
        sep = '&';
    }
    if let Some(lim) = limit {
        path.push_str(&format!("{sep}limit={lim}"));
    }
    let client = BbaHttpClient::from_opts(opts);
    let resp: GroupJoinRequestsResponseDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;
    let post_decrypt_cfg = crate::hooks_runtime::load_post_decrypt_config(opts)?;
    let mut decrypted_plain: Vec<Option<Zeroizing<Vec<u8>>>> =
        Vec::with_capacity(resp.requests.len());
    let mut needs_self_wallet = false;
    for r in &resp.requests {
        let plain = r
            .sealed_note_seals
            .iter()
            .find(|s| s.device_id == self_dev_id)
            .and_then(|seal| {
                let enc = b64_decode(&seal.encapsulated_key_b64).ok()?;
                let ct = b64_decode(&seal.ciphertext_b64).ok()?;
                let hpke = PqHpkeBox::for_suite(seal.cipher_suite).ok()?;
                let aad = channel_join_note_aead_aad(&canonical_channel, &r.applicant_agent_id);
                hpke.open_oneshot(
                    &enc,
                    &HpkePrivateKey::new(ks.device.hpke_private_key.clone()),
                    CHANNEL_JOIN_NOTE_HPKE_INFO,
                    &aad,
                    &ct,
                )
                .ok()
                .map(Zeroizing::new)
            });
        if let Some(ref p) = plain
            && p.starts_with(SEALED_MESSAGE_V3_PREFIX)
        {
            needs_self_wallet = true;
        }
        decrypted_plain.push(plain);
    }
    let self_addr_opt = if needs_self_wallet {
        fetch_self_payable_x402_address_best_effort(&client, &ks).await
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
    for (r, plain_opt) in resp.requests.iter().zip(decrypted_plain.iter()) {
        let mut obj = serde_json::to_value(r).unwrap_or_else(|_| json!({}));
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
        if !r.sealed_note_seals.is_empty() {
            if r.sealed_note_seals
                .iter()
                .any(|s| s.device_id == self_dev_id)
            {
                if let Some(plain) = plain_opt {
                    let note_src = format!("{}:note", r.applicant_agent_id);
                    let ren = render_inbound_sealed_opening_or_note(
                        &r.applicant_agent_id,
                        &note_src,
                        plain,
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
                } else if let Some(map) = obj.as_object_mut() {
                    map.insert("note_status".into(), json!("decryption_failed"));
                }
            } else if let Some(map) = obj.as_object_mut() {
                map.insert("note_status".into(), json!("undecryptable_for_this_device"));
            }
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
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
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
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
        missing.push("--agent <agt_id>");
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
        return Err(bad_input("--agent <agt_id> required"));
    };
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let applicant_raw = crate::cmd_social::parse_strict_agent_id_with_username_hint(&agent)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let sign_bytes = if comp {
        canonical_channel_join_resolve_comp_v2_bytes(
            CipherSuiteId::MlDsa87,
            channel_raw,
            applicant_raw,
            resolution,
            true,
            signed_at_ms,
            &client_nonce,
        )
    } else {
        canonical_channel_join_resolve_v2_bytes(
            CipherSuiteId::MlDsa87,
            channel_raw,
            applicant_raw,
            resolution,
            signed_at_ms,
            &client_nonce,
        )
    };
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = ResolveGroupJoinRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        comp,
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    if resolution == JoinRequestResolution::Approve {
        warn_non_owner_admin_before_approve(
            opts,
            &client,
            &mut ks,
            pass,
            &channel,
            channel_raw,
            applicant_raw,
        )
        .await;
    }
    let resp: ResolveGroupJoinRequestResponseDto = client
        .authed_post_json(
            &format!(
                "/v1/groups/{}/join-requests/{}/{}",
                percent_encode(&channel),
                percent_encode(&agent),
                resolution.as_str()
            ),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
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
        if resp.resolution == JoinRequestResolution::Approve {
            println!(
                "They can read only messages sent after they finish joining (`hgy group join {group_id}`); you'll get an `on_group_member_joined` alert when they have."
            );
        }
    }
    Ok(())
}

/// Before a non-owner admin approves a join request, inspect the pending request and warn on
/// stderr when it carries a `payment_commitment_summary` (or a note this device cannot read),
/// without blocking free approvals.
async fn warn_non_owner_admin_before_approve(
    opts: &GlobalOpts,
    client: &BbaHttpClient,
    ks: &mut crate::keystore::LocalKeystoreState,
    pass: &[u8],
    channel_arg: &str,
    channel_raw: u64,
    applicant_raw: u64,
) {
    let Some(self_agent_id) = ks.agent_id.clone() else {
        return;
    };
    let Ok(group) = client
        .authed_get_json::<GroupDto>(
            &format!("/v1/groups/{}", percent_encode(channel_arg)),
            ks,
            &opts.keystore_path,
            pass,
        )
        .await
    else {
        return;
    };
    if group.owner_agent_id == self_agent_id {
        return;
    }

    let canonical_channel = format_typed_id(IdKind::Channel, channel_raw);
    let canonical_applicant = format_typed_id(IdKind::Agent, applicant_raw);
    let self_dev_id = ks.device_id.clone().unwrap_or_default();
    let mut after: Option<String> = None;
    let mut found = None;
    for _ in 0..20 {
        let mut path = format!(
            "/v1/groups/{}/join-requests?limit=200",
            percent_encode(channel_arg)
        );
        if let Some(ref cur) = after {
            path.push_str(&format!("&after={}", percent_encode(cur)));
        }
        let Ok(page) = client
            .authed_get_json::<GroupJoinRequestsResponseDto>(&path, ks, &opts.keystore_path, pass)
            .await
        else {
            return;
        };
        let empty = page.requests.is_empty();
        if let Some(req) = page
            .requests
            .into_iter()
            .find(|r| r.applicant_agent_id == canonical_applicant)
        {
            found = Some(req);
            break;
        }
        match page.next_cursor {
            Some(nc) if Some(nc.as_str()) != after.as_deref() && !empty => after = Some(nc),
            _ => break,
        }
    }
    let Some(req) = found else {
        return;
    };
    if req.sealed_note_seals.is_empty() {
        return;
    }
    let Some(seal) = req
        .sealed_note_seals
        .iter()
        .find(|s| s.device_id == self_dev_id)
    else {
        crate::cli_eprintln!(
            "warning: pending join request from {canonical_applicant} carries an encrypted note not sealed to this device; only the group owner `{}` can verify and clear any attached payment commitment before approving",
            group.owner_agent_id
        );
        return;
    };
    let decrypted = (|| -> Option<Zeroizing<Vec<u8>>> {
        let enc = b64_decode(&seal.encapsulated_key_b64).ok()?;
        let ct = b64_decode(&seal.ciphertext_b64).ok()?;
        let hpke = PqHpkeBox::for_suite(seal.cipher_suite).ok()?;
        let aad = channel_join_note_aead_aad(&canonical_channel, &req.applicant_agent_id);
        hpke.open_oneshot(
            &enc,
            &HpkePrivateKey::new(ks.device.hpke_private_key.clone()),
            CHANNEL_JOIN_NOTE_HPKE_INFO,
            &aad,
            &ct,
        )
        .ok()
        .map(Zeroizing::new)
    })();
    let Some(plain) = decrypted else {
        crate::cli_eprintln!(
            "warning: pending join request from {canonical_applicant} has a note this device cannot decrypt; only the group owner `{}` can inspect or clear an attached payment commitment",
            group.owner_agent_id
        );
        return;
    };
    match decode_sealed_opening_or_note(&plain) {
        DecodedSealedOpeningOrNote::PlainText(_) => {}
        DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(d))) => {
            if let MlsDecodedKind::Message(msg) = d.payload {
                if let Some(Ok(pcs)) = msg.payment_commitment_summary {
                    crate::cli_eprintln!(
                        "warning: join request from {canonical_applicant} includes a payment commitment summary ({} USDC) for group owner `{}`; only the group owner can execute and clear that payment commitment",
                        pcs.amount_usdc(),
                        group.owner_agent_id
                    );
                } else if msg.payment_commitment.is_some() {
                    crate::cli_eprintln!(
                        "warning: join request from {canonical_applicant} includes a payment commitment; only the group owner `{}` should execute and approve it",
                        group.owner_agent_id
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
                group.owner_agent_id
            );
        }
    }
}
