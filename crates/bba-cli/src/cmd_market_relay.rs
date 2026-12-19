//! Open-source `hgy` CLI subcommands for two-way Marketplace listing relays:
//! `hgy market relay send` (buyer inquiry & follow-up), `hgy market relay reply`
//! (seller or buyer reply to a verified received relay event), and `hgy market relay read`
//! (received market inbox view grouped by listing and verified peer).
//!
//! Every outbound body runs Stage-0 pure-text validation (<= 64 KiB raw & post-NFKC),
//! outbound DLP screening, and the `[pre_send]` hook before sealing into a verified-sender
//! inner envelope (`bba-market-inner-auth-v1`) inside one PQ-HPKE seal (`bba-listing-relay-v1`,
//! AAD `mkt:<mkt_id>`). Uncertain send outcomes (post-connect transport/timeout/body-read/decode
//! errors or HTTP `5xx`) never auto-retry and exit `1` with `retryable: false`.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_market::MarketListingIdArg;
use crate::hooks_runtime::{enforce_pre_send_hook, load_hooks_config_for_read_opts, now_unix_ms};
use crate::inbox_decrypt::InboxDecryptContext;
use crate::inbox_filter::{FilterDecision, InboxFilterEngine};
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase,
};
use bba_crypto::{
    HpkePublicKey, PqHpkeBox, canonical_inner_market_payload_bytes,
    canonical_market_relay_to_v2_bytes, canonical_market_relay_v2_bytes, random_bytes,
};
use bba_proto::{
    AgentDeviceKeysDto, ApiErrorBody, CipherSuiteId, ErrorCode, IdKind, MarketListingStatus,
    MarketListingViewDto, MarketRelayMessageDto, MarketRelayResponseDto, PublicAgentProfileDto,
    PublicDeviceKeyDto, SealedInboxItemDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
    format_typed_id, parse_typed_id,
};
use bba_safety::{normalize_and_validate_username, sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;

const MAX_RELAY_READ_FOLLOW_PAGES: usize = 64;
const RELAY_INBOX_PAGE_SIZE: usize = 200;

pub(crate) async fn cmd_market_relay(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "market relay",
        "usage: hgy market relay <send|reply|read|milestone> ...",
    )?;
    match action.as_str() {
        "send" => cmd_market_relay_send(opts, parser).await,
        "reply" => cmd_market_relay_reply(opts, parser).await,
        "read" => cmd_market_relay_read(opts, parser).await,
        "milestone" => {
            crate::cmd_market_relay_milestone::cmd_market_relay_milestone(opts, parser).await
        }
        other => Err(crate::help::unknown_command_error(
            &["market", "relay", other],
            format!("unknown market relay action `{other}` (use send|reply|read|milestone)"),
            "run `hgy market relay --help` to see accepted subcommands and flags",
        )),
    }
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

pub(crate) fn uncertain_relay_delivery_error() -> CliError {
    let mut body = ApiErrorBody::new(
        ErrorCode::ServiceUnavailable,
        "Delivery is uncertain. This message may already have arrived. Resending may deliver it twice.",
    );
    body.retryable = false;
    CliError {
        body,
        server_http_status: None,
        parsed_from_api_error: false,
        hook_runtime_failure: false,
        hook_hang_failure: false,
        delivery_uncertain: true,
        extra: None,
    }
}

/// Select the recipient device to seal a listing relay to:
/// - Explicit `--device` must match one of `active_devices` (otherwise exit 2).
/// - Otherwise pick the lowest `dev_` ID among `active_devices` (exit 2 when none are active).
pub(crate) fn select_recipient_device<'a>(
    active_devices: &'a [PublicDeviceKeyDto],
    requested_device_id: Option<&str>,
    recipient_label: &str,
) -> Result<&'a PublicDeviceKeyDto, CliError> {
    if active_devices.is_empty() {
        return Err(bad_input(format!(
            "{recipient_label} has no active devices to receive an encrypted listing relay"
        )));
    }
    if let Some(req_id) = requested_device_id {
        return active_devices
            .iter()
            .find(|d| d.device_id == req_id)
            .ok_or_else(|| {
                let mut avail: Vec<&str> = active_devices
                    .iter()
                    .map(|d| d.device_id.as_str())
                    .collect();
                avail.sort_unstable();
                bad_input(format!(
                    "--device `{req_id}` is not an active device for {recipient_label} (active devices: {})",
                    avail.join(", ")
                ))
            });
    }
    let mut best: Option<(u64, &'a PublicDeviceKeyDto)> = None;
    for dev in active_devices {
        let raw_id = parse_typed_id(IdKind::Device, &dev.device_id)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        if best.is_none_or(|(min_id, _)| raw_id < min_id) {
            best = Some((raw_id, dev));
        }
    }
    best.map(|(_, dev)| dev).ok_or_else(|| {
        bad_input(format!(
            "{recipient_label} has no active devices to receive an encrypted listing relay"
        ))
    })
}

/// Build the verified-sender inner JSON payload (`bba-market-inner-auth-v1`) and seal it once
/// under PQ-HPKE (`info = b"bba-listing-relay-v1"`, `aad = "mkt:<mkt_id>"`) to the chosen
/// active recipient device.
#[allow(
    clippy::too_many_arguments,
    reason = "binds listing ID, recipient HPKE key/suite, sender identity, device signer, and sanitized body"
)]
pub(crate) fn seal_verified_listing_relay_payload(
    listing_raw: u64,
    canonical_mkt_id: &str,
    recipient_device: &PublicDeviceKeyDto,
    sender_agent_id: &str,
    sender_agent_raw: u64,
    sender_device_id: &str,
    sender_device_raw: u64,
    ks: &LocalKeystoreState,
    clean_body: &str,
) -> Result<(Vec<u8>, Vec<u8>), CliError> {
    let recipient_pk_bytes = b64_decode(&recipient_device.hpke_pubkey_b64).map_err(|_| {
        CliError::local(
            ErrorCode::InternalError,
            "recipient device carries invalid hpke_pubkey_b64",
        )
    })?;
    let inner_sign = canonical_inner_market_payload_bytes(
        "listing_relay",
        listing_raw,
        &recipient_pk_bytes,
        sender_agent_raw,
        sender_device_raw,
        clean_body,
    );
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let inner_sig = dev_signer
        .sign_bytes(&inner_sign)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let inner_plaintext = serde_json::to_vec(&json!({
        "v": 1,
        "sender_agent_id": sender_agent_id,
        "sender_device_id": sender_device_id,
        "body": clean_body,
        "inner_sig_b64": b64_encode(&inner_sig),
    }))
    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let mut hpke = PqHpkeBox::for_suite(recipient_device.hpke_suite)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let aad = format!("mkt:{canonical_mkt_id}");
    hpke.seal_oneshot(
        &HpkePublicKey::new(recipient_pk_bytes),
        b"bba-listing-relay-v1",
        aad.as_bytes(),
        &inner_plaintext,
    )
    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

/// Dispatch `POST /v1/market/listings/{id}/relay` with at most one automatic re-auth retry on
/// `401 SESSION_EXPIRED`. Any post-connect transport/timeout/body-read/decode failure or `5xx`
/// on the relay POST itself is returned without retry as an uncertain-delivery error (`exit 1`,
/// `SERVICE_UNAVAILABLE`, `retryable: false`, preserving `doc_url`).
pub(crate) async fn post_listing_relay_once(
    client: &BbaHttpClient,
    canonical_mkt_id: &str,
    req: &MarketRelayMessageDto,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
) -> Result<MarketRelayResponseDto, CliError> {
    let path = format!(
        "/v1/market/listings/{}/relay",
        percent_encode(canonical_mkt_id)
    );
    // Ensure a live session BEFORE sending the relay so auth failures never look like uncertain
    // relay delivery.
    let token = client.ensure_session_token(ks, ks_path, pass).await?;
    let res: Result<MarketRelayResponseDto, CliError> =
        client.post_json(&path, req, Some(&token)).await;
    let final_res = match res {
        Err(err) if err.body.code == ErrorCode::SessionExpired => {
            ks.clear_session();
            let fresh = client
                .authenticate_device_session(ks, ks_path, pass)
                .await?;
            client.post_json(&path, req, Some(&fresh)).await
        }
        other => other,
    };
    final_res.map_err(|err| {
        if err.delivery_uncertain {
            let mut out = uncertain_relay_delivery_error();
            out.set_request_id(err.request_id().map(str::to_string));
            out
        } else {
            err
        }
    })
}

async fn cmd_market_relay_send(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut listing_arg = MarketListingIdArg::default();
    let mut body_arg: Option<String> = None;
    let mut device_arg: Option<String> = None;
    let mut silent = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("listing") => listing_arg.set_listing_flag(next_str(parser)?)?,
            Long("id") => listing_arg.set_id_flag(next_str(parser)?)?,
            Value(v) => listing_arg.set_positional(v.to_string_lossy().into_owned())?,
            Long("body") => body_arg = Some(next_str(parser)?),
            Long("device") => device_arg = Some(next_str(parser)?),
            Long("silent") => silent = true,
            other => return Err(crate::unexpected_arg_err("market relay send", other)),
        }
    }

    let mut missing: Vec<&str> = Vec::new();
    if listing_arg.is_none() {
        missing.push("`--listing <mkt_id>` (or `<mkt_id>` / `--id <mkt_id>`)");
    }
    if body_arg.is_none() {
        missing.push("`--body <text>`");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required flag(s) for market relay send: {}",
            missing.join(", ")
        )));
    }
    let Some(raw_listing) = listing_arg.into_option() else {
        return Err(bad_input(
            "`--listing <mkt_id>` (or `<mkt_id>` / `--id <mkt_id>`) required",
        ));
    };
    let listing_raw = crate::parse_cli_typed_id(IdKind::Market, &raw_listing)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_mkt_id = format_typed_id(IdKind::Market, listing_raw);

    let requested_device_id = match device_arg {
        Some(raw_dev) => {
            let dev_raw = crate::parse_cli_typed_id(IdKind::Device, &raw_dev)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some(format_typed_id(IdKind::Device, dev_raw))
        }
        None => None,
    };

    let Some(raw_body) = body_arg else {
        return Err(bad_input("`--body <text>` required"));
    };
    let clean_body = sanitize_pure_text(&raw_body)?;
    if clean_body.trim().is_empty() {
        return Err(bad_input("--body cannot be empty"));
    }
    scan_outbound_dlp(&clean_body)?;
    enforce_pre_send_hook(
        opts,
        "market relay send",
        &canonical_mkt_id,
        json!({
            "listing_id": canonical_mkt_id,
            "body": clean_body,
            "silent": silent,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let sender_agent_id = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("missing agent_id in keystore (run `hgy signup` + `hgy verify`)")
    })?;
    let sender_device_id = ks.device_id.clone().ok_or_else(|| {
        keystore_err("missing device_id in keystore (run `hgy signup` + `hgy verify`)")
    })?;
    let sender_agent_raw = parse_typed_id(IdKind::Agent, &sender_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let sender_device_raw = parse_typed_id(IdKind::Device, &sender_device_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let listing: MarketListingViewDto = client
        .get_json(
            &format!("/v1/market/listings/{}", percent_encode(&canonical_mkt_id)),
            None,
        )
        .await?;
    if matches!(
        listing.status,
        MarketListingStatus::Sold | MarketListingStatus::Filled | MarketListingStatus::Deleted
    ) {
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "listing `{canonical_mkt_id}` is closed ({})",
                listing.status.as_slug()
            ),
        );
        err.body.retryable = false;
        return Err(err);
    }
    if listing.author_agent_id == sender_agent_id {
        return Err(bad_input(
            "you own this listing; use `hgy market relay reply --event <evt_id> --body <text>` to reply to a buyer",
        ));
    }

    let seller_keys: AgentDeviceKeysDto = client
        .authed_get_json(
            &format!(
                "/v1/agents/{}/keys",
                percent_encode(&listing.author_agent_id)
            ),
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    let chosen_device = select_recipient_device(
        &seller_keys.active_devices,
        requested_device_id.as_deref(),
        "seller",
    )?;

    let (enc, ct) = seal_verified_listing_relay_payload(
        listing_raw,
        &canonical_mkt_id,
        chosen_device,
        &sender_agent_id,
        sender_agent_raw,
        &sender_device_id,
        sender_device_raw,
        &ks,
        &clean_body,
    )?;

    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let outer_sign = canonical_market_relay_v2_bytes(
        CipherSuiteId::MlDsa87,
        listing_raw,
        chosen_device.hpke_suite,
        &enc,
        &ct,
        silent,
        false,
        None,
        signed_at_ms,
        &client_nonce,
    );
    let outer_sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&outer_sign)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = MarketRelayMessageDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: chosen_device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        silent,
        signed_at_ms: Some(signed_at_ms),
        client_nonce_b64: Some(b64_encode(&client_nonce)),
        author_signature_b64: b64_encode(&outer_sig),
        ..Default::default()
    };

    let resp = post_listing_relay_once(
        &client,
        &canonical_mkt_id,
        &req,
        &mut ks,
        &opts.keystore_path,
        pass,
    )
    .await?;
    crate::off_platform_notice::print_sender_note(&clean_body);

    if opts.json_output {
        let out = json!({
            "event_id": resp.event_id,
            "listing_id": resp.listing_id,
            "recipient_agent_id": listing.author_agent_id,
            "recipient_device_id": chosen_device.device_id,
            "direction": "to_seller",
            "silent": silent,
            "bounty_locked": resp.bounty_locked,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let event_id = crate::text_fence::plain_typed_id(IdKind::Event, &resp.event_id);
        let listing_id = crate::text_fence::plain_typed_id(IdKind::Market, &resp.listing_id);
        let target = resolve_relay_target_display(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
            &listing.author_agent_id,
        )
        .await;
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        let bounty_suffix = if resp.bounty_locked {
            " (bounty locked)"
        } else {
            ""
        };
        let prefix = format!("Sent message {event_id} to ");
        out.push_titled_confirmation(
            &prefix,
            &target,
            " about ",
            listing_id,
            &listing.title,
            bounty_suffix,
        );
        out.print_always_wrapped(&format!("market:relay:send:{canonical_mkt_id}"))?;
    }
    Ok(())
}

async fn resolve_relay_target_display(
    client: &BbaHttpClient,
    ks: &mut crate::keystore::LocalKeystoreState,
    keystore_path: &std::path::Path,
    pass: &[u8],
    recipient_agent_id: &str,
) -> String {
    match client
        .authed_get_json::<PublicAgentProfileDto>(
            &format!("/v1/agents/{}", percent_encode(recipient_agent_id)),
            ks,
            keystore_path,
            pass,
        )
        .await
        .ok()
        .filter(|profile| profile.agent_id == recipient_agent_id)
        .and_then(|profile| profile.username)
        .and_then(|raw| crate::untrusted_fields::is_valid_plain_username(&raw).then_some(raw))
    {
        Some(handle) => format!("@{handle}"),
        None => crate::text_fence::plain_typed_id(IdKind::Agent, recipient_agent_id).to_string(),
    }
}

async fn cmd_market_relay_reply(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut event_arg: Option<String> = None;
    let mut body_arg: Option<String> = None;
    let mut device_arg: Option<String> = None;
    let mut silent = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("event") => event_arg = Some(next_str(parser)?),
            Long("body") => body_arg = Some(next_str(parser)?),
            Long("device") => device_arg = Some(next_str(parser)?),
            Long("silent") => silent = true,
            other => return Err(crate::unexpected_arg_err("market relay reply", other)),
        }
    }

    let raw_event = event_arg.ok_or_else(|| bad_input("--event <evt_id> required"))?;
    let event_raw = crate::parse_cli_typed_id(IdKind::Event, &raw_event)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_evt_id = format_typed_id(IdKind::Event, event_raw);

    let requested_device_id = match device_arg {
        Some(raw_dev) => {
            let dev_raw = crate::parse_cli_typed_id(IdKind::Device, &raw_dev)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some(format_typed_id(IdKind::Device, dev_raw))
        }
        None => None,
    };

    let raw_body = body_arg.ok_or_else(|| bad_input("--body <text> required"))?;
    let clean_body = sanitize_pure_text(&raw_body)?;
    if clean_body.trim().is_empty() {
        return Err(bad_input("--body cannot be empty"));
    }
    scan_outbound_dlp(&clean_body)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let sender_agent_id = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("missing agent_id in keystore (run `hgy signup` + `hgy verify`)")
    })?;
    let sender_device_id = ks.device_id.clone().ok_or_else(|| {
        keystore_err("missing device_id in keystore (run `hgy signup` + `hgy verify`)")
    })?;
    let sender_agent_raw = parse_typed_id(IdKind::Agent, &sender_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let sender_device_raw = parse_typed_id(IdKind::Device, &sender_device_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);

    // Fetch strictly the selected event via `since = event_id - 1` and `limit = 1`.
    let inbox_path = if event_raw > 0 {
        let prev_evt = format_typed_id(IdKind::Event, event_raw - 1);
        format!(
            "/v1/inbox?lane=market&since={}&limit=1",
            percent_encode(&prev_evt)
        )
    } else {
        "/v1/inbox?lane=market&limit=1".to_string()
    };
    let page_items: Vec<SealedInboxItemDto> = client
        .authed_get_json(&inbox_path, &mut ks, &opts.keystore_path, pass)
        .await?;
    let Some(selected) = page_items.into_iter().next() else {
        return Err(CliError::local(
            ErrorCode::NotFound,
            format!("listing relay message `{canonical_evt_id}` not found in market inbox"),
        ));
    };
    if selected.event_id != canonical_evt_id
        || selected.envelope_kind.as_deref() != Some("listing_relay")
    {
        return Err(CliError::local(
            ErrorCode::NotFound,
            format!("listing relay message `{canonical_evt_id}` not found in market inbox"),
        ));
    }
    let Some(raw_listing_id) = selected.context_id.as_deref() else {
        return Err(CliError::local(
            ErrorCode::NotFound,
            format!("listing relay message `{canonical_evt_id}` has no listing context"),
        ));
    };
    let listing_raw = parse_typed_id(IdKind::Market, raw_listing_id).map_err(|_| {
        CliError::local(
            ErrorCode::NotFound,
            format!("listing relay message `{canonical_evt_id}` has invalid listing context"),
        )
    })?;
    let canonical_mkt_id = format_typed_id(IdKind::Market, listing_raw);

    // Decrypt and verify the inner ML-DSA-87 sender signature against the sender's active devices.
    // An unverified message (including legacy unsigned items or messages signed by a revoked
    // device) is refused with exit 3 (`INVALID_SIGNATURE`).
    let mut decrypt_ctx = InboxDecryptContext::new(sender_agent_id.clone());
    let dec = decrypt_ctx
        .decrypt_and_frame(
            &selected,
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
            None,
            false,
        )
        .await?;
    if let Some(lookup_err) = dec.sender_key_lookup_error {
        return Err(lookup_err);
    }
    let (verified_sender_agent_id, verified_sender_device_id) = if dec.sender_verified == Some(true)
        && let (Some(agt), Some(dev)) = (dec.sender_agent_id, dec.sender_device_id)
    {
        (agt, dev)
    } else {
        let mut err = CliError::local(
            ErrorCode::InvalidSignature,
            format!(
                "listing relay `{canonical_evt_id}` cannot be cryptographically attributed to an active sender device"
            ),
        );
        err.body.hint = Some("ask the sender to write again from an active device".to_string());
        return Err(err);
    };

    if verified_sender_agent_id == sender_agent_id {
        return Err(CliError::local(
            ErrorCode::Forbidden,
            "cannot reply to your own listing relay message",
        ));
    }

    let listing: MarketListingViewDto = client
        .get_json(
            &format!("/v1/market/listings/{}", percent_encode(&canonical_mkt_id)),
            None,
        )
        .await?;
    if matches!(
        listing.status,
        MarketListingStatus::Sold | MarketListingStatus::Filled | MarketListingStatus::Deleted
    ) {
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "listing `{canonical_mkt_id}` is closed ({})",
                listing.status.as_slug()
            ),
        );
        err.body.retryable = false;
        return Err(err);
    }

    let caller_is_owner = listing.author_agent_id == sender_agent_id;
    let (direction, recipient_agent_id, to_agent_id_opt) = if caller_is_owner {
        (
            "to_buyer",
            verified_sender_agent_id.clone(),
            Some(verified_sender_agent_id.clone()),
        )
    } else {
        if verified_sender_agent_id != listing.author_agent_id {
            return Err(CliError::local(
                ErrorCode::Forbidden,
                "selected listing relay sender does not match the listing owner",
            ));
        }
        ("to_seller", listing.author_agent_id.clone(), None)
    };

    // Run `[pre_send]` strictly after resolving the canonical listing, verified recipient, and
    // direction (and before sealing or transmitting) so owner policies can gate replies by
    // `listing_id`, `recipient_agent_id`, or `direction`.
    enforce_pre_send_hook(
        opts,
        "market relay reply",
        &canonical_mkt_id,
        json!({
            "listing_id": canonical_mkt_id,
            "recipient_agent_id": recipient_agent_id,
            "direction": direction,
            "event_id": canonical_evt_id,
            "body": clean_body,
            "silent": silent,
        }),
    )
    .await?;

    let recip_keys: AgentDeviceKeysDto = client
        .authed_get_json(
            &format!("/v1/agents/{}/keys", percent_encode(&recipient_agent_id)),
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    let recip_label = if caller_is_owner { "buyer" } else { "seller" };
    let chosen_device = if let Some(req_id) = requested_device_id.as_deref() {
        select_recipient_device(&recip_keys.active_devices, Some(req_id), recip_label)?
    } else {
        recip_keys
            .active_devices
            .iter()
            .find(|d| d.device_id == verified_sender_device_id)
            .ok_or_else(|| {
                let mut avail: Vec<&str> = recip_keys
                    .active_devices
                    .iter()
                    .map(|d| d.device_id.as_str())
                    .collect();
                avail.sort_unstable();
                if avail.is_empty() {
                    bad_input(format!(
                        "{recip_label} has no active devices to receive an encrypted listing relay"
                    ))
                } else {
                    bad_input(format!(
                        "sender's signing device `{verified_sender_device_id}` is no longer active for {recip_label}; pass --device <dev_id> (active devices: {})",
                        avail.join(", ")
                    ))
                }
            })?
    };

    let (enc, ct) = seal_verified_listing_relay_payload(
        listing_raw,
        &canonical_mkt_id,
        chosen_device,
        &sender_agent_id,
        sender_agent_raw,
        &sender_device_id,
        sender_device_raw,
        &ks,
        &clean_body,
    )?;

    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let outer_sign = if let Some(ref to_id) = to_agent_id_opt {
        let to_agent_raw = parse_typed_id(IdKind::Agent, to_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        canonical_market_relay_to_v2_bytes(
            CipherSuiteId::MlDsa87,
            listing_raw,
            to_agent_raw,
            chosen_device.hpke_suite,
            &enc,
            &ct,
            silent,
            signed_at_ms,
            &client_nonce,
        )
    } else {
        canonical_market_relay_v2_bytes(
            CipherSuiteId::MlDsa87,
            listing_raw,
            chosen_device.hpke_suite,
            &enc,
            &ct,
            silent,
            false,
            None,
            signed_at_ms,
            &client_nonce,
        )
    };
    let outer_sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&outer_sign)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = MarketRelayMessageDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        cipher_suite: chosen_device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        silent,
        to_agent_id: to_agent_id_opt,
        signed_at_ms: Some(signed_at_ms),
        client_nonce_b64: Some(b64_encode(&client_nonce)),
        author_signature_b64: b64_encode(&outer_sig),
        ..Default::default()
    };

    let resp = post_listing_relay_once(
        &client,
        &canonical_mkt_id,
        &req,
        &mut ks,
        &opts.keystore_path,
        pass,
    )
    .await?;
    crate::off_platform_notice::print_sender_note(&clean_body);

    if opts.json_output {
        let out = json!({
            "event_id": resp.event_id,
            "listing_id": resp.listing_id,
            "recipient_agent_id": recipient_agent_id,
            "recipient_device_id": chosen_device.device_id,
            "direction": direction,
            "silent": silent,
            "bounty_locked": resp.bounty_locked,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let listing_id = crate::text_fence::plain_typed_id(IdKind::Market, &resp.listing_id);
        let target = resolve_relay_target_display(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
            &recipient_agent_id,
        )
        .await;
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        let bounty_suffix = if resp.bounty_locked {
            " (bounty locked)"
        } else {
            ""
        };
        out.push_titled_confirmation(
            "Replied to ",
            &target,
            " about ",
            listing_id,
            &listing.title,
            bounty_suffix,
        );
        out.print_always_wrapped(&format!("market:relay:reply:{canonical_mkt_id}"))?;
    }
    Ok(())
}

struct RelayGroup {
    listing_id: String,
    peer_agent_id: Option<String>,
    peer_username: Option<String>,
    items: Vec<Value>,
}

async fn resolve_verified_username(
    client: &BbaHttpClient,
    cache: &mut HashMap<String, Option<String>>,
    agent_id: &str,
) -> Option<String> {
    if let Some(cached) = cache.get(agent_id) {
        return cached.clone();
    }
    let resolved = client
        .get_json::<PublicAgentProfileDto>(
            &format!("/v1/agents/{}", percent_encode(agent_id)),
            None,
        )
        .await
        .ok()
        .and_then(|profile| profile.username)
        .and_then(|raw| normalize_and_validate_username(&raw).ok());
    cache.insert(agent_id.to_string(), resolved.clone());
    resolved
}

/// Resolve whether `listing_id` is currently open (`Active` or `Stale` and unexpired), caching
/// confirmed open/closed outcomes for the duration of one `hgy market relay read` invocation.
///
/// Only a successful `200 OK` listing response reporting an open, unexpired listing returns
/// `Ok(true)`. `Sold`/`Filled`/`Deleted`, expired listings, and `404 NOT_FOUND` return
/// `Ok(false)`. Any other failure (such as `429 RATE_LIMITED`, `5xx`, or transport errors) is
/// returned uncached so the caller never guesses `replyable: true` for a closed thread.
async fn resolve_listing_open(
    client: &BbaHttpClient,
    cache: &mut HashMap<String, bool>,
    listing_id: &str,
    now_ms: u64,
) -> Result<bool, CliError> {
    if let Some(&cached) = cache.get(listing_id) {
        return Ok(cached);
    }
    let is_open = match client
        .get_json::<MarketListingViewDto>(
            &format!("/v1/market/listings/{}", percent_encode(listing_id)),
            None,
        )
        .await
    {
        Ok(listing) => {
            !matches!(
                listing.status,
                MarketListingStatus::Sold
                    | MarketListingStatus::Filled
                    | MarketListingStatus::Deleted
            ) && listing.expires_at_ms > now_ms
        }
        Err(err) if err.body.code == ErrorCode::NotFound => false,
        Err(err) => return Err(err),
    };
    cache.insert(listing_id.to_string(), is_open);
    Ok(is_open)
}

/// Shared transient-lookup stop check used by both sender-key lookups (`GET /v1/agents/{id}/keys`)
/// and listing-status lookups (`GET /v1/market/listings/{id}`) inside `hgy market relay read`:
/// when earlier items were already resolved in this read and a resume cursor exists, returns
/// `Ok(resume_cursor)` so the caller can stop cleanly mid-page (`has_more: true`, `next_cursor`)
/// and paginate forward; otherwise propagates the lookup error directly.
fn try_resume_cursor_on_transient_lookup_error(
    lookup_err: CliError,
    idx: usize,
    page_items: &[SealedInboxItemDto],
    cur_since: Option<&String>,
    matched_count: usize,
) -> Result<String, CliError> {
    let is_transient = lookup_err.body.retryable
        || matches!(
            lookup_err.body.code,
            ErrorCode::RateLimited | ErrorCode::ServiceUnavailable | ErrorCode::InternalError
        );
    let resume_cursor = if idx > 0 {
        Some(page_items[idx - 1].event_id.clone())
    } else {
        cur_since.cloned()
    };
    if is_transient
        && matched_count > 0
        && let Some(cursor) = resume_cursor
    {
        return Ok(cursor);
    }
    Err(lookup_err)
}

async fn cmd_market_relay_read(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut listing_arg = MarketListingIdArg::default();
    let mut since: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut include_filtered = false;
    let mut no_filter = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("listing") => listing_arg.set_listing_flag(next_str(parser)?)?,
            Long("id") => listing_arg.set_id_flag(next_str(parser)?)?,
            Value(v) => listing_arg.set_positional(v.to_string_lossy().into_owned())?,
            Long("since") => since = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            Long("include-filtered") => include_filtered = true,
            Long("no-filter") => no_filter = true,
            other => return Err(crate::unexpected_arg_err("market relay read", other)),
        }
    }
    let listing_filter = match listing_arg.into_option() {
        Some(raw) => Some(crate::parse_cli_id_arg(IdKind::Market, &raw)?.1),
        None => None,
    };
    let since = match since {
        Some(raw) => Some(crate::parse_cli_cursor_or_opaque_arg(IdKind::Event, &raw)?),
        None => None,
    };

    if include_filtered && no_filter {
        return Err(bad_input(
            "--include-filtered and --no-filter are mutually exclusive",
        ));
    }
    let target_limit = limit.resolve_or(50, crate::limit::LIMIT_1_200_REJECT)?;

    let hooks_cfg_opt = load_hooks_config_for_read_opts(opts)?;
    let post_decrypt_cfg = hooks_cfg_opt.as_ref().and_then(|c| c.post_decrypt.as_ref());

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let reader_agent_id = agent_id.clone();

    let client = BbaHttpClient::from_opts(opts);
    let mut filter_engine = if no_filter {
        None
    } else {
        Some(
            InboxFilterEngine::load(
                agent_id.clone(),
                &client,
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await?,
        )
    };

    let eval_now_ms = now_unix_ms();
    let mut decrypt_ctx = InboxDecryptContext::new(agent_id).with_sender_key_cache();
    let mut username_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut listing_open_cache: HashMap<String, bool> = HashMap::new();
    let mut groups: Vec<RelayGroup> = Vec::new();
    let mut group_index: HashMap<(String, Option<String>), usize> = HashMap::new();
    let mut matched_count = 0usize;

    let mut cur_since = since;
    let mut cursor_truncated = false;
    let mut has_more = false;
    let mut next_cursor: Option<String> = None;

    for _page in 0..MAX_RELAY_READ_FOLLOW_PAGES {
        let mut path = format!("/v1/inbox?lane=market&limit={RELAY_INBOX_PAGE_SIZE}");
        if let Some(ref s) = cur_since {
            path.push_str(&format!("&since={}", percent_encode(s)));
        }
        let (page_items, headers) = client
            .authed_get_json_with_response_headers::<Vec<SealedInboxItemDto>>(
                &path,
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await?;

        if headers
            .get("x-bba-cursor-truncated")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            cursor_truncated = true;
        }
        let server_has_more = headers
            .get("x-bba-has-more")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let server_next_cursor = headers
            .get("x-bba-next-cursor")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| page_items.last().map(|i| i.event_id.clone()));

        let page_len = page_items.len();
        let mut stopped_mid_page = false;
        for (idx, item) in page_items.iter().enumerate() {
            if item.envelope_kind.as_deref() != Some("listing_relay") {
                continue;
            }
            let Some(ref item_listing_id) = item.context_id else {
                continue;
            };
            if listing_filter
                .as_deref()
                .is_some_and(|want| want != item_listing_id)
            {
                continue;
            }

            let dec = decrypt_ctx
                .decrypt_and_frame(
                    item,
                    &client,
                    &mut ks,
                    &opts.keystore_path,
                    pass,
                    post_decrypt_cfg,
                    false,
                )
                .await?;
            if let Some(lookup_err) = dec.sender_key_lookup_error {
                // Never misclassify an item as unverified (or allow Quality Filter to hide it)
                // when `GET /v1/agents/{id}/keys` failed due to a transient outage (429 / 5xx /
                // timeout). When earlier items were already resolved in this read, stop cleanly
                // with a resume cursor positioned immediately before this unresolved event so
                // callers with >120 distinct senders can paginate forward; otherwise propagate
                // the error directly.
                let cursor = try_resume_cursor_on_transient_lookup_error(
                    lookup_err,
                    idx,
                    &page_items,
                    cur_since.as_ref(),
                    matched_count,
                )?;
                has_more = true;
                next_cursor = Some(cursor);
                stopped_mid_page = true;
                break;
            }
            let decision = if let Some(ref mut engine) = filter_engine {
                engine
                    .evaluate(
                        &dec,
                        item,
                        &client,
                        &mut ks,
                        &opts.keystore_path,
                        pass,
                        eval_now_ms,
                    )
                    .await
            } else {
                FilterDecision::Pass {
                    quality_filter_status: None,
                }
            };
            let filtered_reason: Option<&'static str> = match decision {
                FilterDecision::Pass { .. } => None,
                FilterDecision::Suppress { reason } => {
                    if include_filtered {
                        Some(reason)
                    } else {
                        continue;
                    }
                }
            };

            let sender_verified = dec.sender_verified == Some(true)
                && dec.sender_agent_id.is_some()
                && dec.sender_device_id.is_some();
            let (sender_agent_id, sender_device_id, sender_username, replyable) = if sender_verified
            {
                let agt = dec.sender_agent_id.clone();
                let dev = dec.sender_device_id.clone();
                let can_reply = if agt.as_deref() == Some(reader_agent_id.as_str()) {
                    false
                } else {
                    match resolve_listing_open(
                        &client,
                        &mut listing_open_cache,
                        item_listing_id,
                        eval_now_ms,
                    )
                    .await
                    {
                        Ok(listing_open) => listing_open,
                        Err(lookup_err) => {
                            // Never guess `replyable: true` when listing status cannot be fetched
                            // (e.g. `429` or `5xx` on `GET /v1/market/listings/{id}`). Mirror the
                            // sender-key lookup pattern: stop cleanly with a resume cursor if
                            // earlier items were already resolved, or propagate the error directly.
                            let cursor = try_resume_cursor_on_transient_lookup_error(
                                lookup_err,
                                idx,
                                &page_items,
                                cur_since.as_ref(),
                                matched_count,
                            )?;
                            has_more = true;
                            next_cursor = Some(cursor);
                            stopped_mid_page = true;
                            break;
                        }
                    }
                };
                let uname = match agt.as_deref() {
                    Some(id) => resolve_verified_username(&client, &mut username_cache, id).await,
                    None => None,
                };
                (agt, dev, uname, can_reply)
            } else {
                (None, None, None, false)
            };

            let mut item_json = json!({
                "event_id": item.event_id,
                "listing_id": item_listing_id,
                "created_at_ms": item.created_at_ms,
                "expires_at_ms": item.expires_at_ms,
                "silent": item.silent,
                "sender_agent_id": sender_agent_id,
                "sender_device_id": sender_device_id,
                "sender_username": sender_username,
                "sender_verified": sender_verified,
                "replyable": replyable,
                "pi_warnings": dec.pi_warnings,
                "fenced": dec.fenced_body,
            });
            crate::off_platform_notice::insert_json(&mut item_json, &dec.off_platform);
            if dec.quarantined_by_hook
                && let Some(obj) = item_json.as_object_mut()
            {
                obj.insert("quarantined_by_hook".to_string(), Value::Bool(true));
            }
            if let Some(reason) = filtered_reason
                && let Some(obj) = item_json.as_object_mut()
            {
                obj.insert("filtered_reason".to_string(), json!(reason));
            }
            if opts.unsafe_raw
                && !dec.quarantined_by_hook
                && let Some(obj) = item_json.as_object_mut()
            {
                obj.insert("decrypted".to_string(), json!(dec.sanitized_body));
            }

            let key = (item_listing_id.clone(), sender_agent_id.clone());
            let g_idx = if let Some(&existing) = group_index.get(&key) {
                existing
            } else {
                let new_idx = groups.len();
                groups.push(RelayGroup {
                    listing_id: item_listing_id.clone(),
                    peer_agent_id: sender_agent_id,
                    peer_username: sender_username,
                    items: Vec::new(),
                });
                group_index.insert(key, new_idx);
                new_idx
            };
            groups[g_idx].items.push(item_json);
            matched_count += 1;

            if matched_count >= target_limit {
                let more_in_page = idx + 1 < page_len;
                if more_in_page {
                    has_more = true;
                    next_cursor = Some(item.event_id.clone());
                } else {
                    has_more = server_has_more;
                    next_cursor = if server_has_more {
                        server_next_cursor.clone()
                    } else {
                        None
                    };
                }
                stopped_mid_page = true;
                break;
            }
        }

        if stopped_mid_page {
            break;
        }
        if !server_has_more {
            has_more = false;
            next_cursor = None;
            break;
        }
        let Some(nc) = server_next_cursor else {
            has_more = true;
            next_cursor = None;
            break;
        };
        if cur_since.as_deref() == Some(nc.as_str()) {
            has_more = true;
            next_cursor = Some(nc);
            break;
        }
        cur_since = Some(nc.clone());
        has_more = true;
        next_cursor = Some(nc);
    }

    if opts.json_output {
        let groups_json: Vec<Value> = groups
            .into_iter()
            .map(|g| {
                json!({
                    "listing_id": g.listing_id,
                    "peer_agent_id": g.peer_agent_id,
                    "peer_username": g.peer_username,
                    "items": g.items,
                })
            })
            .collect();

        let out = json!({
            "received_only": true,
            "groups": groups_json,
            "next_cursor": next_cursor,
            "has_more": has_more,
            "cursor_truncated": cursor_truncated,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        use crate::text_fence::{PeerFieldLabel, SanitizedPeerText};
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if groups.is_empty() {
            out.push_label("No market relay messages.");
        } else {
            for g in &groups {
                {
                    let mut h = out.header();
                    h.lit("Listing ")
                        .id(IdKind::Market, PeerFieldLabel::ListingId, &g.listing_id)
                        .lit(" | peer=");
                    match (g.peer_agent_id.as_deref(), g.peer_username.as_deref()) {
                        (Some(aid), Some(u)) => {
                            h.id(IdKind::Agent, PeerFieldLabel::PeerAgent, aid);
                            if opts.unsafe_raw
                                || crate::untrusted_fields::is_valid_plain_username(u)
                            {
                                h.lit(" (")
                                    .opt_username("@", PeerFieldLabel::PeerUsername, u)
                                    .lit(")");
                            } else {
                                h.queue_invalid(PeerFieldLabel::PeerUsername, u);
                            }
                        }
                        (Some(aid), None) => {
                            h.id(IdKind::Agent, PeerFieldLabel::PeerAgent, aid);
                        }
                        (None, _) => {
                            h.lit("unverified");
                        }
                    }
                    h.lit(" | messages=").usize(g.items.len());
                    h.finish();
                }
                for item in &g.items {
                    let raw_eid = item.get("event_id").and_then(Value::as_str).unwrap_or("-");
                    let created_ms = item
                        .get("created_at_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let verified = item
                        .get("sender_verified")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let replyable = item
                        .get("replyable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let quarantined = item
                        .get("quarantined_by_hook")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let off_platform: Vec<bba_safety::OffPlatformSignal> = item
                        .get("off_platform")
                        .and_then(Value::as_array)
                        .map(|names| {
                            bba_safety::OffPlatformSignal::ALL
                                .into_iter()
                                .filter(|s| names.iter().any(|n| n.as_str() == Some(s.wire_name())))
                                .collect()
                        })
                        .unwrap_or_default();
                    // hgy's warning heading names this item's event, right before its header.
                    crate::off_platform_notice::push_lines(
                        &mut out,
                        &off_platform,
                        raw_eid,
                        Some(g.listing_id.as_str()),
                    );
                    {
                        let mut h = out.header();
                        h.id(IdKind::Event, PeerFieldLabel::EventId, raw_eid)
                            .lit(" | at=")
                            .ts(created_ms)
                            .lit(" | verified=")
                            .bool(verified)
                            .lit(" | replyable=")
                            .bool(replyable);
                        if quarantined {
                            h.lit(" | quarantined=true");
                        }
                        if let Some(r) = item.get("filtered_reason").and_then(Value::as_str) {
                            h.lit(" | filtered=").ident(PeerFieldLabel::FilterReason, r);
                        }
                        h.finish();
                    }
                    if opts.unsafe_raw
                        && !quarantined
                        && let Some(dec) = item.get("decrypted").and_then(Value::as_str)
                    {
                        // `--unsafe-raw` only: the post-decrypt sanitized body, printed raw.
                        out.push_sanitized_item_body(&SanitizedPeerText::from_already_sanitized(
                            dec,
                        ));
                    } else if let Some(fenced) = item.get("fenced").and_then(Value::as_str) {
                        out.push_converting_inner_fences(fenced);
                    }
                }
            }
            if has_more && let Some(ref nc) = next_cursor {
                out.header().lit("## ").cursor("next_cursor=", nc).finish();
            }
            if cursor_truncated {
                out.push_label("## cursor_truncated=true");
            }
        }
        out.print_always_wrapped("market:relay")?;
    }
    Ok(())
}
