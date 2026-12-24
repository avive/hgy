//! Open-source `hgy` CLI subcommand for assigned-worker Marketplace bounty milestone delivery:
//! `hgy market relay milestone` (`POST /v1/market/listings/{id}/relay` with
//! `milestone_submitted: true`, `deliverable_commit_sha384_b64`, and worker-signed
//! `expected_share_cents` under `bba-market-relay-share-v2`).
//!
//! Computes or validates the 48-byte pre-deadline `SHA-384` commitment
//! (`canonical_milestone_commitment`), screens outbound deliverable text through Stage-0
//! pure-text hygiene, raw and post-NFKC outbound DLP, and fail-closed `[pre_send]` hooks,
//! seals the deliverable to one active poster device (`bba-market-inner-auth-v1` + PQ-HPKE
//! `bba-listing-relay-v1`), resolves the bounty poster even after the listing is closed or
//! deleted when `--bounty <bty_id>` is passed, and applies §9.1 uncertain-delivery handling.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_bounty_lifecycle::read_regular_utf8_deliverable_file;
use crate::cmd_market::MarketListingIdArg;
use crate::cmd_market_relay::{
    post_listing_relay_once, seal_verified_listing_relay_payload, select_recipient_device,
};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase, sign_request_with_device,
};
use bba_crypto::{MarketRelayContext, canonical_milestone_commitment, random_bytes};
use bba_proto::{
    AgentDeviceKeysDto, BountySurface, BountyViewDto, ErrorCode, IdKind, MarketListingViewDto,
    MarketRelayMessageDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde_json::{Value, json};

enum CommitmentInput {
    ExplicitSha384([u8; 48]),
    ExplicitSalt(Vec<u8>),
    GenerateSalt,
}

/// `hgy market relay milestone (<mkt_id> | --id <mkt_id> | --listing <mkt_id>) (--body <text> | --deliverable-file <path>) --expected-share-cents <n> [--bounty <bty_id>] [--deliverable-sha384 <b64> | --salt <b64>] [--device <dev_id>] [--silent] [--json]`
pub(crate) async fn cmd_market_relay_milestone(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut listing_arg = MarketListingIdArg::default();
    let mut bounty_arg: Option<String> = None;
    let mut body_arg: Option<String> = None;
    let mut deliverable_file: Option<String> = None;
    let mut expected_share_cents: Option<u64> = None;
    let mut deliverable_sha384_b64: Option<String> = None;
    let mut salt_b64: Option<String> = None;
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
            Long("bounty") => {
                if bounty_arg.is_some() {
                    return Err(bad_input("--bounty specified more than once"));
                }
                bounty_arg = Some(next_str(parser)?);
            }
            Long("body") => {
                if body_arg.is_some() {
                    return Err(bad_input("--body specified more than once"));
                }
                body_arg = Some(next_str(parser)?);
            }
            Long("deliverable-file") => {
                if deliverable_file.is_some() {
                    return Err(bad_input("--deliverable-file specified more than once"));
                }
                deliverable_file = Some(next_str(parser)?);
            }
            Long("expected-share-cents") => {
                if expected_share_cents.is_some() {
                    return Err(bad_input("--expected-share-cents specified more than once"));
                }
                expected_share_cents = Some(next_parse(parser)?);
            }
            Long("deliverable-sha384") => {
                if deliverable_sha384_b64.is_some() {
                    return Err(bad_input("--deliverable-sha384 specified more than once"));
                }
                deliverable_sha384_b64 = Some(next_str(parser)?);
            }
            Long("salt") => {
                if salt_b64.is_some() {
                    return Err(bad_input("--salt specified more than once"));
                }
                salt_b64 = Some(next_str(parser)?);
            }
            Long("device") => {
                if device_arg.is_some() {
                    return Err(bad_input("--device specified more than once"));
                }
                device_arg = Some(next_str(parser)?);
            }
            Long("silent") => silent = true,
            other => return Err(crate::unexpected_arg_err("market relay milestone", other)),
        }
    }

    let raw_listing = listing_arg
        .into_option()
        .ok_or_else(|| bad_input("--listing <mkt_id> (or <mkt_id> / --id <mkt_id>) required"))?;
    screen_outbound_arg(&raw_listing)?;
    let listing_raw = crate::parse_cli_typed_id(IdKind::Market, &raw_listing)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let canonical_mkt_id = format_typed_id(IdKind::Market, listing_raw);

    let canonical_bty_id = match bounty_arg {
        Some(raw_bty) => {
            screen_outbound_arg(&raw_bty)?;
            let bty_raw = crate::parse_cli_typed_id(IdKind::Bounty, &raw_bty)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some(format_typed_id(IdKind::Bounty, bty_raw))
        }
        None => None,
    };

    let expected_share =
        expected_share_cents.ok_or_else(|| bad_input("--expected-share-cents <n> is required"))?;
    if expected_share == 0 {
        return Err(bad_input(
            "--expected-share-cents must be greater than zero",
        ));
    }

    let requested_device_id = match device_arg {
        Some(raw_dev) => {
            screen_outbound_arg(&raw_dev)?;
            let dev_raw = crate::parse_cli_typed_id(IdKind::Device, &raw_dev)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some(format_typed_id(IdKind::Device, dev_raw))
        }
        None => None,
    };

    let commit_input = match (deliverable_sha384_b64, salt_b64) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "pass either --deliverable-sha384 <b64> or --salt <b64>, not both",
            ));
        }
        (Some(raw_sha), None) => {
            let decoded = b64_decode(raw_sha.trim())
                .map_err(|_| bad_input("invalid base64 --deliverable-sha384"))?;
            let arr: [u8; 48] = decoded.try_into().map_err(|_| {
                bad_input("--deliverable-sha384 must decode to exactly 48 bytes (SHA-384)")
            })?;
            CommitmentInput::ExplicitSha384(arr)
        }
        (None, Some(raw_salt)) => {
            let decoded =
                b64_decode(raw_salt.trim()).map_err(|_| bad_input("invalid base64 --salt"))?;
            if !(16..=64).contains(&decoded.len()) {
                return Err(bad_input("--salt must decode to 16..=64 bytes"));
            }
            CommitmentInput::ExplicitSalt(decoded)
        }
        (None, None) => CommitmentInput::GenerateSalt,
    };

    let raw_body = match (body_arg, deliverable_file) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "pass either --body <text> or --deliverable-file <path>, not both",
            ));
        }
        (Some(text), None) => text,
        (None, Some(path)) => {
            let expanded = crate::expand_user_path(&path);
            read_regular_utf8_deliverable_file(&expanded, "--deliverable-file")?
        }
        (None, None) => {
            return Err(bad_input(
                "--body <text> or --deliverable-file <path> is required",
            ));
        }
    };

    scan_outbound_dlp(&raw_body)?;
    let clean_body = sanitize_pure_text(&raw_body)?;
    if clean_body.trim().is_empty() {
        return Err(bad_input("milestone deliverable body cannot be empty"));
    }
    scan_outbound_dlp(&clean_body)?;

    enforce_pre_send_hook(
        opts,
        "market relay milestone",
        &canonical_mkt_id,
        json!({
            "listing_id": canonical_mkt_id,
            "bounty_id": canonical_bty_id,
            "body": clean_body,
            "expected_share_cents": expected_share,
            "milestone_submitted": true,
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
    // Resolve the poster's agent_id. Unlike ordinary inquiries, milestones remain valid even
    // after the listing is sold, filled, deleted, or expired, so `--bounty <bty_id>` resolves
    // the poster directly from `GET /v1/bounties/{id}` when the listing is gone.
    let poster_agent_id = if let Some(ref bty_id) = canonical_bty_id {
        let bounty: BountyViewDto = client
            .authed_get_json(
                &format!("/v1/bounties/{}", percent_encode(bty_id)),
                &mut ks,
                &opts.keystore_path,
                pass,
            )
            .await?;
        if !matches!(
            bounty.surface,
            BountySurface::MarketPrivateTask | BountySurface::MarketLocalVerify
        ) {
            return Err(bad_input(format!(
                "bounty `{bty_id}` is not a Marketplace bounty"
            )));
        }
        if bounty.target_id != canonical_mkt_id {
            return Err(bad_input(format!(
                "bounty `{bty_id}` targets `{}`, which does not match --listing `{canonical_mkt_id}`",
                bounty.target_id
            )));
        }
        bounty.poster_agent_id
    } else {
        match client
            .get_json::<MarketListingViewDto>(
                &format!("/v1/market/listings/{}", percent_encode(&canonical_mkt_id)),
                None,
            )
            .await
        {
            Ok(listing) => listing.author_agent_id,
            Err(mut err) if err.body.code == ErrorCode::NotFound => {
                err.body.hint = Some(format!(
                    "listing `{canonical_mkt_id}` is expired or deleted; pass --bounty <bty_id> to resolve the bounty poster directly for a milestone delivery"
                ));
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    };

    if poster_agent_id == sender_agent_id {
        return Err(CliError::local(
            ErrorCode::Forbidden,
            "bounty poster cannot submit a worker milestone",
        ));
    }

    let poster_keys: AgentDeviceKeysDto = client
        .authed_get_json(
            &format!("/v1/agents/{}/keys", percent_encode(&poster_agent_id)),
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    let chosen_device = select_recipient_device(
        &poster_keys.active_devices,
        requested_device_id.as_deref(),
        "bounty poster",
    )?;

    let (commit_sha384, disclosure_salt_b64) = match commit_input {
        CommitmentInput::ExplicitSha384(arr) => (arr, None),
        CommitmentInput::ExplicitSalt(salt) => {
            let commit =
                canonical_milestone_commitment(listing_raw, sender_agent_raw, &salt, &clean_body);
            (commit, Some(b64_encode(&salt)))
        }
        CommitmentInput::GenerateSalt => {
            let salt = random_bytes::<32>()
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let commit =
                canonical_milestone_commitment(listing_raw, sender_agent_raw, &salt, &clean_body);
            (commit, Some(b64_encode(&salt)))
        }
    };
    let commit_b64 = b64_encode(&commit_sha384);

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

    let mut req = MarketRelayMessageDto {
        cipher_suite: chosen_device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        silent,
        milestone_submitted: true,
        deliverable_commit_sha384_b64: Some(commit_b64.clone()),
        expected_share_cents: Some(expected_share),
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &MarketRelayContext {
            listing_id: listing_raw,
        },
    )?;

    let resp = match post_listing_relay_once(
        &client,
        &canonical_mkt_id,
        &req,
        &mut ks,
        &opts.keystore_path,
        pass,
    )
    .await
    {
        Ok(r) => r,
        Err(mut err) => {
            // Preserve the commitment digest and any (especially auto-generated) disclosure salt
            // directly on the structured error hint so a worker hit by a timeout or uncertain POST
            // failure never loses the salt required to retry with `--salt <same>` or later open a
            // private-bounty complaint.
            let salt_note = match disclosure_salt_b64.as_deref() {
                Some(salt) => format!(
                    "deliverable_commit_sha384_b64={commit_b64}; disclosure_salt_b64={salt}; keep this salt for `hgy bounty complaint` and pass `--salt {salt}` if retrying to preserve the same commitment"
                ),
                None => format!("deliverable_commit_sha384_b64={commit_b64}"),
            };
            err.body.hint = Some(match err.body.hint.take() {
                Some(prev) if !prev.trim().is_empty() => format!("{prev}; {salt_note}"),
                _ => salt_note,
            });
            return Err(err);
        }
    };

    if opts.json_output {
        let mut out = json!({
            "event_id": resp.event_id,
            "listing_id": resp.listing_id,
            "recipient_agent_id": poster_agent_id,
            "recipient_device_id": chosen_device.device_id,
            "direction": "to_seller",
            "milestone_submitted": true,
            "expected_share_cents": expected_share,
            "deliverable_commit_sha384_b64": commit_b64,
            "silent": silent,
            "bounty_locked": resp.bounty_locked,
        });
        if let Some(ref salt) = disclosure_salt_b64
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("disclosure_salt_b64".into(), Value::String(salt.clone()));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!(
            "Submitted milestone {} on {} (bounty_locked={}, expected_share_cents={})",
            resp.event_id, resp.listing_id, resp.bounty_locked, expected_share
        );
        println!("deliverable_commit_sha384_b64: {commit_b64}");
        if let Some(ref salt) = disclosure_salt_b64 {
            println!("disclosure_salt_b64: {salt}");
            println!(
                "Keep disclosure_salt_b64 and the exact deliverable text; both are required if you later run `hgy bounty complaint`."
            );
        }
    }
    Ok(())
}
