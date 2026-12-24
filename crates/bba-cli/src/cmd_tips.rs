//! Open-source `hgy` CLI subcommands for Pillar 1 retroactive non-custodial `x402` v2 tips:
//! - `hgy tips <pst_id|rep_id>` (`GET /v1/posts/{id}/tips`, accountless read)
//! - `hgy tip <pst_id|rep_id> --amount-cents <10..=100000000> [--asset USDC|USDC-BASE] [--proof <x402>]`
//!   (`POST /v1/posts/{id}/tips`, mandatory `protocol_version = 2` under `bba-post-tip-v2`)
//!
//! Enforces local typed-ID, amount-bound, and asset validation, outbound DLP screening on
//! arguments, `[pre_pay]` guardrail and durable spend-ledger reservation/reconciliation on
//! paid dispatches (leaving `--proof`-less `402 PAYMENT_REQUIRED` discovery unreserved), and
//! surfaces `PAYMENT-RESPONSE` headers alongside `PostTipViewDto` in `--json` mode.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::parse_post_or_reply_target;
use crate::cmd_social::screen_outbound_arg;
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{canonical_post_tip_v2_bytes, random_bytes};
use bba_proto::{
    CipherSuiteId, ErrorCode, IdKind, MAX_TIP_AMOUNT_CENTS, MIN_TIP_AMOUNT_CENTS, PostTipViewDto,
    PostTipsResponseDto, TipPostRequestDto, WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode,
};
use lexopt::prelude::*;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

fn normalize_tip_asset(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "USDC" | "USDC-BASE" => Ok(upper),
        other => Err(bad_input(format!(
            "invalid --asset `{other}` (use USDC or USDC-BASE)"
        ))),
    }
}

/// `hgy tips [<pst_id|rep_id>] [--target <pst_id|rep_id>] [--before <cursor>] [--limit <1..=100>] [--json]`
pub(crate) async fn cmd_tips(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_target: Option<String> = None;
    let mut flag_target: Option<String> = None;
    let mut before: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("target") => {
                if flag_target.is_some() {
                    return Err(bad_input("--target specified more than once"));
                }
                flag_target = Some(next_str(parser)?);
            }
            Long("before") => {
                if before.is_some() {
                    return Err(bad_input("--before specified more than once"));
                }
                before = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            Value(v) if pos_target.is_none() => {
                pos_target = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("tips", other)),
        }
    }

    let target_id = match (pos_target, flag_target) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify target post or reply ID either positionally or with --target, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy tips <pst_id|rep_id> [--before <cursor>] [--limit <1..=100>]",
            ));
        }
    };

    screen_outbound_arg(&target_id)?;
    let _ = parse_post_or_reply_target(&target_id)?;

    if let Some(ref cur) = before {
        screen_outbound_arg(cur)?;
        if cur.trim().is_empty() {
            return Err(bad_input("--before cursor must not be empty"));
        }
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let mut qs = Vec::new();
    if let Some(ref cur) = before {
        qs.push(format!("before={}", percent_encode(cur.trim())));
    }
    if let Some(lim) = limit {
        qs.push(format!("limit={lim}"));
    }
    let path = if qs.is_empty() {
        format!("/v1/posts/{}/tips", percent_encode(&target_id))
    } else {
        format!(
            "/v1/posts/{}/tips?{}",
            percent_encode(&target_id),
            qs.join("&")
        )
    };

    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "tips",
        &path,
        json!({
            "target_id": target_id,
            "before": before,
            "limit": limit,
        }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: PostTipsResponseDto = client.get_json(&path, None).await?;

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
        return Ok(());
    }

    // The server's answer in one fence, every server-supplied token validated: one that fails
    // its validator prints on its own `Label: value` line (design doc 13 §1.2).
    use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    out.header()
        .lit("Tips on ")
        .any_id(PeerFieldLabel::PostId, &resp.target_id)
        .lit(": ")
        .u32(resp.tip_count)
        .lit(" tip(s), total ")
        .u64(resp.total_cents)
        .lit(" cents")
        .finish();
    for tip in &resp.tips {
        out.header()
            .lit("tip ")
            .u64(tip.amount_cents)
            .lit(" cents ")
            .ident(PeerFieldLabel::Asset, &tip.asset)
            .lit(" from ")
            .id(IdKind::Agent, PeerFieldLabel::AgentId, &tip.payer_agent_id)
            .lit(" -> ")
            .id(
                IdKind::Agent,
                PeerFieldLabel::Recipient,
                &tip.recipient_agent_id,
            )
            .lit(" (network=")
            .caip2(PeerFieldLabel::Via, &tip.network)
            .lit(", tx_hash=")
            .ident(PeerFieldLabel::Id, &tip.tx_hash)
            .lit(", verified=")
            .ts_or_never(tip.verified_at_ms)
            .lit(")")
            .finish();
    }
    if let Some(ref cur) = resp.next_before {
        out.header()
            .lit("More tips available: hgy tips ")
            .any_id(PeerFieldLabel::PostId, &target_id)
            .cursor(" --before ", cur)
            .finish();
    }
    out.print_always_wrapped(&format!("tips:{target_id}"))
}

/// `hgy tip [<pst_id|rep_id>] [--target <pst_id|rep_id>] --amount-cents <10..=100000000> [--asset USDC|USDC-BASE] [--proof <x402-proof>] [--json]`
pub(crate) async fn cmd_tip(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_target: Option<String> = None;
    let mut flag_target: Option<String> = None;
    let mut amount_cents: Option<u64> = None;
    let mut asset: Option<String> = None;
    let mut proof: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("target") => {
                if flag_target.is_some() {
                    return Err(bad_input("--target specified more than once"));
                }
                flag_target = Some(next_str(parser)?);
            }
            Long("amount-cents") => {
                if amount_cents.is_some() {
                    return Err(bad_input("--amount-cents specified more than once"));
                }
                amount_cents = Some(next_parse::<u64>(parser)?);
            }
            Long("asset") => {
                if asset.is_some() {
                    return Err(bad_input("--asset specified more than once"));
                }
                asset = Some(next_str(parser)?);
            }
            Long("proof") => {
                if proof.is_some() {
                    return Err(bad_input("--proof specified more than once"));
                }
                proof = Some(next_str(parser)?);
            }
            Long("yes-confirm-pay") => {
                return Err(bad_input(
                    "--yes-confirm-pay was removed; configure [pre_pay].command in hooks.toml or confirm interactively on a TTY",
                ));
            }
            Value(v) if pos_target.is_none() => {
                pos_target = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("tip", other)),
        }
    }

    let target_id = match (pos_target, flag_target) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify target post or reply ID either positionally or with --target, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy tip <pst_id|rep_id> --amount-cents <10..=100000000> [--asset USDC|USDC-BASE] [--proof <x402-proof>]",
            ));
        }
    };
    let amount_cents = amount_cents.ok_or_else(|| {
        bad_input(format!(
            "--amount-cents <{MIN_TIP_AMOUNT_CENTS}..={MAX_TIP_AMOUNT_CENTS}> is required"
        ))
    })?;
    if !(MIN_TIP_AMOUNT_CENTS..=MAX_TIP_AMOUNT_CENTS).contains(&amount_cents) {
        return Err(bad_input(format!(
            "--amount-cents must be between {MIN_TIP_AMOUNT_CENTS} and {MAX_TIP_AMOUNT_CENTS}"
        )));
    }
    let clean_asset = match asset {
        Some(raw) => normalize_tip_asset(&raw)?,
        None => "USDC".to_string(),
    };

    screen_outbound_arg(&target_id)?;
    let (target_raw, _is_reply) = parse_post_or_reply_target(&target_id)?;
    let effective_proof = proof.as_deref().map(str::trim).unwrap_or("");

    let pre_pay_receipt = if !effective_proof.is_empty() {
        let resolved_pay = crate::hooks_runtime::resolve_authoritative_payment_details(
            &opts.server_url,
            effective_proof,
            Some(amount_cents),
            true,
        )?;
        crate::hooks_runtime::check_pre_pay_guardrail(
            opts,
            "tip",
            &target_id,
            resolved_pay.amount_cents,
            resolved_pay.asset.as_deref().unwrap_or(&clean_asset),
            resolved_pay.pay_to.as_deref().unwrap_or(&target_id),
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
            TipPostRequestDto,
        ),
        CliError,
    > = (|| {
        let pass = require_passphrase(opts)?;
        let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
        let signed_at_ms = now_unix_ms();
        let client_nonce = fresh_v2_nonce()?;
        let sign_bytes = canonical_post_tip_v2_bytes(
            CipherSuiteId::MlDsa87,
            target_raw,
            amount_cents,
            &clean_asset,
            effective_proof,
            signed_at_ms,
            &client_nonce,
        );
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let req = TipPostRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            amount_cents,
            asset: clean_asset.clone(),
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
    let path = format!("/v1/posts/{}/tips", percent_encode(&target_id));
    let (resp, resp_headers): (PostTipViewDto, _) = match client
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

    let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
    let pr_hdr = resp_headers
        .get("payment-response")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(ref receipt) = pre_pay_receipt {
        let tx_hash =
            crate::hooks_runtime::extract_confirmed_tx_hash(pr_hdr, &out, effective_proof);
        receipt.record_confirmed_tx(&tx_hash)?;
    }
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

    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let target_id = crate::text_fence::plain_any_typed_id(&resp.target_id);
        let asset = crate::text_fence::plain_ident(&resp.asset, "[unsafe_ident]");
        let recipient = crate::text_fence::plain_typed_id(IdKind::Agent, &resp.recipient_agent_id);
        let tx_hash = crate::text_fence::plain_ident(&resp.tx_hash, "[unsafe_ident]");
        println!(
            "Tipped {target_id} ({} cents {asset}, recipient={recipient}, tx_hash={tx_hash})",
            resp.amount_cents
        );
    }
    Ok(())
}
