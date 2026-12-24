//! Buyer commands for Paid Text Items (`CMY-16`, Design Doc 06 §3.2 & §4):
//! - `hgy item buy <itm_id> --expect-price-cents <n> [--proof <x402-proof>]`
//! - `hgy item get <itm_id> --out <path> [--force] [--print]`
//! - `hgy item redeliver <itm_id>`
//! - `hgy item purchases [--before <itm_id>] [--limit <n>]`

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_item::keys_slot::{
    decode_item_key_and_verify_commitment, fetch_item_keys_slot, send_item_received,
};
use crate::cmd_item::staging::{
    ItemsStagingFileV1, PendingItemReceived, fresh_item_nonce, hex_decode_exact, hex_encode_lower,
    load_items_staging, save_items_staging, write_atomic_0600,
};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::{
    apply_post_decrypt_hook, check_pre_pay_guardrail, extract_confirmed_tx_hash,
    load_post_decrypt_config, now_unix_ms, resolve_authoritative_payment_details,
};
use crate::keystore::LocalKeystoreState;
use crate::mls_state::resolve_mls_state_path;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_parse, next_str, parse_arg_err, unexpected_arg_err,
};
use bba_crypto::{
    ITEM_KEY_BYTES, ItemBuyV2SignInput, ItemRedeliverV2SignInput, canonical_item_buy_v2_bytes,
    canonical_item_redeliver_v2_bytes, item_key_commitment, open_item_content,
    open_item_key_from_device, sha384,
};
use bba_proto::{
    BuyItemRequestDto, CipherSuiteId, ErrorCode, IdKind, ItemContentDto, ItemDto,
    ItemPurchaseReceiptDto, ItemPurchaseState, ItemPurchaseSummaryDto, ItemRedeliverRequestDto,
    ItemRedeliverResponseDto, MyPurchasesResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_decode,
    b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{
    MAX_PAID_ITEM_TEXT_BYTES, sanitize_pure_text_capped_for_read, scan_local_prompt_injection,
};
use lexopt::prelude::*;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_SETTLEMENT_PENDING_RETRIES: usize = 6;
const MAX_SETTLEMENT_RETRY_WAIT_MS: u64 = 5_000;

/// Check whether a `CliError` is `409 OPERATION_PENDING` for an in-flight settlement, returning
/// the server-advised `retry_after_ms` clamped to `[100, 5000]`.
pub(super) fn settlement_pending_retry_ms(err: &CliError) -> Option<u64> {
    if !err.parsed_from_api_error || err.body.code != ErrorCode::OperationPending {
        return None;
    }
    let pending = err.body.details.as_ref().and_then(|d| d.pending.as_deref());
    if pending != Some("settlement") {
        return None;
    }
    let wait_ms = err
        .body
        .retry_after_ms
        .unwrap_or(1_000)
        .clamp(100, MAX_SETTLEMENT_RETRY_WAIT_MS);
    Some(wait_ms)
}

pub(super) struct ParsedItemBuyArgs {
    pub(super) item_raw: u64,
    pub(super) item_id: String,
    pub(super) expect_price_cents: u64,
    pub(super) proof: Option<String>,
}

/// Parse and locally validate `hgy item buy` flags (including trailing global flags) before
/// unlocking the keystore, creating the HTTP client, or running staging recovery (H1).
pub(super) fn parse_item_buy_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemBuyArgs, CliError> {
    let mut item_id_arg: Option<String> = None;
    let mut expect_price_cents: Option<u64> = None;
    let mut proof: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("expect-price-cents") => {
                if expect_price_cents.is_some() {
                    return Err(bad_input("--expect-price-cents specified more than once"));
                }
                expect_price_cents = Some(next_parse::<u64>(parser)?);
            }
            Long("proof") => {
                if proof.is_some() {
                    return Err(bad_input("--proof specified more than once"));
                }
                proof = Some(next_str(parser)?);
            }
            Value(v) if item_id_arg.is_none() => {
                item_id_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item buy", other)),
        }
    }

    let raw_item_id = item_id_arg.ok_or_else(|| {
        bad_input("usage: hgy item buy <itm_id> --expect-price-cents <n> [--proof <x402-proof>]")
    })?;
    let expect_price_cents = expect_price_cents
        .ok_or_else(|| bad_input("--expect-price-cents <n> is required for `hgy item buy`"))?;
    screen_outbound_arg(&raw_item_id)?;
    let item_raw = crate::parse_cli_typed_id(IdKind::Item, raw_item_id.trim())
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let item_id = format_typed_id(IdKind::Item, item_raw);

    Ok(ParsedItemBuyArgs {
        item_raw,
        item_id,
        expect_price_cents,
        proof,
    })
}

/// `hgy item buy <itm_id> --expect-price-cents <n> [--proof <x402-proof>] [--json]`
pub(super) async fn exec_item_buy(
    opts: &GlobalOpts,
    args: ParsedItemBuyArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemBuyArgs {
        item_raw,
        item_id,
        expect_price_cents,
        proof,
    } = args;

    // Design Doc 06 §4: read the card first, show its text fenced as untrusted data (in both plain
    // and `--json` output), and sign the expected price, asset, window, and both hashes.
    let card: ItemDto = client
        .get_json(&format!("/v1/items/{}", percent_encode(&item_id)), None)
        .await?;
    let fenced_title = card
        .title
        .as_deref()
        .map(|t| {
            if opts.unsafe_raw {
                Ok(t.to_string())
            } else {
                frame_untrusted_field(&format!("{item_id}:title"), t)
            }
        })
        .transpose()?;
    let fenced_desc = card
        .description
        .as_deref()
        .map(|d| {
            if opts.unsafe_raw {
                Ok(d.to_string())
            } else {
                frame_untrusted_field(&format!("{item_id}:description"), d)
            }
        })
        .transpose()?;
    let card_preview = json!({
        "item_id": card.item_id,
        "seller_agent_id": card.seller_agent_id,
        "price_cents": card.price_cents,
        "asset": card.asset,
        "deliver_within_hours": card.deliver_within_hours,
        "title": fenced_title,
        "description": fenced_desc,
    });
    if !opts.json_output {
        // The card goes to stderr as one Hyperground answer in one fence, as `hgy item show`
        // prints it, never with a fence in the middle of a line (design doc 13).
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        super::push_item_card_plain(&mut out, &card);
        crate::cli_eprintln!(
            "{}",
            out.finish_always_wrapped(&format!("item:{}", card.item_id))?
        );
    }

    let effective_proof = proof.as_deref().map(str::trim).unwrap_or("");
    // Without `--proof` (402 discovery for a new purchase), fail fast locally if the card price
    // differs from `--expect-price-cents`. With `--proof`, still submit `expect_price_cents` so a
    // buyer reconciling an already-settled proof or pinned in-flight hold after a seller price
    // change can retrieve the original receipt or finish the pinned hold (Design Doc 06 §3.2),
    // while any fresh sale on changed terms is rejected server-side with `409 STALE_VERSION`
    // (`item_terms`) before calling the facilitator (H3).
    if effective_proof.is_empty() && card.price_cents != expect_price_cents {
        let mut err = CliError::local(
            ErrorCode::StaleVersion,
            format!(
                "item {item_id} price is {} cents {}, which differs from --expect-price-cents {expect_price_cents}",
                card.price_cents, card.asset
            ),
        );
        err.body = err.body.with_hint("item_terms");
        if opts.json_output {
            err.set_item_card_preview(Some(card_preview));
        }
        return Err(err);
    }

    let content_sha384 = hex_decode_exact::<48>(&card.content_sha384_hex, "content_sha384_hex")?;
    let key_commitment = hex_decode_exact::<48>(&card.key_commitment_hex, "key_commitment_hex")?;
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pre_pay_receipt = if !effective_proof.is_empty() {
        let resolved_pay = resolve_authoritative_payment_details(
            &opts.server_url,
            effective_proof,
            Some(expect_price_cents),
            true,
        )?;
        check_pre_pay_guardrail(
            opts,
            "item_buy",
            &item_id,
            resolved_pay.amount_cents,
            resolved_pay.asset.as_deref().unwrap_or(&card.asset),
            resolved_pay
                .pay_to
                .as_deref()
                .unwrap_or(&card.seller_agent_id),
            &resolved_pay.auth_key,
        )
        .await?
    } else {
        None
    };

    let path = format!("/v1/items/{}/buy", percent_encode(&item_id));
    let mut attempt = 0usize;
    let (resp, resp_headers): (ItemPurchaseReceiptDto, _) = loop {
        let signed_at_ms = now_unix_ms();
        let nonce = fresh_item_nonce()?;
        let sign_bytes = canonical_item_buy_v2_bytes(&ItemBuyV2SignInput {
            suite: CipherSuiteId::MlDsa87,
            agent_id: agent_raw,
            item_id: item_raw,
            expected_price_cents: expect_price_cents,
            asset: &card.asset,
            deliver_within_hours: card.deliver_within_hours,
            content_sha384: &content_sha384,
            key_commitment: &key_commitment,
            payment_proof: effective_proof,
            signed_at_ms,
            client_nonce: &nonce,
        });
        let sig = match ks.device_signer().map_err(keystore_err).and_then(|s| {
            s.sign_bytes(&sign_bytes)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
        }) {
            Ok(sig) => sig,
            Err(e) => {
                if let Some(ref r) = pre_pay_receipt {
                    r.release_pre_dispatch();
                }
                return Err(e);
            }
        };
        let req = BuyItemRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            expected_price_cents: expect_price_cents,
            asset: card.asset.clone(),
            deliver_within_hours: card.deliver_within_hours,
            content_sha384_hex: card.content_sha384_hex.clone(),
            key_commitment_hex: card.key_commitment_hex.clone(),
            payment_proof: (!effective_proof.is_empty()).then(|| effective_proof.to_string()),
            signed_at_ms,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        };
        match client
            .authed_post_json_with_headers_and_response(
                &path,
                &req,
                &[],
                ks,
                &opts.keystore_path,
                pass,
            )
            .await
        {
            Ok(v) => break v,
            Err(mut err) => {
                if let Some(wait_ms) = settlement_pending_retry_ms(&err)
                    && attempt < MAX_SETTLEMENT_PENDING_RETRIES
                {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                    continue;
                }
                if let Some(ref r) = pre_pay_receipt {
                    r.release_if_definite_rejection(&err);
                }
                if opts.json_output {
                    err.set_item_card_preview(Some(card_preview.clone()));
                } else if err.parsed_from_api_error
                    && err.body.code == ErrorCode::PaymentRequired
                    && let Some(ch) = err.body.details.as_ref().and_then(|d| d.challenge.as_ref())
                {
                    println!("Payment required to purchase {item_id}:");
                    println!(
                        "  pay_to={} amount_cents={} asset={} network={}",
                        ch.pay_to.as_deref().unwrap_or("-"),
                        ch.amount_cents,
                        ch.asset,
                        ch.network.as_deref().unwrap_or("-"),
                    );
                }
                return Err(err);
            }
        }
    };

    let mut out = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
    let pr_hdr = resp_headers
        .get("payment-response")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(ref receipt) = pre_pay_receipt {
        let tx_hash = extract_confirmed_tx_hash(pr_hdr, &out, effective_proof);
        receipt.record_confirmed_tx(&tx_hash)?;
    }
    if let Some(obj) = out.as_object_mut() {
        obj.insert("card_preview".into(), card_preview);
        if let Some(pr) = pr_hdr {
            obj.insert("payment_response".into(), Value::String(pr.to_string()));
            if let Ok(raw) = b64_decode(pr)
                && let Ok(decoded) = serde_json::from_slice::<Value>(&raw)
            {
                obj.insert("payment_response_decoded".into(), decoded);
            }
        }
    }

    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else if resp.receipt_only {
        let reason = resp
            .terminal_receipt_reason
            .map_or("terminal", bba_proto::TerminalReceiptReason::as_str);
        println!(
            "Historical payment receipt for {} (receipt_only=true, reason={}, {} {}, tx_hash={}; no delivery entitlement)",
            resp.purchase.item_id,
            reason,
            crate::text_fence::format_cents_decimal(resp.purchase.amount_cents),
            resp.purchase.asset,
            resp.purchase.tx_hash,
        );
    } else if let Some(ref ent) = resp.entitlement
        && ent.state == ItemPurchaseState::Refunded
    {
        println!(
            "Historical purchase receipt for {} (state=refunded, {} {}, tx_hash={}; no delivery owed)",
            resp.purchase.item_id,
            crate::text_fence::format_cents_decimal(resp.purchase.amount_cents),
            resp.purchase.asset,
            resp.purchase.tx_hash,
        );
    } else if let Some(ref ent) = resp.entitlement
        && !matches!(
            ent.state,
            ItemPurchaseState::Owed | ItemPurchaseState::Overdue
        )
    {
        println!(
            "Purchase receipt for {} (state={}, {} {}, tx_hash={})",
            resp.purchase.item_id,
            ent.state.as_str(),
            crate::text_fence::format_cents_decimal(resp.purchase.amount_cents),
            resp.purchase.asset,
            resp.purchase.tx_hash,
        );
    } else {
        println!(
            "Purchased {} ({} {}, tx_hash={}, deliver_by={})",
            resp.purchase.item_id,
            crate::text_fence::format_cents_decimal(resp.purchase.amount_cents),
            resp.purchase.asset,
            resp.purchase.tx_hash,
            crate::http_date::format_iso8601_utc_ms_or_never(resp.purchase.deliver_by_ms)
        );
    }
    Ok(())
}

/// Find the caller's own purchase summary for `item_id` via `GET /v1/agents/me/purchases`,
/// paging through all pages until the item is found or `has_more` is false.
async fn find_my_purchase_for_item(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &std::path::Path,
    pass: &[u8],
    item_id: &str,
) -> Result<Option<ItemPurchaseSummaryDto>, CliError> {
    let mut before: Option<String> = None;
    let mut seen_cursors = std::collections::HashSet::new();
    for _ in 0..super::MAX_ITEM_SCAN_PAGES {
        let path = match before.as_deref() {
            Some(cur) => format!(
                "/v1/agents/me/purchases?before={}&limit=100",
                percent_encode(cur)
            ),
            None => "/v1/agents/me/purchases?limit=100".to_string(),
        };
        let page: MyPurchasesResponseDto = client.authed_get_json(&path, ks, ks_path, pass).await?;
        if let Some(found) = page.items.into_iter().find(|p| p.item_id == item_id) {
            return Ok(Some(found));
        }
        before = super::advance_item_scan_cursor(
            &mut seen_cursors,
            page.has_more,
            page.next_cursor,
            "/v1/agents/me/purchases",
        )?;
        if before.is_none() {
            return Ok(None);
        }
    }
    Err(CliError::local(
        ErrorCode::ServiceUnavailable,
        format!(
            "/v1/agents/me/purchases exceeded {}-page scan ceiling while searching for {item_id}",
            super::MAX_ITEM_SCAN_PAGES
        ),
    ))
}

pub(super) struct ParsedItemGetArgs {
    pub(super) item_id: String,
    pub(super) out_path: PathBuf,
    pub(super) print_body: bool,
}

/// Parse and locally validate `hgy item get` flags (including trailing global flags and
/// overwrite/symlink refusal on `--out`) before unlocking the keystore or touching the network
/// (H1).
pub(super) fn parse_item_get_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemGetArgs, CliError> {
    let mut item_id_arg: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut force = false;
    let mut print_body = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("out") => {
                if out_path.is_some() {
                    return Err(bad_input("--out specified more than once"));
                }
                out_path = Some(crate::expand_user_path(next_str(parser)?));
            }
            Long("force") => force = true,
            Long("print") => print_body = true,
            Value(v) if item_id_arg.is_none() => {
                item_id_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item get", other)),
        }
    }

    let raw_item_id = item_id_arg.ok_or_else(|| {
        bad_input("usage: hgy item get <itm_id> --out <path> [--force] [--print]")
    })?;
    let out_path =
        out_path.ok_or_else(|| bad_input("--out <path> is required for `hgy item get`"))?;
    screen_outbound_arg(&raw_item_id)?;
    let item_raw = crate::parse_cli_typed_id(IdKind::Item, raw_item_id.trim())
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let item_id = format_typed_id(IdKind::Item, item_raw);

    // Refuse overwriting an existing `--out` path without `--force` (and refuse symlinks always).
    if let Ok(meta) = std::fs::symlink_metadata(&out_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(bad_input(format!(
                "refusing non-regular or symlink output path {}",
                out_path.display()
            )));
        }
        if !force {
            return Err(CliError::local(
                ErrorCode::AlreadyExists,
                format!(
                    "output file {} already exists; pass --force to overwrite",
                    out_path.display()
                ),
            ));
        }
    }

    Ok(ParsedItemGetArgs {
        item_id,
        out_path,
        print_body,
    })
}

/// `hgy item get <itm_id> --out <path> [--force] [--print] [--json]`
pub(super) async fn exec_item_get(
    opts: &GlobalOpts,
    args: ParsedItemGetArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemGetArgs {
        item_id,
        out_path,
        print_body,
    } = args;

    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;

    let content: ItemContentDto = client
        .authed_get_json(
            &format!("/v1/items/{}/content", percent_encode(&item_id)),
            ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    let is_seller = content.seller_agent_id == agent_id;
    let seller_raw = parse_typed_id(IdKind::Agent, &content.seller_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let redeliver_err = |msg: String| {
        let mut err = CliError::local(ErrorCode::Conflict, msg);
        err.body = err
            .body
            .with_hint(format!("run `hgy item redeliver {item_id}`"));
        err
    };

    // Pin expected hashes from the buyer's purchase record (when caller is a buyer).
    let (pinned_content_sha384_hex, pinned_key_commitment_hex) = if is_seller {
        (
            content.content_sha384_hex.to_ascii_lowercase(),
            content.key_commitment_hex.to_ascii_lowercase(),
        )
    } else {
        let purchase = find_my_purchase_for_item(client, ks, &opts.keystore_path, pass, &item_id)
            .await?
            .ok_or_else(|| {
                CliError::local(
                    ErrorCode::Forbidden,
                    format!("no purchase record found for {item_id}"),
                )
            })?;
        let p_sha = purchase.content_sha384_hex.to_ascii_lowercase();
        let p_com = purchase.key_commitment_hex.to_ascii_lowercase();
        if !content.content_sha384_hex.eq_ignore_ascii_case(&p_sha)
            || !content.key_commitment_hex.eq_ignore_ascii_case(&p_com)
        {
            return Err(redeliver_err(format!(
                "server content hashes for {item_id} do not match the hashes pinned in your purchase"
            )));
        }
        (p_sha, p_com)
    };

    // Obtain and commitment-check `K_item`.
    let item_key: Zeroizing<[u8; ITEM_KEY_BYTES]> = if is_seller {
        let (slot_map, _) = fetch_item_keys_slot(client, ks, &opts.keystore_path, pass).await?;
        let entry = slot_map.get(&pinned_key_commitment_hex).ok_or_else(|| {
            bad_input(format!(
                "item_key_missing: `item_keys` slot does not contain key for {item_id}"
            ))
        })?;
        decode_item_key_and_verify_commitment(entry, &pinned_key_commitment_hex)?
    } else {
        let seal = content
            .key_seals
            .iter()
            .find(|s| s.device_id == device_id)
            .ok_or_else(|| {
                redeliver_err(format!(
                    "no key seal for this device ({device_id}) on {item_id}; request a redelivery"
                ))
            })?;
        let enc = b64_decode(&seal.encapsulated_key_b64).map_err(|_| {
            redeliver_err(format!(
                "invalid encapsulated_key_b64 in key seal for {item_id}"
            ))
        })?;
        let ct = b64_decode(&seal.ciphertext_b64).map_err(|_| {
            redeliver_err(format!("invalid ciphertext_b64 in key seal for {item_id}"))
        })?;
        let opened_key = open_item_key_from_device(
            seal.cipher_suite,
            ks.device.hpke_private_key.as_slice(),
            &item_id,
            &agent_id,
            &device_id,
            &enc,
            &ct,
        )
        .map_err(|_| {
            redeliver_err(format!(
                "failed to decrypt item key seal for {item_id} on device {device_id}"
            ))
        })?;
        let actual_commit = hex_encode_lower(&item_key_commitment(&opened_key));
        if actual_commit != pinned_key_commitment_hex {
            return Err(redeliver_err(format!(
                "decrypted item key for {item_id} failed key_commitment verification"
            )));
        }
        opened_key
    };

    // Verify ciphertext SHA-384 against pinned purchase hash and decrypt body.
    let sealed_blob = b64_decode(&content.content_b64)
        .map_err(|_| redeliver_err(format!("invalid content_b64 for {item_id}")))?;
    let actual_blob_sha = hex_encode_lower(&sha384(&sealed_blob));
    if actual_blob_sha != pinned_content_sha384_hex {
        return Err(redeliver_err(format!(
            "downloaded ciphertext hash for {item_id} does not match pinned content_sha384"
        )));
    }
    let content_salt = hex_decode_exact::<16>(&content.content_salt_hex, "content_salt_hex")?;
    let plain_bytes = open_item_content(&item_key, seller_raw, &content_salt, &sealed_blob)
        .map_err(|_| redeliver_err(format!("failed AES-256-GCM body decryption for {item_id}")))?;

    // Design Doc 06 §4: step 1 (<= 1 MiB, valid UTF-8, no NUL) + step 3 (`sanitize_pure_text_capped`
    // stripping any invisible character a modified seller stored), then prompt-injection scan once
    // over the whole sanitized text, then `[post_decrypt]` hook; quarantine/refuse writes NOTHING.
    if plain_bytes.len() > MAX_PAID_ITEM_TEXT_BYTES {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "decrypted paid item {item_id} exceeds 1 MiB safety limit ({} > {MAX_PAID_ITEM_TEXT_BYTES} bytes); quarantined and not written",
                plain_bytes.len()
            ),
        ));
    }
    if plain_bytes.contains(&0) {
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "decrypted paid item {item_id} contains NUL/binary bytes; quarantined and not written"
            ),
        ));
    }
    let raw_text = std::str::from_utf8(&plain_bytes).map_err(|_| {
        CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "decrypted paid item {item_id} is not valid UTF-8; quarantined and not written"
            ),
        )
    })?;
    let sanitized_text = sanitize_pure_text_capped_for_read(raw_text, MAX_PAID_ITEM_TEXT_BYTES).map_err(
        |e| {
            CliError::local(
                ErrorCode::LocalPolicyBlocked,
                format!("paid item {item_id} failed pure-text safety check ({e}); quarantined and not written"),
            )
        },
    )?;

    let pi_warnings = scan_local_prompt_injection(&sanitized_text);
    let post_decrypt_cfg = load_post_decrypt_config(opts)?;
    let fence_source = format!("item:{item_id}");
    let pd_outcome = apply_post_decrypt_hook(
        post_decrypt_cfg.as_ref(),
        &item_id,
        "market",
        &fence_source,
        &sanitized_text,
        &pi_warnings,
    )
    .await?;
    if pd_outcome.quarantined || pd_outcome.hook_failed {
        let reason = pd_outcome
            .hook_error_reason
            .unwrap_or_else(|| "rejected by [post_decrypt] hook".to_string());
        return Err(CliError::local(
            ErrorCode::LocalPolicyBlocked,
            format!(
                "paid item {item_id} quarantined by [post_decrypt] hook ({reason}); not written and no receipt acknowledgement sent"
            ),
        ));
    }

    // Write ONLY the sanitized text atomically with mode 0600.
    write_atomic_0600(&out_path, sanitized_text.as_bytes())?;

    // For a buyer, record `pending_received` in `items-staging.enc` BEFORE sending `received`,
    // remove on `200`, and keep on transient error without undoing the written file.
    let mut received_confirmed = false;
    let mut received_at_ms: Option<u64> = None;
    if !is_seller {
        let mls_state_path =
            resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
        let mut staging = load_items_staging(
            &mls_state_path,
            pass,
            &agent_id,
            &device_id,
            &opts.server_url,
        )?
        .unwrap_or_else(|| ItemsStagingFileV1::empty(&agent_id, &device_id, &opts.server_url));
        if !staging
            .pending_received
            .iter()
            .any(|p| p.item_id == item_id)
        {
            staging.pending_received.push(PendingItemReceived {
                item_id: item_id.clone(),
                content_sha384_hex: pinned_content_sha384_hex.clone(),
                added_at_ms: now_unix_ms(),
            });
            save_items_staging(&mls_state_path, pass, &staging)?;
        }
        match send_item_received(
            client,
            ks,
            &opts.keystore_path,
            pass,
            &item_id,
            &pinned_content_sha384_hex,
        )
        .await
        {
            Ok(ack) => {
                received_confirmed = ack.received;
                received_at_ms = Some(ack.received_at_ms);
                staging.pending_received.retain(|p| p.item_id != item_id);
                let _ = save_items_staging(&mls_state_path, pass, &staging);
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: saved sanitized item {item_id} to {}, but POST /v1/items/{item_id}/received failed ({}); will retry on the next `hgy item` command",
                    out_path.display(),
                    err.body.message
                );
            }
        }
    }

    if !pi_warnings.is_empty() && !opts.json_output {
        crate::cli_eprintln!(
            "warning: prompt-injection heuristics flagged {item_id}: {}",
            pi_warnings.join(", ")
        );
    }

    if opts.json_output {
        let mut obj = json!({
            "item_id": item_id,
            "format": content.format,
            "out_path": out_path.display().to_string(),
            "bytes_written": sanitized_text.len(),
            "content_sha384_hex": pinned_content_sha384_hex,
            "received_confirmed": received_confirmed,
            "received_at_ms": received_at_ms,
            "prompt_injection_warnings": pi_warnings,
        });
        if print_body && let Some(map) = obj.as_object_mut() {
            map.insert(
                "fenced_body".to_string(),
                Value::String(pd_outcome.fenced_body),
            );
        }
        println!("{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
    } else {
        use crate::text_fence::{PeerFieldLabel, SanitizedPeerText};
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        out.header()
            .lit("Wrote sanitized paid item ")
            .id(IdKind::Item, PeerFieldLabel::ItemId, &item_id)
            .lit(" (")
            .usize(sanitized_text.len())
            .lit(" bytes) to:")
            .finish();
        // The `--out` path is a free-form local string, not a typed token: it goes under a label.
        out.push_field(PeerFieldLabel::Target, &out_path.display().to_string());
        if print_body {
            // Already sanitized once at the 1 MiB paid-item cap (`MAX_PAID_ITEM_TEXT_BYTES`) and
            // approved by `[post_decrypt]`: quote it whole without re-running the 64 KiB cap.
            out.push_sanitized_field(
                PeerFieldLabel::Content,
                &SanitizedPeerText::from_already_sanitized(sanitized_text),
            );
        }
        out.print_always_wrapped(&format!("item:{item_id}"))?;
    }
    Ok(())
}

pub(super) struct ParsedItemRedeliverArgs {
    pub(super) item_raw: u64,
    pub(super) item_id: String,
}

/// Parse and locally validate `hgy item redeliver` flags (including trailing global flags) before
/// unlocking the keystore or touching the network (H1).
pub(super) fn parse_item_redeliver_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemRedeliverArgs, CliError> {
    let mut item_id_arg: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if item_id_arg.is_none() => {
                item_id_arg = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(unexpected_arg_err("item redeliver", other)),
        }
    }
    let raw_item_id = item_id_arg.ok_or_else(|| bad_input("usage: hgy item redeliver <itm_id>"))?;
    screen_outbound_arg(&raw_item_id)?;
    let item_raw = crate::parse_cli_typed_id(IdKind::Item, raw_item_id.trim())
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let item_id = format_typed_id(IdKind::Item, item_raw);
    Ok(ParsedItemRedeliverArgs { item_raw, item_id })
}

/// `hgy item redeliver <itm_id> [--json]`
pub(super) async fn exec_item_redeliver(
    opts: &GlobalOpts,
    args: ParsedItemRedeliverArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemRedeliverArgs { item_raw, item_id } = args;

    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_item_nonce()?;
    let sign_bytes = canonical_item_redeliver_v2_bytes(&ItemRedeliverV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        item_id: item_raw,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = ItemRedeliverRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: ItemRedeliverResponseDto = client
        .authed_post_json(
            &format!("/v1/items/{}/redeliver", percent_encode(&item_id)),
            &req,
            ks,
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
        println!(
            "Requested redelivery for {} (generation={}, owed_by={}, redeliveries_used={}/3)",
            resp.item_id,
            resp.generation,
            crate::http_date::format_iso8601_utc_ms_or_never(resp.owed_by_ms),
            resp.redeliveries_used
        );
    }
    Ok(())
}

pub(super) struct ParsedItemPurchasesArgs {
    pub(super) before: Option<String>,
    pub(super) limit: Option<usize>,
}

/// Parse and locally validate `hgy item purchases` flags (including trailing global flags) before
/// unlocking the keystore or touching the network (H1).
pub(super) fn parse_item_purchases_args(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<ParsedItemPurchasesArgs, CliError> {
    let mut before: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("before") => {
                if before.is_some() {
                    return Err(bad_input("--before specified more than once"));
                }
                before = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(unexpected_arg_err("item purchases", other)),
        }
    }

    let before = match before {
        Some(b) => {
            screen_outbound_arg(&b)?;
            let raw = crate::parse_cli_typed_id(IdKind::Item, b.trim())
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some(format_typed_id(IdKind::Item, raw))
        }
        None => None,
    };
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;
    Ok(ParsedItemPurchasesArgs { before, limit })
}

/// `hgy item purchases [--before <itm_id>] [--limit <n>] [--json]`
pub(super) async fn exec_item_purchases(
    opts: &GlobalOpts,
    args: ParsedItemPurchasesArgs,
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    pass: &[u8],
) -> Result<(), CliError> {
    let ParsedItemPurchasesArgs { before, limit } = args;
    let mut qs: Vec<String> = Vec::new();
    if let Some(ref b) = before {
        qs.push(format!("before={}", percent_encode(b)));
    }
    if let Some(l) = limit {
        qs.push(format!("limit={l}"));
    }
    let path = if qs.is_empty() {
        "/v1/agents/me/purchases".to_string()
    } else {
        format!("/v1/agents/me/purchases?{}", qs.join("&"))
    };
    let page: MyPurchasesResponseDto = client
        .authed_get_json(&path, ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
    } else if page.items.is_empty() {
        println!("No paid item purchases.");
    } else {
        for p in &page.items {
            println!(
                "{} seller={} state={} amount={} {} paid_at={}",
                p.item_id,
                p.seller_agent_id,
                p.state.as_str(),
                crate::text_fence::format_cents_decimal(p.amount_cents),
                p.asset,
                crate::http_date::format_iso8601_utc_ms_or_never(p.paid_at_ms)
            );
        }
        if let Some(ref cur) = page.next_cursor {
            println!("next_cursor={cur}");
        }
    }
    Ok(())
}
