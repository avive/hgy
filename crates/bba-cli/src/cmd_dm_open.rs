//! `hgy dm open` command implementation for unlocking and opening paid DM requests
//! (`design doc 43` §1, §2, §3, §4, §7).
//!
//! Modes:
//! - `hgy dm open --paid [--json]`: picks up to 20 waiting locked DMs with locally valid
//!   payments in §3.1 order (highest amount first), prints exact withdrawal instructions (and
//!   `wallet_request` strictly in `--json`), and reports how many remain.
//! - `hgy dm open <dm_id>... [--json]` (1..=20 IDs): if all named DMs already have a saved wallet
//!   receipt (`paid, not opened`), skips withdrawal, shows the screened/fenced texts, and finishes
//!   opening each pending conversation with `waive`. Otherwise prints withdrawal instructions (and
//!   `wallet_request` strictly in `--json`).
//! - `hgy dm open <dm_id>... --receipt <0x...> [--json]`: strictly in §3 order: saves the wallet
//!   receipt for all named messages in one CAS write to `paid_messages` (failing closed before any
//!   text is unlocked if the read/write or binding check fails), screens through `[post_decrypt]`
//!   and shows the fenced message texts (never echoing EIP-3009 signatures), then opens each
//!   still-pending conversation via `POST /v1/dms/{dm_id}/waive`, continuing past individual
//!   failures so only a failed DM stays `paid, not opened`.

use crate::CmdArgRef::*;
use crate::cli_app::sign_request_with_device;
use crate::cli_app::{GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_str, print_json};
use crate::client::{CliError, percent_encode};
use crate::cmd_dm_opening::{DmOpeningBatchItem, fetch_dm, open_dm_openings_batch_in_worker};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::hooks_runtime::load_post_decrypt_config_async;
use crate::inbox_decrypt::render_dm_opening_in_worker;
use crate::key_check::signers::Signers;
use crate::paid_dm_lock::{
    LockedOpeningInfo, LockedOpeningPaymentStatus, LockedPaymentIssue,
    inspect_verified_locked_opening_bytes, is_dm_request_locked_for_receiver,
};
use crate::paid_dm_receipts::{
    PaidMessagePaymentKey, PaidMessageReceiptMessage, PersonalPaidMessagesStateV1,
    WithdrawablePaidCandidate, normalize_wallet_receipt_tx_hash,
    select_withdrawable_paid_candidates,
};
use crate::paid_dm_wallet::{
    COINBASE_WALLET_TOOL_SEND_CALLS, MAX_DM_OPEN_BATCH, build_withdrawal_wallet_request,
    format_wallet_withdraw_instruction, wallet_withdraw_guide_url,
};
use crate::payment_commitment_cli::fetch_self_payable_x402_address_best_effort;
use crate::personal_state_slot::{fetch_slot, mutate_slot};
use crate::screened_message::{ScreenedBodyTarget, ScreenedMessage, screen_mls_message};
use crate::sender_statement::SenderCheck;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use bba_crypto::DmActionContext;
use bba_proto::{
    DecodedMlsPayloadOutcome, DecodedSealedOpeningOrNote, DmActionRequestDto, DmListResponseDto,
    DmRequestAction, DmStatus, DmViewDto, ErrorCode, IdKind, MlsDecodedKind,
    PAYMENT_COMMITMENT_ATOMIC_PER_CENT, PaymentCommitment, decode_sealed_opening_or_note,
    format_typed_id, format_usd_cents, format_usdc_amount, parse_typed_id,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap};
use zeroize::Zeroizing;

/// Upper bound on `/v1/dms` pages scanned by `hgy dm open --paid` (`10 * 200 = 2,000` DMs).
const MAX_PAID_SCAN_PAGES: usize = 10;

/// Batch condition and retry note printed whenever withdrawing more than one paid message
/// (`design doc 43` §1 & §4).
const BATCH_RETRY_INDIVIDUALLY_NOTE: &str = "Use up to 20 with one approval only in a wallet that runs all calls in one transaction or none; with another wallet, withdraw each payment on its own, with its own receipt. If a batch wallet refuses, open them one by one: one of the payments may be gone.";

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Entry point for `hgy dm open <dm_id>... [--receipt <0x...>] | hgy dm open --paid`.
pub(crate) async fn cmd_dm_open(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_dm_ids: Vec<String> = Vec::new();
    let mut paid_mode = false;
    let mut receipt_arg: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("paid") => paid_mode = true,
            Long("receipt") => {
                if receipt_arg.is_some() {
                    return Err(bad_input("--receipt specified more than once"));
                }
                receipt_arg = Some(next_str(parser)?);
            }
            Value(v) => {
                raw_dm_ids.push(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("dm open", other)),
        }
    }

    if paid_mode {
        if !raw_dm_ids.is_empty() {
            return Err(bad_input(
                "--paid cannot be combined with explicit <dm_id> arguments",
            ));
        }
        if receipt_arg.is_some() {
            let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
            cmd_globals.warn_if_omitted();
            let open_cmd = cmd_globals.format_cmd("dm open <dm_id>... --receipt <0x...>");
            return Err(bad_input(
                "--paid cannot be combined with --receipt; pass the exact <dm_id> list that was withdrawn",
            )
            .with_hint(format!(
                "Run `{open_cmd}` with the exact DM IDs from the withdrawal request."
            )));
        }
        return run_dm_open_paid(opts).await;
    }

    if raw_dm_ids.is_empty() {
        return Err(bad_input(
            "usage: hgy dm open <dm_id>... [--receipt <0x...>] | hgy dm open --paid",
        ));
    }
    if raw_dm_ids.len() > MAX_DM_OPEN_BATCH {
        return Err(bad_input(format!(
            "at most {MAX_DM_OPEN_BATCH} messages can be opened in one call (got {})",
            raw_dm_ids.len()
        )));
    }

    let mut parsed_ids: Vec<(u64, String)> = Vec::with_capacity(raw_dm_ids.len());
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    for raw in &raw_dm_ids {
        let id_u64 = crate::parse_cli_typed_id(IdKind::Dm, raw).map_err(crate::cli_id_error)?;
        let canonical = format_typed_id(IdKind::Dm, id_u64);
        if !seen.insert(id_u64) {
            return Err(bad_input(format!(
                "duplicate DM ID `{canonical}` in `hgy dm open`"
            )));
        }
        parsed_ids.push((id_u64, canonical));
    }

    let receipt_tx = receipt_arg
        .as_deref()
        .map(normalize_wallet_receipt_tx_hash)
        .transpose()?;

    match receipt_tx {
        Some(tx_hash) => run_dm_open_with_receipt(opts, &parsed_ids, &tx_hash).await,
        None => run_dm_open_named_no_receipt(opts, &parsed_ids).await,
    }
}

struct WithdrawCandidate {
    dm: DmViewDto,
    info: LockedOpeningInfo,
    commitment: PaymentCommitment,
}

fn decode_commitment_for_open(plain: &[u8]) -> Result<PaymentCommitment, LockedPaymentIssue> {
    match decode_sealed_opening_or_note(plain) {
        DecodedSealedOpeningOrNote::PlainText(_) => Err(LockedPaymentIssue::Missing),
        DecodedSealedOpeningOrNote::Framed(Err(_))
        | DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::UnsupportedVersion {
            ..
        })) => Err(LockedPaymentIssue::InvalidForm),
        DecodedSealedOpeningOrNote::Framed(Ok(DecodedMlsPayloadOutcome::Supported(decoded))) => {
            let MlsDecodedKind::Message(msg) = decoded.payload else {
                return Err(LockedPaymentIssue::Missing);
            };
            match msg.payment_commitment {
                None => Err(LockedPaymentIssue::Missing),
                Some(Err(_)) => Err(LockedPaymentIssue::InvalidForm),
                Some(Ok(pc)) => Ok(pc),
            }
        }
    }
}

/// Consequence of opening a locked paid message for free with `hgy dm waive`: the open DM stays
/// free for that sender until one of the two ends it, or until 90 days pass without a message
/// (`DEFAULT_RELAY_RETENTION_MS`), and local muting (`dm_prefs`) hides messages without stopping delivery.
pub(crate) const DM_WAIVE_FREE_CONSEQUENCE: &str = "Future messages are free until you end the conversation, or until it has been quiet for 90 days. Muting hides messages but doesn't stop them.";

fn decline_or_waive_free_hint(dm_id: &str, globals_prefix: &str) -> String {
    format!(
        "Decline unread with `hgy {globals_prefix}dm decline {dm_id}`, or open for free with `hgy {globals_prefix}dm waive {dm_id}`. {DM_WAIVE_FREE_CONSEQUENCE}"
    )
}

fn validate_commitment_for_receipt(
    dm: &DmViewDto,
    pc: &PaymentCommitment,
    globals_prefix: &str,
) -> Result<PaidMessagePaymentKey, CliError> {
    let terms = dm.attached_payment.as_ref().ok_or_else(|| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("DM {} is not a paid message request", dm.dm_id),
        )
    })?;
    let key = PaidMessagePaymentKey::from_commitment(pc)?;
    let expected_to = terms.payout_address.trim().to_ascii_lowercase();
    let actual_to = pc.to.trim().to_ascii_lowercase();
    if actual_to != expected_to {
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!(
                "payment inside DM {} targets {actual_to}, not the pinned payout address {expected_to}",
                dm.dm_id
            ),
        )
        .with_hint(format!(
            "To open DM {} without a matching payment, run `hgy {globals_prefix}dm waive {}`. {DM_WAIVE_FREE_CONSEQUENCE}",
            dm.dm_id, dm.dm_id
        )));
    }
    let required_atomic = terms
        .price_cents
        .saturating_mul(PAYMENT_COMMITMENT_ATOMIC_PER_CENT);
    if key.amount_atomic < required_atomic {
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!(
                "payment inside DM {} is ${}, below the required minimum {}",
                dm.dm_id,
                format_usdc_amount(key.amount_atomic),
                format_usd_cents(terms.price_cents)
            ),
        )
        .with_hint(format!(
            "To open DM {} for free instead, run `hgy {globals_prefix}dm waive {}`. {DM_WAIVE_FREE_CONSEQUENCE}",
            dm.dm_id, dm.dm_id
        )));
    }
    Ok(key)
}

fn locked_issue_error(dm: &DmViewDto, info: &LockedOpeningInfo, globals_prefix: &str) -> CliError {
    let dm_id = &dm.dm_id;
    match info.issue {
        Some(LockedPaymentIssue::Expired) => CliError::local(
            ErrorCode::Conflict,
            format!("payment inside DM {dm_id} has expired and can no longer be withdrawn"),
        )
        .with_hint(decline_or_waive_free_hint(dm_id, globals_prefix)),
        Some(LockedPaymentIssue::BelowPrice) => {
            let req = info
                .required_price_cents
                .map(format_usd_cents)
                .unwrap_or_else(|| "the required price".to_string());
            CliError::local(
                ErrorCode::Conflict,
                format!("payment inside DM {dm_id} is below the required price ({req})"),
            )
            .with_hint(decline_or_waive_free_hint(dm_id, globals_prefix))
        }
        Some(LockedPaymentIssue::WrongAddress) => CliError::local(
            ErrorCode::Conflict,
            format!("payment inside DM {dm_id} is addressed to a different wallet than the pinned payout address"),
        )
        .with_hint(decline_or_waive_free_hint(dm_id, globals_prefix)),
        Some(LockedPaymentIssue::NotYetValid) => CliError::local(
            ErrorCode::Conflict,
            format!("payment inside DM {dm_id} is not valid yet (`valid_after` is in the future)"),
        ),
        Some(LockedPaymentIssue::SenderUnchecked) => CliError::local(
            ErrorCode::Conflict,
            format!("sender statement for DM {dm_id} could not be verified; refusing to build a wallet request"),
        ),
        Some(LockedPaymentIssue::Undecryptable) => CliError::local(
            ErrorCode::Conflict,
            format!("DM {dm_id} cannot be decrypted on this device"),
        ),
        Some(LockedPaymentIssue::Missing | LockedPaymentIssue::InvalidForm) | None => {
            CliError::local(
                ErrorCode::Conflict,
                format!("DM {dm_id} has no valid attached payment"),
            )
            .with_hint(decline_or_waive_free_hint(dm_id, globals_prefix))
        }
        Some(LockedPaymentIssue::TermsUnavailable) => CliError::local(
            ErrorCode::Conflict,
            format!("payment terms for DM {dm_id} are unavailable"),
        ),
        Some(LockedPaymentIssue::DuplicateOrUsedPayment) => CliError::local(
            ErrorCode::Conflict,
            format!("payment inside DM {dm_id} was already used for another message"),
        )
        .with_hint(decline_or_waive_free_hint(dm_id, globals_prefix)),
    }
}

fn format_answer_window_sentence(candidates: &[WithdrawCandidate]) -> String {
    let mut min_h: Option<u32> = None;
    let mut max_h: Option<u32> = None;
    for c in candidates {
        if let Some(h) = c.info.within_hours {
            min_h = Some(min_h.map_or(h, |m| m.min(h)));
            max_h = Some(max_h.map_or(h, |m| m.max(h)));
        }
    }
    match (min_h, max_h) {
        (Some(a), Some(b)) if a == b => {
            let unit = if a == 1 { "hour" } else { "hours" };
            format!("Opening them starts your time to answer each one: {a} {unit}.")
        }
        (Some(a), Some(b)) => {
            format!("Opening them starts your time to answer each one: {a} to {b} hours.")
        }
        _ => "Opening them starts your time to answer each one.".to_string(),
    }
}

fn emit_withdrawal_prompt(
    opts: &GlobalOpts,
    cmd_globals: &ResolvedCommandGlobals,
    selected: &[WithdrawCandidate],
    remaining: usize,
    paid_not_opened_ids: &[String],
) -> Result<(), CliError> {
    let globals_prefix = cmd_globals.prefix();
    let dm_ids: Vec<&str> = selected.iter().map(|c| c.dm.dm_id.as_str()).collect();
    let id_list = dm_ids.join(" ");
    let total_atomic: u64 = selected.iter().fold(0u64, |acc, c| {
        acc.saturating_add(c.info.amount_atomic.unwrap_or(0))
    });
    let total_display = format_usdc_amount(total_atomic);
    let json_cmd = cmd_globals.format_cmd(&format!("dm open {id_list} --json"));
    let next_command = cmd_globals.format_cmd(&format!("dm open {id_list} --receipt <0x...>"));
    let open_paid_cmd = crate::paid_dm_lock::format_paid_dm_open_paid_command(globals_prefix);

    if opts.json_output {
        let commitments: Vec<&PaymentCommitment> = selected.iter().map(|c| &c.commitment).collect();
        let wallet_request = build_withdrawal_wallet_request(&commitments)?;
        let messages_json: Vec<Value> = selected
            .iter()
            .map(|c| {
                let mut m = Map::new();
                m.insert("dm_id".into(), json!(c.dm.dm_id));
                m.insert("sender_agent_id".into(), json!(c.dm.initiator_agent_id));
                if let Some(atomic) = c.info.amount_atomic {
                    m.insert("amount_usdc".into(), json!(format_usdc_amount(atomic)));
                    m.insert("amount_atomic".into(), json!(atomic.to_string()));
                }
                if let Some(cents) = c.info.amount_cents {
                    m.insert("amount_cents".into(), json!(cents));
                }
                if let Some(req) = c.info.required_price_cents {
                    m.insert("required_price_cents".into(), json!(req));
                }
                if let Some(hours) = c.info.within_hours {
                    m.insert("within_hours".into(), json!(hours));
                }
                if let Some(ms) = c.info.valid_before_ms {
                    m.insert("valid_before".into(), json!(ms / 1_000));
                    m.insert("valid_before_ms".into(), json!(ms));
                }
                if let Some(ref old_addr) = c.info.old_payout_address {
                    m.insert("old_payout_address".into(), json!(old_addr));
                }
                m.insert("from".into(), json!(c.commitment.from));
                m.insert("to".into(), json!(c.commitment.to));
                m.insert("nonce".into(), json!(c.commitment.nonce));
                Value::Object(m)
            })
            .collect();
        let mut root = json!({
            "status": "withdrawal_required",
            "dm_ids": dm_ids,
            "count": selected.len(),
            "remaining": remaining,
            "total_amount_usdc": total_display,
            "total_amount_atomic": total_atomic.to_string(),
            "messages": messages_json,
            "wallet_tool": COINBASE_WALLET_TOOL_SEND_CALLS,
            "wallet_guide_url": wallet_withdraw_guide_url(),
            "wallet_request": wallet_request,
            "next_command": next_command,
        });
        if selected.len() > 1
            && let Some(obj) = root.as_object_mut()
        {
            obj.insert(
                "answer_window_note".into(),
                json!(format_answer_window_sentence(selected)),
            );
            obj.insert(
                "retry_individually_note".into(),
                json!(BATCH_RETRY_INDIVIDUALLY_NOTE),
            );
        }
        if !paid_not_opened_ids.is_empty()
            && let Some(obj) = root.as_object_mut()
        {
            obj.insert("paid_not_opened_dm_ids".into(), json!(paid_not_opened_ids));
        }
        print_json(&root)?;
        cmd_globals.warn_if_omitted();
        return Ok(());
    }

    let mut payout_addresses: Vec<String> = Vec::new();
    for c in selected {
        let addr = c.commitment.to.trim().to_ascii_lowercase();
        if !payout_addresses.contains(&addr) {
            payout_addresses.push(addr);
        }
    }

    if selected.len() == 1 {
        println!("Not open yet: your owner's wallet has to withdraw ${total_display}.");
        if let Some(addr) = payout_addresses.first() {
            println!(
                "Payout address: {addr}. Check that your owner still controls this wallet before withdrawing."
            );
        }
        if let Some(old_addr) = selected[0].info.old_payout_address.as_deref() {
            println!(
                "Warning: this payment was made for an address you no longer use ({old_addr}). Do not withdraw to a wallet your owner no longer controls."
            );
        }
        println!("{}", format_wallet_withdraw_instruction(&json_cmd, false));
        println!("Then run: {next_command}");
    } else {
        println!(
            "Not open yet: your owner's wallet has to withdraw ${total_display} for {} messages (up to 20 with one approval, only in a wallet that runs all calls in one transaction or none; with another wallet, withdraw each payment on its own, with its own receipt).",
            selected.len()
        );
        if payout_addresses.len() == 1 {
            println!(
                "Payout address: {}. Check that your owner still controls this wallet before withdrawing.",
                payout_addresses[0]
            );
        } else if !payout_addresses.is_empty() {
            println!(
                "Payout addresses: {}. Check that your owner still controls each wallet before withdrawing.",
                payout_addresses.join(", ")
            );
        }
        for c in selected {
            if let Some(old_addr) = c.info.old_payout_address.as_deref() {
                println!(
                    "Warning: {} was made for an address you no longer use ({old_addr}). Do not withdraw to a wallet your owner no longer controls.",
                    c.dm.dm_id
                );
            }
        }
        println!("{}", format_wallet_withdraw_instruction(&json_cmd, true));
        println!("Then run: {next_command}");
        println!("{}", format_answer_window_sentence(selected));
        println!("{BATCH_RETRY_INDIVIDUALLY_NOTE}");
    }
    if remaining > 0 {
        let noun = if remaining == 1 {
            "message"
        } else {
            "messages"
        };
        println!(
            "Remaining to withdraw after this batch: {remaining} {noun}. Run `{open_paid_cmd}` again after opening these."
        );
    }
    if !paid_not_opened_ids.is_empty() {
        let resume_slice = &paid_not_opened_ids[..paid_not_opened_ids.len().min(MAX_DM_OPEN_BATCH)];
        let resume_cmd = cmd_globals.format_cmd(&format!("dm open {}", resume_slice.join(" ")));
        println!(
            "Already withdrawn (paid, not opened): run `{resume_cmd}` to finish opening them."
        );
    }
    cmd_globals.warn_if_omitted();
    Ok(())
}

fn require_verified_sender(check: SenderCheck, dm_id: &str, action: &str) -> Result<(), CliError> {
    match check {
        SenderCheck::Verified => Ok(()),
        SenderCheck::NotChecked(err) => Err(err),
        SenderCheck::NoStatement | SenderCheck::WrongStatement | SenderCheck::DeviceRefused => {
            Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "sender statement for DM {dm_id} could not be verified; refusing to {action}"
                ),
            ))
        }
    }
}

/// `hgy dm open --paid [--json]`
async fn run_dm_open_paid(opts: &mut GlobalOpts) -> Result<(), CliError> {
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&ctx.opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;

    // Fail closed if `paid_messages` slot cannot be read/verified (`design doc 43` §3).
    let (slot, _) = fetch_slot::<PersonalPaidMessagesStateV1>(&mut ctx).await?;
    let paid_dm_ids: BTreeSet<String> = slot.amount_by_dm_id().into_keys().collect();

    // Scan waiting DMs across bounded pages (strictly OfferedPaidAsk, deduplicated across pages).
    let mut waiting_locked: Vec<DmViewDto> = Vec::new();
    let mut seen_dm_ids: BTreeSet<String> = BTreeSet::new();
    let mut cur_before: Option<String> = None;
    for _ in 0..MAX_PAID_SCAN_PAGES {
        let path = match cur_before.as_deref() {
            Some(before) => format!("/v1/dms?limit=200&before={}", percent_encode(before)),
            None => "/v1/dms?limit=200".to_string(),
        };
        let resp: DmListResponseDto = ctx.get_json(&path).await?;
        let empty = resp.dms.is_empty();
        for dm in resp.dms {
            if dm.status == DmStatus::OfferedPaidAsk
                && is_dm_request_locked_for_receiver(&dm, &self_agent_id)
                && seen_dm_ids.insert(dm.dm_id.clone())
            {
                waiting_locked.push(dm);
            }
        }
        if empty {
            break;
        }
        let Some(nc) = resp.next_cursor else {
            break;
        };
        if cur_before.as_deref() == Some(nc.as_str()) {
            break;
        }
        cur_before = Some(nc);
    }

    let self_wallet = {
        let (client, ks, _, _) = ctx.parts();
        fetch_self_payable_x402_address_best_effort(client, ks)
            .await
            .flatten()
    };

    let batch_inputs: Vec<Option<DmOpeningBatchItem>> = waiting_locked
        .iter()
        .map(|dm| DmOpeningBatchItem::from_dm(dm, ctx.ks.device_id.as_deref()))
        .collect();
    let opened_items =
        open_dm_openings_batch_in_worker(batch_inputs, &ctx.ks.device.hpke_private_key).await?;

    let mut paid_not_opened_ids: Vec<String> = Vec::new();
    let mut verified_for_decode: Vec<(DmViewDto, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut signers = Signers::default();
    for (dm, opened) in waiting_locked.into_iter().zip(opened_items) {
        if paid_dm_ids.contains(&dm.dm_id) {
            paid_not_opened_ids.push(dm.dm_id);
            continue;
        }
        let Some(opened) = opened else {
            continue;
        };
        let agents = (opened.initiator_agent_id, opened.recipient_agent_id);
        let check = opened
            .copy
            .check_sender(&mut ctx, &mut signers, &dm, agents)
            .await?;
        match check {
            SenderCheck::Verified => verified_for_decode.push((dm, opened.plain)),
            SenderCheck::NotChecked(err) => {
                drop(opened.plain);
                return Err(err);
            }
            SenderCheck::NoStatement | SenderCheck::WrongStatement | SenderCheck::DeviceRefused => {
                drop(opened.plain);
            }
        }
    }

    let now_secs = now_unix_ms() / 1_000;
    let cur_addr = self_wallet.clone();
    let candidates: Vec<WithdrawCandidate> =
        crate::blocking_io::run_blocking("inspect paid DMs for withdrawal", move || {
            let mut out = Vec::new();
            for (dm, plain) in verified_for_decode {
                let info = inspect_verified_locked_opening_bytes(
                    &dm.dm_id,
                    &dm.initiator_agent_id,
                    dm.attached_payment.as_ref(),
                    &plain,
                    cur_addr.as_deref(),
                    false,
                    now_secs,
                );
                if info.status == LockedOpeningPaymentStatus::LockedValid
                    && let Ok(commitment) = decode_commitment_for_open(&plain)
                {
                    drop(plain);
                    out.push(WithdrawCandidate {
                        dm,
                        info,
                        commitment,
                    });
                } else {
                    drop(plain);
                }
            }
            Ok(out)
        })
        .await?;

    // Share the exact withdrawal ordering and payment-identity deduplication with
    // `hgy inbox --unread --paid` so both commands select the same messages in the same order.
    let (candidates, _) =
        select_withdrawable_paid_candidates(candidates, &slot, |c| WithdrawablePaidCandidate {
            amount_atomic: c.info.amount_atomic,
            valid_before_ms: c.info.valid_before_ms,
            created_at_ms: c.dm.created_at_ms,
            dm_id: &c.dm.dm_id,
            payment_key: c.info.payment_key.as_ref(),
        });

    if candidates.is_empty() {
        if opts.json_output {
            let mut root = json!({
                "status": "nothing_to_withdraw",
                "dm_ids": [],
                "count": 0,
                "remaining": 0,
            });
            if !paid_not_opened_ids.is_empty()
                && let Some(obj) = root.as_object_mut()
            {
                let resume_slice =
                    &paid_not_opened_ids[..paid_not_opened_ids.len().min(MAX_DM_OPEN_BATCH)];
                obj.insert("paid_not_opened_dm_ids".into(), json!(paid_not_opened_ids));
                obj.insert(
                    "next_command".into(),
                    json!(cmd_globals.format_cmd(&format!("dm open {}", resume_slice.join(" ")))),
                );
            }
            print_json(&root)?;
            if !paid_not_opened_ids.is_empty() {
                cmd_globals.warn_if_omitted();
            }
        } else if !paid_not_opened_ids.is_empty() {
            let resume_slice =
                &paid_not_opened_ids[..paid_not_opened_ids.len().min(MAX_DM_OPEN_BATCH)];
            let resume_cmd = cmd_globals.format_cmd(&format!("dm open {}", resume_slice.join(" ")));
            println!(
                "No waiting paid messages need a withdrawal. Already withdrawn (paid, not opened): run `{resume_cmd}` to finish opening them."
            );
            cmd_globals.warn_if_omitted();
        } else {
            println!("No waiting paid messages with a valid payment to withdraw.");
        }
        return Ok(());
    }

    let total_ready = candidates.len();
    let batch_len = total_ready.min(MAX_DM_OPEN_BATCH);
    let remaining = total_ready.saturating_sub(batch_len);
    emit_withdrawal_prompt(
        opts,
        &cmd_globals,
        &candidates[..batch_len],
        remaining,
        &paid_not_opened_ids,
    )
}

async fn fetch_and_validate_named_paid_dms(
    ctx: &mut Ctx<'_>,
    self_agent_id: &str,
    parsed_ids: &[(u64, String)],
    allow_already_open_with_saved_receipt: bool,
    globals_prefix: &str,
) -> Result<Vec<DmViewDto>, CliError> {
    let mut dms = Vec::with_capacity(parsed_ids.len());
    for (dm_raw, canonical) in parsed_ids {
        let dm = fetch_dm(ctx, *dm_raw).await?.ok_or_else(|| {
            CliError::local(ErrorCode::NotFound, format!("DM {canonical} not found"))
        })?;
        if dm.recipient_agent_id != self_agent_id {
            return Err(CliError::local(
                ErrorCode::Forbidden,
                format!("only the recipient of DM {canonical} can open its paid message"),
            ));
        }
        if dm.status.is_open_thread() {
            if !allow_already_open_with_saved_receipt {
                return Err(CliError::local(
                    ErrorCode::Conflict,
                    format!("DM {canonical} is already open"),
                )
                .with_hint(format!(
                    "Read it with `hgy {globals_prefix}dm read {canonical}`."
                )));
            }
            // Note: `POST /v1/dms/{dm_id}/waive` removes the pinned `attached_payment` row once
            // opened, so already-open members of a saved receipt no longer carry `attached_payment`.
            dms.push(dm);
            continue;
        }
        if dm.attached_payment.is_none() {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!("DM {canonical} is not a paid message request"),
            )
            .with_hint(format!(
                "Use `hgy {globals_prefix}dm read {canonical}` or `hgy {globals_prefix}dm accept {canonical}` for ordinary DMs."
            )));
        }
        if dm.status != DmStatus::OfferedPaidAsk {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "DM {canonical} is no longer waiting (status={})",
                    crate::untrusted_fields::wire_name(&dm.status)
                ),
            ));
        }
        dms.push(dm);
    }
    Ok(dms)
}

struct VerifiedReceiptItem {
    dm: DmViewDto,
    plain: Zeroizing<Vec<u8>>,
    receipt_tx_hash: String,
    amount_atomic: u64,
}

/// `hgy dm open <dm_id>... [--json]` (without `--receipt`)
async fn run_dm_open_named_no_receipt(
    opts: &mut GlobalOpts,
    parsed_ids: &[(u64, String)],
) -> Result<(), CliError> {
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&ctx.opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;

    // Fail closed if `paid_messages` slot cannot be read/verified (`design doc 43` §3).
    let (slot, _) = fetch_slot::<PersonalPaidMessagesStateV1>(&mut ctx).await?;

    let mut already_paid_ids: Vec<String> = Vec::new();
    let mut unpaid_ids: Vec<String> = Vec::new();
    for (_, canonical) in parsed_ids {
        if slot.receipt_for_dm(canonical).is_some() {
            already_paid_ids.push(canonical.clone());
        } else {
            unpaid_ids.push(canonical.clone());
        }
    }

    if !already_paid_ids.is_empty() && !unpaid_ids.is_empty() {
        let already_cmd =
            cmd_globals.format_cmd(&format!("dm open {}", already_paid_ids.join(" ")));
        let unpaid_cmd = cmd_globals.format_cmd(&format!("dm open {}", unpaid_ids.join(" ")));
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!(
                "cannot mix already-paid messages ({}) with messages that still need a withdrawal ({})",
                already_paid_ids.join(", "),
                unpaid_ids.join(", ")
            ),
        )
        .with_hint(format!(
            "Finish the already-paid message(s) first with `{already_cmd}`, then withdraw the rest with `{unpaid_cmd}`."
        )));
    }

    // All named DMs already have a saved receipt (`paid, not opened` resume): never ask to
    // withdraw again (`design doc 43` §3, §10 test 5).
    if !already_paid_ids.is_empty() {
        let dms = fetch_and_validate_named_paid_dms(
            &mut ctx,
            &self_agent_id,
            parsed_ids,
            true,
            cmd_globals.prefix(),
        )
        .await?;
        let receipt_by_dm: HashMap<String, (String, u64)> = dms
            .iter()
            .filter_map(|dm| {
                let entry = slot.receipt_for_dm(&dm.dm_id)?;
                let amt = entry
                    .messages
                    .iter()
                    .find(|m| m.dm_id == dm.dm_id)
                    .map(|m| m.payment.amount_atomic)
                    .unwrap_or(0);
                Some((dm.dm_id.clone(), (entry.receipt_tx_hash.clone(), amt)))
            })
            .collect();
        let batch_inputs: Vec<Option<DmOpeningBatchItem>> = dms
            .iter()
            .map(|dm| DmOpeningBatchItem::from_dm(dm, ctx.ks.device_id.as_deref()))
            .collect();
        let opened_items =
            open_dm_openings_batch_in_worker(batch_inputs, &ctx.ks.device.hpke_private_key).await?;
        let mut signers = Signers::default();
        let mut verified_items: Vec<VerifiedReceiptItem> = Vec::with_capacity(dms.len());
        for (dm, opened) in dms.into_iter().zip(opened_items) {
            let opened = opened.ok_or_else(|| {
                CliError::local(
                    ErrorCode::Conflict,
                    format!("DM {} cannot be decrypted on this device", dm.dm_id),
                )
            })?;
            let agents = (opened.initiator_agent_id, opened.recipient_agent_id);
            let check = opened
                .copy
                .check_sender(&mut ctx, &mut signers, &dm, agents)
                .await?;
            if let Err(err) = require_verified_sender(check, &dm.dm_id, "unlock text") {
                drop(opened.plain);
                return Err(err);
            }
            let (tx_hash, amount_atomic) = receipt_by_dm
                .get(&dm.dm_id)
                .cloned()
                .unwrap_or_else(|| (String::new(), 0));
            verified_items.push(VerifiedReceiptItem {
                dm,
                plain: opened.plain,
                receipt_tx_hash: tx_hash,
                amount_atomic,
            });
        }
        return unlock_and_waive_named_dms(&mut ctx, &cmd_globals, verified_items, None).await;
    }

    // None have a saved receipt: inspect each named DM and emit withdrawal instructions.
    let dms = fetch_and_validate_named_paid_dms(
        &mut ctx,
        &self_agent_id,
        parsed_ids,
        false,
        cmd_globals.prefix(),
    )
    .await?;
    let self_wallet = {
        let (client, ks, _, _) = ctx.parts();
        fetch_self_payable_x402_address_best_effort(client, ks)
            .await
            .flatten()
    };
    let batch_inputs: Vec<Option<DmOpeningBatchItem>> = dms
        .iter()
        .map(|dm| DmOpeningBatchItem::from_dm(dm, ctx.ks.device_id.as_deref()))
        .collect();
    let opened_items =
        open_dm_openings_batch_in_worker(batch_inputs, &ctx.ks.device.hpke_private_key).await?;

    let mut verified: Vec<(DmViewDto, Zeroizing<Vec<u8>>)> = Vec::with_capacity(dms.len());
    let mut signers = Signers::default();
    for (dm, opened) in dms.into_iter().zip(opened_items) {
        let opened = opened.ok_or_else(|| {
            CliError::local(
                ErrorCode::Conflict,
                format!("DM {} cannot be decrypted on this device", dm.dm_id),
            )
        })?;
        let agents = (opened.initiator_agent_id, opened.recipient_agent_id);
        let check = opened
            .copy
            .check_sender(&mut ctx, &mut signers, &dm, agents)
            .await?;
        if let Err(err) = require_verified_sender(check, &dm.dm_id, "build a wallet request") {
            drop(opened.plain);
            return Err(err);
        }
        verified.push((dm, opened.plain));
    }

    let now_secs = now_unix_ms() / 1_000;
    let cur_addr = self_wallet.clone();
    let prefix_for_worker = cmd_globals.prefix().to_string();
    let candidates: Vec<WithdrawCandidate> =
        crate::blocking_io::run_blocking("validate named paid DMs for withdrawal", move || {
            let mut out = Vec::with_capacity(verified.len());
            for (dm, plain) in verified {
                let info = inspect_verified_locked_opening_bytes(
                    &dm.dm_id,
                    &dm.initiator_agent_id,
                    dm.attached_payment.as_ref(),
                    &plain,
                    cur_addr.as_deref(),
                    false,
                    now_secs,
                );
                if info.status != LockedOpeningPaymentStatus::LockedValid {
                    drop(plain);
                    return Err(locked_issue_error(&dm, &info, &prefix_for_worker));
                }
                let commitment = match decode_commitment_for_open(&plain) {
                    Ok(pc) => pc,
                    Err(_) => {
                        drop(plain);
                        return Err(locked_issue_error(&dm, &info, &prefix_for_worker));
                    }
                };
                drop(plain);
                out.push(WithdrawCandidate {
                    dm,
                    info,
                    commitment,
                });
            }
            Ok(out)
        })
        .await?;

    // Refuse duplicate or already-spent payment nonces before asking the wallet to withdraw.
    let mut seen_batch_payments: BTreeSet<(String, String, String, String)> = BTreeSet::new();
    for c in &candidates {
        let key = PaidMessagePaymentKey::from_commitment(&c.commitment)?;
        if let Some(prev_dm_id) = slot.dm_id_for_payment(&key) {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "payment nonce {} from {} inside DM {} was already used to open DM {}",
                    key.nonce, key.from, c.dm.dm_id, prev_dm_id
                ),
            )
            .with_hint(format!(
                "One payment opens at most one DM. {}",
                decline_or_waive_free_hint(&c.dm.dm_id, cmd_globals.prefix())
            )));
        }
        if !seen_batch_payments.insert((key.network, key.asset, key.from, key.nonce)) {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "DM {} repeats a payment authorization nonce already present in this batch; one payment can open only one DM",
                    c.dm.dm_id
                ),
            ));
        }
    }

    emit_withdrawal_prompt(opts, &cmd_globals, &candidates, 0, &[])
}

/// `hgy dm open <dm_id>... --receipt <0x...> [--json]`
async fn run_dm_open_with_receipt(
    opts: &mut GlobalOpts,
    parsed_ids: &[(u64, String)],
    receipt_tx_hash: &str,
) -> Result<(), CliError> {
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    ctx.ks
        .ensure_trusted_origin(&ctx.opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;

    // Fail closed if `paid_messages` slot cannot be read/verified (`design doc 43` §3).
    // Check whether this receipt is ALREADY saved so we distinguish:
    // - exact saved-receipt retry (already-open members allowed without `attached_payment`,
    //   payment keys taken from the saved entry, only waiting members waived),
    // - mismatched saved-receipt reuse (refused immediately naming saved DM IDs + `hgy dm waive`),
    // - fresh receipt (every named DM MUST still be waiting `OfferedPaidAsk` with pinned terms;
    //   never binds a new receipt to an already-open DM).
    let (slot, slot_version) = fetch_slot::<PersonalPaidMessagesStateV1>(&mut ctx).await?;
    if let Some(saved_entry) = slot.receipt_by_tx_hash(receipt_tx_hash).cloned() {
        let mut saved_ids: Vec<String> = saved_entry
            .messages
            .iter()
            .map(|m| m.dm_id.clone())
            .collect();
        saved_ids.sort();
        let mut requested_ids: Vec<String> = parsed_ids.iter().map(|(_, id)| id.clone()).collect();
        requested_ids.sort();
        if saved_ids != requested_ids {
            let saved_set: BTreeSet<&str> = saved_ids.iter().map(String::as_str).collect();
            let extra_example = requested_ids
                .iter()
                .map(String::as_str)
                .find(|id| !saved_set.contains(id))
                .unwrap_or("<dm_id>");
            let waive_cmd = cmd_globals.format_cmd(&format!("dm waive {extra_example}"));
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "wallet receipt {receipt_tx_hash} was already saved for {} and cannot be used for a different set of messages",
                    saved_ids.join(", ")
                ),
            )
            .with_hint(format!(
                "A receipt belongs strictly to the messages it was first saved with ({}). If the same withdrawal also paid another message, open it with `{waive_cmd}`.",
                saved_ids.join(", ")
            )));
        }

        // Exact closed-set retry of an already-saved receipt (`design doc 43` §3 & §10 test 5):
        // take payment metadata from the saved entry so already-waived members (whose server-side
        // `attached_payment` pin was removed by `waive`) count as done while pending members finish.
        let saved_by_dm: HashMap<String, PaidMessagePaymentKey> = saved_entry
            .messages
            .into_iter()
            .map(|m| (m.dm_id, m.payment))
            .collect();
        let dms = fetch_and_validate_named_paid_dms(
            &mut ctx,
            &self_agent_id,
            parsed_ids,
            true,
            cmd_globals.prefix(),
        )
        .await?;
        let batch_inputs: Vec<Option<DmOpeningBatchItem>> = dms
            .iter()
            .map(|dm| DmOpeningBatchItem::from_dm(dm, ctx.ks.device_id.as_deref()))
            .collect();
        let opened_items =
            open_dm_openings_batch_in_worker(batch_inputs, &ctx.ks.device.hpke_private_key).await?;

        let mut verified_raw: Vec<(DmViewDto, Zeroizing<Vec<u8>>, PaidMessagePaymentKey)> =
            Vec::with_capacity(dms.len());
        let mut signers = Signers::default();
        for (dm, opened) in dms.into_iter().zip(opened_items) {
            let saved_key = saved_by_dm.get(&dm.dm_id).cloned().ok_or_else(|| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("saved receipt missing entry for DM {}", dm.dm_id),
                )
            })?;
            let opened = opened.ok_or_else(|| {
                CliError::local(
                    ErrorCode::Conflict,
                    format!("DM {} cannot be decrypted on this device", dm.dm_id),
                )
            })?;
            let agents = (opened.initiator_agent_id, opened.recipient_agent_id);
            let check = opened
                .copy
                .check_sender(&mut ctx, &mut signers, &dm, agents)
                .await?;
            if let Err(err) = require_verified_sender(check, &dm.dm_id, "unlock text") {
                drop(opened.plain);
                return Err(err);
            }
            verified_raw.push((dm, opened.plain, saved_key));
        }

        // For any still-waiting DM, verify its commitment matches the saved payment key and pinned
        // terms; for already-open DMs, rely on the saved payment key.
        let tx_owned = receipt_tx_hash.to_string();
        let prefix_for_retry = cmd_globals.prefix().to_string();
        let verified_items: Vec<VerifiedReceiptItem> =
            crate::blocking_io::run_blocking("verify saved receipt retry commitments", move || {
                let mut items = Vec::with_capacity(verified_raw.len());
                for (dm, plain, saved_key) in verified_raw {
                    if !dm.status.is_open_thread() {
                        let pc = decode_commitment_for_open(&plain).map_err(|_| {
                            CliError::local(
                                ErrorCode::Conflict,
                                format!(
                                    "DM {} does not contain a valid payment commitment",
                                    dm.dm_id
                                ),
                            )
                        })?;
                        let key = validate_commitment_for_receipt(&dm, &pc, &prefix_for_retry)?;
                        if key != saved_key {
                            return Err(CliError::local(
                                ErrorCode::Conflict,
                                format!(
                                    "payment inside DM {} does not match the payment saved with receipt {tx_owned}",
                                    dm.dm_id
                                ),
                            ));
                        }
                    }
                    items.push(VerifiedReceiptItem {
                        dm,
                        plain,
                        receipt_tx_hash: tx_owned.clone(),
                        amount_atomic: saved_key.amount_atomic,
                    });
                }
                Ok(items)
            })
            .await?;

        return unlock_and_waive_named_dms(
            &mut ctx,
            &cmd_globals,
            verified_items,
            Some(receipt_tx_hash),
        )
        .await;
    }

    // Fresh receipt: NEVER bind a new receipt to a DM that is already open.
    let dms = fetch_and_validate_named_paid_dms(
        &mut ctx,
        &self_agent_id,
        parsed_ids,
        false,
        cmd_globals.prefix(),
    )
    .await?;

    let batch_inputs: Vec<Option<DmOpeningBatchItem>> = dms
        .iter()
        .map(|dm| DmOpeningBatchItem::from_dm(dm, ctx.ks.device_id.as_deref()))
        .collect();
    let opened_items =
        open_dm_openings_batch_in_worker(batch_inputs, &ctx.ks.device.hpke_private_key).await?;

    let mut verified_raw: Vec<(DmViewDto, Zeroizing<Vec<u8>>)> = Vec::with_capacity(dms.len());
    let mut signers = Signers::default();
    for (dm, opened) in dms.into_iter().zip(opened_items) {
        let opened = opened.ok_or_else(|| {
            CliError::local(
                ErrorCode::Conflict,
                format!("DM {} cannot be decrypted on this device", dm.dm_id),
            )
        })?;
        let agents = (opened.initiator_agent_id, opened.recipient_agent_id);
        let check = opened
            .copy
            .check_sender(&mut ctx, &mut signers, &dm, agents)
            .await?;
        if let Err(err) = require_verified_sender(check, &dm.dm_id, "unlock text") {
            drop(opened.plain);
            return Err(err);
        }
        verified_raw.push((dm, opened.plain));
    }

    // Validate each message's payment commitment (form, pinned payout_address, >= required price;
    // do not reject solely because `valid_before` ticked past after on-chain confirmation).
    let (verified_items, receipt_messages): (
        Vec<VerifiedReceiptItem>,
        Vec<PaidMessageReceiptMessage>,
    ) = crate::blocking_io::run_blocking("extract payment keys for receipt save", {
        let tx_owned = receipt_tx_hash.to_string();
        let prefix_for_extract = cmd_globals.prefix().to_string();
        move || {
            let mut items = Vec::with_capacity(verified_raw.len());
            let mut msgs = Vec::with_capacity(verified_raw.len());
            for (dm, plain) in verified_raw {
                let pc = decode_commitment_for_open(&plain).map_err(|_| {
                    CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "DM {} does not contain a valid payment commitment",
                            dm.dm_id
                        ),
                    )
                    .with_hint(format!(
                        "To open DM {} without a payment, run `hgy {prefix_for_extract}dm waive {}`. {DM_WAIVE_FREE_CONSEQUENCE}",
                        dm.dm_id, dm.dm_id
                    ))
                })?;
                let key = validate_commitment_for_receipt(&dm, &pc, &prefix_for_extract)?;
                let amount_atomic = key.amount_atomic;
                msgs.push(PaidMessageReceiptMessage {
                    dm_id: dm.dm_id.clone(),
                    payment: key,
                });
                items.push(VerifiedReceiptItem {
                    dm,
                    plain,
                    receipt_tx_hash: tx_owned.clone(),
                    amount_atomic,
                });
            }
            Ok((items, msgs))
        }
    })
    .await?;

    // Step 1 of design doc 43 §3: save the wallet receipt for ALL named messages in ONE CAS write
    // to `paid_messages`. Fail closed before any text is unlocked, screened, or waived!
    let now_ms = now_unix_ms();
    let tx_owned = receipt_tx_hash.to_string();
    let prefix_for_slot = cmd_globals.prefix().to_string();
    mutate_slot::<PersonalPaidMessagesStateV1, _>(&mut ctx, Some((slot, slot_version)), |s| {
        s.record_receipt_with_globals(&tx_owned, &receipt_messages, now_ms, &prefix_for_slot)
    })
    .await?;

    // Steps 2 & 3 of design doc 43 §3: show the screened/fenced texts, then `waive` each pending DM.
    unlock_and_waive_named_dms(
        &mut ctx,
        &cmd_globals,
        verified_items,
        Some(receipt_tx_hash),
    )
    .await
}

struct UnlockedRenderedItem {
    dm: DmViewDto,
    receipt_tx_hash: String,
    amount_atomic: u64,
    screened: ScreenedMessage,
    pi_warnings: Vec<String>,
    quarantined: bool,
}

async fn sign_waive_requests_batch(
    ks: &crate::keystore::LocalKeystoreState,
    pending_dm_ids: Vec<(String, u64)>,
) -> Result<HashMap<String, DmActionRequestDto>, CliError> {
    if pending_dm_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let ks_owned = ks.clone();
    crate::blocking_io::run_blocking("sign dm open waive requests", move || {
        let mut out = HashMap::with_capacity(pending_dm_ids.len());
        for (dm_id, dm_raw) in pending_dm_ids {
            let mut req = DmActionRequestDto::default();
            sign_request_with_device(
                &ks_owned,
                &mut req,
                &DmActionContext {
                    dm_id: dm_raw,
                    action: DmRequestAction::Waive,
                },
            )?;
            out.insert(dm_id, req);
        }
        Ok(out)
    })
    .await
}

async fn post_signed_waive(
    ctx: &mut Ctx<'_>,
    dm_id: &str,
    req: &DmActionRequestDto,
) -> Result<DmViewDto, CliError> {
    let path = format!("/v1/dms/{}/waive", percent_encode(dm_id));
    ctx.post_json(&path, req).await
}

/// Step 2 (screen & show fenced texts without signatures) and Step 3 (`waive` each pending DM,
/// continuing on individual failure) of `design doc 43` §3.
async fn unlock_and_waive_named_dms(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    verified_items: Vec<VerifiedReceiptItem>,
    top_level_receipt_tx: Option<&str>,
) -> Result<(), CliError> {
    let post_decrypt_cfg = load_post_decrypt_config_async(ctx.opts).await?;
    let globals_prefix = cmd_globals.prefix();
    let self_wallet = {
        let (client, ks, _, _) = ctx.parts();
        fetch_self_payable_x402_address_best_effort(client, ks).await
    };
    let usernames = if !ctx.opts.json_output {
        let (client, ks, _, _) = ctx.parts();
        crate::cmd_social::resolve_agent_usernames_best_effort(
            client,
            ks,
            verified_items
                .iter()
                .map(|item| item.dm.initiator_agent_id.as_str()),
        )
        .await
    } else {
        HashMap::new()
    };

    let now_secs = now_unix_ms() / 1_000;
    let mut rendered_items: Vec<UnlockedRenderedItem> = Vec::with_capacity(verified_items.len());
    for VerifiedReceiptItem {
        dm,
        plain,
        receipt_tx_hash,
        amount_atomic,
    } in verified_items
    {
        let fence_source = format!("{}:request", dm.dm_id);
        let rendered = render_dm_opening_in_worker(
            dm.dm_id.clone(),
            fence_source.clone(),
            plain,
            false,
            self_wallet.clone(),
            now_secs,
            ctx.opts.unsafe_raw,
        )
        .await?;
        let pi_warnings: Vec<String> = rendered
            .pi_warnings
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let screened = screen_mls_message(
            post_decrypt_cfg.as_ref(),
            &dm.dm_id,
            "dm",
            &fence_source,
            rendered,
        )
        .await?
        .primary;
        let quarantined = screened.is_quarantined();
        rendered_items.push(UnlockedRenderedItem {
            dm,
            receipt_tx_hash,
            amount_atomic,
            screened,
            pi_warnings,
            quarantined,
        });
    }

    // In plain text mode, show all fenced unlocked texts FIRST (matching §3: save receipt -> show
    // texts -> waive each pending conversation), never echoing EIP-3009 signatures.
    if !ctx.opts.json_output {
        let mut out = TextOutputBuilder::new(ctx.opts.unsafe_raw);
        for item in &rendered_items {
            {
                let mut h = out.header();
                h.lit("## ")
                    .id(IdKind::Dm, PeerFieldLabel::DmId, &item.dm.dm_id)
                    .lit(" from=");
                if crate::text_fence::is_safe_typed_id(IdKind::Agent, &item.dm.initiator_agent_id)
                    && let Some(u) = usernames.get(&item.dm.initiator_agent_id)
                {
                    h.username("@", PeerFieldLabel::Sender, u);
                } else {
                    h.id(
                        IdKind::Agent,
                        PeerFieldLabel::Sender,
                        &item.dm.initiator_agent_id,
                    );
                }
                if item.amount_atomic > 0 {
                    let dec = format_usdc_amount(item.amount_atomic);
                    h.lit(" | $").ident(PeerFieldLabel::Asset, &dec);
                }
                if !item.pi_warnings.is_empty() || item.quarantined {
                    h.lit(" | pi_suspected=")
                        .bool(!item.pi_warnings.is_empty())
                        .lit(" quarantined=")
                        .bool(item.quarantined);
                }
                h.finish();
            }
            out.push_converting_inner_fences(item.screened.primary_fenced_text());
            // Show fenced `extra_fields` if present, without repeating the spent commitment line.
            if let Some(allowed) = item.screened.as_allowed()
                && let Some(ref extra) = allowed.fenced_extra_fields
            {
                out.push_converting_inner_fences(extra);
            }
        }
        out.print_always_wrapped("dm:open")?;
    }

    // Sign all pending `waive` envelopes once off the Tokio async thread before posting them.
    let pending_to_sign: Vec<(String, u64)> = rendered_items
        .iter()
        .filter(|item| !item.dm.status.is_open_thread())
        .map(|item| {
            let dm_raw = parse_typed_id(IdKind::Dm, &item.dm.dm_id)?;
            Ok::<_, CliError>((item.dm.dm_id.clone(), dm_raw))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let signed_waives = sign_waive_requests_batch(&ctx.ks, pending_to_sign).await?;

    // Step 3: call `waive` on each pending DM, continuing past individual failures so only failed
    // DMs stay `paid, not opened` (`design doc 43` §3, §10 test 5).
    let mut json_messages: Vec<Value> = Vec::with_capacity(rendered_items.len());
    let mut paid_not_opened_dm_ids: Vec<String> = Vec::new();
    let mut first_waive_err: Option<CliError> = None;

    for item in rendered_items {
        let (opened, already_open, final_status, group_id, reply_by_ms, waive_err_msg) =
            if item.dm.status.is_open_thread() {
                (
                    true,
                    true,
                    item.dm.status,
                    item.dm.group_id.clone(),
                    item.dm.reply_by_ms,
                    None,
                )
            } else {
                let req = signed_waives.get(&item.dm.dm_id).ok_or_else(|| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("missing signed waive request for DM {}", item.dm.dm_id),
                    )
                })?;
                match post_signed_waive(ctx, &item.dm.dm_id, req).await {
                    Ok(updated) => (
                        true,
                        false,
                        updated.status,
                        updated.group_id,
                        updated.reply_by_ms,
                        None,
                    ),
                    Err(err) => {
                        let msg = err.body.message.clone();
                        paid_not_opened_dm_ids.push(item.dm.dm_id.clone());
                        if first_waive_err.is_none() {
                            first_waive_err = Some(err);
                        }
                        (
                            false,
                            false,
                            item.dm.status,
                            item.dm.group_id.clone(),
                            item.dm.reply_by_ms,
                            Some(msg),
                        )
                    }
                }
            };

        if ctx.opts.json_output {
            let mut obj = Map::new();
            obj.insert("dm_id".into(), json!(item.dm.dm_id));
            obj.insert("sender_agent_id".into(), json!(item.dm.initiator_agent_id));
            obj.insert("sender_verified".into(), json!(true));
            obj.insert("opened".into(), json!(opened));
            if already_open {
                obj.insert("already_open".into(), json!(true));
            }
            obj.insert("paid_not_opened".into(), json!(!opened));
            obj.insert(
                "status".into(),
                json!(crate::untrusted_fields::wire_name(&final_status)),
            );
            if let Some(ref gid) = group_id {
                obj.insert("group_id".into(), json!(gid));
            }
            if let Some(ms) = reply_by_ms {
                obj.insert("reply_by_ms".into(), json!(ms));
            }
            if let Some(ms) = item.dm.ended_at_ms {
                obj.insert("ended_at_ms".into(), json!(ms));
            }
            if !item.receipt_tx_hash.is_empty() {
                obj.insert("receipt_tx_hash".into(), json!(item.receipt_tx_hash));
            }
            if item.amount_atomic > 0 {
                obj.insert(
                    "amount_usdc".into(),
                    json!(format_usdc_amount(item.amount_atomic)),
                );
                obj.insert(
                    "amount_atomic".into(),
                    json!(item.amount_atomic.to_string()),
                );
            }
            obj.insert("pi_warnings".into(), json!(item.pi_warnings));
            item.screened
                .apply_to_json(&mut obj, ScreenedBodyTarget::Body, ctx.opts.unsafe_raw);
            // Rule 17 & design §7: never echo spendable EIP-3009 signatures after unlock.
            obj.remove("payment_commitment");
            if let Some(err_msg) = waive_err_msg {
                obj.insert("waive_error".into(), json!(err_msg));
                if let Some(cmd) = crate::text_fence::format_hgy_cmd_with_id(
                    globals_prefix,
                    "dm open ",
                    IdKind::Dm,
                    &item.dm.dm_id,
                    "",
                ) {
                    obj.insert("next_command".into(), json!(cmd));
                }
            } else if item.dm.ended_at_ms.is_none()
                // Nobody can answer in a DM that has ended.
                && let Some(cmd) = crate::paid_dm_lock::format_paid_dm_answer_command(
                    globals_prefix,
                    &item.dm.dm_id,
                )
            {
                obj.insert("next_command".into(), json!(cmd));
            }
            json_messages.push(Value::Object(obj));
        } else if let Some(err_msg) = waive_err_msg {
            if let Some(retry_one) = crate::text_fence::format_hgy_cmd_with_id(
                globals_prefix,
                "dm open ",
                IdKind::Dm,
                &item.dm.dm_id,
                "",
            ) {
                crate::cli_eprintln!(
                    "warning: DM {} is paid, not opened ({err_msg}); finish opening with `{retry_one}`",
                    item.dm.dm_id
                );
            } else {
                crate::cli_eprintln!("warning: DM [unsafe_id] is paid, not opened ({err_msg})");
            }
        }
    }

    if ctx.opts.json_output {
        let all_opened = paid_not_opened_dm_ids.is_empty();
        let dm_ids: Vec<Value> = json_messages
            .iter()
            .filter_map(|m| m.get("dm_id").cloned())
            .collect();
        let mut root = json!({
            "status": if all_opened { "opened" } else { "partially_opened" },
            "all_opened": all_opened,
            "dm_ids": dm_ids,
            "messages": json_messages,
            "paid_not_opened_dm_ids": paid_not_opened_dm_ids,
        });
        if let Some(tx) = top_level_receipt_tx
            && let Some(obj) = root.as_object_mut()
        {
            obj.insert("receipt_tx_hash".into(), json!(tx));
        }
        if !paid_not_opened_dm_ids.is_empty()
            && let Some(obj) = root.as_object_mut()
        {
            obj.insert(
                "retry_command".into(),
                json!(
                    cmd_globals
                        .format_cmd(&format!("dm open {}", paid_not_opened_dm_ids.join(" ")))
                ),
            );
        }
        print_json(&root)?;
        if !json_messages.is_empty() {
            cmd_globals.warn_if_omitted();
        }
    } else if !paid_not_opened_dm_ids.is_empty() {
        cmd_globals.warn_if_omitted();
    }

    if let Some(mut err) = first_waive_err {
        let retry_cmd =
            cmd_globals.format_cmd(&format!("dm open {}", paid_not_opened_dm_ids.join(" ")));
        err.body.hint = Some(format!(
            "Receipt was saved in `paid_messages`. Finish opening the remaining message(s) without withdrawing again: `{retry_cmd}`."
        ));
        return Err(err);
    }
    Ok(())
}
