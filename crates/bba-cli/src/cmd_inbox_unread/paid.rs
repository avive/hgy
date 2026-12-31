//! `hgy inbox --unread --paid [--all]`: lists paid messages across three ordered groups
//! (`paid, not opened`, to withdraw sorted highest amount first, and opened messages awaiting the
//! receiver's first answer sorted soonest deadline first), with exact integer totals and next
//! commands. Unaffected by `--ack` unread markers; never exposes locked message text,
//! `extra_fields`, or EIP-3009 signatures.

use crate::client::{CliError, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::cmd_inbox_unread::scan::fetch_all_dms;
use crate::ctx::Ctx;
use crate::hooks_runtime::now_unix_ms;
use crate::key_check::signers::Signers;
use crate::paid_dm_lock::{
    LockedOpeningInfo, LockedOpeningPaymentStatus, LockedPaymentIssue,
    format_paid_dm_answer_command, format_paid_dm_open_paid_command,
    inspect_locked_dm_openings_batch, is_dm_request_locked_for_receiver, load_paid_messages_slot,
    locked_opening_to_json_fields_with_globals, push_locked_opening_text,
    push_paid_dm_answer_command, push_paid_dm_open_paid_command,
};
use crate::paid_dm_receipts::{WithdrawablePaidCandidate, select_withdrawable_paid_candidates};
use crate::text_fence::{HeaderLine, PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, keystore_err};
use bba_proto::{
    DmReplyState, DmStatus, DmViewDto, IdKind, PAYMENT_COMMITMENT_ATOMIC_PER_CENT,
    PublicAgentProfileDto, format_typed_id, format_usdc_amount, parse_typed_id,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write as _;

#[derive(Debug, Clone)]
struct PaidToAnswerItem {
    dm_id: String,
    sender_agent_id: String,
    free: bool,
    amount_atomic: Option<u64>,
    amount_cents: Option<u64>,
    reply_state: DmReplyState,
    late: bool,
    reply_by_ms: Option<u64>,
    next_command: Option<String>,
}

#[derive(Debug, Default)]
struct PaidInboxReport {
    paid_not_opened: Vec<LockedOpeningInfo>,
    to_withdraw: Vec<LockedOpeningInfo>,
    to_answer: Vec<PaidToAnswerItem>,
    without_valid_payment: Vec<LockedOpeningInfo>,
    to_withdraw_total_atomic: u128,
    dm_inventory_truncated: bool,
    include_all: bool,
}

fn format_usdc_amount_u128(value_atomic: u128) -> String {
    let whole = value_atomic / 1_000_000;
    let frac = format!("{:06}", value_atomic % 1_000_000);
    let trimmed = frac.trim_end_matches('0');
    let decimals = if trimmed.len() < 2 {
        frac.get(..2).unwrap_or("00")
    } else {
        trimmed
    };
    format!("{whole}.{decimals}")
}

fn utc_day_month_hm(unix_ms: u64) -> (u64, &'static str, u64, u64) {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let total_secs = unix_ms / 1_000;
    let z = (total_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let mon = MONTHS
        .get((month as usize).saturating_sub(1))
        .copied()
        .unwrap_or("Jan");
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    (day, mon, hour, minute)
}

fn push_two_digit_u64(h: &mut HeaderLine<'_>, n: u64) {
    if n < 10 {
        h.lit("0");
    }
    h.u64(n);
}

fn push_utc_day_month_hm(h: &mut HeaderLine<'_>, unix_ms: u64) {
    let (day, mon, hour, minute) = utc_day_month_hm(unix_ms);
    h.u64(day).lit(" ").lit(mon).lit(" ");
    push_two_digit_u64(h, hour);
    h.lit(":");
    push_two_digit_u64(h, minute);
}

fn message_noun(count: usize) -> &'static str {
    if count == 1 { "message" } else { "messages" }
}

fn is_waiting_locked_dm(dm: &DmViewDto, self_agent_id: &str, now_ms: u64) -> bool {
    is_dm_request_locked_for_receiver(dm, self_agent_id)
        && matches!(
            dm.status,
            DmStatus::OfferedPaidAsk | DmStatus::PendingApproval
        )
        && dm.expires_at_ms > now_ms
}

fn build_to_answer_item(
    dm: &DmViewDto,
    self_agent_id: &str,
    paid_dm_amounts: &BTreeMap<String, u64>,
    globals_prefix: &str,
) -> Option<PaidToAnswerItem> {
    if !dm.status.is_open_thread()
        || dm.recipient_agent_id != self_agent_id
        || dm.reply_answered_at_ms.is_some()
    {
        return None;
    }
    let reply_state = match dm.reply_state {
        Some(DmReplyState::Owed) => DmReplyState::Owed,
        Some(DmReplyState::Missed) => DmReplyState::Missed,
        _ => return None,
    };

    let (free, amount_atomic, amount_cents) = match paid_dm_amounts.get(&dm.dm_id) {
        Some(&atomic) => (
            false,
            Some(atomic),
            Some(atomic / PAYMENT_COMMITMENT_ATOMIC_PER_CENT),
        ),
        None if dm.status == DmStatus::WaivedPreSettlement => (true, None, None),
        None => {
            if let Some(cents) = dm.paid_ask_cents {
                let total_cents = cents.saturating_add(dm.reply_price_cents.unwrap_or(0));
                (
                    false,
                    Some(total_cents.saturating_mul(PAYMENT_COMMITMENT_ATOMIC_PER_CENT)),
                    Some(total_cents),
                )
            } else {
                (true, None, None)
            }
        }
    };

    Some(PaidToAnswerItem {
        dm_id: dm.dm_id.clone(),
        sender_agent_id: dm.initiator_agent_id.clone(),
        free,
        amount_atomic,
        amount_cents,
        reply_state,
        late: reply_state == DmReplyState::Missed,
        reply_by_ms: dm.reply_by_ms,
        next_command: format_paid_dm_answer_command(globals_prefix, &dm.dm_id),
    })
}

async fn fetch_self_payout_address_best_effort(
    ctx: &mut Ctx<'_>,
    self_agent_id: &str,
) -> Option<String> {
    let path = format!("/v1/agents/{}", percent_encode(self_agent_id));
    let profile: PublicAgentProfileDto = ctx.get_json(&path).await.ok()?;
    if profile.agent_id != self_agent_id {
        return None;
    }
    profile
        .payable_x402_address
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty())
}

fn push_to_answer_text_line(
    out: &mut TextOutputBuilder,
    item: &PaidToAnswerItem,
    usernames: &HashMap<String, String>,
    globals_prefix: &str,
) -> bool {
    let mut h = out.header();
    if item.free {
        h.lit("free | ");
    } else if let Some(atomic) = item.amount_atomic {
        let dec = format_usdc_amount(atomic);
        h.lit("$").ident(PeerFieldLabel::Asset, &dec).lit(" | ");
    } else {
        h.lit("paid | ");
    }
    if crate::text_fence::is_safe_typed_id(IdKind::Agent, &item.sender_agent_id)
        && let Some(u) = usernames.get(&item.sender_agent_id)
    {
        h.username("@", PeerFieldLabel::Sender, u);
    } else {
        h.id(IdKind::Agent, PeerFieldLabel::Sender, &item.sender_agent_id);
    }
    h.lit(" | opened");
    if item.late {
        h.lit(" | late");
        if let Some(due_ms) = item.reply_by_ms {
            h.lit(" (due ");
            push_utc_day_month_hm(&mut h, due_ms);
            h.lit(")");
        }
    } else if let Some(due_ms) = item.reply_by_ms {
        h.lit(" | answer by ");
        push_utc_day_month_hm(&mut h, due_ms);
    }
    let emitted_cmd = push_paid_dm_answer_command(&mut h, " -> ", globals_prefix, &item.dm_id);
    h.finish();
    emitted_cmd
}

fn render_paid_text(
    report: &PaidInboxReport,
    usernames: &HashMap<String, String>,
    globals_prefix: &str,
    unsafe_raw: bool,
) -> Result<(String, bool), CliError> {
    let mut out = TextOutputBuilder::new(unsafe_raw);
    let mut emitted_prefixed_cmd = false;

    for info in &report.paid_not_opened {
        emitted_prefixed_cmd |= push_locked_opening_text(&mut out, info, usernames, globals_prefix);
    }
    for info in &report.to_withdraw {
        emitted_prefixed_cmd |= push_locked_opening_text(&mut out, info, usernames, globals_prefix);
    }
    for item in &report.to_answer {
        emitted_prefixed_cmd |= push_to_answer_text_line(&mut out, item, usernames, globals_prefix);
    }
    if report.include_all {
        for info in &report.without_valid_payment {
            emitted_prefixed_cmd |=
                push_locked_opening_text(&mut out, info, usernames, globals_prefix);
        }
    }

    let has_visible_rows = !report.paid_not_opened.is_empty()
        || !report.to_withdraw.is_empty()
        || !report.to_answer.is_empty()
        || (report.include_all && !report.without_valid_payment.is_empty());

    if !has_visible_rows {
        out.push_label("No paid messages waiting.");
    }

    if !report.paid_not_opened.is_empty() {
        let n = report.paid_not_opened.len();
        out.header()
            .lit("Paid, not opened: ")
            .usize(n)
            .lit(" ")
            .lit(message_noun(n))
            .finish();
    }
    if !report.to_withdraw.is_empty() {
        emitted_prefixed_cmd = true;
        let n = report.to_withdraw.len();
        let total = format_usdc_amount_u128(report.to_withdraw_total_atomic);
        let mut h = out.header();
        h.lit("To withdraw: ")
            .usize(n)
            .lit(" ")
            .lit(message_noun(n))
            .lit(", $")
            .ident(PeerFieldLabel::Asset, &total);
        if n == 1 {
            h.lit(" -> ");
        } else {
            h.lit(". Up to 20 with one approval (only with a wallet that runs all calls in one transaction or none; with another wallet, withdraw each payment on its own, with its own receipt) -> ");
        }
        push_paid_dm_open_paid_command(&mut h, globals_prefix);
        h.finish();
    }
    if !report.to_answer.is_empty() {
        let n = report.to_answer.len();
        out.header()
            .lit("To answer: ")
            .usize(n)
            .lit(" ")
            .lit(message_noun(n))
            .finish();
    }
    if !report.include_all && !report.without_valid_payment.is_empty() {
        emitted_prefixed_cmd = true;
        let n = report.without_valid_payment.len();
        let noun = if n == 1 {
            "locked message"
        } else {
            "locked messages"
        };
        out.header()
            .usize(n)
            .lit(" ")
            .lit(noun)
            .lit(" without a valid payment -> hgy ")
            .safe_cli_globals(globals_prefix)
            .lit("inbox --unread --paid --all")
            .finish();
    }
    if report.dm_inventory_truncated {
        out.push_label("Note: DM list hit its page limit; more paid messages may exist.");
    }

    Ok((
        out.finish_always_wrapped("inbox_unread_paid")?,
        emitted_prefixed_cmd,
    ))
}

fn locked_item_to_json(
    info: &LockedOpeningInfo,
    usernames: &HashMap<String, String>,
    globals_prefix: &str,
    unsafe_raw: bool,
) -> Result<Value, CliError> {
    let mut obj = Map::new();
    obj.insert("dm_id".into(), json!(info.dm_id));
    obj.insert("sender_agent_id".into(), json!(info.sender_agent_id));
    if crate::text_fence::is_safe_typed_id(IdKind::Agent, &info.sender_agent_id)
        && let Some(u) = usernames.get(&info.sender_agent_id)
    {
        let rendered = crate::untrusted_fields::frame_or_plain_username(
            &format!("{}:sender_username", info.dm_id),
            u,
            unsafe_raw,
        )?;
        obj.insert("sender_username".into(), json!(rendered));
    }
    locked_opening_to_json_fields_with_globals(info, &mut obj, globals_prefix);
    Ok(Value::Object(obj))
}

fn to_answer_item_to_json(
    item: &PaidToAnswerItem,
    usernames: &HashMap<String, String>,
    unsafe_raw: bool,
) -> Result<Value, CliError> {
    let mut obj = Map::new();
    obj.insert("dm_id".into(), json!(item.dm_id));
    obj.insert("sender_agent_id".into(), json!(item.sender_agent_id));
    if crate::text_fence::is_safe_typed_id(IdKind::Agent, &item.sender_agent_id)
        && let Some(u) = usernames.get(&item.sender_agent_id)
    {
        let rendered = crate::untrusted_fields::frame_or_plain_username(
            &format!("{}:sender_username", item.dm_id),
            u,
            unsafe_raw,
        )?;
        obj.insert("sender_username".into(), json!(rendered));
    }
    obj.insert("free".into(), json!(item.free));
    if !item.free {
        if let Some(atomic) = item.amount_atomic {
            obj.insert(
                "amount_usdc".into(),
                Value::String(format_usdc_amount(atomic)),
            );
            obj.insert("amount_atomic".into(), json!(atomic.to_string()));
        }
        if let Some(cents) = item.amount_cents {
            obj.insert("amount_cents".into(), json!(cents));
        }
    }
    let state_label = match item.reply_state {
        DmReplyState::Owed => "owed",
        DmReplyState::Missed => "missed",
        DmReplyState::Answered => "answered",
    };
    obj.insert("reply_state".into(), json!(state_label));
    obj.insert("late".into(), json!(item.late));
    if let Some(due_ms) = item.reply_by_ms {
        obj.insert("reply_by_ms".into(), json!(due_ms));
    }
    if let Some(ref cmd) = item.next_command {
        obj.insert("next_command".into(), json!(cmd));
    }
    Ok(Value::Object(obj))
}

fn render_paid_json(
    report: &PaidInboxReport,
    usernames: &HashMap<String, String>,
    globals_prefix: &str,
    unsafe_raw: bool,
) -> Result<(Value, bool), CliError> {
    let paid_not_opened: Vec<Value> = report
        .paid_not_opened
        .iter()
        .map(|info| locked_item_to_json(info, usernames, globals_prefix, unsafe_raw))
        .collect::<Result<_, _>>()?;
    let to_withdraw: Vec<Value> = report
        .to_withdraw
        .iter()
        .map(|info| locked_item_to_json(info, usernames, globals_prefix, unsafe_raw))
        .collect::<Result<_, _>>()?;
    let to_answer: Vec<Value> = report
        .to_answer
        .iter()
        .map(|item| to_answer_item_to_json(item, usernames, unsafe_raw))
        .collect::<Result<_, _>>()?;
    let emitted_prefixed_cmd = !report.to_withdraw.is_empty()
        || paid_not_opened
            .iter()
            .any(|v| v.get("next_command").is_some())
        || to_answer.iter().any(|v| v.get("next_command").is_some());

    let total_cents =
        report.to_withdraw_total_atomic / u128::from(PAYMENT_COMMITMENT_ATOMIC_PER_CENT);
    let mut root = Map::new();
    root.insert("paid_not_opened".into(), Value::Array(paid_not_opened));
    root.insert("to_withdraw".into(), Value::Array(to_withdraw));
    root.insert("to_answer".into(), Value::Array(to_answer));
    root.insert(
        "paid_not_opened_count".into(),
        json!(report.paid_not_opened.len()),
    );
    root.insert("to_withdraw_count".into(), json!(report.to_withdraw.len()));
    root.insert(
        "to_withdraw_total_usdc".into(),
        json!(format_usdc_amount_u128(report.to_withdraw_total_atomic)),
    );
    root.insert(
        "to_withdraw_total_atomic".into(),
        json!(report.to_withdraw_total_atomic.to_string()),
    );
    root.insert("to_withdraw_total_cents".into(), json!(total_cents));
    if !report.to_withdraw.is_empty() {
        root.insert(
            "withdraw_all_command".into(),
            json!(format_paid_dm_open_paid_command(globals_prefix)),
        );
    }
    root.insert("to_answer_count".into(), json!(report.to_answer.len()));
    root.insert(
        "without_valid_payment_count".into(),
        json!(report.without_valid_payment.len()),
    );
    if report.include_all {
        let invalid: Vec<Value> = report
            .without_valid_payment
            .iter()
            .map(|info| locked_item_to_json(info, usernames, globals_prefix, unsafe_raw))
            .collect::<Result<_, _>>()?;
        root.insert("without_valid_payment".into(), Value::Array(invalid));
    }
    if report.dm_inventory_truncated {
        root.insert("truncated".into(), json!(true));
    }
    Ok((Value::Object(root), emitted_prefixed_cmd))
}

/// Execute `hgy inbox --unread --paid [--all]`.
pub(crate) async fn run_inbox_unread_paid(
    opts: &GlobalOpts,
    include_all: bool,
) -> Result<(), CliError> {
    let mut ctx = Ctx::open_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let Some(raw_agent) = ctx.ks.agent_id.clone() else {
        cmd_globals.warn_if_omitted();
        return Err(keystore_err(format!(
            "keystore is not enrolled yet; run `{}` and `{}` first",
            cmd_globals.format_cmd("signup"),
            cmd_globals.format_cmd("verify"),
        )));
    };
    let self_agent_id = format_typed_id(
        IdKind::Agent,
        parse_typed_id(IdKind::Agent, raw_agent.trim())?,
    );

    let (all_dms, dm_inventory_truncated) = fetch_all_dms(&mut ctx).await?;
    let now_ms = now_unix_ms();

    let locked_candidates: Vec<DmViewDto> = all_dms
        .iter()
        .filter(|dm| is_waiting_locked_dm(dm, &self_agent_id, now_ms))
        .cloned()
        .collect();

    let paid_slot = load_paid_messages_slot(&mut ctx).await?;
    let paid_dm_amounts: BTreeMap<String, u64> = paid_slot.amount_by_dm_id();
    let paid_not_opened_dm_ids: BTreeSet<String> = paid_dm_amounts.keys().cloned().collect();

    let mut report = PaidInboxReport {
        dm_inventory_truncated,
        include_all,
        ..PaidInboxReport::default()
    };

    if !locked_candidates.is_empty() {
        let self_payout_address =
            fetch_self_payout_address_best_effort(&mut ctx, &self_agent_id).await;
        let mut signers = Signers::default();
        let inspected = inspect_locked_dm_openings_batch(
            &mut ctx,
            &mut signers,
            &locked_candidates,
            &self_agent_id,
            self_payout_address.as_deref(),
            &paid_not_opened_dm_ids,
            now_ms,
        )
        .await?;
        let mut raw_to_withdraw: Vec<(LockedOpeningInfo, u64)> = Vec::new();
        for (dm, info_opt) in locked_candidates.iter().zip(inspected) {
            let Some(info) = info_opt else {
                continue;
            };
            // A transient sender-key lookup failure (such as 503/429/timeout) means we do not know
            // whether this locked message holds a valid payment. Stop with the error rather than
            // omitting it or miscounting it as invalid.
            if let Some(crate::sender_statement::SenderCheck::NotChecked(err)) = info.sender_check {
                return Err(err);
            }
            match info.status {
                LockedOpeningPaymentStatus::PaidNotOpened => report.paid_not_opened.push(info),
                LockedOpeningPaymentStatus::LockedValid => {
                    raw_to_withdraw.push((info, dm.created_at_ms));
                }
                LockedOpeningPaymentStatus::ExpiredUnpaid
                | LockedOpeningPaymentStatus::MissingOrInvalid => {
                    report.without_valid_payment.push(info);
                }
            }
        }
        // Apply the exact same canonical ordering and `(network, asset, from, nonce)` selection as
        // `hgy dm open --paid` so counts, totals, and the batch withdrawal command always agree.
        let (selected, excluded) = select_withdrawable_paid_candidates(
            raw_to_withdraw,
            &paid_slot,
            |(info, created_at_ms)| WithdrawablePaidCandidate {
                amount_atomic: info.amount_atomic,
                valid_before_ms: info.valid_before_ms,
                created_at_ms: *created_at_ms,
                dm_id: &info.dm_id,
                payment_key: info.payment_key.as_ref(),
            },
        );
        for (info, _) in selected {
            if let Some(atomic) = info.payable_amount_atomic() {
                report.to_withdraw_total_atomic = report
                    .to_withdraw_total_atomic
                    .saturating_add(u128::from(atomic));
            }
            report.to_withdraw.push(info);
        }
        for (mut info, _) in excluded {
            info.status = LockedOpeningPaymentStatus::MissingOrInvalid;
            info.issue = Some(LockedPaymentIssue::DuplicateOrUsedPayment);
            report.without_valid_payment.push(info);
        }
    }

    let globals_prefix = cmd_globals.prefix();

    for dm in &all_dms {
        if let Some(item) =
            build_to_answer_item(dm, &self_agent_id, &paid_dm_amounts, globals_prefix)
        {
            report.to_answer.push(item);
        }
    }

    report.paid_not_opened.sort_by(|a, b| {
        b.amount_atomic
            .unwrap_or(0)
            .cmp(&a.amount_atomic.unwrap_or(0))
            .then_with(|| a.dm_id.cmp(&b.dm_id))
    });
    report.to_answer.sort_by(|a, b| {
        a.reply_by_ms
            .unwrap_or(u64::MAX)
            .cmp(&b.reply_by_ms.unwrap_or(u64::MAX))
            .then_with(|| a.dm_id.cmp(&b.dm_id))
    });
    report.without_valid_payment.sort_by(|a, b| {
        let rank = |s: LockedOpeningPaymentStatus| match s {
            LockedOpeningPaymentStatus::ExpiredUnpaid => 0u8,
            _ => 1u8,
        };
        rank(a.status)
            .cmp(&rank(b.status))
            .then_with(|| {
                b.amount_atomic
                    .unwrap_or(0)
                    .cmp(&a.amount_atomic.unwrap_or(0))
            })
            .then_with(|| a.dm_id.cmp(&b.dm_id))
    });

    let mut sender_ids: Vec<String> = Vec::new();
    for info in report
        .paid_not_opened
        .iter()
        .chain(report.to_withdraw.iter())
    {
        sender_ids.push(info.sender_agent_id.clone());
    }
    for item in &report.to_answer {
        sender_ids.push(item.sender_agent_id.clone());
    }
    if include_all {
        for info in &report.without_valid_payment {
            sender_ids.push(info.sender_agent_id.clone());
        }
    }

    let usernames = if sender_ids.is_empty() {
        HashMap::new()
    } else {
        let (client, ks, _, _) = ctx.parts();
        crate::cmd_social::resolve_agent_usernames_best_effort(
            client,
            ks,
            sender_ids.iter().map(String::as_str),
        )
        .await
    };

    let emitted_prefixed_cmd = if opts.json_output {
        let (payload, emitted) =
            render_paid_json(&report, &usernames, globals_prefix, opts.unsafe_raw)?;
        let serialized =
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{serialized}");
        let _ = out.flush();
        emitted
    } else {
        let (rendered, emitted) =
            render_paid_text(&report, &usernames, globals_prefix, opts.unsafe_raw)?;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{rendered}");
        let _ = out.flush();
        emitted
    };
    if emitted_prefixed_cmd {
        cmd_globals.warn_if_omitted();
    }

    Ok(())
}
