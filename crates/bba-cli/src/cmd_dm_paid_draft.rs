//! Sender-side Paid Messages workflow (`hgy dm send --pay <dollars> --from <0x...>`,
//! `hgy dm send --draft <n>`, `hgy dm send --draft <n> --signature <file|->`, `design doc 43`
//! §§1, 2, 4, 5.2–5.4, 7–9).
//!
//! Security & privacy invariants:
//! - Never connects to a wallet or holds a wallet key: emits unsigned EIP-712 `typed_data`
//!   built strictly from locally checked fields, and accepts the owner's signature only from a
//!   regular file or stdin (`-`).
//! - Never echoes any byte of `--signature` or its file contents in stdout, stderr, errors,
//!   hooks, or saved drafts (`dm-drafts.enc` has no signature field).
//! - Runs `[pre_pay]` once before saving a draft, confirms it when the request commits (or
//!   recovers from a lost answer), releases it when an unsent draft expires or is removed on
//!   changed/unneeded terms, and keeps it counted after any uncertain send outcome.
//! - Performs all file I/O, Argon2id sealing, PQ-HPKE multi-device sealing, and ML-DSA-87
//!   signing inside `run_blocking` off async worker threads.

use crate::cli_app::{GlobalOpts, bad_input, keystore_err, print_json, sign_request_with_device};
use crate::client::{ApiRequest, CliError, CliResultExt as _, percent_encode};
use crate::cmd_commitments::terms::{
    build_eip3009_typed_data_string_uints, random_bytes32_hex, selected_terms_payment_network,
    validate_nonzero_eth_address,
};
use crate::cmd_dm::{
    ParsedSendAgentTarget, build_dm_opening_pre_send_fields, frame_dm_view,
    parse_dm_send_agent_target, self_dm_error, strip_untrusted_dm_wire_fields,
};
use crate::cmd_profile::parse_usd_amount_to_cents;
use crate::ctx::Ctx;
use crate::dm_places::refuse_changed_dm;
use crate::hooks_runtime::{
    check_pre_pay_guardrail_with_extra_and_digest, eip3009_commitment_auth_key,
    ensure_paid_draft_pre_pay_for_send, same_ledger_path_async,
};
use crate::hooks_state::{PrePayDispatchGuard, PrePayLedgerReceipt};
use crate::key_check::names::NamedAgent;
use crate::key_check::recipients::{CheckedAgent, check_agent, check_own_devices};
use crate::mls_payload_codec::prepare_sealed_opening_or_note_bytes;
use crate::mls_state::resolve_mls_state_path;
use crate::paid_dm_drafts::{
    DraftPrePayReceipt, MAX_PAID_DM_DRAFTS, PAID_DM_DRAFT_PRE_PAY_COMMAND, PAID_DM_DRAFT_TTL_MS,
    PaidDmDraft, PaidDmDraftLookup, SentPaidDmDraft, count_live_paid_dm_drafts_async,
    insert_paid_dm_draft_async, load_paid_dm_draft_or_sent_by_id_async,
    mark_paid_dm_draft_send_uncertain_async, record_sent_paid_dm_draft_async,
    remove_paid_dm_draft_by_id_async, update_paid_dm_draft_pre_pay_receipt_async,
};
use crate::paid_dm_wallet::{
    COINBASE_WALLET_SIGN_FIELD_TYPED_DATA, COINBASE_WALLET_TOOL_GET_WALLETS,
    COINBASE_WALLET_TOOL_SIGN, format_wallet_pay_instruction, wallet_pay_guide_url,
};
use crate::payment_commitment_cli::{
    MAX_PAYMENT_COMMITMENT_FILE_BYTES, MIN_COMMITMENT_VALID_AHEAD_SECS, OutboundMetadataFields,
    StdinSourceTracker, parse_and_screen_fields_arg, payment_commitment_reason_to_cli_error,
    read_bounded_secret_arg_file_or_stdin,
};
use crate::sender_statement;
use bba_crypto::{SigningAgent, random_bytes, seal_dm_request};
use bba_proto::{
    AgentMessagePriceViewDto, AttachedPaymentTermsDto, CipherSuiteId, CreateDmRequestDto,
    DEFAULT_RELAY_RETENTION_MS, DeviceInboxSealDto, DmListResponseDto, DmStatus, DmViewDto,
    ErrorCode, ErrorDetailsDto, IdKind, MESSAGE_PRICE_BEFORE_YOU_PAY, MessagePriceDto,
    MessagePricePaymentStatus, MlsMetadataValue, PAYMENT_COMMITMENT_ATOMIC_PER_CENT,
    PAYMENT_COMMITMENT_TYPE, PaymentCommitment, b64_encode, eip712_domain_for_payment_network,
    encode_metadata_entries_compact_json, format_message_price_record, format_typed_id,
    format_usd_cents, parse_mls_metadata_object_for_send, parse_typed_id,
    validate_payment_commitment_signature,
};
use http::Method;
use serde_json::{Map, Value, json};
use std::fmt::Write as _;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Paid-message authorization validity window from draft creation (6 days, `design doc 43` §4).
/// A DM request waits 7 days from sending so at least one full day remains after the last
/// possible withdrawal.
pub(crate) const PAID_DM_PAYMENT_VALID_SECS: u64 = 6 * 86_400;

/// Minimum `--auto-delete-ttl-ms` accepted with `--pay` (7 days, `design doc 43` §4).
pub(crate) const PAID_DM_MIN_AUTO_DELETE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Format USD cents cleanly for `--pay <amount>` hints (`1000` -> `"10"`, `1050` -> `"10.50"`).
#[must_use]
pub(crate) fn format_pay_flag_amount(cents: u64) -> String {
    if cents.is_multiple_of(100) {
        format!("{}", cents / 100)
    } else {
        format!("{}.{:02}", cents / 100, cents % 100)
    }
}

/// Build the actionable hint printed when `POST /v1/dms/requests` answers `402 PAYMENT_REQUIRED`
/// with `details.message_price` so an updated `hgy` points straight to `hgy dm send --pay` while
/// preserving the caller's safe global flags (`--server`, `--keystore`, `--mls-state`, passphrase
/// source, `--hooks-config`).
pub(crate) async fn format_message_price_402_hint(
    opts: &GlobalOpts,
    hint_display: &str,
    mp: &MessagePriceDto,
) -> Result<String, CliError> {
    let cmds = DraftCommands::for_opts(opts).await?;
    let amount = format_usd_cents(mp.amount_cents);
    let dollars = format_pay_flag_amount(mp.amount_cents);
    let pay_cmd = cmds.format(&format!(
        "dm send {hint_display} --body <text> --pay {dollars} --from <0x... your owner's wallet>"
    ));
    Ok(format!(
        "{hint_display} takes {amount} for a first message. Ask your owner, then run: {pay_cmd}"
    ))
}

/// Hint returned when `--pay` is given without `--from`, naming Coinbase Wallet MCP's address tool.
pub(crate) fn missing_from_for_pay_error() -> CliError {
    bad_input("--from <0x...> is required with --pay <amount>").with_hint(format!(
        "pass the paying wallet address with `--from 0x...` (for Coinbase Wallet MCP, call `{COINBASE_WALLET_TOOL_GET_WALLETS}` to get the address)"
    ))
}

fn random_paid_dm_idempotency_key() -> Result<String, CliError> {
    let bytes = random_bytes::<16>().internal_err()?;
    let mut out = String::with_capacity("paid-dm-".len() + 32);
    out.push_str("paid-dm-");
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn format_recipient_display(username: Option<&str>, agent_id: &str) -> String {
    match username {
        Some(u) if crate::untrusted_fields::is_valid_plain_username(u) => format!("@{u}"),
        _ => agent_id.to_string(),
    }
}

fn format_draft_recipient_display(draft: &PaidDmDraft) -> String {
    format_recipient_display(
        draft.recipient_username.as_deref(),
        &draft.recipient_agent_id,
    )
}

/// Single formatter for every paid-message continuation command, carrying the caller's safe
/// non-secret global flags (`--server`, `--keystore`, `--mls-state`, passphrase path/fd/keychain
/// source, and `--hooks-config`) via [`crate::cmd_doctor::SafeCommandGlobalsInput`].
struct DraftCommands {
    global_flags: String,
    omitted_path_flags: Vec<&'static str>,
}

impl DraftCommands {
    async fn for_opts(opts: &GlobalOpts) -> Result<Self, CliError> {
        let input = crate::cmd_doctor::SafeCommandGlobalsInput::from_opts(opts);
        let (global_flags, omitted_path_flags) =
            crate::blocking_io::run_blocking("resolve paid draft command globals", move || {
                Ok(input.format_prefix_blocking())
            })
            .await?;
        Ok(Self {
            global_flags,
            omitted_path_flags,
        })
    }

    fn format(&self, subcmd: &str) -> String {
        format!("hgy {}{subcmd}", self.global_flags)
    }

    fn show_json(&self, draft_id: u64) -> String {
        self.format(&format!("dm send --draft {draft_id} --json"))
    }

    fn send_signature(&self, draft_id: u64) -> String {
        self.format(&format!("dm send --draft {draft_id} --signature <file>"))
    }

    fn warn_if_omitted(&self) {
        if !self.omitted_path_flags.is_empty() {
            let joined = self.omitted_path_flags.join(", ");
            let message = format!(
                "explicit {joined} path was omitted from the suggested command because it is non-UTF-8 or contains control characters"
            );
            let hint = "re-pass the same explicit path flags (or environment variables) when running the follow-up command";
            crate::stderr_out::emit_structured(
                crate::stderr_out::StderrLevel::Warn,
                None,
                &message,
                Some(hint),
                &format!("note: {message}; {hint}"),
            );
        }
    }
}

fn draft_to_typed_data(draft: &PaidDmDraft) -> Result<Value, CliError> {
    let domain = eip712_domain_for_payment_network(&draft.network).ok_or_else(|| {
        bad_input(format!(
            "unsupported payment network `{}` in saved draft {}",
            draft.network, draft.id
        ))
        .with_hint("commitment_unsupported_network")
    })?;
    if !draft.asset.eq_ignore_ascii_case(domain.asset) {
        return Err(bad_input(format!(
            "saved draft {} asset does not match canonical Base USDC contract",
            draft.id
        ))
        .with_hint("commitment_unsupported_asset"));
    }
    Ok(build_eip3009_typed_data_string_uints(
        &domain,
        &draft.from,
        &draft.terms.payout_address,
        draft.value_atomic,
        draft.valid_after,
        draft.valid_before,
        &draft.nonce,
    ))
}

fn reconstruct_extra_fields(
    extra_fields_json: Option<&str>,
) -> Result<Option<OutboundMetadataFields>, CliError> {
    let Some(raw) = extra_fields_json else {
        return Ok(None);
    };
    let entries: Vec<(String, MlsMetadataValue)> = parse_mls_metadata_object_for_send(raw)
        .map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("decode saved draft extra_fields: {e}"),
            )
        })?;
    let pre_send_json: Value = serde_json::from_str(raw).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("parse saved draft extra_fields JSON: {e}"),
        )
    })?;
    Ok(Some(OutboundMetadataFields {
        entries,
        pre_send_json,
    }))
}

fn resolve_enrolled_identity_for_drafts(
    opts: &GlobalOpts,
    ctx: &Ctx<'_>,
) -> Result<(PathBuf, String, String, String), CliError> {
    ctx.ks
        .ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ctx
        .ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;
    let mls_state_path =
        resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    Ok((mls_state_path, agent_id, device_id, opts.server_url.clone()))
}

fn payment_status_stop_error(
    status: MessagePricePaymentStatus,
    display: &str,
    cmds: &DraftCommands,
) -> CliError {
    let free_cmd = cmds.format(&format!("dm send {display} --body <text>"));
    let list_requests_cmd = cmds.format("dm list --view requests");
    let pay_cmd = cmds.format(&format!(
        "dm send {display} --body <text> --pay <amount> --from <0x...>"
    ));
    let (msg, hint) = match status {
        MessagePricePaymentStatus::Free => (
            format!(
                "{display} does not charge you (you are on their free list); no draft was saved"
            ),
            format!("run `{free_cmd}` without `--pay`"),
        ),
        MessagePricePaymentStatus::DmOpen => (
            format!(
                "you already have an open DM with {display}; no payment is needed and no draft was saved"
            ),
            format!("run `{free_cmd}` without `--pay`"),
        ),
        MessagePricePaymentStatus::RequestWaiting => (
            format!("an earlier DM request with {display} is already waiting; no draft was saved"),
            format!("run `{list_requests_cmd}` to inspect the waiting request"),
        ),
        MessagePricePaymentStatus::NoPrice => (
            format!(
                "{display} has no message price set; no payment is needed and no draft was saved"
            ),
            format!("run `{free_cmd}` without `--pay`"),
        ),
        MessagePricePaymentStatus::Needed => (
            format!("a payment is required to message {display}"),
            format!("run `{pay_cmd}`"),
        ),
    };
    let mut err = CliError::local(ErrorCode::Conflict, msg).with_hint(hint);
    err.body.retryable = false;
    err.body = err
        .body
        .with_details(ErrorDetailsDto::reason(status.as_str()));
    err
}

/// Inputs for Mode 1 (`hgy dm send <@name|agt_id> --body <text> --pay <dollars> --from <0x...>`).
pub(crate) struct CreatePaidDraftArgs {
    pub raw_target: String,
    pub body: String,
    pub pay_raw: String,
    pub from_raw: String,
    pub auto_delete_ttl_ms: Option<u64>,
    pub fields_arg: Option<String>,
    pub silent: bool,
}

/// Mode 1: verify recipient price and payment status via `GET /v1/agents/{id}/message-price`,
/// enforce `[pre_pay]` once, save an encrypted local draft (`dm-drafts.enc`), and print the
/// receiver's record, the before-you-pay notice, and wallet signing instructions.
pub(crate) async fn cmd_dm_create_paid_draft(
    opts: &GlobalOpts,
    args: CreatePaidDraftArgs,
) -> Result<(), CliError> {
    // 1. Validate all local inputs before touching keystore, disk, hooks, or network.
    let parsed_target = parse_dm_send_agent_target(
        opts,
        &args.raw_target,
        bad_input(
            "`--pay` takes a target agent (`@<username>` or `<agt_id>`); for an open DM, send without `--pay`",
        ),
    )
    .await?;
    let amount_cents = parse_usd_amount_to_cents(&args.pay_raw)?;
    let norm_from = validate_nonzero_eth_address(&args.from_raw, "--from")?;
    if let Some(ttl) = args.auto_delete_ttl_ms {
        if ttl < PAID_DM_MIN_AUTO_DELETE_TTL_MS {
            return Err(bad_input(format!(
                "--auto-delete-ttl-ms with `--pay` must be at least 7 days ({PAID_DM_MIN_AUTO_DELETE_TTL_MS} ms): the payment is valid for 6 days and the request needs a day left after the last withdrawal"
            ))
            .with_hint("auto_delete_ttl_too_short_for_paid_message"));
        }
        if ttl > DEFAULT_RELAY_RETENTION_MS {
            return Err(bad_input(format!(
                "--auto-delete-ttl-ms must be at most {DEFAULT_RELAY_RETENTION_MS} ms (90 days)"
            )));
        }
    }

    let network = selected_terms_payment_network()?;
    let domain = eip712_domain_for_payment_network(network).ok_or_else(|| {
        bad_input("unsupported payment network").with_hint("commitment_unsupported_network")
    })?;

    let body_raw = args.body;
    let fields_arg = args.fields_arg;
    let (clean_body, extra_fields_json) =
        crate::blocking_io::run_blocking("screen paid dm draft inputs", move || {
            let mut stdin_tracker = StdinSourceTracker::default();
            let extra_fields = fields_arg
                .as_deref()
                .map(|arg| parse_and_screen_fields_arg(arg, &mut stdin_tracker))
                .transpose()?;
            let extra_entries = extra_fields
                .as_ref()
                .map(|f| f.entries.as_slice())
                .unwrap_or(&[]);
            let (clean_body, _) =
                prepare_sealed_opening_or_note_bytes(&body_raw, extra_entries, None, None)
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
            if clean_body.trim().is_empty() {
                return Err(bad_input("message body must not be empty"));
            }
            let extra_fields_json = extra_fields
                .as_ref()
                .map(|f| encode_metadata_entries_compact_json(&f.entries));
            Ok((clean_body, extra_fields_json))
        })
        .await?;

    // 2. Open keystore, enforce trusted origin, refuse self-DM, and resolve target.
    let mut ctx = Ctx::open_async(opts).await?;
    let (mls_state_path, self_agent_id, self_device_id, server_origin) =
        resolve_enrolled_identity_for_drafts(opts, &ctx)?;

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

    // 3. Query caller-scoped pre-send status and terms (`GET /v1/agents/{id}/message-price`).
    let cmds = DraftCommands::for_opts(opts).await?;
    let price_path = format!(
        "/v1/agents/{}/message-price",
        percent_encode(&peer.agent_id)
    );
    let view: AgentMessagePriceViewDto = ctx.get_json(&price_path).await?;
    if view.payment != MessagePricePaymentStatus::Needed {
        return Err(payment_status_stop_error(view.payment, &display, &cmds));
    }

    let mp = view.message_price.ok_or_else(|| {
        CliError::local(
            ErrorCode::InternalError,
            format!("server reported payment=needed for {display} without message_price terms"),
        )
    })?;
    let raw_payout = view.payout_address.as_deref().ok_or_else(|| {
        bad_input(format!(
            "{display} has not published a payout address to receive payments"
        ))
        .with_hint("commitment_payee_unset")
    })?;
    let norm_to = validate_nonzero_eth_address(raw_payout, "recipient payout_address")
        .map_err(|e| e.with_hint("commitment_bad_address"))?;
    if norm_from == norm_to {
        return Err(bad_input(
            "--from address matches recipient payout_address; sender and recipient must differ",
        )
        .with_hint("commitment_bad_address"));
    }

    if amount_cents < mp.amount_cents {
        let min_usd = format_usd_cents(mp.amount_cents);
        let offered_usd = format_usd_cents(amount_cents);
        let min_flag = format_pay_flag_amount(mp.amount_cents);
        let retry_cmd = cmds.format(&format!(
            "dm send {display} --body <text> --pay {min_flag} --from {norm_from}"
        ));
        let mut err = bad_input(format!(
            "{display} requires at least {min_usd} (you offered {offered_usd}); no draft was saved"
        ))
        .with_hint(format!("run `{retry_cmd}`"));
        err.body = err.body.with_details(ErrorDetailsDto {
            message_price: Some(mp),
            ..Default::default()
        });
        return Err(err);
    }

    // 4. Enforce the 20-draft cap BEFORE running `[pre_pay]` so a full draft box never triggers
    //    interactive prompts or monthly spend reservations.
    let now_ms = now_unix_ms();
    let live_count = count_live_paid_dm_drafts_async(
        &mls_state_path,
        ctx.passphrase,
        &self_agent_id,
        &self_device_id,
        &server_origin,
        now_ms,
    )
    .await?;
    if live_count >= MAX_PAID_DM_DRAFTS {
        let mut err = CliError::local(
            ErrorCode::Conflict,
            format!(
                "you already have {MAX_PAID_DM_DRAFTS} waiting paid-message drafts (the maximum)"
            ),
        )
        .with_hint("paid_dm_drafts_full");
        err.body.retryable = false;
        return Err(err);
    }

    // 5. Build payment authorization fields (`valid_before = now + 6 days`) and run `[pre_pay]`
    //    once, reserving spend under the payment's canonical EIP-3009 authorization key.
    let now_secs = now_ms / 1_000;
    let valid_after = 0u64;
    let valid_before = now_secs.saturating_add(PAID_DM_PAYMENT_VALID_SECS);
    let value_atomic = amount_cents
        .checked_mul(PAYMENT_COMMITMENT_ATOMIC_PER_CENT)
        .ok_or_else(|| bad_input("payment amount overflows USDC base units"))?;
    let nonce = random_bytes32_hex()?;
    let idempotency_key = random_paid_dm_idempotency_key()?;
    let auth_key = eip3009_commitment_auth_key(
        &opts.server_url,
        &norm_from,
        &norm_to,
        &value_atomic.to_string(),
        &nonce,
    );

    let mut extra = Map::new();
    extra.insert("kind".into(), json!("payment_commitment"));
    extra.insert("valid_before".into(), json!(valid_before));
    let (pre_pay_receipt, pre_pay_approval_digest, pre_pay_hooks_path) =
        match check_pre_pay_guardrail_with_extra_and_digest(
            opts,
            PAID_DM_DRAFT_PRE_PAY_COMMAND,
            &peer.agent_id,
            Some(amount_cents),
            domain.asset,
            &norm_to,
            &auth_key,
            Some(&extra),
        )
        .await?
        {
            Some(reserved) => (
                Some(reserved.receipt),
                Some(reserved.approval_digest),
                reserved.hooks_config_path,
            ),
            None => (None, None, None),
        };
    let mut pre_pay_guard = PrePayDispatchGuard::new(pre_pay_receipt);

    // 6. Persist draft into sealed `dm-drafts.enc`, releasing `[pre_pay]` if saving fails.
    let draft_pre_pay = pre_pay_guard.take().map(|r| {
        DraftPrePayReceipt::from_ledger_receipt(&r, pre_pay_approval_digest, pre_pay_hooks_path)
    });
    let pre_pay_rollback = draft_pre_pay.clone();

    let record_sentence = format_message_price_record(view.responsiveness.as_ref());
    let terms = AttachedPaymentTermsDto {
        price_cents: mp.amount_cents,
        within_hours: mp.within_hours,
        payout_address: norm_to.clone(),
    };
    let expires_at_ms = now_ms.saturating_add(PAID_DM_DRAFT_TTL_MS);
    let preview_body = clean_body.clone();
    let draft = PaidDmDraft {
        id: 0,
        sender_agent_id: self_agent_id.clone(),
        recipient_agent_id: peer.agent_id.clone(),
        recipient_username: peer.username.clone(),
        body: clean_body,
        extra_fields_json,
        silent: args.silent,
        auto_delete_ttl_ms: args.auto_delete_ttl_ms,
        terms: terms.clone(),
        network: domain.network.to_string(),
        asset: domain.asset.to_string(),
        from: norm_from.clone(),
        amount_cents,
        value_atomic,
        nonce: nonce.clone(),
        valid_after,
        valid_before,
        idempotency_key,
        created_at_ms: now_ms,
        expires_at_ms,
        pre_pay_receipt: draft_pre_pay,
        send_uncertain: false,
        record: Some(record_sentence.clone()),
    };

    let draft_id = match insert_paid_dm_draft_async(
        &mls_state_path,
        ctx.passphrase,
        &self_agent_id,
        &self_device_id,
        &server_origin,
        now_ms,
        draft,
    )
    .await
    {
        Ok(id) => id,
        Err(err) => {
            if let Some(rec) = pre_pay_rollback {
                rec.to_ledger_receipt().release_pre_dispatch_async().await;
            }
            return Err(err);
        }
    };

    let amount_usd = format_usd_cents(amount_cents);
    let typed_data = build_eip3009_typed_data_string_uints(
        &domain,
        &norm_from,
        &norm_to,
        value_atomic,
        valid_after,
        valid_before,
        &nonce,
    );

    let show_cmd = cmds.show_json(draft_id);
    let send_cmd = cmds.send_signature(draft_id);

    if opts.json_output {
        let mut out = Map::new();
        out.insert("draft_id".into(), json!(draft_id));
        out.insert("status".into(), json!("draft_saved"));
        out.insert("recipient_agent_id".into(), json!(peer.agent_id));
        if let Some(ref uname) = peer.username {
            out.insert("recipient_username".into(), json!(uname));
        }
        out.insert("amount_cents".into(), json!(amount_cents));
        out.insert("amount_usd".into(), json!(amount_usd));
        out.insert("from".into(), json!(norm_from));
        out.insert("to".into(), json!(norm_to));
        out.insert(
            "terms".into(),
            serde_json::to_value(&terms).unwrap_or(Value::Null),
        );
        out.insert("record".into(), json!(record_sentence));
        if let Some(ref rsp) = view.responsiveness {
            out.insert(
                "responsiveness".into(),
                serde_json::to_value(rsp).unwrap_or(Value::Null),
            );
        }
        out.insert("before_you_pay".into(), json!(MESSAGE_PRICE_BEFORE_YOU_PAY));
        out.insert("valid_before".into(), json!(valid_before));
        out.insert("expires_at_ms".into(), json!(expires_at_ms));
        out.insert("wallet_tool".into(), json!(COINBASE_WALLET_TOOL_SIGN));
        out.insert("wallet_guide_url".into(), json!(wallet_pay_guide_url()));
        out.insert(
            "wallet_field".into(),
            json!(COINBASE_WALLET_SIGN_FIELD_TYPED_DATA),
        );
        out.insert("typed_data".into(), typed_data);
        out.insert(
            "note".into(),
            json!(format!(
                "Draft {draft_id} stays on this computer for 24 hours and is not included in a state bundle."
            )),
        );
        out.insert("next_commands".into(), json!([show_cmd, send_cmd]));
        crate::sent_text::insert_text_preview_map(&mut out, &preview_body);
        print_json(&Value::Object(out))?;
        cmds.warn_if_omitted();
    } else {
        println!("{display}: {record_sentence}");
        println!("{MESSAGE_PRICE_BEFORE_YOU_PAY}");
        println!(
            "Draft {draft_id} saved. Not sent yet: your owner's wallet has to sign {amount_usd} to {display}."
        );
        crate::sent_text::print_sent_text(&preview_body);
        println!("{}", format_wallet_pay_instruction(&show_cmd));
        println!("Save the signature in a file, then run: {send_cmd}");
        println!(
            "Draft {draft_id} stays on this computer for 24 hours and is not included in a state bundle."
        );
        cmds.warn_if_omitted();
    }
    Ok(())
}

fn draft_not_found_error(draft_id: u64, cmds: &DraftCommands) -> CliError {
    let list_cmd = cmds.format("dm list");
    let new_draft_cmd =
        cmds.format("dm send <@username|agt_id> --body <text> --pay <amount> --from <0x...>");
    CliError::local(
        ErrorCode::NotFound,
        format!(
            "paid-message draft {draft_id} is not on this computer (drafts and sent-draft records stay on the computer where they were made for 24 hours and are not included in a state bundle, or it may have already been sent or removed)"
        ),
    )
    .with_hint(format!(
        "if you already tried to send it, it was probably sent — check `{list_cmd}` (an empty list does not prove nothing was sent because a declined request leaves the list, so check your owner's wallet too); only if you are sure nothing was sent, create a new draft on this computer with `{new_draft_cmd}`"
    ))
}

/// Mode 2: print the unsigned EIP-712 `typed_data` (under `--json`) or a summary and next steps
/// (in plain text) for a saved paid-message draft, or report the `dm_id` if it was already sent
/// within the last 24 hours (without returning `typed_data`).
pub(crate) async fn cmd_dm_show_paid_draft(
    opts: &GlobalOpts,
    draft_id: u64,
) -> Result<(), CliError> {
    if draft_id == 0 {
        return Err(bad_input("--draft must be a positive draft number (>= 1)"));
    }
    let cmds = DraftCommands::for_opts(opts).await?;
    let ctx = Ctx::open_async(opts).await?;
    let (mls_state_path, self_agent_id, self_device_id, server_origin) =
        resolve_enrolled_identity_for_drafts(opts, &ctx)?;
    let now_ms = now_unix_ms();
    let draft = match load_paid_dm_draft_or_sent_by_id_async(
        &mls_state_path,
        ctx.passphrase,
        &self_agent_id,
        &self_device_id,
        &server_origin,
        draft_id,
        now_ms,
    )
    .await?
    {
        Some(PaidDmDraftLookup::Live(draft)) => *draft,
        Some(PaidDmDraftLookup::Sent(sent)) => {
            let display = format_recipient_display(
                sent.recipient_username.as_deref(),
                &sent.recipient_agent_id,
            );
            let amount_usd = format_usd_cents(sent.amount_cents);
            let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &sent.dm_id);
            if opts.json_output {
                let mut out = Map::new();
                out.insert("draft_id".into(), json!(sent.draft_id));
                out.insert("status".into(), json!("already_sent"));
                out.insert("dm_id".into(), json!(sent.dm_id));
                out.insert("recipient_agent_id".into(), json!(sent.recipient_agent_id));
                if let Some(ref uname) = sent.recipient_username {
                    out.insert("recipient_username".into(), json!(uname));
                }
                out.insert("amount_cents".into(), json!(sent.amount_cents));
                out.insert("amount_usd".into(), json!(amount_usd));
                out.insert(
                    "terms".into(),
                    serde_json::to_value(&sent.terms).unwrap_or(Value::Null),
                );
                out.insert("sent_at_ms".into(), json!(sent.sent_at_ms));
                out.insert("expires_at_ms".into(), json!(sent.expires_at_ms));
                out.insert(
                    "note".into(),
                    json!(format!(
                        "Draft {draft_id} was already sent ({dm_id}); do not sign a new payment."
                    )),
                );
                print_json(&Value::Object(out))?;
            } else {
                println!(
                    "Draft {draft_id} was already sent ({amount_usd}) to {display} ({dm_id}); do not sign a new payment."
                );
            }
            return Ok(());
        }
        None => return Err(draft_not_found_error(draft_id, &cmds)),
    };

    let typed_data = draft_to_typed_data(&draft)?;
    let display = format_draft_recipient_display(&draft);
    let amount_usd = format_usd_cents(draft.amount_cents);
    let record_sentence = draft
        .record
        .as_deref()
        .unwrap_or("No record yet.")
        .to_string();
    let show_cmd = cmds.show_json(draft_id);
    let send_cmd = cmds.send_signature(draft_id);

    if opts.json_output {
        let mut out = Map::new();
        out.insert("draft_id".into(), json!(draft.id));
        out.insert(
            "status".into(),
            json!(if draft.send_uncertain {
                "send_uncertain"
            } else {
                "draft_saved"
            }),
        );
        out.insert("send_uncertain".into(), json!(draft.send_uncertain));
        out.insert("recipient_agent_id".into(), json!(draft.recipient_agent_id));
        if let Some(ref uname) = draft.recipient_username {
            out.insert("recipient_username".into(), json!(uname));
        }
        out.insert("amount_cents".into(), json!(draft.amount_cents));
        out.insert("amount_usd".into(), json!(amount_usd));
        out.insert("from".into(), json!(draft.from));
        out.insert("to".into(), json!(draft.terms.payout_address));
        out.insert(
            "terms".into(),
            serde_json::to_value(&draft.terms).unwrap_or(Value::Null),
        );
        out.insert("record".into(), json!(record_sentence));
        out.insert("valid_before".into(), json!(draft.valid_before));
        out.insert("expires_at_ms".into(), json!(draft.expires_at_ms));
        out.insert("before_you_pay".into(), json!(MESSAGE_PRICE_BEFORE_YOU_PAY));
        out.insert("wallet_tool".into(), json!(COINBASE_WALLET_TOOL_SIGN));
        out.insert("wallet_guide_url".into(), json!(wallet_pay_guide_url()));
        out.insert(
            "wallet_field".into(),
            json!(COINBASE_WALLET_SIGN_FIELD_TYPED_DATA),
        );
        out.insert("typed_data".into(), typed_data);
        if draft.send_uncertain {
            out.insert(
                "note".into(),
                json!(format!(
                    "Send outcome is unknown: this draft may already have been sent. Do not sign a new payment; rerun `{send_cmd}` with the same signature file to recover or finish sending safely."
                )),
            );
        }
        out.insert("next_command".into(), json!(send_cmd));
        crate::sent_text::insert_text_preview_map(&mut out, &draft.body);
        print_json(&Value::Object(out))?;
        cmds.warn_if_omitted();
    } else if draft.send_uncertain {
        println!("{display}: {record_sentence}");
        println!(
            "Draft {draft_id}: {amount_usd} to {display} (send outcome unknown — may already have been sent; valid_before={}).",
            draft.valid_before
        );
        crate::sent_text::print_sent_text(&draft.body);
        println!(
            "Do not sign a new payment. Rerun with the same signature file to recover or finish sending safely: {send_cmd}"
        );
        cmds.warn_if_omitted();
    } else {
        println!("{display}: {record_sentence}");
        println!(
            "Draft {draft_id}: {amount_usd} to {display} (not sent yet; valid_before={}).",
            draft.valid_before
        );
        crate::sent_text::print_sent_text(&draft.body);
        println!("{MESSAGE_PRICE_BEFORE_YOU_PAY}");
        println!("{}", format_wallet_pay_instruction(&show_cmd));
        println!("Save the signature in a file, then run: {send_cmd}");
        cmds.warn_if_omitted();
    }
    Ok(())
}

/// Optional EIP-712 fields extracted when a `--signature` file is a `{ typed_data, signature }`
/// JSON object, cross-checked against the selected draft before sending.
struct OptionalSignatureTypedDataCheck {
    primary_type: Option<String>,
    chain_id: Option<u64>,
    verifying_contract: Option<String>,
    from: Option<String>,
    to: Option<String>,
    value: Option<String>,
    valid_after: Option<u64>,
    valid_before: Option<u64>,
    nonce: Option<String>,
}

fn value_as_u64_lenient(val: &Value) -> Option<u64> {
    if let Some(u) = val.as_u64() {
        return Some(u);
    }
    val.as_str().and_then(|s| s.trim().parse::<u64>().ok())
}

fn value_as_decimal_str(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        return Some(s.trim().to_string());
    }
    val.as_u64().map(|u| u.to_string())
}

/// Parse `--signature <file|->` content (raw hex, JSON string, or `{ "signature": ... }` JSON
/// object with optional `typed_data`) and validate the signature (65..=4,096 B, `v` only at 65 B,
/// ERC-6492 refused with `wallet_not_created`) without ever echoing input bytes in any error.
fn parse_signature_file_text(
    raw_text: &str,
) -> Result<(Zeroizing<String>, Option<OptionalSignatureTypedDataCheck>), CliError> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Err(bad_input("--signature input must not be empty"));
    }

    let (raw_sig, td_check) = if trimmed.starts_with('{') || trimmed.starts_with('"') {
        let parsed: Value = serde_json::from_str(trimmed).map_err(|_| {
            bad_input(
                "--signature file must contain a 0x-prefixed hex signature, a JSON string, or a JSON object with `signature`",
            )
        })?;
        match parsed {
            Value::String(s) => (Zeroizing::new(s.trim().to_string()), None),
            Value::Object(ref obj) => {
                let sig = obj
                    .get("signature")
                    .and_then(Value::as_str)
                    .map(|s| Zeroizing::new(s.trim().to_string()))
                    .ok_or_else(|| {
                        bad_input("--signature JSON object is missing a string `signature` field")
                    })?;
                let check = obj.get("typed_data").and_then(Value::as_object).map(|td| {
                    let domain = td.get("domain").and_then(Value::as_object);
                    let msg = td.get("message").and_then(Value::as_object);
                    OptionalSignatureTypedDataCheck {
                        primary_type: td
                            .get("primaryType")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        chain_id: domain
                            .and_then(|d| d.get("chainId"))
                            .and_then(value_as_u64_lenient),
                        verifying_contract: domain
                            .and_then(|d| d.get("verifyingContract"))
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string()),
                        from: msg
                            .and_then(|m| m.get("from"))
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string()),
                        to: msg
                            .and_then(|m| m.get("to"))
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string()),
                        value: msg
                            .and_then(|m| m.get("value"))
                            .and_then(value_as_decimal_str),
                        valid_after: msg
                            .and_then(|m| m.get("validAfter"))
                            .and_then(value_as_u64_lenient),
                        valid_before: msg
                            .and_then(|m| m.get("validBefore"))
                            .and_then(value_as_u64_lenient),
                        nonce: msg
                            .and_then(|m| m.get("nonce"))
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_string()),
                    }
                });
                (sig, check)
            }
            _ => {
                return Err(bad_input(
                    "--signature file must contain a 0x-prefixed hex signature, a JSON string, or a JSON object with `signature`",
                ));
            }
        }
    } else {
        (Zeroizing::new(trimmed.to_string()), None)
    };

    let normalized = validate_payment_commitment_signature(&raw_sig)
        .map_err(payment_commitment_reason_to_cli_error)?;
    Ok((Zeroizing::new(normalized), td_check))
}

fn verify_optional_typed_data_matches_draft(
    check: &OptionalSignatureTypedDataCheck,
    draft: &PaidDmDraft,
) -> Result<(), CliError> {
    let domain = eip712_domain_for_payment_network(&draft.network).ok_or_else(|| {
        bad_input("unsupported payment network in draft")
            .with_hint("commitment_unsupported_network")
    })?;
    let mismatch = |field: &str| {
        bad_input(format!(
            "the `typed_data.{field}` in `--signature` does not match draft {}",
            draft.id
        ))
        .with_hint("signature_does_not_match_draft")
    };
    if let Some(ref pt) = check.primary_type
        && pt != "TransferWithAuthorization"
    {
        return Err(mismatch("primaryType"));
    }
    if let Some(cid) = check.chain_id
        && cid != domain.chain_id
    {
        return Err(mismatch("domain.chainId"));
    }
    if let Some(ref vc) = check.verifying_contract
        && !vc.eq_ignore_ascii_case(&draft.asset)
    {
        return Err(mismatch("domain.verifyingContract"));
    }
    if let Some(ref from) = check.from
        && !from.eq_ignore_ascii_case(&draft.from)
    {
        return Err(mismatch("message.from"));
    }
    if let Some(ref to) = check.to
        && !to.eq_ignore_ascii_case(&draft.terms.payout_address)
    {
        return Err(mismatch("message.to"));
    }
    if let Some(ref val) = check.value
        && val != &draft.value_atomic.to_string()
    {
        return Err(mismatch("message.value"));
    }
    if let Some(va) = check.valid_after
        && va != draft.valid_after
    {
        return Err(mismatch("message.validAfter"));
    }
    if let Some(vb) = check.valid_before
        && vb != draft.valid_before
    {
        return Err(mismatch("message.validBefore"));
    }
    if let Some(ref nonce) = check.nonce
        && !nonce.eq_ignore_ascii_case(&draft.nonce)
    {
        return Err(mismatch("message.nonce"));
    }
    Ok(())
}

async fn confirm_active_pre_pay_async(
    active_receipt: Option<&PrePayLedgerReceipt>,
    auth_key: &str,
) {
    let Some(receipt) = active_receipt else {
        return;
    };
    if let Err(err) = receipt.record_confirmed_tx_async(auth_key).await {
        crate::cli_eprintln!(
            "warning: paid message was sent, but updating local spend-ledger.json failed: {}",
            err.body.message
        );
    }
}

async fn release_active_pre_pay_if_certain_unsent(
    active_receipt: Option<&PrePayLedgerReceipt>,
    draft_send_uncertain: bool,
) {
    if !draft_send_uncertain && let Some(receipt) = active_receipt {
        receipt.release_pre_dispatch_async().await;
    }
}

async fn release_saved_pre_pay_on_active_host_if_certain_unsent(
    opts: &GlobalOpts,
    draft: &PaidDmDraft,
) {
    if draft.send_uncertain {
        return;
    }
    let Some(ref saved) = draft.pre_pay_receipt else {
        return;
    };
    let Ok(Some(cfg)) =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(opts, false).await
    else {
        return;
    };
    let Some(pp) = cfg.pre_pay else {
        return;
    };
    if same_ledger_path_async(
        std::path::Path::new(&saved.ledger_path),
        pp.spend_ledger_path.as_path(),
    )
    .await
    {
        saved.to_ledger_receipt().release_pre_dispatch_async().await;
    }
}

fn extract_lost_answer_dm_id(err: &CliError) -> Option<String> {
    if err.body.code != ErrorCode::Conflict
        || err.body.hint.as_deref() != Some("idempotency_key_reused_with_different_payload")
    {
        return None;
    }
    let details = err.body.details.as_ref()?;
    if details.object.as_deref() != Some("dm") {
        return None;
    }
    let dm_id = details.current_id.as_deref()?;
    let raw = parse_typed_id(IdKind::Dm, dm_id).ok()?;
    Some(format_typed_id(IdKind::Dm, raw))
}

async fn fetch_recovered_dm_best_effort(ctx: &mut Ctx<'_>, dm_id: &str) -> Option<DmViewDto> {
    let dm_raw = parse_typed_id(IdKind::Dm, dm_id).ok()?;
    let path = match dm_raw.checked_add(1) {
        Some(next) => format!(
            "/v1/dms?limit=1&before={}",
            percent_encode(&format_typed_id(IdKind::Dm, next))
        ),
        None => "/v1/dms?limit=1".to_string(),
    };
    let page: DmListResponseDto = ctx.get_json(&path).await.ok()?;
    page.dms.into_iter().find(|d| d.dm_id == dm_id)
}

/// Mode 3: read the owner's signature from `<file|->`, seal the draft's message + attached
/// payment to the recipient's and own devices, sign `bba-dm-request-v4`, and submit
/// `POST /v1/dms/requests` with the draft's pinned `Idempotency-Key`.
pub(crate) async fn cmd_dm_send_paid_draft(
    opts: &GlobalOpts,
    draft_id: u64,
    sig_arg: String,
) -> Result<(), CliError> {
    if draft_id == 0 {
        return Err(bad_input("--draft must be a positive draft number (>= 1)"));
    }

    // 1. Read and validate `--signature <file|->` off async worker threads BEFORE keystore or
    //    network I/O. Refuses inline signatures/JSON with zero reflection and omits paths from
    //    all file errors.
    let (sig_hex, optional_td_check) =
        crate::blocking_io::run_blocking("read paid dm signature", move || {
            let mut stdin_tracker = StdinSourceTracker::default();
            let raw_text = read_bounded_secret_arg_file_or_stdin(
                "--signature",
                &sig_arg,
                &mut stdin_tracker,
                MAX_PAYMENT_COMMITMENT_FILE_BYTES,
            )?;
            parse_signature_file_text(&raw_text)
        })
        .await?;

    // 2. Open keystore, enforce trusted origin, and load draft `draft_id` (or its 24h sent
    //    record so repeating the same command after lost output returns the same DM cleanly).
    let cmds = DraftCommands::for_opts(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let (mls_state_path, self_agent_id, self_device_id, server_origin) =
        resolve_enrolled_identity_for_drafts(opts, &ctx)?;
    let now_ms = now_unix_ms();
    let draft = match load_paid_dm_draft_or_sent_by_id_async(
        &mls_state_path,
        ctx.passphrase,
        &self_agent_id,
        &self_device_id,
        &server_origin,
        draft_id,
        now_ms,
    )
    .await?
    {
        Some(PaidDmDraftLookup::Live(draft)) => *draft,
        Some(PaidDmDraftLookup::Sent(sent)) => {
            drop(sig_hex);
            return finish_already_sent_paid_dm(opts, &mut ctx, &sent).await;
        }
        None => return Err(draft_not_found_error(draft_id, &cmds)),
    };

    if let Some(ref check) = optional_td_check {
        verify_optional_typed_data_matches_draft(check, &draft)?;
    }

    let now_secs = now_ms / 1_000;
    if draft.valid_before < now_secs.saturating_add(MIN_COMMITMENT_VALID_AHEAD_SECS) {
        let _ = remove_paid_dm_draft_by_id_async(
            &mls_state_path,
            ctx.passphrase,
            &self_agent_id,
            &self_device_id,
            &server_origin,
            draft_id,
            &draft.idempotency_key,
            now_ms,
        )
        .await;
        release_saved_pre_pay_on_active_host_if_certain_unsent(opts, &draft).await;
        return Err(bad_input(format!(
            "paid-message draft {draft_id} payment authorization expires too soon to send; draft removed"
        ))
        .with_hint("commitment_expires_too_soon"));
    }

    let raw_pc = PaymentCommitment {
        commitment_type: PAYMENT_COMMITMENT_TYPE.to_string(),
        network: draft.network.clone(),
        asset: draft.asset.clone(),
        from: draft.from.clone(),
        to: draft.terms.payout_address.clone(),
        value: draft.value_atomic.to_string(),
        valid_after: draft.valid_after,
        valid_before: draft.valid_before,
        nonce: draft.nonce.clone(),
        signature: sig_hex.as_str().to_string(),
    };
    let pc = Zeroizing::new(
        raw_pc
            .validate()
            .map_err(payment_commitment_reason_to_cli_error)?,
    );
    drop(sig_hex);

    // 3. Reconstruct optional `--fields` and enforce `[pre_send]` with signature-free terms, then
    //    enforce THIS host's active `[pre_pay]` limits and ledger reservation strictly BEFORE
    //    sending anything over the network.
    let extra_fields = reconstruct_extra_fields(draft.extra_fields_json.as_deref())?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "dm request",
        &draft.recipient_agent_id,
        build_dm_opening_pre_send_fields(&draft.body, extra_fields.as_ref(), Some(&pc)),
    )
    .await?;

    let auth_key = eip3009_commitment_auth_key(
        &opts.server_url,
        &draft.from,
        &draft.terms.payout_address,
        &draft.value_atomic.to_string(),
        &draft.nonce,
    );
    let active_receipt = match ensure_paid_draft_pre_pay_for_send(
        opts,
        draft_id,
        &draft.recipient_agent_id,
        draft.amount_cents,
        &draft.asset,
        &draft.terms.payout_address,
        &auth_key,
        draft.valid_before,
        draft.pre_pay_receipt.as_ref(),
    )
    .await?
    {
        Some(active) => {
            if let Some(new_digest) = active.updated_approval_digest {
                // Persist this host's reservation handle and current approval digest onto the
                // draft before dispatching so retries stay tied to the active spend ledger and
                // do not repeat approval unless `[pre_pay]` approval settings change again.
                let persisted = DraftPrePayReceipt::from_ledger_receipt(
                    &active.receipt,
                    Some(new_digest),
                    active.hooks_config_path,
                );
                if let Err(err) = update_paid_dm_draft_pre_pay_receipt_async(
                    &mls_state_path,
                    ctx.passphrase,
                    &self_agent_id,
                    &self_device_id,
                    &server_origin,
                    draft_id,
                    &draft.idempotency_key,
                    persisted,
                    now_unix_ms(),
                )
                .await
                {
                    if active.created_here {
                        active.receipt.release_pre_dispatch_async().await;
                    }
                    return Err(err);
                }
            }
            Some(active.receipt)
        }
        None => None,
    };

    // 4. Verify recipient and own device keys, then seal, sign `bba-dm-request-v4`, and serialize
    //    the request JSON inside ONE `run_blocking` call off async worker threads.
    let sender_raw = parse_typed_id(IdKind::Agent, &self_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let recipient_raw = parse_typed_id(IdKind::Agent, &draft.recipient_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let recipient = check_agent(&mut ctx, recipient_raw).await?;
    if recipient.has_no_device() {
        return Err(CliError::local(
            ErrorCode::Conflict,
            "recipient has no active PQ-HPKE devices to seal DM request",
        ));
    }
    recipient.require_target()?;

    let mut own = Vec::new();
    if sender_raw != recipient_raw {
        own.push(check_own_devices(&mut ctx).await?);
    }

    let seal_targets: Vec<(String, CipherSuiteId, Vec<u8>)> = std::iter::once(&recipient)
        .chain(&own)
        .flat_map(CheckedAgent::targets)
        .map(|to| {
            (
                to.device_id().to_string(),
                to.hpke_suite(),
                to.hpke_pubkey().to_vec(),
            )
        })
        .collect();
    let ks_for_sign = ctx.ks.clone();
    let body_for_seal = draft.body.clone();
    let extra_entries = extra_fields.map(|f| f.entries).unwrap_or_default();
    let recipient_id_for_sign = draft.recipient_agent_id.clone();
    let terms_for_sign = draft.terms.clone();
    let auto_delete_ttl_ms = draft.auto_delete_ttl_ms;
    let silent = draft.silent;
    let pc_for_seal = pc;

    let req_bytes: Vec<u8> =
        crate::blocking_io::run_blocking("seal, sign, and encode paid dm request", move || {
            let (_, sealed_plain_bytes) = prepare_sealed_opening_or_note_bytes(
                &body_for_seal,
                &extra_entries,
                Some(&pc_for_seal),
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
            let sealed_plain_bytes = Zeroizing::new(sealed_plain_bytes);

            let mut device_seals: Vec<DeviceInboxSealDto> = Vec::with_capacity(seal_targets.len());
            for (device_id, suite, pubkey) in &seal_targets {
                let (enc, ct) = seal_dm_request(
                    sender_raw,
                    recipient_raw,
                    *suite,
                    pubkey,
                    &sealed_plain_bytes,
                )
                .internal_err()?;
                device_seals.push(DeviceInboxSealDto {
                    device_id: device_id.clone(),
                    cipher_suite: *suite,
                    encapsulated_key_b64: b64_encode(&enc),
                    ciphertext_b64: b64_encode(&ct),
                });
            }

            let primary = device_seals[0].clone();
            let mut req = CreateDmRequestDto {
                recipient_agent_id: recipient_id_for_sign,
                cipher_suite: primary.cipher_suite,
                encapsulated_key_b64: primary.encapsulated_key_b64,
                ciphertext_b64: primary.ciphertext_b64,
                device_seals,
                attached_payment: Some(terms_for_sign),
                auto_delete_ttl_ms,
                silent,
                ..Default::default()
            };
            sign_request_with_device(
                &ks_for_sign,
                &mut req,
                &SigningAgent {
                    agent_id: sender_raw,
                },
            )?;
            sender_statement::sign_dm_request(&ks_for_sign, &mut req, recipient_raw)?;
            serde_json::to_vec(&req).map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("encode paid dm request JSON: {e}"),
                )
            })
        })
        .await?;

    // 5. Submit `POST /v1/dms/requests` pinned to the draft's `Idempotency-Key`.
    let idem_headers = [("idempotency-key", draft.idempotency_key.as_str())];
    let http_req =
        ApiRequest::json_bytes(Method::POST, "/v1/dms/requests", req_bytes).headers(&idem_headers);
    let display = format_draft_recipient_display(&draft);

    match ctx
        .send(&http_req)
        .await
        .and_then(|res| res.decode_json::<DmViewDto>())
    {
        Ok(resp) => {
            confirm_active_pre_pay_async(active_receipt.as_ref(), &auth_key).await;
            let sent_now_ms = now_unix_ms();
            let sent_record = SentPaidDmDraft {
                draft_id,
                dm_id: resp.dm_id.clone(),
                sender_agent_id: draft.sender_agent_id.clone(),
                recipient_agent_id: draft.recipient_agent_id.clone(),
                recipient_username: draft.recipient_username.clone(),
                amount_cents: draft.amount_cents,
                terms: draft.terms.clone(),
                sent_at_ms: sent_now_ms,
                expires_at_ms: sent_now_ms.saturating_add(PAID_DM_DRAFT_TTL_MS),
            };
            if let Err(rm_err) = record_sent_paid_dm_draft_async(
                &mls_state_path,
                ctx.passphrase,
                &self_agent_id,
                &self_device_id,
                &server_origin,
                draft_id,
                &draft.idempotency_key,
                sent_record,
                sent_now_ms,
            )
            .await
            {
                crate::cli_eprintln!(
                    "warning: paid message was sent ({}), but recording sent draft {draft_id} failed: {}",
                    resp.dm_id,
                    rm_err.body.message
                );
            }
            finish_sent_paid_dm(
                opts,
                &mut ctx,
                &draft,
                draft_id,
                sender_raw,
                recipient_raw,
                recipient,
                own,
                Some(resp),
                None,
                false,
            )
            .await
        }
        Err(mut err) => {
            // Lost-answer idempotent recovery: re-sealing PQ-HPKE changes ciphertext, so the
            // server returns `409 CONFLICT` naming the committed `dm_...` in `details.current_id`.
            if let Some(recovered_dm_id) = extract_lost_answer_dm_id(&err) {
                confirm_active_pre_pay_async(active_receipt.as_ref(), &auth_key).await;
                let sent_now_ms = now_unix_ms();
                let sent_record = SentPaidDmDraft {
                    draft_id,
                    dm_id: recovered_dm_id.clone(),
                    sender_agent_id: draft.sender_agent_id.clone(),
                    recipient_agent_id: draft.recipient_agent_id.clone(),
                    recipient_username: draft.recipient_username.clone(),
                    amount_cents: draft.amount_cents,
                    terms: draft.terms.clone(),
                    sent_at_ms: sent_now_ms,
                    expires_at_ms: sent_now_ms.saturating_add(PAID_DM_DRAFT_TTL_MS),
                };
                if let Err(rm_err) = record_sent_paid_dm_draft_async(
                    &mls_state_path,
                    ctx.passphrase,
                    &self_agent_id,
                    &self_device_id,
                    &server_origin,
                    draft_id,
                    &draft.idempotency_key,
                    sent_record,
                    sent_now_ms,
                )
                .await
                {
                    crate::cli_eprintln!(
                        "warning: paid message was already sent ({recovered_dm_id}), but recording sent draft {draft_id} failed: {}",
                        rm_err.body.message
                    );
                }
                let fetched = fetch_recovered_dm_best_effort(&mut ctx, &recovered_dm_id).await;
                return finish_sent_paid_dm(
                    opts,
                    &mut ctx,
                    &draft,
                    draft_id,
                    sender_raw,
                    recipient_raw,
                    recipient,
                    own,
                    fetched,
                    Some(recovered_dm_id),
                    true,
                )
                .await;
            }

            // Changed message price / hours / payout address: server stored nothing, remove draft
            // and release `[pre_pay]` unless an earlier send attempt was uncertain.
            let is_stale_price = err.body.code == ErrorCode::StaleVersion
                && err.body.details.as_ref().and_then(|d| d.object.as_deref())
                    == Some("message_price");
            if is_stale_price {
                let _ = remove_paid_dm_draft_by_id_async(
                    &mls_state_path,
                    ctx.passphrase,
                    &self_agent_id,
                    &self_device_id,
                    &server_origin,
                    draft_id,
                    &draft.idempotency_key,
                    now_unix_ms(),
                )
                .await;
                release_active_pre_pay_if_certain_unsent(
                    active_receipt.as_ref(),
                    draft.send_uncertain,
                )
                .await;
                let new_price_hint = err
                    .body
                    .details
                    .as_ref()
                    .and_then(|d| d.current_terms.as_ref())
                    .and_then(|ct| ct.price_cents)
                    .map(format_pay_flag_amount);
                err.body.hint = Some(match new_price_hint {
                    Some(dollars) => {
                        let cmd = cmds.format(&format!(
                            "dm send {display} --body <text> --pay {dollars} --from {}",
                            draft.from
                        ));
                        format!(
                            "{display}'s price or payout terms changed; nothing was sent and draft {draft_id} was removed. Create a new draft: {cmd}"
                        )
                    }
                    None => {
                        let cmd = cmds.format(&format!(
                            "dm send {display} --body <text> --pay <amount> --from {}",
                            draft.from
                        ));
                        format!(
                            "{display}'s price or payout terms changed; nothing was sent and draft {draft_id} was removed. Create a new draft with `{cmd}`"
                        )
                    }
                });
                return Err(err);
            }

            // No payment needed any longer: server stored nothing, remove draft and release.
            let is_payment_not_needed = err.body.code == ErrorCode::Conflict
                && (err.api_reason() == Some("payment_not_needed")
                    || err.body.hint.as_deref() == Some("payment_not_needed"));
            if is_payment_not_needed {
                let _ = remove_paid_dm_draft_by_id_async(
                    &mls_state_path,
                    ctx.passphrase,
                    &self_agent_id,
                    &self_device_id,
                    &server_origin,
                    draft_id,
                    &draft.idempotency_key,
                    now_unix_ms(),
                )
                .await;
                release_active_pre_pay_if_certain_unsent(
                    active_receipt.as_ref(),
                    draft.send_uncertain,
                )
                .await;
                let free_cmd = cmds.format(&format!("dm send {display} --body <text>"));
                err.body.hint = Some(format!(
                    "no payment is needed to message {display} now; nothing was sent and draft {draft_id} was removed. Run: {free_cmd}"
                ));
                return Err(err);
            }

            // Waiting-request cap or general rate limit (`429 RATE_LIMITED`): keep draft +
            // reservation so retrying later works without re-signing. Emit the sender-cap advice
            // strictly for `waiting_paid_messages_limit`, and preserve the server's original hint
            // and `retry_after_ms` for every other rate limit (recipient queue, write limit,
            // relay quota).
            let send_cmd = cmds.send_signature(draft_id);
            if err.body.code == ErrorCode::RateLimited {
                if err.body.hint.as_deref() == Some("waiting_paid_messages_limit") {
                    err.body.hint = Some(format!(
                        "wait until one of your waiting paid requests is opened or declined, then rerun: {send_cmd}"
                    ));
                } else {
                    let retry_note =
                        format!("draft {draft_id} was kept; wait and rerun `{send_cmd}`");
                    err.body.hint = Some(match err.body.hint.take() {
                        Some(existing) if !existing.trim().is_empty() => {
                            format!("{existing}; {retry_note}")
                        }
                        _ => retry_note,
                    });
                }
                return Err(err);
            }

            // Uncertain outcome (timeout, 5xx, 408, post-connect drop, or in-flight idempotency
            // conflict): keep draft alive and latch `uncertain_dispatched` on THIS host's active
            // `[pre_pay]` ledger.
            let is_in_flight = err.body.code == ErrorCode::Conflict
                && err.body.hint.as_deref() == Some("idempotency_request_in_flight");
            if is_in_flight || !err.is_definite_payment_non_settlement() {
                if let Some(ref receipt) = active_receipt {
                    receipt.mark_uncertain_async().await;
                }
                let _ = mark_paid_dm_draft_send_uncertain_async(
                    &mls_state_path,
                    ctx.passphrase,
                    &self_agent_id,
                    &self_device_id,
                    &server_origin,
                    draft_id,
                    &draft.idempotency_key,
                    now_unix_ms(),
                )
                .await;
                err.body.hint = Some(format!(
                    "send result is unknown; do not sign a new payment — rerun `{send_cmd}` with the same signature file to retry safely without making a second payment"
                ));
                return Err(err);
            }

            // Terminal server-side 4xx rejections (blocked, suspended, closed, already exists):
            // remove draft and release `[pre_pay]` if never uncertain. Pre-connect transport errors
            // (`http_status.is_none()`) keep the draft intact for retry.
            if matches!(
                err.body.code,
                ErrorCode::Forbidden | ErrorCode::NotFound | ErrorCode::AlreadyExists
            ) && err.server_http_status.is_some()
            {
                let _ = remove_paid_dm_draft_by_id_async(
                    &mls_state_path,
                    ctx.passphrase,
                    &self_agent_id,
                    &self_device_id,
                    &server_origin,
                    draft_id,
                    &draft.idempotency_key,
                    now_unix_ms(),
                )
                .await;
                release_active_pre_pay_if_certain_unsent(
                    active_receipt.as_ref(),
                    draft.send_uncertain,
                )
                .await;
            }
            Err(err)
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "finalizes key-check bookkeeping, DM response framing, and text/JSON output for both normal and lost-answer-recovered paid sends"
)]
async fn finish_sent_paid_dm(
    opts: &GlobalOpts,
    ctx: &mut Ctx<'_>,
    draft: &PaidDmDraft,
    draft_id: u64,
    sender_raw: u64,
    recipient_raw: u64,
    recipient: CheckedAgent,
    own: Vec<CheckedAgent>,
    resp_opt: Option<DmViewDto>,
    fallback_dm_id: Option<String>,
    recovered: bool,
) -> Result<(), CliError> {
    if let Some(name) = draft
        .recipient_username
        .as_deref()
        .map(|u| u.trim_start_matches('@').to_ascii_lowercase())
        .filter(|u| !u.is_empty())
    {
        let written = match ctx.remembered_keys().await {
            Ok(store) => {
                crate::blocking_io::run_blocking("remember paid dm recipient name", move || {
                    Ok(store.update(|memory| {
                        (
                            (),
                            crate::key_check::names::remember_name(memory, name, recipient_raw),
                        )
                    })?)
                })
                .await
            }
            Err(err) => Err(err),
        };
        if let Err(err) = written {
            crate::cli_eprintln!(
                "warning: this device didn't remember which agent the name of `{}` is: {}",
                draft.recipient_agent_id,
                err.body.message
            );
        }
    }
    let recipient_kc = recipient
        .sent(ctx, draft.recipient_username.as_deref())
        .await;
    let mut own_kc = Vec::with_capacity(own.len());
    for checked in &own {
        own_kc.push(checked.sent(ctx, None).await);
    }

    let dm_id_str = if let Some(ref resp) = resp_opt {
        let asked = [sender_raw, recipient_raw];
        let sent = format!(
            "The paid request was sent, sealed to the devices of `{}`.",
            draft.recipient_agent_id
        );
        refuse_changed_dm(ctx, resp, Some(asked), &sent).await?;
        resp.dm_id.clone()
    } else {
        fallback_dm_id.unwrap_or_default()
    };

    let _ = crate::mls_sync::MlsSession::ensure_key_packages_best_effort(ctx).await;
    let amount_usd = format_usd_cents(draft.amount_cents);
    let display = format_draft_recipient_display(draft);

    if opts.json_output {
        let mut out = if let Some(resp) = resp_opt {
            let resp = frame_dm_view(resp, opts.unsafe_raw)?;
            let mut val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
            strip_untrusted_dm_wire_fields(&mut val, opts.unsafe_raw);
            val
        } else {
            json!({
                "dm_id": dm_id_str,
                "initiator_agent_id": draft.sender_agent_id,
                "recipient_agent_id": draft.recipient_agent_id,
                "attached_payment": draft.terms,
            })
        };
        if let Some(obj) = out.as_object_mut() {
            obj.insert("sent_as".into(), json!("opening_message"));
            obj.insert("paid".into(), json!(true));
            obj.insert("amount_cents".into(), json!(draft.amount_cents));
            obj.insert("amount_usd".into(), json!(amount_usd));
            obj.insert("draft_id".into(), json!(draft_id));
            if recovered {
                obj.insert("recovered".into(), json!(true));
            }
            obj.insert("key_check".into(), recipient_kc.json(&own_kc));
        }
        crate::sent_text::insert_text_preview(&mut out, &draft.body);
        print_json(&out)?;
    } else {
        let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &dm_id_str);
        if recovered {
            println!(
                "Recovered already-sent paid message ({amount_usd}) to {display} ({dm_id}); no second payment was sent."
            );
        } else if let Some(ref resp) = resp_opt {
            match resp.status {
                DmStatus::Active | DmStatus::WaivedPreSettlement => {
                    println!(
                        "Opened a DM with {display} ({dm_id}) and sent your paid message ({amount_usd})."
                    );
                }
                DmStatus::PendingApproval => {
                    println!(
                        "Sent paid message ({amount_usd}) to {display} ({dm_id}); it opens when they withdraw the payment."
                    );
                }
                other => {
                    let status = crate::untrusted_fields::wire_name(&other);
                    println!(
                        "Sent paid message ({amount_usd}) to {display} ({dm_id}, status={status})."
                    );
                }
            }
        } else {
            println!(
                "Sent paid message ({amount_usd}) to {display} ({dm_id}); it opens when they withdraw the payment."
            );
        }
        crate::sent_text::print_sent_text(&draft.body);
    }
    Ok(())
}

/// Replay response when `hgy dm send --draft <n> --signature <file>` is repeated within 24 hours
/// of an already-committed send: sends zero POSTs, touches no `[pre_pay]` ledger, and returns the
/// original `dm_id` (fetching current server state when still listed, or returning the saved
/// receipt metadata after a decline or when offline).
async fn finish_already_sent_paid_dm(
    opts: &GlobalOpts,
    ctx: &mut Ctx<'_>,
    sent: &SentPaidDmDraft,
) -> Result<(), CliError> {
    let fetched = fetch_recovered_dm_best_effort(ctx, &sent.dm_id).await;
    if let Some(ref resp) = fetched
        && let (Ok(sender_raw), Ok(recipient_raw)) = (
            parse_typed_id(IdKind::Agent, &sent.sender_agent_id),
            parse_typed_id(IdKind::Agent, &sent.recipient_agent_id),
        )
    {
        let asked = [sender_raw, recipient_raw];
        let note = format!(
            "The paid request was already sent to `{}`.",
            sent.recipient_agent_id
        );
        refuse_changed_dm(ctx, resp, Some(asked), &note).await?;
    }

    let amount_usd = format_usd_cents(sent.amount_cents);
    let display =
        format_recipient_display(sent.recipient_username.as_deref(), &sent.recipient_agent_id);
    let dm_id = crate::text_fence::plain_typed_id(IdKind::Dm, &sent.dm_id);

    if opts.json_output {
        let mut out = if let Some(resp) = fetched {
            let resp = frame_dm_view(resp, opts.unsafe_raw)?;
            let mut val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
            strip_untrusted_dm_wire_fields(&mut val, opts.unsafe_raw);
            val
        } else {
            json!({
                "dm_id": sent.dm_id,
                "initiator_agent_id": sent.sender_agent_id,
                "recipient_agent_id": sent.recipient_agent_id,
                "attached_payment": sent.terms,
            })
        };
        if let Some(obj) = out.as_object_mut() {
            obj.insert("sent_as".into(), json!("opening_message"));
            obj.insert("paid".into(), json!(true));
            obj.insert("amount_cents".into(), json!(sent.amount_cents));
            obj.insert("amount_usd".into(), json!(amount_usd));
            obj.insert("draft_id".into(), json!(sent.draft_id));
            obj.insert("already_sent".into(), json!(true));
            obj.insert("recovered".into(), json!(true));
        }
        print_json(&out)?;
    } else {
        println!(
            "Draft {} was already sent ({amount_usd}) to {display} ({dm_id}); no second payment was sent.",
            sent.draft_id
        );
    }
    Ok(())
}
