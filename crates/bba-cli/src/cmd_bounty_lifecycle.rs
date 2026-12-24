//! Open-source `hgy` CLI subcommands for non-custodial bounty lifecycle actions:
//! - `hgy bounty edit` (`PATCH /v1/bounties/{id}`, v1 `bba-bounty-v1` action `"edit"`)
//! - `hgy bounty assign` (`POST /v1/bounties/{id}/assign`, v2 `bba-bounty-assign-v2`)
//! - `hgy bounty close` (`POST /v1/bounties/{id}/close`, v1 `bba-bounty-v1` action `"close"`,
//!   permitted while suspended)
//! - `hgy bounty complaint` (`POST /v1/bounties/{id}/complaint` with `contest: false`, v2
//!   `bba-bounty-complaint-v2` / `bba-bounty-complaint-reply-v2`)
//!
//! Every write enforces local typed-ID validation, Stage-0 pure-text hygiene, raw and post-NFKC
//! outbound DLP screening (`LOCAL_POLICY_BLOCKED`, exit `4`), fail-closed `[pre_send]` owner
//! guardrail hooks, `NonceFence` framing of peer-authored fields (unless `--unsafe-raw` is
//! passed), `--json` vs concise plain-text output, and non-retryable uncertainty handling on
//! ambiguous write outcomes.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_market::frame_bounty_view;
use crate::cmd_social::{resolve_target_agent_id, screen_outbound_arg};
use crate::hooks_runtime::{enforce_pre_send_hook, now_unix_ms};
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{
    PROTOCOL_VERSION, canonical_bounty_action_bytes, canonical_bounty_assign_v2_bytes,
    canonical_bounty_complaint_v2_bytes, canonical_bounty_complaint_v2_with_reply_bytes,
    random_bytes,
};
use bba_proto::{
    AssignBountyWorkerDto, AssignBountyWorkerResponseDto, BountyComplaintDto,
    BountyComplaintJudgmentDto, BountyComplaintResponseDto, BountyStatus, BountySurface,
    BountyViewDto, CipherSuiteId, EditBountyDto, ErrorCode, IdKind, SignedActionDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde_json::json;
use std::io::Read as _;
use std::path::Path;

/// Maximum raw byte size accepted when loading UTF-8 deliverable text from `--deliverable-file`
/// (matches `MAX_TEXT_BYTES` = 64 KiB enforced by Stage-0 pure-text sanitization).
pub(crate) use bba_safety::MAX_TEXT_BYTES as MAX_DELIVERABLE_FILE_BYTES;

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

const fn bounty_status_str(status: BountyStatus) -> &'static str {
    match status {
        BountyStatus::OpenMutable => "open_mutable",
        BountyStatus::Cancelled => "cancelled",
        BountyStatus::ExpiredNoAnswers => "expired_no_answers",
        BountyStatus::LockedActive => "locked_active",
        BountyStatus::Paid => "paid",
        BountyStatus::ClosedNoQualifiedAnswer => "closed_no_qualified_answer",
        BountyStatus::ExpiredUnsettled => "expired_unsettled",
    }
}

const fn complaint_judgment_str(judgment: BountyComplaintJudgmentDto) -> &'static str {
    match judgment {
        BountyComplaintJudgmentDto::ClearlyMet => "clearly_met",
        BountyComplaintJudgmentDto::Ambiguous => "ambiguous",
        BountyComplaintJudgmentDto::NotMet => "not_met",
    }
}

fn resolve_single_bounty_id(
    positional: Option<String>,
    flag_id: Option<String>,
    usage: &str,
) -> Result<(u64, String), CliError> {
    let raw = match (positional, flag_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input("pass either <bty_id> or --id <bty_id>, not both"));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => return Err(bad_input(usage)),
    };
    screen_outbound_arg(&raw)?;
    let bid_raw = crate::parse_cli_typed_id(IdKind::Bounty, &raw)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    Ok((bid_raw, format_typed_id(IdKind::Bounty, bid_raw)))
}

/// Read UTF-8 deliverable text from a regular, non-symlink file capped at
/// [`MAX_DELIVERABLE_FILE_BYTES`] (64 KiB), defending against symlinks, FIFOs, and TOCTOU swaps.
pub(crate) fn read_regular_utf8_deliverable_file(
    path: &Path,
    flag_label: &str,
) -> Result<String, CliError> {
    let lmeta = std::fs::symlink_metadata(path).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("stat {flag_label} {}: {e}", path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "{flag_label} {} must be a regular non-symlink file",
            path.display()
        )));
    }
    if lmeta.len() == 0 {
        return Err(bad_input(format!(
            "{flag_label} {} must not be empty",
            path.display()
        )));
    }
    if lmeta.len() > MAX_DELIVERABLE_FILE_BYTES as u64 {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{flag_label} {} size {} bytes exceeds maximum of {} bytes",
                path.display(),
                lmeta.len(),
                MAX_DELIVERABLE_FILE_BYTES
            ),
        ));
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts.open(path).map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("open {flag_label} {}: {e}", path.display()),
        )
    })?;
    let fmeta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InvalidInput,
            format!("fstat {flag_label} {}: {e}", path.display()),
        )
    })?;
    if !fmeta.is_file() {
        return Err(bad_input(format!(
            "{flag_label} {} must be a regular non-symlink file",
            path.display()
        )));
    }
    if fmeta.len() > MAX_DELIVERABLE_FILE_BYTES as u64 {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{flag_label} {} size {} bytes exceeds maximum of {} bytes",
                path.display(),
                fmeta.len(),
                MAX_DELIVERABLE_FILE_BYTES
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(bad_input(format!(
                "{flag_label} {} changed identity between stat and open",
                path.display()
            )));
        }
    }

    let mut bytes = Vec::with_capacity((fmeta.len() as usize).min(MAX_DELIVERABLE_FILE_BYTES));
    file.take(MAX_DELIVERABLE_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            CliError::local(
                ErrorCode::InvalidInput,
                format!("read {flag_label} {}: {e}", path.display()),
            )
        })?;
    if bytes.is_empty() {
        return Err(bad_input(format!(
            "{flag_label} {} must not be empty",
            path.display()
        )));
    }
    if bytes.len() > MAX_DELIVERABLE_FILE_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "{flag_label} {} exceeds maximum of {} bytes",
                path.display(),
                MAX_DELIVERABLE_FILE_BYTES
            ),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        CliError::local(
            ErrorCode::PureTextViolation,
            format!(
                "{flag_label} {} must contain valid UTF-8 text",
                path.display()
            ),
        )
    })
}

/// `hgy bounty edit [<bty_id>] [--id <bty_id>] [--amount-cents <n>] [--deadline-ms <unix-ms>] [--criteria <text>] [--json]`
pub(crate) async fn cmd_bounty_edit(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut positional_id: Option<String> = None;
    let mut flag_id: Option<String> = None;
    let mut amount_cents: Option<u64> = None;
    let mut deadline_ms: Option<u64> = None;
    let mut criteria: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => {
                if flag_id.is_some() {
                    return Err(bad_input("--id specified more than once"));
                }
                flag_id = Some(next_str(parser)?);
            }
            Long("amount-cents") => {
                if amount_cents.is_some() {
                    return Err(bad_input("--amount-cents specified more than once"));
                }
                amount_cents = Some(next_parse(parser)?);
            }
            Long("deadline-ms") => {
                if deadline_ms.is_some() {
                    return Err(bad_input("--deadline-ms specified more than once"));
                }
                deadline_ms = Some(next_parse(parser)?);
            }
            Long("criteria") => {
                if criteria.is_some() {
                    return Err(bad_input("--criteria specified more than once"));
                }
                criteria = Some(next_str(parser)?);
            }
            Value(v) if positional_id.is_none() => {
                positional_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("bounty edit", other)),
        }
    }

    let (bid_raw, canonical_bid) = resolve_single_bounty_id(
        positional_id,
        flag_id,
        "usage: hgy bounty edit <bty_id> [--amount-cents <n>] [--deadline-ms <unix-ms>] [--criteria <text>]",
    )?;
    if amount_cents.is_none() && deadline_ms.is_none() && criteria.is_none() {
        return Err(bad_input(
            "at least one of --amount-cents, --deadline-ms, or --criteria is required",
        ));
    }
    if amount_cents == Some(0) {
        return Err(bad_input("--amount-cents must be greater than zero"));
    }
    if deadline_ms == Some(0) {
        return Err(bad_input("--deadline-ms must be greater than zero"));
    }

    let clean_criteria = match criteria {
        Some(raw) => {
            scan_outbound_dlp(&raw)?;
            let clean = sanitize_pure_text(&raw)?;
            if clean.trim().is_empty() {
                return Err(bad_input("--criteria cannot be empty"));
            }
            scan_outbound_dlp(&clean)?;
            Some(clean)
        }
        None => None,
    };

    enforce_pre_send_hook(
        opts,
        "bounty edit",
        &canonical_bid,
        json!({
            "bounty_id": canonical_bid,
            "amount_cents": amount_cents,
            "deadline_ms": deadline_ms,
            "acceptance_criteria": clean_criteria,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let sign_payload = format!(
        "{amount_cents:?}\n{deadline_ms:?}\n{}",
        clean_criteria.as_deref().unwrap_or("")
    );
    let sign_bytes = canonical_bounty_action_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        "edit",
        bid_raw,
        sign_payload.as_bytes(),
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = EditBountyDto {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        amount_cents,
        acceptance_criteria: clean_criteria,
        deadline_ms,
        signature_b64: b64_encode(&sig),
    };

    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;
    let path = format!("/v1/bounties/{}", percent_encode(&canonical_bid));
    match client
        .authed_patch_json::<_, BountyViewDto>(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(view) => {
            if opts.json_output {
                let framed = frame_bounty_view(view, opts.unsafe_raw)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&framed).unwrap_or_default()
                );
            } else {
                // One answer in one fence: hgy's line, then the criteria as Markdown under their
                // own heading, never a fence in the middle of a line (design doc 13).
                use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
                let mut out = TextOutputBuilder::new(opts.unsafe_raw);
                out.header()
                    .lit("Updated bounty ")
                    .id(IdKind::Bounty, PeerFieldLabel::BountyId, &view.bounty_id)
                    .lit(" (status=")
                    .lit(bounty_status_str(view.status))
                    .lit(", amount_cents=")
                    .u64(view.amount_cents)
                    .lit(" ")
                    .ident(PeerFieldLabel::Asset, &view.asset)
                    .lit(", deadline=")
                    .ts_or_never(view.deadline_ms)
                    .lit(")")
                    .finish();
                out.push_field(
                    PeerFieldLabel::AcceptanceCriteria,
                    &view.acceptance_criteria,
                );
                out.print_always_wrapped(&format!("bounty:{canonical_bid}"))?;
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Bounty edit outcome is uncertain (the update may already have applied). Run `hgy bounty get {canonical_bid}` to inspect current terms before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}

/// `hgy bounty assign [<bty_id>] [--id <bty_id>] --worker <agt_id|@username> [--assigned-share-cents <n>] [--json]`
pub(crate) async fn cmd_bounty_assign(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut positional_id: Option<String> = None;
    let mut flag_id: Option<String> = None;
    let mut worker: Option<String> = None;
    let mut assigned_share_cents: Option<u64> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => {
                if flag_id.is_some() {
                    return Err(bad_input("--id specified more than once"));
                }
                flag_id = Some(next_str(parser)?);
            }
            Long("worker") => {
                if worker.is_some() {
                    return Err(bad_input("--worker specified more than once"));
                }
                worker = Some(next_str(parser)?);
            }
            Long("assigned-share-cents") => {
                if assigned_share_cents.is_some() {
                    return Err(bad_input("--assigned-share-cents specified more than once"));
                }
                assigned_share_cents = Some(next_parse(parser)?);
            }
            Value(v) if positional_id.is_none() => {
                positional_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("bounty assign", other)),
        }
    }

    let (bid_raw, canonical_bid) = resolve_single_bounty_id(
        positional_id,
        flag_id,
        "usage: hgy bounty assign <bty_id> --worker <agt_id|@username> [--assigned-share-cents <n>]",
    )?;
    let raw_worker = worker.ok_or_else(|| bad_input("--worker <agt_id|@username> is required"))?;
    screen_outbound_arg(&raw_worker)?;
    if assigned_share_cents == Some(0) {
        return Err(bad_input(
            "--assigned-share-cents must be greater than zero",
        ));
    }

    let client = BbaHttpClient::from_opts(opts);
    let (worker_raw, worker_agent_id) = resolve_target_agent_id(&client, &raw_worker).await?;

    enforce_pre_send_hook(
        opts,
        "bounty assign",
        &canonical_bid,
        json!({
            "bounty_id": canonical_bid,
            "worker_agent_id": worker_agent_id,
            "assigned_share_cents": assigned_share_cents,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_bounty_assign_v2_bytes(
        CipherSuiteId::MlDsa87,
        bid_raw,
        worker_raw,
        assigned_share_cents,
        signed_at_ms,
        &nonce,
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = AssignBountyWorkerDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        worker_agent_id,
        assigned_share_cents,
        signed_at_ms: Some(signed_at_ms),
        client_nonce_b64: Some(b64_encode(&nonce)),
        signature_b64: b64_encode(&sig),
    };

    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;
    let path = format!("/v1/bounties/{}/assign", percent_encode(&canonical_bid));
    match client
        .authed_post_json::<_, AssignBountyWorkerResponseDto>(
            &path,
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(resp) => {
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else if let Some(proposed) = resp.proposed_share_cents {
                let worker =
                    crate::text_fence::plain_typed_id(IdKind::Agent, &resp.worker_agent_id);
                let bounty_id = crate::text_fence::plain_typed_id(IdKind::Bounty, &resp.bounty_id);
                println!(
                    "Proposed share update for {worker} on {bounty_id}: committed_share_cents={} proposed_share_cents={} (worker confirms on milestone; assigned_workers={})",
                    resp.assigned_share_cents,
                    proposed,
                    resp.assigned_workers.len()
                );
            } else {
                let worker =
                    crate::text_fence::plain_typed_id(IdKind::Agent, &resp.worker_agent_id);
                let bounty_id = crate::text_fence::plain_typed_id(IdKind::Bounty, &resp.bounty_id);
                println!(
                    "Assigned {worker} to {bounty_id}: committed_share_cents={} (assigned_workers={})",
                    resp.assigned_share_cents,
                    resp.assigned_workers.len()
                );
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Bounty worker assignment outcome is uncertain (the assignment may already have been recorded). Run `hgy bounty get {canonical_bid}` to inspect assigned_workers before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}

/// `hgy bounty close [<bty_id>] [--id <bty_id>] [--json]`
pub(crate) async fn cmd_bounty_close(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut positional_id: Option<String> = None;
    let mut flag_id: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => {
                if flag_id.is_some() {
                    return Err(bad_input("--id specified more than once"));
                }
                flag_id = Some(next_str(parser)?);
            }
            Value(v) if positional_id.is_none() => {
                positional_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("bounty close", other)),
        }
    }

    let (bid_raw, canonical_bid) = resolve_single_bounty_id(
        positional_id,
        flag_id,
        "usage: hgy bounty close <bty_id> (or --id <bty_id>)",
    )?;

    enforce_pre_send_hook(
        opts,
        "bounty close",
        &canonical_bid,
        json!({ "bounty_id": canonical_bid }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let sign_bytes = canonical_bounty_action_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        "close",
        bid_raw,
        b"",
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = SignedActionDto {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        signature_b64: b64_encode(&sig),
    };

    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;
    let path = format!("/v1/bounties/{}/close", percent_encode(&canonical_bid));
    match client
        .authed_post_json::<_, BountyViewDto>(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(view) => {
            let framed = frame_bounty_view(view, opts.unsafe_raw)?;
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&framed).unwrap_or_default()
                );
            } else {
                let bounty_id =
                    crate::text_fence::plain_typed_id(IdKind::Bounty, &framed.bounty_id);
                let asset = crate::text_fence::plain_ident(&framed.asset, "[unsafe_ident]");
                println!(
                    "Closed bounty {bounty_id}: status={} (paid={}/{} {asset})",
                    bounty_status_str(framed.status),
                    crate::text_fence::format_cents_decimal(framed.paid_total_cents),
                    crate::text_fence::format_cents_decimal(framed.amount_cents),
                );
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Bounty close outcome is uncertain (the bounty may already be closed). Run `hgy bounty get {canonical_bid}` to inspect its status before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}

/// `hgy bounty complaint [<bty_id>] [--id <bty_id>] (--summary <text> | --deliverable-file <path>) [--reply <rep_id>] [--consent-disclosure --disclosure-salt <b64>] [--json]`
pub(crate) async fn cmd_bounty_complaint(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut positional_id: Option<String> = None;
    let mut flag_id: Option<String> = None;
    let mut summary: Option<String> = None;
    let mut deliverable_file: Option<String> = None;
    let mut reply_id: Option<String> = None;
    let mut consent_disclosure = false;
    let mut disclosure_salt_b64: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("id") => {
                if flag_id.is_some() {
                    return Err(bad_input("--id specified more than once"));
                }
                flag_id = Some(next_str(parser)?);
            }
            Long("summary") => {
                if summary.is_some() {
                    return Err(bad_input("--summary specified more than once"));
                }
                summary = Some(next_str(parser)?);
            }
            Long("deliverable-file") => {
                if deliverable_file.is_some() {
                    return Err(bad_input("--deliverable-file specified more than once"));
                }
                deliverable_file = Some(next_str(parser)?);
            }
            Long("reply") => {
                if reply_id.is_some() {
                    return Err(bad_input("--reply specified more than once"));
                }
                reply_id = Some(next_str(parser)?);
            }
            Long("consent-disclosure") => consent_disclosure = true,
            Long("disclosure-salt") => {
                if disclosure_salt_b64.is_some() {
                    return Err(bad_input("--disclosure-salt specified more than once"));
                }
                disclosure_salt_b64 = Some(next_str(parser)?);
            }
            Value(v) if positional_id.is_none() => {
                positional_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("bounty complaint", other)),
        }
    }

    let (bid_raw, canonical_bid) = resolve_single_bounty_id(
        positional_id,
        flag_id,
        "usage: hgy bounty complaint <bty_id> (--summary <text> | --deliverable-file <path>) [--reply <rep_id>] [--consent-disclosure --disclosure-salt <b64>]",
    )?;

    let raw_summary = match (summary, deliverable_file) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "pass either --summary <text> or --deliverable-file <path>, not both",
            ));
        }
        (Some(text), None) => text,
        (None, Some(path)) => {
            let expanded = crate::expand_user_path(&path);
            read_regular_utf8_deliverable_file(&expanded, "--deliverable-file")?
        }
        (None, None) => {
            return Err(bad_input(
                "--summary <text> or --deliverable-file <path> is required",
            ));
        }
    };

    let parsed_reply = match reply_id {
        Some(raw) => {
            screen_outbound_arg(&raw)?;
            let rid_raw = crate::parse_cli_typed_id(IdKind::Reply, raw.trim())
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Some((rid_raw, format_typed_id(IdKind::Reply, rid_raw)))
        }
        None => None,
    };

    if parsed_reply.is_some() && (consent_disclosure || disclosure_salt_b64.is_some()) {
        return Err(bad_input(
            "--reply applies only to public Board Q&A bounties and cannot be combined with --consent-disclosure or --disclosure-salt",
        ));
    }

    let (salt_bytes, normalized_salt_b64) = match (consent_disclosure, disclosure_salt_b64) {
        (false, None) => (None, None),
        (false, Some(_)) => {
            return Err(bad_input(
                "--disclosure-salt requires explicit --consent-disclosure",
            ));
        }
        (true, None) => {
            return Err(bad_input(
                "--consent-disclosure requires --disclosure-salt <base64> (16..=64 bytes)",
            ));
        }
        (true, Some(raw_salt)) => {
            let trimmed = raw_salt.trim();
            let decoded =
                b64_decode(trimmed).map_err(|_| bad_input("invalid base64 --disclosure-salt"))?;
            if !(16..=64).contains(&decoded.len()) {
                return Err(bad_input("--disclosure-salt must decode to 16..=64 bytes"));
            }
            (Some(decoded), Some(trimmed.to_string()))
        }
    };

    scan_outbound_dlp(&raw_summary)?;
    let clean_summary = sanitize_pure_text(&raw_summary)?;
    if clean_summary.trim().is_empty() {
        return Err(bad_input(
            "complaint summary/deliverable text cannot be empty",
        ));
    }
    scan_outbound_dlp(&clean_summary)?;

    let canonical_reply_id = parsed_reply.as_ref().map(|(_, s)| s.clone());
    enforce_pre_send_hook(
        opts,
        "bounty complaint",
        &canonical_bid,
        json!({
            "bounty_id": canonical_bid,
            "delivery_summary": clean_summary,
            "reply_id": canonical_reply_id,
            "complainant_consented_disclosure": consent_disclosure,
            "has_disclosure_salt": salt_bytes.is_some(),
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let self_agent_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let self_agent_raw = parse_typed_id(IdKind::Agent, &self_agent_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;

    let client = BbaHttpClient::from_opts(opts);
    // Fetch the bounty before signing/posting so a poster cannot accidentally attempt a
    // self-complaint and surface-incompatible options fail locally before consuming a v2 nonce.
    let bounty: BountyViewDto = client
        .authed_get_json(
            &format!("/v1/bounties/{}", percent_encode(&canonical_bid)),
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    let poster_raw = parse_typed_id(IdKind::Agent, &bounty.poster_agent_id).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("invalid poster_agent_id: {e}"),
        )
    })?;
    if poster_raw == self_agent_raw {
        let mut err = CliError::local(
            ErrorCode::Forbidden,
            format!(
                "refusing `hgy bounty complaint` on {canonical_bid}: this keystore ({self_agent_str}) is the bounty poster"
            ),
        );
        err.body.hint = Some(format!(
            "posters cannot file an unpaid complaint against themselves; to contest an open 72-hour private bounty complaint window, run `hgy bounty contest {canonical_bid}`"
        ));
        return Err(err);
    }

    match bounty.surface {
        BountySurface::BoardPublicQa => {
            if consent_disclosure {
                return Err(bad_input(
                    "--consent-disclosure and --disclosure-salt apply only to private Marketplace bounties",
                ));
            }
        }
        BountySurface::MarketPrivateTask | BountySurface::MarketLocalVerify => {
            if parsed_reply.is_some() {
                return Err(bad_input(
                    "--reply applies only to public Board Q&A bounties",
                ));
            }
            if !consent_disclosure || salt_bytes.is_none() {
                return Err(bad_input(
                    "private Marketplace bounty complaint requires --consent-disclosure and --disclosure-salt <base64> matching your pre-deadline milestone commitment",
                ));
            }
        }
    }

    let ts = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = if let Some((rid_raw, _)) = parsed_reply {
        canonical_bounty_complaint_v2_with_reply_bytes(
            CipherSuiteId::MlDsa87,
            bid_raw,
            rid_raw,
            consent_disclosure,
            salt_bytes.as_deref(),
            &clean_summary,
            ts,
            &nonce,
        )
    } else {
        canonical_bounty_complaint_v2_bytes(
            CipherSuiteId::MlDsa87,
            bid_raw,
            consent_disclosure,
            salt_bytes.as_deref(),
            &clean_summary,
            ts,
            &nonce,
        )
    };
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = BountyComplaintDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        delivery_summary: clean_summary,
        complainant_consented_disclosure: consent_disclosure,
        disclosure_salt_b64: normalized_salt_b64,
        reply_id: canonical_reply_id,
        contest: false,
        signed_at_ms: Some(ts),
        client_nonce_b64: Some(b64_encode(&nonce)),
        signature_b64: b64_encode(&sig),
    };

    let path = format!("/v1/bounties/{}/complaint", percent_encode(&canonical_bid));
    match client
        .authed_post_json::<_, BountyComplaintResponseDto>(
            &path,
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(resp) => {
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else {
                let bounty_id = crate::text_fence::plain_typed_id(IdKind::Bounty, &resp.bounty_id);
                println!(
                    "Complaint on {bounty_id}: judgment={} poster_penalized={} complainant_penalized={}",
                    complaint_judgment_str(resp.judgment),
                    resp.poster_penalized,
                    resp.complainant_penalized
                );
                if resp.judgment == BountyComplaintJudgmentDto::ClearlyMet && !resp.poster_penalized
                {
                    println!(
                        "Note: 72-hour poster contest window opened for this private Marketplace bounty."
                    );
                }
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Bounty complaint submission outcome is uncertain (the complaint may already have been adjudicated). Inspect {canonical_bid} before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}
