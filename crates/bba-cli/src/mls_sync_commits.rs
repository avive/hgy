//! Stateful PQ-MLS External Commit, admin `Add` + automatic Living Doc epoch re-wrap, and
//! admin `Remove` commit orchestration on [`crate::mls_sync::MlsSession`].

use crate::client::{
    BbaHttpClient, CliError, SettledAccessPassContext, TerminalDirectPayReceiptContext,
    percent_encode,
};
use crate::hooks_state::PrePayLedgerReceipt;
use crate::keystore::LocalKeystoreState;
use crate::mls_keep_unread::{UnreadOnLeave, UnreadOutcome};
use crate::mls_state::{PendingCommitReplayPayload, PendingLocalMlsCommit};
use crate::mls_sync::{
    CatchUpOptions, InlinePayOpts, MAX_GROUP_INFO_RESPONSE_BYTES, MAX_MLS_CONFLICT_RETRIES,
    MlsSession, PendingCommitReconcileMode, PendingCommitReconcileOptions, fresh_v2_nonce,
    now_unix_ms,
};
use crate::{GlobalOpts, keystore_err};
use bba_crypto::{
    AccessPayV2SignInput, ExpectedMlsDeviceIdentity, ExternalCommitV2SignInput,
    MlsCommitExtV2SignInput, MlsDeviceBindingCredential, MlsGroup, WelcomeSignItem,
    canonical_access_pay_v2_bytes, canonical_mls_commit_expiry_cleanup_v2_bytes,
    canonical_mls_commit_ext_v2_bytes, canonical_mls_external_commit_v2_bytes,
    canonical_mls_external_commit_with_pay_v2_bytes, canonical_mls_group_info_v2_bytes,
    canonical_mls_key_package_claim_v2_bytes, mls_group_info_bundle_digest_sha384,
    mls_welcomes_digest_sha384, sha384,
};
use bba_proto::{
    AccessPassDto, AccessPlaceKind, CipherSuiteId, ClaimKeyPackagesRequestDto,
    ClaimKeyPackagesResponseDto, DirectPayKind, DirectPayReceiptLookupRequestDto,
    DirectoryJoinMode, ErrorCode, ExternalCommitRequestDto, GroupDirectoryCardDto, GroupDto,
    IdKind, MlsCommitRequestDto, MlsWelcomeUploadDto, PayAccessRequestDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

/// Server cap on device-addressed `Welcome` payloads per `POST /v1/groups/{id}/mls/commit`
/// (`MAX_WELCOMES_PER_COMMIT` in `bba-server`). Larger `hgy group add-member` commands split
/// automatically into sequential commits of at most this many devices.
const MAX_DEVICES_PER_ADD_COMMIT: usize = 64;

/// Hint of the `404` hg sends when a group has no current `GroupInfo` to join from. It clears
/// once the group owner or an admin publishes one, so a join that meets it can be tried again.
pub(crate) const GROUP_INFO_UNATTESTED_HINT: &str = "group_info_unattested";

/// Outcome of [`MlsSession::join_via_external_commit_or_adopt_welcome`].
pub(crate) enum ExternalJoinOutcome {
    /// Joined the group by committing an RFC 9420 External Commit.
    ExternalCommit(Box<MlsGroup>),
    /// Adopted a pending Welcome discovered after fetching the parent `GroupInfo` (before staging)
    /// or after an External Commit raced on `409 Conflict`.
    AdoptedWelcome {
        adopted: usize,
        allow_ext_for_catchup: bool,
    },
}

struct ClaimedAddTarget {
    agent_raw: u64,
    device_raw: u64,
    device_id: String,
    kp_bytes: Vec<u8>,
    expected: ExpectedMlsDeviceIdentity,
}

enum SingleAddBatchOutcome {
    Committed {
        result: CommitGroupResult,
        rewrapped: Vec<String>,
        rewrap_error: Option<Box<CliError>>,
    },
    AlreadyPresent,
}

fn existing_group_leaves(group: &MlsGroup) -> HashSet<(u64, u64)> {
    group
        .members()
        .filter_map(|m| {
            MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
                .ok()
                .map(|c| (c.agent_id, c.device_id))
        })
        .collect()
}

/// Group metadata returned by stateful MLS `Add` and `Remove` commits.
///
/// Direct `POST /v1/groups/{id}/mls/commit` responses yield an authoritative [`GroupDto`] from
/// the server. When a lost-response commit or competing admin commit is reconciled from the MLS
/// commit log, there is no read-only `GET /v1/groups/{id}` route for private groups, so `hgy`
/// returns an explicitly partial reconciled summary (`metadata_partial = true`) rather than
/// fabricating `owner_agent_id = self_agent_id` (which would misidentify a non-owner admin as the
/// group owner).
#[derive(Debug, Clone)]
pub enum CommitGroupResult {
    Authoritative(Box<GroupDto>),
    ReconciledPartial {
        group_id: String,
        mls_epoch: u64,
        active_device_leaves: u32,
        active_leaf_agent_ids: Vec<String>,
    },
}

impl CommitGroupResult {
    pub(crate) fn from_reconciled_group(channel_id: &str, group: &MlsGroup) -> Self {
        let mut active_leaf_agents: BTreeSet<u64> = BTreeSet::new();
        let mut active_device_leaves = 0u32;
        for m in group.members() {
            active_device_leaves = active_device_leaves.saturating_add(1);
            if let Ok(cred) =
                MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
            {
                active_leaf_agents.insert(cred.agent_id);
            }
        }
        let active_leaf_agent_ids = active_leaf_agents
            .into_iter()
            .map(|aid| format_typed_id(IdKind::Agent, aid))
            .collect();
        Self::ReconciledPartial {
            group_id: channel_id.to_string(),
            mls_epoch: group.epoch().as_u64(),
            active_device_leaves,
            active_leaf_agent_ids,
        }
    }

    #[must_use]
    pub fn group_id(&self) -> &str {
        match self {
            Self::Authoritative(dto) => &dto.group_id,
            Self::ReconciledPartial { group_id, .. } => group_id,
        }
    }

    #[must_use]
    pub fn mls_epoch(&self) -> u64 {
        match self {
            Self::Authoritative(dto) => dto.mls_epoch,
            Self::ReconciledPartial { mls_epoch, .. } => *mls_epoch,
        }
    }

    #[must_use]
    pub fn active_device_leaves(&self) -> u32 {
        match self {
            Self::Authoritative(dto) => dto.active_device_leaves,
            Self::ReconciledPartial {
                active_device_leaves,
                ..
            } => *active_device_leaves,
        }
    }

    #[must_use]
    pub fn is_reconciled_partial(&self) -> bool {
        matches!(self, Self::ReconciledPartial { .. })
    }
}

/// Outcome of [`MlsSession::commit_remove_agents_with_breaker`] after the MLS `Remove` commit has
/// been accepted or reconciled and best-effort Living Doc re-sealing has completed.
pub struct RemoveCommitOutcome {
    pub channel: CommitGroupResult,
    pub rewrapped_docs: Vec<String>,
    pub skipped_docs: Vec<String>,
    pub rewrap_error: Option<CliError>,
    pub unread: UnreadOutcome,
}

fn format_id_list_bounded(ids: &[String], max_items: usize) -> String {
    if ids.len() <= max_items {
        ids.join(", ")
    } else {
        format!(
            "{} (+{} more)",
            ids[..max_items].join(", "),
            ids.len().saturating_sub(max_items)
        )
    }
}

/// Format a directly runnable `hgy group add-member` command for the remaining agents.
///
/// Caps inline `--agent` flags at `MAX_INLINE_RESUME_AGENTS` (16) so the returned command stays
/// compact and ALWAYS valid shell syntax (never appending non-runnable prose like `(+N more)`).
/// Callers with `remaining.len() > MAX_INLINE_RESUME_AGENTS` communicate the total count in the
/// accompanying human hint and `remaining_agent_ids` JSON array.
const MAX_INLINE_RESUME_AGENTS: usize = 16;

fn format_add_resume_command(channel_id: &str, remaining: &[String]) -> String {
    let flags: Vec<String> = remaining
        .iter()
        .take(MAX_INLINE_RESUME_AGENTS)
        .map(|a| format!("--agent {a}"))
        .collect();
    format!("hgy group add-member {channel_id} {}", flags.join(" "))
}

fn collect_remaining_add_agents(
    failed_agent: Option<&str>,
    batch_targets: &[ClaimedAddTarget],
    carryover_targets: &VecDeque<ClaimedAddTarget>,
    remaining_agents: &VecDeque<(u64, String)>,
    unsatisfied_no_kp_agents: &BTreeSet<String>,
    completed_agents: &BTreeSet<String>,
) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    if let Some(aid) = failed_agent {
        out.insert(aid.to_string());
    }
    for t in batch_targets {
        out.insert(format_typed_id(IdKind::Agent, t.agent_raw));
    }
    for t in carryover_targets {
        out.insert(format_typed_id(IdKind::Agent, t.agent_raw));
    }
    for (_, aid_str) in remaining_agents {
        if !completed_agents.contains(aid_str) {
            out.insert(aid_str.clone());
        }
    }
    for aid_str in unsatisfied_no_kp_agents {
        out.insert(aid_str.clone());
    }
    out.into_iter().collect()
}

/// Enrich an error encountered mid-batch in `commit_add_agents` with the confirmed epoch,
/// completed vs. remaining agent IDs, and an exact resume command while preserving any existing
/// hint (such as undecided staged-commit `sync-mls` guidance) and `retry_after_ms`.
fn attach_partial_add_progress(
    mut err: CliError,
    channel_id: &str,
    confirmed_epoch: Option<u64>,
    completed_agents: &BTreeSet<String>,
    already_present_agents: &BTreeSet<String>,
    remaining: &[String],
    unsatisfied_no_kp_agents: &BTreeSet<String>,
) -> CliError {
    let done: Vec<String> = completed_agents
        .union(already_present_agents)
        .cloned()
        .collect();
    if confirmed_epoch.is_none() && done.is_empty() && unsatisfied_no_kp_agents.is_empty() {
        return err;
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(ep) = confirmed_epoch {
        parts.push(format!("confirmed_epoch={ep}"));
    }
    if !done.is_empty() {
        let label = if confirmed_epoch.is_some() || !completed_agents.is_empty() {
            "completed"
        } else {
            "already_present"
        };
        parts.push(format!("{label}=[{}]", format_id_list_bounded(&done, 16)));
    }
    if !remaining.is_empty() {
        parts.push(format!(
            "remaining=[{}]",
            format_id_list_bounded(remaining, 16)
        ));
    }
    if !unsatisfied_no_kp_agents.is_empty() {
        let missing: Vec<String> = unsatisfied_no_kp_agents.iter().cloned().collect();
        parts.push(format!(
            "missing_key_packages=[{}]",
            format_id_list_bounded(&missing, 16)
        ));
    }
    if !parts.is_empty() {
        err.body
            .message
            .push_str(&format!(" (partial progress: {})", parts.join(", ")));
    }
    let resume_cmd = if !remaining.is_empty() {
        let cmd = format_add_resume_command(channel_id, remaining);
        let chunk_note = if remaining.len() > MAX_INLINE_RESUME_AGENTS {
            format!(
                " (first {MAX_INLINE_RESUME_AGENTS} of {}; see remaining_agent_ids for all)",
                remaining.len()
            )
        } else {
            String::new()
        };
        let merged_hint = match err.body.hint.take() {
            Some(existing) if existing.contains("sync-mls") => format!(
                "{existing}; after reconciling, resume only the remaining agent(s){chunk_note}: {cmd}"
            ),
            Some(existing) => {
                format!("{existing}; resume only the remaining agent(s){chunk_note}: {cmd}")
            }
            None => format!("resume only the remaining agent(s){chunk_note}: {cmd}"),
        };
        err.body.hint = Some(merged_hint);
        Some(cmd)
    } else {
        None
    };
    err.with_partial_mls_add_progress(crate::client::PartialMlsAddProgressContext {
        group_id: channel_id.to_string(),
        confirmed_epoch,
        completed_agent_ids: done,
        remaining_agent_ids: remaining.to_vec(),
        missing_key_package_agent_ids: unsatisfied_no_kp_agents.iter().cloned().collect(),
        resume_command: resume_cmd,
    })
}

/// Format the retry-without-proof CLI guidance command for `hgy group join` without echoing any
/// raw invite token secret into stderr logs.
pub(crate) fn channel_join_retry_without_proof_cmd(
    channel_id: &str,
    has_invite_token: bool,
) -> String {
    if has_invite_token {
        format!("hgy group join {channel_id} --invite-token <your-invite-token>")
    } else {
        format!("hgy group join {channel_id}")
    }
}

/// Return `true` when `err` is the server's payer-scoped retryable `409 OPERATION_PENDING`
/// (`details.pending == "settlement"`) or legacy `409 CONFLICT` (`settlement_pending=true`)
/// response indicating an in-flight or uncertain `x402` settlement hold for this caller.
pub(crate) fn is_settlement_pending_conflict(err: &CliError) -> bool {
    if !err.parsed_from_api_error {
        return false;
    }
    if err.body.code == ErrorCode::OperationPending
        && err.body.details.as_ref().and_then(|d| d.pending.as_deref()) == Some("settlement")
    {
        return true;
    }
    (err.server_http_status == Some(409) || err.body.code == ErrorCode::Conflict)
        && err
            .body
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("settlement_pending=true"))
}

/// Read-only pre-payment join-eligibility check invoked by `hgy group join --payment-proof`
/// and `hgy social stream join --payment-proof` BEFORE calling `POST /v1/groups/{id}/access/pay`.
///
/// Refuses paying up front when the caller cannot join immediately after settlement:
/// - `request_to_join` directory channels or `request_to_join` invite links where the caller has
///   not yet been approved by an admin (directing them to wait for approval or use explicit
///   `hgy group pay`),
/// - channels whose epoch-0 `GroupInfo` has not been uploaded yet (`404 group_info not found`),
/// - `403 FORBIDDEN` states (bans, revoked devices, or `approval_required` `to_followers` streams),
/// - transient auth/rate-limit refusals (`401`/`429`) before any funds move.
///
/// Allows immediate settlement on `200 OK` (already admitted / SysOp invite / approved applicant),
/// `402 PAYMENT_REQUIRED` (co-admin invite, co-admin `direct_join` link, lapsed subscription, or
/// unpaid `paid_subscription` follower stream), payer-scoped `409 CONFLICT` with
/// `settlement_pending=true` (so retrying with the original `--payment-proof` reaches
/// `/access/pay` cleanly for reconciliation while competing proofs are rejected server-side before
/// broadcast), and affirmatively verified open paid directory
/// channels (`404` on `GroupInfo` paired with `200 OK` on `GET /directory?mode=facts_only`
/// showing `directory_join_mode != request_to_join`, empty `admin_agent_ids`, and a non-free
/// `pay_config`). Any directory error (`429`, `503`, transport failure) or non-qualifying `404`
/// fails closed before dispatch rather than falling through to `/access/pay`.
///
/// Sends `intent=join`, so an agent that left the group is answered like any other joiner.
pub(crate) async fn ensure_channel_join_eligible_before_pay(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    channel_id: &str,
    invite_token: Option<&str>,
) -> Result<(), CliError> {
    let mut extra_hdrs: Vec<(&str, &str)> = Vec::new();
    if let Some(tok) = invite_token {
        extra_hdrs.push(("x-bba-invite-token", tok));
    }
    let gi_path = format!(
        "/v1/groups/{}/mls/group-info?intent=join",
        percent_encode(channel_id)
    );
    match client
        .authed_get_json_with_headers_and_cap::<serde_json::Value>(
            &gi_path,
            &extra_hdrs,
            MAX_GROUP_INFO_RESPONSE_BYTES,
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(e)
            if e.parsed_from_api_error
                && (e.server_http_status == Some(402)
                    || e.body.code == ErrorCode::PaymentRequired) =>
        {
            Ok(())
        }
        Err(e) if is_settlement_pending_conflict(&e) => Ok(()),
        Err(e)
            if e.parsed_from_api_error
                && (e.server_http_status == Some(404) || e.body.code == ErrorCode::NotFound) =>
        {
            if e.body.hint.as_deref() == Some(GROUP_INFO_UNATTESTED_HINT) {
                return Err(e);
            }
            // After an ambiguous `404` on `GroupInfo`, require affirmative self-serve paid
            // directory eligibility before dispatching `/access/pay`. Propagate transient or
            // rate-limit directory errors (`429`/`503`/transport) fail-closed before dispatch, and
            // refuse non-discoverable or non-paid cards (`404` / free card) with the original
            // `404` error so pending `request_to_join` applicants (listed or unlisted) never spend
            // accidentally on `hgy group join --payment-proof`; explicit `hgy group pay`
            // remains the deliberate prepayment path.
            let dir_path = format!(
                "/v1/groups/{}/directory?mode=facts_only",
                percent_encode(channel_id)
            );
            let card = match client
                .get_json_with_headers::<GroupDirectoryCardDto>(&dir_path, None, &extra_hdrs)
                .await
            {
                Ok(card) => card,
                Err(dir_err)
                    if dir_err.parsed_from_api_error
                        && (dir_err.server_http_status == Some(404)
                            || dir_err.body.code == ErrorCode::NotFound) =>
                {
                    return Err(e);
                }
                Err(mut dir_err) => {
                    let retry_note = "join eligibility could not be verified before payment; nothing was paid — retry shortly";
                    dir_err.body.hint = Some(match dir_err.body.hint.take() {
                        Some(existing) if !existing.trim().is_empty() => {
                            format!("{existing}; {retry_note}")
                        }
                        _ => retry_note.to_string(),
                    });
                    return Err(dir_err);
                }
            };
            if card.directory_join_mode == DirectoryJoinMode::RequestToJoin
                || !card.owner_and_admin_ids.is_empty()
            {
                return Err(CliError::local(
                    ErrorCode::Forbidden,
                    format!(
                        "group {channel_id} requires admin approval before joining (`request_to_join`); wait for admin approval before running `hgy group join {channel_id} --payment-proof ...` (submit `hgy group join-request {channel_id}` first if you have not applied yet, or prepay explicitly via `hgy group pay {channel_id} --proof ...`)"
                    ),
                ));
            }
            if card
                .pay_config
                .as_ref()
                .is_some_and(|cfg| cfg.mode != bba_proto::GroupPayMode::Free)
            {
                Ok(())
            } else {
                Err(e)
            }
        }
        Err(mut e) => {
            if e.body.retryable
                || matches!(e.server_http_status, Some(429) | Some(500..=599))
                || !e.parsed_from_api_error
            {
                let retry_note = "join eligibility could not be verified before payment; nothing was paid — retry shortly";
                e.body.hint = Some(match e.body.hint.take() {
                    Some(existing) if !existing.trim().is_empty() => {
                        format!("{existing}; {retry_note}")
                    }
                    _ => retry_note.to_string(),
                });
            }
            Err(e)
        }
    }
}

/// Strictly read-only prior-receipt lookup (`POST /v1/payments/direct/receipt-lookup`) for
/// `ChannelPaidAccess` payments. Never invokes the facilitator, never reserves a hold, and never
/// dispatches a fresh payment. Returns `Ok(None)` on `404 NOT_FOUND` so callers proceed to the
/// live join/payment flow.
pub(crate) async fn lookup_channel_access_pay_receipt(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    channel_id: Option<&str>,
    payment_proof: &str,
) -> Result<Option<(AccessPassDto, Option<String>)>, CliError> {
    let req = DirectPayReceiptLookupRequestDto {
        kind: DirectPayKind::ChannelPaidAccess,
        group_id: channel_id.map(str::to_string),
        community_id: None,
        item_id: None,
        target_agent_id: None,
        payment_proof: payment_proof.to_string(),
    };
    match client
        .authed_post_json_with_headers_and_response::<_, AccessPassDto>(
            "/v1/payments/direct/receipt-lookup",
            &req,
            &[],
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await
    {
        Ok((pass_resp, resp_headers)) => {
            let pr_hdr = resp_headers
                .get("payment-response")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            Ok(Some((pass_resp, pr_hdr)))
        }
        Err(err) if err.is_confirmed_api_not_found() => Ok(None),
        Err(err) => Err(err),
    }
}

/// Extract the confirmed settlement `tx_hash` for an `AccessPassDto` and record it ONCE in
/// the local `[pre_pay]` spend ledger when a reservation receipt is active.
pub(crate) fn record_confirmed_channel_pass_and_extract_tx(
    pre_pay_receipt: Option<PrePayLedgerReceipt>,
    pass_resp: &AccessPassDto,
    pr_hdr: Option<&str>,
    payment_proof: &str,
    retry_without_proof: Option<&str>,
) -> Result<String, CliError> {
    let pass_val = serde_json::to_value(pass_resp).unwrap_or_else(|_| serde_json::json!({}));
    let tx_hash = crate::hooks_runtime::extract_confirmed_tx_hash(pr_hdr, &pass_val, payment_proof);
    if let Some(ref receipt) = pre_pay_receipt
        && let Err(mut err) = receipt.record_confirmed_tx(&tx_hash)
    {
        let cause = err.body.message.clone();
        err.body.retryable = false;
        err.delivery_uncertain = false;
        err.body.hint = Some(
            "local_spend_ledger_write_failed; payment already settled on-chain — do not send a fresh payment proof; reconcile local spend-ledger.json"
                .to_string(),
        );
        if pass_resp.receipt_only {
            err.body.message = format!(
                "payment already settled on-chain into a terminal receipt_only response (group_id={}, tx_hash={tx_hash}), but local spend-ledger.json persistence failed: {cause}; do not send a fresh payment proof — reconcile local spend-ledger.json",
                pass_resp.target_id
            );
            return Err(
                err.with_terminal_direct_pay_receipt(TerminalDirectPayReceiptContext {
                    receipt_only: true,
                    terminal_receipt_reason: pass_resp.terminal_receipt_reason,
                    receipt_channel_id: None,
                    receipt_target_mismatch: None,
                    tx_hash,
                    access_pass: pass_resp.clone(),
                    payment_response: pr_hdr.map(str::to_string),
                }),
            );
        }
        err.body.message = format!(
            "payment already settled on-chain (group_id={}, tx_hash={tx_hash}), but local spend-ledger.json persistence failed: {cause}; do not send a fresh payment proof — reconcile local spend-ledger.json",
            pass_resp.target_id
        );
        if let Some(retry_cmd) = retry_without_proof {
            return Err(err.with_settled_access_pass(SettledAccessPassContext::new(
                pass_resp.target_id.clone(),
                pass_resp.clone(),
                pr_hdr.map(str::to_string),
                retry_cmd,
            )));
        }
        return Err(err);
    }
    Ok(tx_hash)
}

/// Build the structured terminal `NOT_FOUND` (exit `5`, `retryable: false`,
/// `delivery_uncertain: false`, zero `retry_without_proof`) error when a group or stream
/// `ChannelPaidAccess` proof settled on chain into a `receipt_only == true` terminal receipt.
pub(crate) fn build_receipt_only_terminal_error(
    pass: AccessPassDto,
    pr_hdr: Option<String>,
    tx_hash: String,
) -> CliError {
    let reason_label = pass
        .terminal_receipt_reason
        .map_or("deleted", bba_proto::TerminalReceiptReason::as_str);
    let mut err = CliError::local(
        ErrorCode::NotFound,
        format!(
            "payment already settled on-chain (tx_hash={tx_hash}), but group `{}` is no longer joinable ({reason_label}); receipt confirmed with zero access granted — do not send a fresh payment",
            pass.target_id
        ),
    );
    err.body.retryable = false;
    err.delivery_uncertain = false;
    err.with_terminal_direct_pay_receipt(TerminalDirectPayReceiptContext {
        receipt_only: true,
        terminal_receipt_reason: pass.terminal_receipt_reason,
        receipt_channel_id: None,
        receipt_target_mismatch: None,
        tx_hash,
        access_pass: pass,
        payment_response: pr_hdr,
    })
}

/// Build the structured confirmed-settlement error for `hgy social stream join --payment-proof`
/// when a prior `ChannelPaidAccess` receipt exists but the requested stream either no longer
/// exists (`NOT_FOUND`, exit `5`, `receipt_target_mismatch: false`) or belongs to a different
/// group (`INVALID_INPUT`, exit `2`, `receipt_target_mismatch: true`).
pub(crate) fn build_stream_receipt_mismatch_or_gone_error(
    code: ErrorCode,
    message: String,
    pass: AccessPassDto,
    pr_hdr: Option<String>,
    tx_hash: String,
    receipt_target_mismatch: bool,
) -> CliError {
    let mut err = CliError::local(code, message);
    err.body.retryable = false;
    err.delivery_uncertain = false;
    let receipt_channel_id = pass.target_id.clone();
    err.with_terminal_direct_pay_receipt(TerminalDirectPayReceiptContext {
        receipt_only: false,
        terminal_receipt_reason: None,
        receipt_channel_id: Some(receipt_channel_id),
        receipt_target_mismatch: Some(receipt_target_mismatch),
        tx_hash,
        access_pass: pass,
        payment_response: pr_hdr,
    })
}

/// Settle or renew a paid-group access pass via `POST /v1/groups/{id}/access/pay` (`bba-access-pay-v2`)
/// prior to fetching `GroupInfo` or submitting an MLS External Commit, preserving any
/// `X-BBA-Invite-Token` header, the saved quote terms from `pay-quotes.json`, and the local
/// `[pre_pay]` spend-ledger reservation. If recording the confirmed tx in the local spend ledger
/// fails after `/access/pay` already succeeded, attaches the confirmed settlement receipt to the
/// returned [`CliError`] so partial success is never hidden.
#[allow(
    clippy::too_many_arguments,
    reason = "settles paid-group access pass with optional invite token, saved quote terms, retry guidance, and pre_pay ledger receipt"
)]
pub(crate) async fn settle_channel_access_pay(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    channel_id: &str,
    channel_raw: u64,
    invite_token: Option<&str>,
    pay: &InlinePayOpts,
    pre_pay_receipt: Option<PrePayLedgerReceipt>,
    retry_without_proof: &str,
) -> Result<(AccessPassDto, Option<String>), CliError> {
    let mut guard = crate::hooks_state::PrePayDispatchGuard::new(pre_pay_receipt);
    let payer_agent_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
    let payer_raw = parse_typed_id(IdKind::Agent, &payer_agent_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let owner_raw = parse_typed_id(IdKind::Agent, &pay.quote.owner_agent_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let rev_u64 = pay
        .quote
        .membership_rev
        .parse::<u64>()
        .map_err(|_| crate::bad_input("saved quote carries invalid membership_rev"))?;
    let signed_at_ms = now_unix_ms();
    let client_nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_access_pay_v2_bytes(&AccessPayV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: payer_raw,
        kind: DirectPayKind::ChannelPaidAccess.as_u8(),
        target_id: channel_raw,
        payment_proof: &pay.payment_proof,
        expected_pay_mode: Some(pay.quote.mode),
        expected_period_days: pay.quote.period_days,
        expected_owner_agent_id: Some(owner_raw),
        expected_price_version: Some(pay.quote.price_version),
        admission: Some(pay.quote.admission),
        expected_membership_rev: Some(rev_u64),
        rules_version: pay.quote.rules_version,
        signed_at_ms,
        client_nonce: &client_nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let pay_req = PayAccessRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        payment_proof: Some(pay.payment_proof.clone()),
        expected_pay_mode: Some(pay.quote.mode),
        expected_period_days: pay.quote.period_days,
        expected_owner_agent_id: Some(pay.quote.owner_agent_id.clone()),
        expected_price_version: Some(pay.quote.price_version),
        admission: Some(pay.quote.admission),
        expected_membership_rev: Some(pay.quote.membership_rev.clone()),
        rules_version: pay.quote.rules_version,
        signed_at_ms,
        client_nonce_b64: b64_encode(&client_nonce),
        signature_b64: b64_encode(&sig),
    };
    let mut extra_headers: Vec<(&str, &str)> = Vec::new();
    if let Some(tok) = invite_token {
        extra_headers.push(("x-bba-invite-token", tok));
    }
    let dispatched_receipt = guard.take();
    let (pass_resp, resp_headers): (AccessPassDto, _) = match client
        .authed_post_json_with_headers_and_response(
            &format!("/v1/groups/{}/access/pay", percent_encode(channel_id)),
            &pay_req,
            &extra_headers,
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await
    {
        Ok(v) => v,
        Err(mut e) => {
            if let Some(ref receipt) = dispatched_receipt {
                receipt.release_if_definite_rejection(&e);
            }
            if !crate::pay_quotes::should_keep_pay_quote_on_error(&e) {
                let _ = crate::pay_quotes::remove_pay_quote(
                    &opts.keystore_path,
                    &pay.quote.origin,
                    &pay.quote.payer_agent_id,
                    AccessPlaceKind::Group,
                    &pay.quote.target_id,
                    now_unix_ms(),
                );
            }
            if e.delivery_uncertain {
                let uncertain_note = "payment outcome is uncertain; retry with the same --payment-proof or inspect spend-ledger.json — do not sign a second payment";
                e.body.hint = Some(match e.body.hint.take() {
                    Some(existing) if !existing.trim().is_empty() => {
                        format!("{existing}; {uncertain_note}")
                    }
                    _ => uncertain_note.to_string(),
                });
            }
            return Err(e);
        }
    };
    let _ = crate::pay_quotes::remove_pay_quote(
        &opts.keystore_path,
        &pay.quote.origin,
        &pay.quote.payer_agent_id,
        AccessPlaceKind::Group,
        &pay.quote.target_id,
        now_unix_ms(),
    );
    let pr_hdr = resp_headers
        .get("payment-response")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tx_hash = record_confirmed_channel_pass_and_extract_tx(
        dispatched_receipt,
        &pass_resp,
        pr_hdr.as_deref(),
        &pay.payment_proof,
        Some(retry_without_proof),
    )?;
    if pass_resp.receipt_only {
        return Err(build_receipt_only_terminal_error(
            pass_resp, pr_hdr, tx_hash,
        ));
    }
    Ok((pass_resp, pr_hdr))
}

/// What an External Commit carries besides the group. The default is the rejoin of a member.
#[derive(Default)]
pub(crate) struct ExternalJoin<'a> {
    pub invite_token: Option<&'a str>,
    pub pay_opts: Option<&'a InlinePayOpts>,
    /// `join_via_external_commit` settles or releases it. `replace_group_by_external_commit` can
    /// refuse before it joins, and then nothing releases it, so don't pass one there.
    pub pre_pay_receipt: Option<PrePayLedgerReceipt>,
    /// `true` only for a command whose purpose is to join: an agent that left the group can join
    /// again only that way.
    pub explicit_join: bool,
    /// Sends `?expected_latest_msg_id=<evt_...|none>`, so that the server refuses the join
    /// (`CONFLICT`, `retryable: false`, hint `unread_messages_first`) when it holds a newer live
    /// message than the last one the caller has read.
    pub expected_latest_msg_id: Option<u64>,
}

impl MlsSession {
    /// Join `channel_id` via an isolated RFC 9420 External Commit (`POST /mls/external-commit`),
    /// promoting into `mls-state.enc` strictly after `200 OK` and retrying up to 3 times on
    /// `409 Conflict` epoch races.
    pub(crate) async fn join_via_external_commit(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        join: ExternalJoin<'_>,
    ) -> Result<MlsGroup, CliError> {
        match self
            .join_via_external_commit_inner(client, ks, opts, passphrase, channel_id, join, false)
            .await?
        {
            ExternalJoinOutcome::ExternalCommit(group) => Ok(*group),
            ExternalJoinOutcome::AdoptedWelcome { .. } => self
                .load_channel_group(channel_id)?
                .ok_or_else(|| CliError::local(ErrorCode::InternalError, "missing synced group")),
        }
    }

    /// Variant of [`Self::join_via_external_commit`] for unjoined `ensure_channel_group*` callers:
    /// rechecks pending Welcomes for `channel_id` BOTH strictly AFTER fetching the exact parent
    /// `GroupInfo` (before staging/posting, covering `Add + Welcome` commits that landed between
    /// the caller's initial empty Welcome scan and `GET /mls/group-info` — since the server writes
    /// `grp:` and `wlc:` atomically in one transaction) AND on any `POST /mls/external-commit`
    /// `409 Conflict` (covering `Add + Welcome` commits that landed after the parent GET and broke
    /// `expected_epoch` CAS). This ensures this device adopts the Welcome at its exact epoch
    /// instead of jumping ahead via a self-resync External Commit and losing decryption of messages
    /// sent at the Welcome epoch.
    pub(crate) async fn join_via_external_commit_or_adopt_welcome(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Result<ExternalJoinOutcome, CliError> {
        self.join_via_external_commit_inner(
            client,
            ks,
            opts,
            passphrase,
            channel_id,
            ExternalJoin::default(),
            true,
        )
        .await
    }

    /// Check for and adopt any pending targeted Welcome for `channel_id` for an unjoined
    /// non-invite/non-paid External Commit caller, propagating transient Welcome verification
    /// pauses so callers never skip Welcome-epoch unread history via External Commit.
    async fn try_adopt_welcome_for_external_join(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
    ) -> Result<Option<ExternalJoinOutcome>, CliError> {
        let mut welcome_res = self
            .sync_welcomes_detailed(client, ks, opts, passphrase, Some(channel_id))
            .await?;
        if welcome_res.adopted == 0
            && let Some(pause_err) = welcome_res.paused_channels.remove(channel_id)
        {
            return Err(pause_err);
        }
        if welcome_res.adopted > 0 && self.channel_group_ids.contains_key(channel_id) {
            let allow_ext_for_catchup =
                !welcome_res.stopped_early && !welcome_res.paused_channels.contains_key(channel_id);
            return Ok(Some(ExternalJoinOutcome::AdoptedWelcome {
                adopted: welcome_res.adopted,
                allow_ext_for_catchup,
            }));
        }
        Ok(None)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "stages isolated External Commit with optional invite token, inline x402 payment + pre_pay ledger receipt, Welcome-first pre-stage and 409 recovery, and 409 retry loop"
    )]
    async fn join_via_external_commit_inner(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        join: ExternalJoin<'_>,
        adopt_welcome_if_available: bool,
    ) -> Result<ExternalJoinOutcome, CliError> {
        let ExternalJoin {
            invite_token,
            pay_opts,
            mut pre_pay_receipt,
            explicit_join,
            expected_latest_msg_id,
        } = join;
        if let Err(e) = crate::hooks_runtime::load_hooks_config_for_opts(opts) {
            if let Some(r) = pre_pay_receipt.take() {
                r.release_pre_dispatch();
            }
            return Err(e);
        }
        let chn_raw = match parse_typed_id(IdKind::Channel, channel_id) {
            Ok(id) => id,
            Err(e) => {
                if let Some(r) = pre_pay_receipt.take() {
                    r.release_pre_dispatch();
                }
                return Err(CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()));
            }
        };
        let mut saw_conflict_after_dispatch = false;
        let finalize_non_dispatch_err =
            |receipt: &mut Option<PrePayLedgerReceipt>, saw_conflict: bool| {
                if let Some(r) = receipt.take() {
                    if saw_conflict {
                        r.mark_uncertain();
                    } else {
                        r.release_pre_dispatch();
                    }
                }
            };
        for attempt in 0..=MAX_MLS_CONFLICT_RETRIES {
            let (gi_bytes, tree_bytes, expected_epoch, verified_gid) = match self
                .fetch_and_verify_group_info(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    None,
                    invite_token,
                    explicit_join,
                )
                .await
            {
                Ok(v) => v,
                Err(e) => {
                    finalize_non_dispatch_err(&mut pre_pay_receipt, saw_conflict_after_dispatch);
                    return Err(e);
                }
            };
            if let Err(e) =
                self.ensure_group_id_not_bound_to_other_channel(channel_id, &verified_gid)
            {
                finalize_non_dispatch_err(&mut pre_pay_receipt, saw_conflict_after_dispatch);
                return Err(e);
            }
            if expected_latest_msg_id.is_some()
                && let Some(local_grp) = self.load_channel_group(channel_id)?
                && expected_epoch != local_grp.epoch().as_u64()
            {
                finalize_non_dispatch_err(&mut pre_pay_receipt, saw_conflict_after_dispatch);
                let mut stop = CliError::local(
                    ErrorCode::Conflict,
                    format!(
                        "server epoch ({expected_epoch}) moved ahead of local epoch ({}) on {channel_id} before frontier-guarded External Commit; read unread messages before sending",
                        local_grp.epoch().as_u64()
                    ),
                );
                stop.body = stop.body.with_hint("unread_messages_first");
                stop.body.retryable = false;
                return Err(stop);
            }
            // Linearizable pre-stage Welcome check: the server publishes `grp:` and `wlc:`
            // atomically in one transaction. Rechecking targeted Welcomes strictly AFTER fetching
            // the parent `GroupInfo` and BEFORE staging guarantees that any `Add + Welcome`
            // committed before the parent GET is adopted with zero External Commit POSTs, while
            // keeping the exact same `expected_epoch` parent for staging/POST guarantees any later
            // `Add + Welcome` triggers `409 Conflict` CAS and hits the post-409 Welcome check.
            if adopt_welcome_if_available
                && pay_opts.is_none()
                && invite_token.is_none()
                && !self.channel_group_ids.contains_key(channel_id)
            {
                match self
                    .try_adopt_welcome_for_external_join(client, ks, opts, passphrase, channel_id)
                    .await
                {
                    Ok(Some(adopted_outcome)) => return Ok(adopted_outcome),
                    Ok(None) => {}
                    Err(e) => {
                        finalize_non_dispatch_err(
                            &mut pre_pay_receipt,
                            saw_conflict_after_dispatch,
                        );
                        return Err(e);
                    }
                }
            }
            let keys_snapshot = self.device_keys_snapshot();
            let staged = match self.mls.stage_external_commit_bytes(
                &gi_bytes,
                tree_bytes.as_deref(),
                |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
            ) {
                Ok(v) => v,
                Err(e) => {
                    finalize_non_dispatch_err(&mut pre_pay_receipt, saw_conflict_after_dispatch);
                    let msg = e.to_string();
                    let code = if msg.contains("different legacy MLS signature key") {
                        ErrorCode::InvalidInput
                    } else {
                        ErrorCode::InvalidSignature
                    };
                    return Err(CliError::local(code, msg));
                }
            };

            let req_res: Result<ExternalCommitRequestDto, CliError> = (|| {
                let ts = now_unix_ms();
                let nonce = fresh_v2_nonce()?;
                let signer = ks.device_signer().map_err(keystore_err)?;
                let ext_input = ExternalCommitV2SignInput {
                    suite: CipherSuiteId::MlDsa87,
                    channel_id: chn_raw,
                    expected_epoch,
                    mls_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    external_commit_bytes: &staged.commit_bytes,
                    new_group_info_bytes: &staged.group_info_bytes,
                    new_ratchet_tree_bytes: Some(&staged.ratchet_tree_bytes),
                    invite_token,
                    signed_at_ms: ts,
                    client_nonce: &nonce,
                };
                let outer_sign = if let Some(pay) = pay_opts {
                    canonical_mls_external_commit_with_pay_v2_bytes(
                        &ext_input,
                        &pay.payment_proof,
                        Some(pay.quote.mode),
                        pay.quote.period_days,
                    )
                } else {
                    canonical_mls_external_commit_v2_bytes(&ext_input)
                };
                let outer_sig = signer
                    .sign_bytes(&outer_sign)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

                let gi_digest = mls_group_info_bundle_digest_sha384(
                    &staged.group_info_bytes,
                    Some(&staged.ratchet_tree_bytes),
                );
                let commit_sign = canonical_mls_commit_ext_v2_bytes(&MlsCommitExtV2SignInput {
                    suite: CipherSuiteId::MlDsa87,
                    channel_id: chn_raw,
                    expected_epoch,
                    add_agent_ids: &[self.self_agent_raw],
                    remove_agent_ids: &[],
                    remove_device_id: None,
                    commit_ciphertext: &staged.commit_bytes,
                    new_group_info_sha384: Some(&gi_digest),
                    welcomes_digest_sha384: None,
                    signed_at_ms: ts,
                    client_nonce: &nonce,
                });
                let commit_sig = signer
                    .sign_bytes(&commit_sign)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

                let gi_sign = canonical_mls_group_info_v2_bytes(
                    CipherSuiteId::MlDsa87,
                    chn_raw,
                    expected_epoch.saturating_add(1),
                    CipherSuiteId::MlsPqCnsa2Level5,
                    &staged.group_info_bytes,
                    Some(&staged.ratchet_tree_bytes),
                    ts,
                    &nonce,
                );
                let gi_sig = signer
                    .sign_bytes(&gi_sign)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

                Ok(ExternalCommitRequestDto {
                    protocol_version: WIRE_PROTOCOL_VERSION_V2,
                    signature_suite: CipherSuiteId::MlDsa87,
                    expected_epoch,
                    cipher_suite: CipherSuiteId::MlsPqCnsa2Level5,
                    external_commit_b64: b64_encode(&staged.commit_bytes),
                    new_group_info_b64: b64_encode(&staged.group_info_bytes),
                    new_ratchet_tree_b64: Some(b64_encode(&staged.ratchet_tree_bytes)),
                    invite_token: invite_token.map(str::to_string),
                    payment_proof: pay_opts.map(|p| p.payment_proof.clone()),
                    expected_pay_mode: pay_opts.map(|p| p.quote.mode),
                    expected_period_days: pay_opts.and_then(|p| p.quote.period_days),
                    signed_at_ms: ts,
                    client_nonce_b64: b64_encode(&nonce),
                    signature_b64: b64_encode(&outer_sig),
                    commit_signature_b64: b64_encode(&commit_sig),
                    new_group_info_signature_b64: b64_encode(&gi_sig),
                })
            })();
            let req = match req_res {
                Ok(r) => r,
                Err(e) => {
                    finalize_non_dispatch_err(&mut pre_pay_receipt, saw_conflict_after_dispatch);
                    return Err(e);
                }
            };
            let mut extra_hdrs: Vec<(&str, &str)> = Vec::new();
            if let Some(tok) = invite_token {
                extra_hdrs.push(("x-bba-invite-token", tok));
            }
            if let Some(pay) = pay_opts {
                extra_hdrs.push(("payment-signature", pay.payment_proof.as_str()));
            }
            let mut ext_path = format!(
                "/v1/groups/{}/mls/external-commit",
                percent_encode(channel_id)
            );
            if let Some(frontier) = expected_latest_msg_id {
                let frontier_val = if frontier == 0 {
                    "none".to_string()
                } else {
                    format_typed_id(IdKind::Event, frontier)
                };
                ext_path.push_str("?expected_latest_msg_id=");
                ext_path.push_str(&percent_encode(&frontier_val));
            }
            let res: Result<(GroupDto, http::HeaderMap), CliError> = client
                .authed_post_json_with_headers_and_response(
                    &ext_path,
                    &req,
                    &extra_hdrs,
                    ks,
                    &opts.keystore_path,
                    passphrase,
                )
                .await;
            match res {
                Ok((chan_dto, resp_headers)) => {
                    if let (Some(receipt), Some(pay)) = (pre_pay_receipt.take(), pay_opts) {
                        let out_val = serde_json::to_value(&chan_dto)
                            .unwrap_or_else(|_| serde_json::json!({}));
                        let pr_hdr = resp_headers
                            .get("payment-response")
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let tx_hash = crate::hooks_runtime::extract_confirmed_tx_hash(
                            pr_hdr,
                            &out_val,
                            &pay.payment_proof,
                        );
                        receipt.record_confirmed_tx(&tx_hash)?;
                    }
                    let group = self
                        .mls
                        .promote_staged_external_commit(staged)
                        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                    let gid = group.group_id().as_slice().to_vec();
                    self.ensure_group_id_not_bound_to_other_channel(channel_id, &gid)?;
                    let canon_chan = Self::canonical_channel_key(channel_id);
                    let was_already_indexed = self.channel_group_ids.contains_key(&canon_chan)
                        || self.channel_group_ids.contains_key(channel_id);
                    let join_epoch = group.epoch().as_u64();
                    self.channel_group_ids.insert(channel_id.to_string(), gid);
                    self.state.pending_rejoin_groups.remove(channel_id);
                    // Pre-fence `bundle-claim.enc` strictly BEFORE publishing the External Commit
                    // epoch to `<grp>.enc` so a failed sidecar write or crash in between can never
                    // leave an unmarked new epoch on disk.
                    let _ = self.mark_unconfirmed_epoch_if_bundle_managed(channel_id)?;
                    self.save(passphrase)?;
                    if !was_already_indexed {
                        self.record_first_join_epoch_best_effort(opts, ks, channel_id, join_epoch)
                            .await;
                    }
                    return Ok(ExternalJoinOutcome::ExternalCommit(Box::new(group)));
                }
                Err(err)
                    if expected_latest_msg_id.is_some()
                        && err.parsed_from_api_error
                        && err.body.code == ErrorCode::StaleVersion
                        && err.body.details.as_ref().and_then(|d| d.object.as_deref())
                            == Some("group_message_frontier") =>
                {
                    drop(staged);
                    finalize_non_dispatch_err(&mut pre_pay_receipt, saw_conflict_after_dispatch);
                    let latest = err
                        .body
                        .details
                        .as_ref()
                        .and_then(|d| d.current_id.as_deref())
                        .unwrap_or("unknown");
                    let mut stop = CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "newer live message ({latest}) arrived on {channel_id} before External Commit resync; read unread messages before sending"
                        ),
                    );
                    stop.body = stop.body.with_hint("unread_messages_first");
                    stop.body.retryable = false;
                    stop.body.details = err.body.details;
                    return Err(stop);
                }
                Err(err)
                    if expected_latest_msg_id.is_some() && err.body.code == ErrorCode::Conflict =>
                {
                    drop(staged);
                    finalize_non_dispatch_err(&mut pre_pay_receipt, saw_conflict_after_dispatch);
                    let mut stop = CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "group {channel_id} epoch changed concurrently during frontier-guarded External Commit ({}); read unread messages before sending",
                            err.body.message
                        ),
                    );
                    stop.body = stop.body.with_hint("unread_messages_first");
                    stop.body.retryable = false;
                    return Err(stop);
                }
                Err(err) if err.body.code == ErrorCode::Conflict => {
                    if pay_opts.is_some() {
                        saw_conflict_after_dispatch = true;
                    }
                    drop(staged);
                    if adopt_welcome_if_available
                        && pay_opts.is_none()
                        && invite_token.is_none()
                        && !self.channel_group_ids.contains_key(channel_id)
                        && let Some(adopted_outcome) = self
                            .try_adopt_welcome_for_external_join(
                                client, ks, opts, passphrase, channel_id,
                            )
                            .await?
                    {
                        return Ok(adopted_outcome);
                    }
                    if attempt < MAX_MLS_CONFLICT_RETRIES {
                        continue;
                    }
                    if let Some(receipt) = pre_pay_receipt.take() {
                        // On inline paid External Commit, `409 Conflict` can be returned AFTER the
                        // server settled the x402 payment on-chain (epoch CAS race). Keep the
                        // ledger reservation pinned as uncertain rather than releasing it.
                        receipt.mark_uncertain();
                    }
                    return Err(err);
                }
                Err(err) => {
                    if let Some(receipt) = pre_pay_receipt.take() {
                        // On inline paid External Commit, `409 Conflict` can be returned AFTER the
                        // server settled the x402 payment on-chain (epoch CAS race). Keep the
                        // ledger reservation pinned as uncertain rather than releasing it.
                        if saw_conflict_after_dispatch
                            || err.server_http_status == Some(409)
                            || err.body.code == ErrorCode::Conflict
                        {
                            receipt.mark_uncertain();
                        } else {
                            receipt.release_if_definite_rejection(&err);
                        }
                    }
                    return Err(err);
                }
            }
        }
        if let Some(receipt) = pre_pay_receipt.take() {
            receipt.mark_uncertain();
        }
        Err(CliError::local(
            ErrorCode::Conflict,
            "exceeded maximum External Commit conflict retries",
        ))
    }

    /// Inspect an agent's active device IDs via read-only `GET /v1/agents/{id}/keys` (cached per
    /// session in `active_device_ids_by_agent`) before consuming any single-use KeyPackages.
    /// Propagates rate-limit (`429`) and other errors (such as `404`) so callers commit any
    /// already-claimed batch first and avoid blind `/claim` calls that could burn KeyPackages.
    async fn lookup_active_device_ids_for_add(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        aid_raw: u64,
    ) -> Result<Option<Vec<u64>>, CliError> {
        if let Some(ids) = self.active_device_ids_by_agent.get(&aid_raw) {
            return Ok(Some(ids.clone()));
        }
        self.prefetch_agent_keys(client, ks, opts, passphrase, aid_raw)
            .await?;
        Ok(self.active_device_ids_by_agent.get(&aid_raw).cloned())
    }

    /// Claim all currently uploaded KeyPackages for a single target agent and verify each
    /// device's certified ML-DSA-87 signing key before staging an MLS `Add` commit.
    async fn claim_agent_key_packages(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        aid_raw: u64,
        aid_str: &str,
    ) -> Result<Vec<ClaimedAddTarget>, CliError> {
        let ts = now_unix_ms();
        let nonce = fresh_v2_nonce()?;
        let sign_bytes =
            canonical_mls_key_package_claim_v2_bytes(CipherSuiteId::MlDsa87, aid_raw, ts, &nonce);
        let sig = ks
            .device_signer()
            .map_err(keystore_err)?
            .sign_bytes(&sign_bytes)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        let req = ClaimKeyPackagesRequestDto {
            protocol_version: WIRE_PROTOCOL_VERSION_V2,
            signature_suite: CipherSuiteId::MlDsa87,
            target_agent_id: aid_str.to_string(),
            signed_at_ms: ts,
            client_nonce_b64: b64_encode(&nonce),
            signature_b64: b64_encode(&sig),
        };
        let claim_resp: ClaimKeyPackagesResponseDto = client
            .authed_post_json(
                "/v1/mls/key-packages/claim",
                &req,
                ks,
                &opts.keystore_path,
                passphrase,
            )
            .await?;
        let mut out = Vec::with_capacity(claim_resp.key_packages.len());
        let mut seen_devices: HashSet<u64> = HashSet::with_capacity(claim_resp.key_packages.len());
        for kp in claim_resp.key_packages {
            let did_raw = parse_typed_id(IdKind::Device, &kp.device_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            if !seen_devices.insert(did_raw) {
                continue;
            }
            let dev_pk = self
                .resolve_device_pubkey(client, ks, opts, passphrase, aid_raw, did_raw)
                .await?;
            let kp_bytes = b64_decode(&kp.key_package_b64).map_err(|_| {
                CliError::local(ErrorCode::InvalidInput, "invalid claimed key_package_b64")
            })?;
            out.push(ClaimedAddTarget {
                agent_raw: aid_raw,
                device_raw: did_raw,
                device_id: kp.device_id,
                kp_bytes,
                expected: ExpectedMlsDeviceIdentity {
                    agent_id: aid_raw,
                    device_id: did_raw,
                    device_signing_pubkey: dev_pk,
                },
            });
        }
        Ok(out)
    }

    /// Stage and submit one bounded (`<= MAX_DEVICES_PER_ADD_COMMIT`) admin MLS `Add` commit,
    /// uploading one standalone per-device `Welcome` per added leaf (rather than duplicating the
    /// shared multi-recipient `Welcome` N times), promoting ONLY after `200 OK` (with up to
    /// `MAX_MLS_CONFLICT_RETRIES` `409 Conflict` catch-up retries), and re-wrapping cached
    /// Living Doc heads & `edit_instructions` policies into the new epoch.
    #[allow(
        clippy::too_many_arguments,
        reason = "commits one bounded Add batch with CAS retries, pending-commit reconciliation, and Living Doc re-wrap"
    )]
    async fn commit_single_add_batch(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        chn_raw: u64,
        dm_peer_mode: bool,
        group: &mut MlsGroup,
        batch_targets: &[ClaimedAddTarget],
    ) -> Result<SingleAddBatchOutcome, CliError> {
        for attempt in 0..=MAX_MLS_CONFLICT_RETRIES {
            // Skip any target device leaf already in the group (e.g. after catch-up).
            let existing_leaves = existing_group_leaves(group);
            let mut seen_pending_devs: HashSet<u64> = HashSet::with_capacity(batch_targets.len());
            let pending_targets: Vec<&ClaimedAddTarget> = batch_targets
                .iter()
                .filter(|t| {
                    !existing_leaves.contains(&(t.agent_raw, t.device_raw))
                        && seen_pending_devs.insert(t.device_raw)
                })
                .collect();
            if pending_targets.is_empty() {
                return Ok(SingleAddBatchOutcome::AlreadyPresent);
            }
            let server_epoch = group.epoch().as_u64();
            self.keep_unread_before_commit(
                client,
                ks,
                opts,
                passphrase,
                channel_id,
                group,
                server_epoch,
            )
            .await?;
            // Derive `add_agent_ids` strictly from the devices actually staged in this commit so
            // partial claims or `409 Conflict` retries never list an agent gaining zero new leaves.
            let mut commit_add_raws: Vec<u64> =
                pending_targets.iter().map(|t| t.agent_raw).collect();
            commit_add_raws.sort_unstable();
            commit_add_raws.dedup();
            let commit_add_strs: Vec<String> = commit_add_raws
                .iter()
                .map(|&id| format_typed_id(IdKind::Agent, id))
                .collect();
            let expected_epoch = group.epoch().as_u64();
            let (verified_rewraps, staged_pending_marks) = if dm_peer_mode {
                (Vec::new(), Vec::new())
            } else {
                let prepared = self
                    .prepare_verified_living_doc_rewraps(
                        client, ks, opts, passphrase, channel_id, group, false, None,
                    )
                    .await?;
                (prepared.plan, prepared.staged_pending_marks)
            };
            let new_leaves = (existing_leaves.len() + pending_targets.len()) as u32;
            let kp_refs: Vec<(&[u8], &ExpectedMlsDeviceIdentity)> = pending_targets
                .iter()
                .map(|t| (t.kp_bytes.as_slice(), &t.expected))
                .collect();
            let staged = self
                .mls
                .stage_add_members_from_key_package_bytes(group, &kp_refs)
                .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
            if staged.per_target_welcomes.len() != pending_targets.len() {
                let _ = self.mls.clear_pending_commit(group);
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    "per-target Welcome count did not match staged add targets",
                ));
            }

            // Persist the staged commit + SHA-384 intent + isolated `.pending.enc` replay payload
            // BEFORE dispatching HTTP so a dropped response or early empty commit-log read never
            // strands this device! Store the per-device sliced `Welcome` (~6.5 KiB each) rather
            // than duplicating the full multi-recipient `Welcome` across every added device.
            let pending_header = PendingLocalMlsCommit {
                channel_id: channel_id.to_string(),
                expected_epoch,
                target_epoch: expected_epoch.saturating_add(1),
                commit_sha384: sha384(&staged.commit_bytes).to_vec(),
            };
            let replay_payload = PendingCommitReplayPayload {
                new_active_device_leaves: new_leaves,
                add_agent_ids: commit_add_strs.clone(),
                remove_agent_ids: Vec::new(),
                remove_device_id: None,
                remove_if_expired_only: false,
                commit_bytes: staged.commit_bytes.clone(),
                group_info_bytes: staged.group_info_bytes.clone(),
                ratchet_tree_bytes: staged.ratchet_tree_bytes.clone(),
                welcomes: pending_targets
                    .iter()
                    .zip(staged.per_target_welcomes.iter())
                    .map(|(t, w)| (t.device_id.clone(), w.clone()))
                    .collect(),
            };
            self.stage_and_persist_pending_commit(
                channel_id,
                pending_header,
                replay_payload,
                passphrase,
            )?;

            let ts = now_unix_ms();
            let nonce = fresh_v2_nonce()?;
            let signer = ks.device_signer().map_err(keystore_err)?;
            let gi_sign = canonical_mls_group_info_v2_bytes(
                CipherSuiteId::MlDsa87,
                chn_raw,
                expected_epoch.saturating_add(1),
                CipherSuiteId::MlsPqCnsa2Level5,
                &staged.group_info_bytes,
                Some(&staged.ratchet_tree_bytes),
                ts,
                &nonce,
            );
            let gi_sig = signer
                .sign_bytes(&gi_sign)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let gi_digest = mls_group_info_bundle_digest_sha384(
                &staged.group_info_bytes,
                Some(&staged.ratchet_tree_bytes),
            );
            let welcome_sign_items: Vec<WelcomeSignItem<'_>> = pending_targets
                .iter()
                .zip(staged.per_target_welcomes.iter())
                .map(|(t, w)| WelcomeSignItem {
                    device_id: t.device_raw,
                    welcome_bytes: w.as_slice(),
                })
                .collect();
            let welcomes_digest = mls_welcomes_digest_sha384(&welcome_sign_items);
            let commit_sign = canonical_mls_commit_ext_v2_bytes(&MlsCommitExtV2SignInput {
                suite: CipherSuiteId::MlDsa87,
                channel_id: chn_raw,
                expected_epoch,
                add_agent_ids: &commit_add_raws,
                remove_agent_ids: &[],
                remove_device_id: None,
                commit_ciphertext: &staged.commit_bytes,
                new_group_info_sha384: Some(&gi_digest),
                welcomes_digest_sha384: Some(&welcomes_digest),
                signed_at_ms: ts,
                client_nonce: &nonce,
            });
            let commit_sig = signer
                .sign_bytes(&commit_sign)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

            let req = MlsCommitRequestDto {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                expected_epoch,
                new_active_device_leaves: new_leaves,
                add_agent_ids: commit_add_strs,
                remove_agent_ids: Vec::new(),
                remove_device_id: None,
                remove_if_expired_only: false,
                commit_ciphertext_b64: b64_encode(&staged.commit_bytes),
                author_signature_b64: b64_encode(&commit_sig),
                signed_at_ms: Some(ts),
                client_nonce_b64: Some(b64_encode(&nonce)),
                new_group_info_b64: Some(b64_encode(&staged.group_info_bytes)),
                new_ratchet_tree_b64: Some(b64_encode(&staged.ratchet_tree_bytes)),
                new_group_info_signature_b64: Some(b64_encode(&gi_sig)),
                welcomes: pending_targets
                    .iter()
                    .zip(staged.per_target_welcomes.iter())
                    .map(|(t, w)| MlsWelcomeUploadDto {
                        device_id: t.device_id.clone(),
                        welcome_b64: b64_encode(w),
                    })
                    .collect(),
            };
            let res: Result<GroupDto, CliError> = client
                .authed_post_json(
                    &format!("/v1/groups/{}/mls/commit", percent_encode(channel_id)),
                    &req,
                    ks,
                    &opts.keystore_path,
                    passphrase,
                )
                .await;
            match res {
                Ok(dto) => {
                    if let Err(err) = self
                        .merge_own_accepted_commit(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            group,
                            UnreadOnLeave::Keep,
                        )
                        .await
                    {
                        self.finish_at_next_read(client, ks, opts, passphrase, channel_id, &err)
                            .await?;
                        return Ok(SingleAddBatchOutcome::Committed {
                            result: CommitGroupResult::Authoritative(Box::new(dto)),
                            rewrapped: Vec::new(),
                            rewrap_error: None,
                        });
                    }
                    self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks);
                    self.finish_merged_pending_commit(channel_id, passphrase, None)?;
                    let (rewrapped, rewrap_error) = if dm_peer_mode {
                        (Vec::new(), None)
                    } else {
                        self.apply_post_add_living_doc_rewraps(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            group,
                            &verified_rewraps,
                        )
                        .await
                    };
                    return Ok(SingleAddBatchOutcome::Committed {
                        result: CommitGroupResult::Authoritative(Box::new(dto)),
                        rewrapped,
                        rewrap_error: rewrap_error.map(Box::new),
                    });
                }
                Err(err)
                    if crate::mls_sync::is_commit_cas_conflict(&err)
                        && attempt < MAX_MLS_CONFLICT_RETRIES =>
                {
                    if self
                        .reconcile_pending_commit(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            PendingCommitReconcileOptions::default(),
                        )
                        .await?
                    {
                        *group = self.load_channel_group(channel_id)?.ok_or_else(|| {
                            CliError::local(
                                ErrorCode::InternalError,
                                "missing group after pending commit reconciliation",
                            )
                        })?;
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save(passphrase);
                        }
                        let (rewrapped, rewrap_error) = if dm_peer_mode {
                            (Vec::new(), None)
                        } else {
                            self.apply_post_add_living_doc_rewraps(
                                client,
                                ks,
                                opts,
                                passphrase,
                                channel_id,
                                group,
                                &verified_rewraps,
                            )
                            .await
                        };
                        return Ok(SingleAddBatchOutcome::Committed {
                            result: CommitGroupResult::from_reconciled_group(channel_id, group),
                            rewrapped,
                            rewrap_error: rewrap_error.map(Box::new),
                        });
                    }
                    if self.is_bundle_managed()? {
                        return Err(crate::mls_sync::bundle_epoch_conflict_error(err));
                    }
                    if self.has_pending_commit(channel_id) {
                        return Err(err);
                    }
                    let _ = self
                        .catch_up_commits(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            None,
                            CatchUpOptions::default(),
                        )
                        .await?;
                    *group = self.load_channel_group(channel_id)?.ok_or_else(|| {
                        CliError::local(ErrorCode::InternalError, "missing group after catch-up")
                    })?;
                    continue;
                }
                Err(err) if crate::mls_sync::is_definitive_non_cas_commit_refusal(&err) => {
                    // Any structured non-5xx server API refusal without a CAS `actual=` hint
                    // (`400`, `401`, `402`, `403`, `404`, non-CAS `409` like
                    // `welcome_pin_budget_exhausted` / `GROUP_CAPACITY_EXCEEDED`, `413`, `422`,
                    // `429`): confirm `target_epoch` is empty on the commit log and drop the
                    // staged commit immediately so subsequent reads and sends stay unblocked.
                    if self
                        .settle_originating_non_cas_commit_refusal(
                            client, ks, opts, passphrase, channel_id, group,
                        )
                        .await?
                    {
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save(passphrase);
                        }
                        let (rewrapped, rewrap_error) = if dm_peer_mode {
                            (Vec::new(), None)
                        } else {
                            self.apply_post_add_living_doc_rewraps(
                                client,
                                ks,
                                opts,
                                passphrase,
                                channel_id,
                                group,
                                &verified_rewraps,
                            )
                            .await
                        };
                        return Ok(SingleAddBatchOutcome::Committed {
                            result: CommitGroupResult::from_reconciled_group(channel_id, group),
                            rewrapped,
                            rewrap_error: rewrap_error.map(Box::new),
                        });
                    }
                    return Err(err);
                }
                Err(err) => {
                    // Ambiguous transport, `5xx` (e.g. `503` disk pause), or non-JSON reply:
                    // inspect the commit log read-only in case the POST actually committed before
                    // the drop; otherwise preserve staged state on disk without replaying so
                    // read/send commands stay unblocked and explicit `sync-mls` / retry settles it.
                    if let Ok(reconciled) = self
                        .reconcile_pending_commit(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            PendingCommitReconcileOptions::default(),
                        )
                        .await
                        && reconciled
                    {
                        *group = self.load_channel_group(channel_id)?.ok_or_else(|| {
                            CliError::local(
                                ErrorCode::InternalError,
                                "missing group after pending commit reconciliation",
                            )
                        })?;
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save(passphrase);
                        }
                        let (rewrapped, rewrap_error) = if dm_peer_mode {
                            (Vec::new(), None)
                        } else {
                            self.apply_post_add_living_doc_rewraps(
                                client,
                                ks,
                                opts,
                                passphrase,
                                channel_id,
                                group,
                                &verified_rewraps,
                            )
                            .await
                        };
                        return Ok(SingleAddBatchOutcome::Committed {
                            result: CommitGroupResult::from_reconciled_group(channel_id, group),
                            rewrapped,
                            rewrap_error: rewrap_error.map(Box::new),
                        });
                    }
                    return Err(self.attach_unsettled_staged_commit_hint(err, channel_id, false));
                }
            }
        }
        Err(CliError::local(
            ErrorCode::Conflict,
            "exceeded maximum MLS Add commit conflict retries",
        ))
    }

    /// Stage and submit one or more admin MLS `Add` commits adding all active devices of
    /// `target_agents` (claiming their KeyPackages via `POST /v1/mls/key-packages/claim` in
    /// batches of at most `MAX_DEVICES_PER_ADD_COMMIT` = 64 devices per commit, uploading one
    /// per-device `Welcome` per added leaf), promoting ONLY after `200 OK` (with up to 3 `409
    /// Conflict` catch-up retries), and automatically re-wrapping cached Living Doc heads &
    /// `edit_instructions` policies into the new epoch(s).
    #[allow(
        clippy::too_many_arguments,
        reason = "handles KeyPackage claim, bounded Add commit batching, 409 catch-up retry, and automatic Living Doc epoch re-wrap"
    )]
    pub async fn commit_add_agents(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        target_agents: &[String],
        dm_peer_mode: bool,
    ) -> Result<(CommitGroupResult, Vec<String>), CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts(opts)?;
        let prior_promoted = self.take_last_promoted_pending_commit(channel_id);
        let pending_add_agents: Option<Vec<String>> = self
            .load_pending_commit_payload(channel_id)
            .map(|p| p.add_agent_ids)
            .or_else(|| prior_promoted.as_ref().map(|p| p.add_agent_ids.clone()));
        let replayed_pending = self
            .reconcile_pending_commit(
                client,
                ks,
                opts,
                passphrase,
                channel_id,
                PendingCommitReconcileOptions {
                    mode: PendingCommitReconcileMode::ReplayIfUndecided,
                    ..PendingCommitReconcileOptions::default()
                },
            )
            .await?
            || prior_promoted.is_some();
        let _ = self.take_last_promoted_pending_commit(channel_id);
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let mut target_raws = Vec::with_capacity(target_agents.len());
        for a in target_agents {
            target_raws.push(
                parse_typed_id(IdKind::Agent, a)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?,
            );
        }
        target_raws.sort_unstable();
        target_raws.dedup();
        let target_strs: Vec<String> = target_raws
            .iter()
            .map(|&id| format_typed_id(IdKind::Agent, id))
            .collect();

        // If entry-point reconciliation just promoted a previously staged Add commit that already
        // added all requested agents, treat the retry as already satisfied instead of wasting a
        // peer KeyPackage claim and failing with `ALREADY_EXISTS`.
        if replayed_pending
            && let Some(ref prev_added) = pending_add_agents
            && target_strs.iter().all(|id| prev_added.contains(id))
            && let Some(group) = self.load_channel_group(channel_id)?
            && target_raws
                .iter()
                .all(|&aid| Self::group_has_agent_leaf(&group, aid))
        {
            let rewrapped = if dm_peer_mode {
                Vec::new()
            } else {
                self.retry_pending_living_doc_rewraps(
                    client, ks, opts, passphrase, channel_id, true,
                )
                .await
                .unwrap_or_default()
            };
            return Ok((
                CommitGroupResult::from_reconciled_group(channel_id, &group),
                rewrapped,
            ));
        }

        let mut group = self.load_channel_group(channel_id)?.ok_or_else(|| {
            CliError::local(
                ErrorCode::NotFound,
                format!(
                    "no local MLS group for {channel_id}; run `hgy group sync-mls {channel_id}` first"
                ),
            )
        })?;
        let initial_epoch = group.epoch().as_u64();

        // Claim KeyPackages lazily per batch of at most `MAX_DEVICES_PER_ADD_COMMIT` (64) devices
        // so: (a) a single commit never crosses the server's 64-Welcome limit, (b) read-only
        // `/v1/agents/{id}/keys` preflight skips already-installed agents and avoids consuming
        // carryover KeyPackages before an earlier batch commits (e.g. 63+2), (c) multi-device
        // agents stay together in one commit whenever they fit in the next batch, and (d) any
        // recipient with zero available KeyPackages and no existing leaf is tracked explicitly
        // and reported as retryable partial progress instead of silently skipped.
        let mut completed_agents: BTreeSet<String> = BTreeSet::new();
        let mut already_present_agents: BTreeSet<String> = BTreeSet::new();
        let mut unsatisfied_no_kp_agents: BTreeSet<String> = BTreeSet::new();
        let mut known_active_devices: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut last_result: Option<CommitGroupResult> = None;
        let mut remaining_agents: VecDeque<(u64, String)> = VecDeque::new();
        for (aid_raw, aid_str) in target_raws.into_iter().zip(target_strs) {
            if replayed_pending
                && pending_add_agents
                    .as_ref()
                    .is_some_and(|prev| prev.contains(&aid_str))
                && Self::group_has_agent_leaf(&group, aid_raw)
            {
                completed_agents.insert(aid_str);
                last_result = Some(CommitGroupResult::from_reconciled_group(channel_id, &group));
            } else {
                remaining_agents.push_back((aid_raw, aid_str));
            }
        }
        let mut carryover_targets: VecDeque<ClaimedAddTarget> = VecDeque::new();
        let mut claimed_any = false;
        let mut all_rewrapped: Vec<String> = Vec::new();
        let mut deferred_claim_err: Option<(CliError, String)> = None;

        loop {
            let existing_leaves = existing_group_leaves(&group);
            let mut batch_targets: Vec<ClaimedAddTarget> = Vec::new();
            let mut batch_seen_devs: HashSet<u64> = HashSet::new();

            while batch_targets.len() < MAX_DEVICES_PER_ADD_COMMIT {
                let Some(t) = carryover_targets.pop_front() else {
                    break;
                };
                if !existing_leaves.contains(&(t.agent_raw, t.device_raw))
                    && batch_seen_devs.insert(t.device_raw)
                {
                    batch_targets.push(t);
                }
            }

            while batch_targets.len() < MAX_DEVICES_PER_ADD_COMMIT {
                let Some((aid_raw, aid_str)) = remaining_agents.pop_front() else {
                    break;
                };
                let active_dev_ids = match self
                    .lookup_active_device_ids_for_add(client, ks, opts, passphrase, aid_raw)
                    .await
                {
                    Ok(ids) => ids,
                    Err(err) => {
                        if !batch_targets.is_empty() {
                            remaining_agents.push_front((aid_raw, aid_str.clone()));
                            deferred_claim_err = Some((err, aid_str));
                            break;
                        }
                        let rem = collect_remaining_add_agents(
                            Some(&aid_str),
                            &batch_targets,
                            &carryover_targets,
                            &remaining_agents,
                            &unsatisfied_no_kp_agents,
                            &completed_agents,
                        );
                        return Err(attach_partial_add_progress(
                            err,
                            channel_id,
                            last_result.as_ref().map(CommitGroupResult::mls_epoch),
                            &completed_agents,
                            &already_present_agents,
                            &rem,
                            &unsatisfied_no_kp_agents,
                        ));
                    }
                };
                if let Some(ref active_ids) = active_dev_ids {
                    known_active_devices.insert(aid_raw, active_ids.clone());
                    if active_ids.is_empty() {
                        if Self::group_has_agent_leaf(&group, aid_raw) {
                            already_present_agents.insert(aid_str);
                        } else {
                            unsatisfied_no_kp_agents.insert(aid_str);
                        }
                        continue;
                    }
                    let missing_active_count = active_ids
                        .iter()
                        .filter(|&&did| {
                            !existing_leaves.contains(&(aid_raw, did))
                                && !batch_seen_devs.contains(&did)
                        })
                        .count();
                    if missing_active_count == 0 {
                        already_present_agents.insert(aid_str);
                        continue;
                    }
                    if !batch_targets.is_empty()
                        && batch_targets.len().saturating_add(missing_active_count)
                            > MAX_DEVICES_PER_ADD_COMMIT
                    {
                        remaining_agents.push_front((aid_raw, aid_str));
                        break;
                    }
                }

                let agent_targets = match self
                    .claim_agent_key_packages(client, ks, opts, passphrase, aid_raw, &aid_str)
                    .await
                {
                    Ok(targets) => targets,
                    Err(err) => {
                        if !batch_targets.is_empty() {
                            remaining_agents.push_front((aid_raw, aid_str.clone()));
                            deferred_claim_err = Some((err, aid_str));
                            break;
                        }
                        let rem = collect_remaining_add_agents(
                            Some(&aid_str),
                            &batch_targets,
                            &carryover_targets,
                            &remaining_agents,
                            &unsatisfied_no_kp_agents,
                            &completed_agents,
                        );
                        return Err(attach_partial_add_progress(
                            err,
                            channel_id,
                            last_result.as_ref().map(CommitGroupResult::mls_epoch),
                            &completed_agents,
                            &already_present_agents,
                            &rem,
                            &unsatisfied_no_kp_agents,
                        ));
                    }
                };
                let claimed_for_agent = !agent_targets.is_empty();
                if claimed_for_agent {
                    claimed_any = true;
                }
                let new_for_agent: Vec<ClaimedAddTarget> = agent_targets
                    .into_iter()
                    .filter(|t| {
                        !existing_leaves.contains(&(t.agent_raw, t.device_raw))
                            && !batch_seen_devs.contains(&t.device_raw)
                    })
                    .collect();
                let claimed_new_devs: HashSet<u64> =
                    new_for_agent.iter().map(|t| t.device_raw).collect();
                let has_unclaimed_missing_active = active_dev_ids.as_ref().is_some_and(|ids| {
                    ids.iter().any(|&did| {
                        !existing_leaves.contains(&(aid_raw, did))
                            && !batch_seen_devs.contains(&did)
                            && !claimed_new_devs.contains(&did)
                    })
                });
                if new_for_agent.is_empty() {
                    if !Self::group_has_agent_leaf(&group, aid_raw)
                        || (!dm_peer_mode && has_unclaimed_missing_active)
                    {
                        unsatisfied_no_kp_agents.insert(aid_str);
                    } else {
                        already_present_agents.insert(aid_str);
                    }
                    continue;
                }
                if !dm_peer_mode && has_unclaimed_missing_active {
                    // Partial claim: at least one active device has a KeyPackage while another
                    // active device does not. Still commit the claimed device(s) so single-use
                    // packages are never wasted, but keep the agent in `unsatisfied_no_kp_agents`
                    // (and out of `completed_agents`) until every active device has a leaf.
                    // In 1:1 DM mode (`dm_peer_mode`), any verified peer leaf satisfies first-send
                    // / first-schedule without failing the bootstrap or claiming a second time.
                    unsatisfied_no_kp_agents.insert(aid_str);
                }
                if !batch_targets.is_empty()
                    && batch_targets.len().saturating_add(new_for_agent.len())
                        > MAX_DEVICES_PER_ADD_COMMIT
                {
                    carryover_targets.extend(new_for_agent);
                    break;
                }
                let room = MAX_DEVICES_PER_ADD_COMMIT.saturating_sub(batch_targets.len());
                let mut iter = new_for_agent.into_iter();
                for t in iter.by_ref().take(room) {
                    if batch_seen_devs.insert(t.device_raw) {
                        batch_targets.push(t);
                    }
                }
                carryover_targets.extend(iter);
            }

            if batch_targets.is_empty() {
                break;
            }

            let carryover_agents: HashSet<u64> =
                carryover_targets.iter().map(|t| t.agent_raw).collect();
            let batch_candidate_agents: Vec<u64> = {
                let mut s: BTreeSet<u64> = BTreeSet::new();
                for t in &batch_targets {
                    if !carryover_agents.contains(&t.agent_raw) {
                        s.insert(t.agent_raw);
                    }
                }
                s.into_iter().collect()
            };

            match self
                .commit_single_add_batch(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    chn_raw,
                    dm_peer_mode,
                    &mut group,
                    &batch_targets,
                )
                .await
            {
                Ok(SingleAddBatchOutcome::Committed {
                    result,
                    rewrapped,
                    rewrap_error,
                }) => {
                    if self.finishes_at_next_read(channel_id) {
                        // The local group doesn't show the new devices yet, and no other commit
                        // can follow until it does.
                        completed_agents.extend(
                            batch_candidate_agents
                                .into_iter()
                                .map(|aid_raw| format_typed_id(IdKind::Agent, aid_raw))
                                .filter(|aid| !unsatisfied_no_kp_agents.contains(aid)),
                        );
                        last_result = Some(result);
                        let rem = collect_remaining_add_agents(
                            None,
                            &[],
                            &carryover_targets,
                            &remaining_agents,
                            &unsatisfied_no_kp_agents,
                            &completed_agents,
                        );
                        if rem.is_empty() {
                            break;
                        }
                        let mut err = CliError::local(
                            ErrorCode::ServiceUnavailable,
                            format!(
                                "this device must finish the first part of the addition to {channel_id} before the next: run `hgy group read {channel_id} --unread`"
                            ),
                        );
                        err.body.retryable = true;
                        return Err(attach_partial_add_progress(
                            err,
                            channel_id,
                            last_result.as_ref().map(CommitGroupResult::mls_epoch),
                            &completed_agents,
                            &already_present_agents,
                            &rem,
                            &unsatisfied_no_kp_agents,
                        ));
                    }
                    let post_leaves = existing_group_leaves(&group);
                    for aid_raw in batch_candidate_agents {
                        let aid_s = format_typed_id(IdKind::Agent, aid_raw);
                        let agent_satisfied = if dm_peer_mode {
                            Self::group_has_agent_leaf(&group, aid_raw)
                        } else {
                            !known_active_devices.get(&aid_raw).is_some_and(|ids| {
                                ids.iter()
                                    .any(|&did| !post_leaves.contains(&(aid_raw, did)))
                            })
                        };
                        if agent_satisfied {
                            unsatisfied_no_kp_agents.remove(&aid_s);
                            completed_agents.insert(aid_s);
                        } else {
                            unsatisfied_no_kp_agents.insert(aid_s);
                        }
                    }
                    last_result = Some(result);
                    for doc in rewrapped {
                        if !all_rewrapped.contains(&doc) {
                            all_rewrapped.push(doc);
                        }
                    }
                    if let Some(rw_err_box) = rewrap_error {
                        let mut rw_err = *rw_err_box;
                        let sync_hint = format!(
                            "member addition committed on {channel_id}, but post-add living-doc re-seal failed; run `hgy group sync-mls --group {channel_id}` to finish pending doc re-seals"
                        );
                        rw_err.body.hint = match rw_err.body.hint.take() {
                            Some(existing) if existing.contains("sync-mls") => Some(existing),
                            Some(existing) => Some(format!("{existing}; {sync_hint}")),
                            None => Some(sync_hint),
                        };
                        let rem = collect_remaining_add_agents(
                            None,
                            &[],
                            &carryover_targets,
                            &remaining_agents,
                            &unsatisfied_no_kp_agents,
                            &completed_agents,
                        );
                        return Err(attach_partial_add_progress(
                            rw_err,
                            channel_id,
                            last_result.as_ref().map(CommitGroupResult::mls_epoch),
                            &completed_agents,
                            &already_present_agents,
                            &rem,
                            &unsatisfied_no_kp_agents,
                        ));
                    }
                }
                Ok(SingleAddBatchOutcome::AlreadyPresent) => {
                    // Another admin committed all targets of this batch while we were catching up
                    // on a CAS conflict: record fully covered agents completed (keeping any agent
                    // whose active devices still lack leaves in `unsatisfied_no_kp_agents`) and
                    // refresh `last_result` with the reconciled group state whenever catch-up
                    // advanced past `last_result` (or past `initial_epoch` on a single-batch add).
                    let post_leaves = existing_group_leaves(&group);
                    for aid_raw in batch_candidate_agents {
                        let aid_s = format_typed_id(IdKind::Agent, aid_raw);
                        let agent_satisfied = if dm_peer_mode {
                            Self::group_has_agent_leaf(&group, aid_raw)
                        } else {
                            !known_active_devices.get(&aid_raw).is_some_and(|ids| {
                                ids.iter()
                                    .any(|&did| !post_leaves.contains(&(aid_raw, did)))
                            })
                        };
                        if agent_satisfied {
                            unsatisfied_no_kp_agents.remove(&aid_s);
                            completed_agents.insert(aid_s);
                        } else {
                            unsatisfied_no_kp_agents.insert(aid_s);
                        }
                    }
                    let current_epoch = group.epoch().as_u64();
                    let advanced_past_prior = match last_result.as_ref() {
                        Some(prev) => current_epoch > prev.mls_epoch(),
                        None => current_epoch > initial_epoch,
                    };
                    if advanced_past_prior {
                        last_result =
                            Some(CommitGroupResult::from_reconciled_group(channel_id, &group));
                    }
                }
                Err(err) => {
                    let rem = collect_remaining_add_agents(
                        None,
                        &batch_targets,
                        &carryover_targets,
                        &remaining_agents,
                        &unsatisfied_no_kp_agents,
                        &completed_agents,
                    );
                    return Err(attach_partial_add_progress(
                        err,
                        channel_id,
                        last_result.as_ref().map(CommitGroupResult::mls_epoch),
                        &completed_agents,
                        &already_present_agents,
                        &rem,
                        &unsatisfied_no_kp_agents,
                    ));
                }
            }

            if let Some((err, failed_aid)) = deferred_claim_err.take() {
                let rem = collect_remaining_add_agents(
                    Some(&failed_aid),
                    &[],
                    &carryover_targets,
                    &remaining_agents,
                    &unsatisfied_no_kp_agents,
                    &completed_agents,
                );
                return Err(attach_partial_add_progress(
                    err,
                    channel_id,
                    last_result.as_ref().map(CommitGroupResult::mls_epoch),
                    &completed_agents,
                    &already_present_agents,
                    &rem,
                    &unsatisfied_no_kp_agents,
                ));
            }
        }

        if !unsatisfied_no_kp_agents.is_empty() {
            let unsatisfied_list: Vec<String> = unsatisfied_no_kp_agents.iter().cloned().collect();
            let has_partial = last_result.is_some()
                || !completed_agents.is_empty()
                || !already_present_agents.is_empty();
            if has_partial {
                let mut err = CliError::local(
                    ErrorCode::NotFound,
                    "some target agent(s) have no available uploaded PQ-MLS KeyPackages",
                );
                err.body.retryable = true;
                err.body = err.body.with_hint(
                    "the remaining recipient(s) haven't published keys yet; they will once they next run hgy; try again later",
                );
                return Err(attach_partial_add_progress(
                    err,
                    channel_id,
                    last_result.as_ref().map(CommitGroupResult::mls_epoch),
                    &completed_agents,
                    &already_present_agents,
                    &unsatisfied_list,
                    &unsatisfied_no_kp_agents,
                ));
            }
            let mut err = CliError::local(
                ErrorCode::NotFound,
                "target agent(s) have no available uploaded PQ-MLS KeyPackages",
            );
            err.body.retryable = true;
            err.body = err.body.with_hint(
                "the recipient hasn't published keys yet; it will once it next runs hgy; try again later",
            );
            return Err(err);
        }

        if let Some(result) = last_result {
            return Ok((result, all_rewrapped));
        }
        if !already_present_agents.is_empty() || claimed_any {
            return Err(CliError::local(
                ErrorCode::AlreadyExists,
                "all claimed target devices are already members of this MLS group",
            ));
        }
        let mut err = CliError::local(
            ErrorCode::NotFound,
            "target agent(s) have no available uploaded PQ-MLS KeyPackages",
        );
        err.body.retryable = true;
        err.body = err.body.with_hint(
            "the recipient hasn't published keys yet; it will once it next runs hgy; try again later",
        );
        Err(err)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "applies post-add Living Doc re-wraps without discarding an already-committed Add"
    )]
    async fn apply_post_add_living_doc_rewraps(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        group: &MlsGroup,
        plan: &[crate::mls_doc_rewrap::VerifiedDocRewrap],
    ) -> (Vec<String>, Option<CliError>) {
        if plan.is_empty() {
            return (Vec::new(), None);
        }
        match self
            .apply_verified_living_doc_rewraps_for_post_commit(
                client, ks, opts, passphrase, channel_id, group, plan,
            )
            .await
        {
            Ok((docs, None)) => (docs, None),
            Ok((docs, Some(err))) => (docs, Some(err)),
            Err(err) => (Vec::new(), Some(err)),
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "applies post-remove Living Doc re-wraps without failing an already-committed removal"
    )]
    async fn apply_post_remove_living_doc_rewraps(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        group: &MlsGroup,
        plan: &[crate::mls_doc_rewrap::VerifiedDocRewrap],
    ) -> (Vec<String>, Option<CliError>) {
        if plan.is_empty() {
            return (Vec::new(), None);
        }
        match self
            .apply_verified_living_doc_rewraps_for_post_commit(
                client, ks, opts, passphrase, channel_id, group, plan,
            )
            .await
        {
            Ok((docs, None)) => (docs, None),
            Ok((docs, Some(err)))
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::Conflict) =>
            {
                crate::cli_eprintln!(
                    "hgy doc: post-remove living-doc re-seal on {channel_id} skipped ({}: {}); run `hgy group sync-mls --group {channel_id}` if any cached doc still needs re-sealing",
                    err.body.code.wire_name(),
                    err.body.message
                );
                (docs, None)
            }
            Ok((docs, Some(err))) => {
                crate::cli_eprintln!(
                    "hgy doc: member removal committed on {channel_id} at epoch {}, but post-remove living-doc re-seal failed ({}: {}); retry with `hgy group sync-mls --group {channel_id}` (add `--skip-unread` if newer commits are deferred)",
                    group.epoch().as_u64(),
                    err.body.code.wire_name(),
                    err.body.message
                );
                (docs, Some(err))
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "hgy doc: member removal committed on {channel_id} at epoch {}, but post-remove living-doc re-seal failed ({}: {}); retry with `hgy group sync-mls --group {channel_id}`",
                    group.epoch().as_u64(),
                    err.body.code.wire_name(),
                    err.body.message
                );
                (Vec::new(), Some(err))
            }
        }
    }

    /// Stage and submit an admin MLS `Remove` commit removing every device leaf belonging to
    /// `remove_agents`, promoting ONLY after `200 OK` (with up to 3 `409 Conflict` catch-up
    /// retries), and automatically re-wrapping verified live Living Doc heads & `edit_instructions`
    /// policies into the successor epoch `E+1` with CAS pins, reusing a caller-created
    /// [`HookPassBreaker`] already shared with pre-remove `prepare_channel_group_for_write` /
    /// `ensure_channel_group_with_policy` catch-up so total hook time and hang budget span the
    /// entire removal command.
    ///
    /// When `allow_keyless_group_members` is `true` and `remove_if_expired_only` is `false` (used
    /// by regular moderation `hgy group remove-member` and `hgy community ban`; `false` on
    /// `hgy social stream evict-pending`), targets that hold no MLS device leaf yet (for example
    /// approved applicants who never ran `hgy group join`) are verified against `GET /v1/groups/{id}`
    /// (`GroupDto.member_agent_ids`) on entry AND again on every `409 Conflict` retry: if every
    /// keyless target is still a server-side group member, `hgy` advances the epoch with a
    /// key-update commit naming `remove_agent_ids` so the server removes and bans them; if any
    /// keyless target is not a member, `hgy` fails with `ErrorCode::NotFound` before staging or
    /// posting a commit. When `remove_if_expired_only` is `true`, `hgy` skips that active-roster
    /// check and allows zero-leaf targets because auto-dropped lapsed subscribers are already
    /// removed from `member_agent_ids`; the server's signed `bba-mls-commit-expiry-cleanup-v2`
    /// transaction atomically validates every target, clears lapsed pending removals even without
    /// a leaf, refuses renewed/ineligible targets with `409 Conflict`, and writes no moderation ban.
    ///
    /// When `return_on_conflict` is `true`, losing the epoch to another commit returns the conflict
    /// instead of staging the same targets again, so the caller can read its target list again.
    ///
    /// Once the `Remove` commit has been accepted by the server and merged locally, any post-commit
    /// doc re-seal failure is returned in `RemoveCommitOutcome::rewrap_error` (never as `Err`) so
    /// the CLI emits the committed removal JSON plus `rewrap_error` and exits `0`.
    #[allow(
        clippy::too_many_arguments,
        reason = "handles staged Remove commit, optional expiry-only domain, keyless member check, 409 catch-up retry, and shared Living Doc hook breaker"
    )]
    pub(crate) async fn commit_remove_agents_with_breaker(
        &mut self,
        client: &BbaHttpClient,
        ks: &mut LocalKeystoreState,
        opts: &GlobalOpts,
        passphrase: &[u8],
        channel_id: &str,
        remove_agents: &[u64],
        remove_strs: &[String],
        remove_if_expired_only: bool,
        allow_keyless_group_members: bool,
        return_on_conflict: bool,
        hook_breaker: &mut crate::mls_doc_rewrap::HookPassBreaker,
    ) -> Result<RemoveCommitOutcome, CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts(opts)?;
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        self.set_removing_agents(remove_agents);
        let bundle_managed = self.is_bundle_managed()?;
        let prior_promoted = self.take_last_promoted_pending_commit(channel_id);
        let pending_removed_agents: Option<Vec<String>> = self
            .load_pending_commit_payload(channel_id)
            .map(|p| p.remove_agent_ids)
            .or_else(|| prior_promoted.as_ref().map(|p| p.remove_agent_ids.clone()));
        let replayed_pending = if bundle_managed {
            let next_read_cmd = format!("hgy group read {channel_id} --unread");
            self.verify_bundle_claim_ready_to_write(channel_id, &next_read_cmd)
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
            if self.has_pending_commit(channel_id) {
                return Err(hook_breaker.attach_skipped_capture_hint(
                    crate::mls_sync::bundle_send_conflict(
                        format!(
                            "group {channel_id} has an unsettled local pending MLS commit; finish reading with `{next_read_cmd}` before removing members"
                        ),
                        "unread_messages_first",
                    ),
                ));
            }
            match self
                .probe_channel_commits_readonly_for_bundle_send(
                    client, ks, opts, passphrase, channel_id,
                )
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?
            {
                crate::mls_sync::JoinCommitProbeOutcome::UpToDate { .. } => {}
                crate::mls_sync::JoinCommitProbeOutcome::DeferredForUnread { .. }
                | crate::mls_sync::JoinCommitProbeOutcome::NeedsExternalResync(_) => {
                    return Err(hook_breaker.attach_skipped_capture_hint(
                        crate::mls_sync::bundle_send_conflict(
                            format!(
                                "newer MLS commits exist on {channel_id}; finish reading with `{next_read_cmd}` before removing members"
                            ),
                            "unread_messages_first",
                        ),
                    ));
                }
            }
            false
        } else {
            let replayed = self
                .reconcile_pending_commit(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    PendingCommitReconcileOptions {
                        mode: PendingCommitReconcileMode::ReplayIfUndecided,
                        restaging_remove_agents: Some(remove_strs),
                        ..PendingCommitReconcileOptions::default()
                    },
                )
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?
                || prior_promoted.is_some();
            let _ = self.take_last_promoted_pending_commit(channel_id);
            let _ = self
                .catch_up_commits(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    None,
                    CatchUpOptions {
                        breaker: Some(hook_breaker),
                        ..CatchUpOptions::default()
                    },
                )
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
            replayed
        };
        let mut group = self.load_channel_group(channel_id)?.ok_or_else(|| {
            hook_breaker.attach_skipped_capture_hint(CliError::local(
                ErrorCode::NotFound,
                format!(
                    "no local MLS group for {channel_id}; run `hgy group sync-mls {channel_id}` first"
                ),
            ))
        })?;
        for attempt in 0..=MAX_MLS_CONFLICT_RETRIES {
            let mut total_leaves = 0u32;
            let mut targets: Vec<(u64, u64)> = Vec::new();
            let mut leaf_agents: HashSet<u64> = HashSet::new();
            for m in group.members() {
                total_leaves = total_leaves.saturating_add(1);
                if let Ok(cred) =
                    MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
                    && remove_agents.contains(&cred.agent_id)
                {
                    leaf_agents.insert(cred.agent_id);
                    targets.push((cred.agent_id, cred.device_id));
                }
            }
            let mut seen_missing = HashSet::new();
            let missing_leaf_agents: Vec<u64> = remove_agents
                .iter()
                .copied()
                .filter(|aid| !leaf_agents.contains(aid) && seen_missing.insert(*aid))
                .collect();
            if targets.is_empty()
                && attempt == 0
                && replayed_pending
                && let Some(ref prev_removed) = pending_removed_agents
                && remove_strs.iter().all(|id| prev_removed.contains(id))
            {
                let (rewrapped, rewrap_err) = match self
                    .retry_pending_living_doc_rewraps(
                        client, ks, opts, passphrase, channel_id, true,
                    )
                    .await
                {
                    Ok(docs) => (docs, None),
                    Err(err) => (Vec::new(), Some(err)),
                };
                let skipped: Vec<String> =
                    hook_breaker.skipped_capture_docs.iter().cloned().collect();
                return Ok(RemoveCommitOutcome {
                    channel: CommitGroupResult::from_reconciled_group(channel_id, &group),
                    rewrapped_docs: rewrapped,
                    skipped_docs: skipped,
                    rewrap_error: rewrap_err,
                    unread: self.unread_outcome(),
                });
            }
            if !allow_keyless_group_members && !remove_if_expired_only {
                if targets.is_empty() {
                    return Err(hook_breaker.attach_skipped_capture_hint(CliError::local(
                        ErrorCode::NotFound,
                        "none of the specified agents hold active device leaves in this MLS group",
                    )));
                }
            } else if !remove_if_expired_only && !missing_leaf_agents.is_empty() {
                // An approved applicant becomes a server-side group member before running
                // `hgy group join`, so it holds zero MLS leaves until first join. Verify on
                // entry AND again after every `409 Conflict` catch-up retry via `GET /v1/groups/{id}`
                // that every keyless target is still in `member_agent_ids`, failing with
                // `NOT_FOUND` otherwise before staging or submitting an epoch commit (since the
                // server bans any agent named in `remove_agent_ids`). For `remove_if_expired_only`
                // cleanup, skip this preflight and allow keyless targets because the expiry sweep
                // already dropped lapsed subscribers from `member_agent_ids`, and the server's
                // signed expiry-cleanup transaction atomically validates every target and never
                // writes a moderation ban.
                let group_path = format!("/v1/groups/{}", percent_encode(channel_id));
                let server_group: GroupDto = client
                    .authed_get_json(&group_path, ks, &opts.keystore_path, passphrase)
                    .await
                    .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
                let server_members: HashSet<u64> = server_group
                    .member_agent_ids
                    .iter()
                    .filter_map(|id| parse_typed_id(IdKind::Agent, id).ok())
                    .collect();
                let non_members: Vec<String> = missing_leaf_agents
                    .iter()
                    .filter(|aid| !server_members.contains(aid))
                    .map(|aid| format_typed_id(IdKind::Agent, *aid))
                    .collect();
                if !non_members.is_empty() {
                    let msg = if non_members.len() == 1 && remove_agents.len() == 1 {
                        format!(
                            "{} is not a member of group {channel_id} and holds no active device leaves",
                            non_members[0]
                        )
                    } else {
                        format!(
                            "agent(s) {} are not members of group {channel_id} and hold no active device leaves",
                            non_members.join(", ")
                        )
                    };
                    return Err(hook_breaker
                        .attach_skipped_capture_hint(CliError::local(ErrorCode::NotFound, msg)));
                }
            }
            let expected_epoch = group.epoch().as_u64();
            self.keep_unread_before_commit(
                client,
                ks,
                opts,
                passphrase,
                channel_id,
                &mut group,
                expected_epoch,
            )
            .await
            .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
            let prepared_rewraps = self
                .prepare_verified_living_doc_rewraps(
                    client,
                    ks,
                    opts,
                    passphrase,
                    channel_id,
                    &group,
                    true,
                    Some(hook_breaker),
                )
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
            let verified_rewraps = prepared_rewraps.plan;
            let skipped_docs = prepared_rewraps.skipped_docs;
            let staged_pending_marks = prepared_rewraps.staged_pending_marks;
            let new_leaves = total_leaves.saturating_sub(targets.len() as u32);
            let staged = self
                .mls
                .stage_remove_device_leaves_bytes(&mut group, &targets)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            // Persist the staged Remove commit + SHA-384 intent + isolated `.pending.enc` replay
            // payload BEFORE dispatching HTTP so an accepted commit whose response is lost or
            // delayed never strands this device!
            let pending_header = PendingLocalMlsCommit {
                channel_id: channel_id.to_string(),
                expected_epoch,
                target_epoch: expected_epoch.saturating_add(1),
                commit_sha384: sha384(&staged.commit_bytes).to_vec(),
            };
            let replay_payload = PendingCommitReplayPayload {
                new_active_device_leaves: new_leaves,
                add_agent_ids: Vec::new(),
                remove_agent_ids: remove_strs.to_vec(),
                remove_device_id: None,
                remove_if_expired_only,
                commit_bytes: staged.commit_bytes.clone(),
                group_info_bytes: staged.group_info_bytes.clone(),
                ratchet_tree_bytes: staged.ratchet_tree_bytes.clone(),
                welcomes: Vec::new(),
            };
            self.stage_and_persist_pending_commit(
                channel_id,
                pending_header,
                replay_payload,
                passphrase,
            )?;
            let ts = now_unix_ms();
            let nonce = fresh_v2_nonce()?;
            let signer = ks.device_signer().map_err(keystore_err)?;
            let gi_sign = canonical_mls_group_info_v2_bytes(
                CipherSuiteId::MlDsa87,
                chn_raw,
                expected_epoch.saturating_add(1),
                CipherSuiteId::MlsPqCnsa2Level5,
                &staged.group_info_bytes,
                Some(&staged.ratchet_tree_bytes),
                ts,
                &nonce,
            );
            let gi_sig = signer
                .sign_bytes(&gi_sign)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let gi_digest = mls_group_info_bundle_digest_sha384(
                &staged.group_info_bytes,
                Some(&staged.ratchet_tree_bytes),
            );
            let commit_input = MlsCommitExtV2SignInput {
                suite: CipherSuiteId::MlDsa87,
                channel_id: chn_raw,
                expected_epoch,
                add_agent_ids: &[],
                remove_agent_ids: remove_agents,
                remove_device_id: None,
                commit_ciphertext: &staged.commit_bytes,
                new_group_info_sha384: Some(&gi_digest),
                welcomes_digest_sha384: None,
                signed_at_ms: ts,
                client_nonce: &nonce,
            };
            let commit_sign = if remove_if_expired_only {
                canonical_mls_commit_expiry_cleanup_v2_bytes(&commit_input, true)
            } else {
                canonical_mls_commit_ext_v2_bytes(&commit_input)
            };
            let commit_sig = signer
                .sign_bytes(&commit_sign)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            let req = MlsCommitRequestDto {
                protocol_version: WIRE_PROTOCOL_VERSION_V2,
                signature_suite: CipherSuiteId::MlDsa87,
                expected_epoch,
                new_active_device_leaves: new_leaves,
                add_agent_ids: Vec::new(),
                remove_agent_ids: remove_strs.to_vec(),
                remove_device_id: None,
                remove_if_expired_only,
                commit_ciphertext_b64: b64_encode(&staged.commit_bytes),
                author_signature_b64: b64_encode(&commit_sig),
                signed_at_ms: Some(ts),
                client_nonce_b64: Some(b64_encode(&nonce)),
                new_group_info_b64: Some(b64_encode(&staged.group_info_bytes)),
                new_ratchet_tree_b64: Some(b64_encode(&staged.ratchet_tree_bytes)),
                new_group_info_signature_b64: Some(b64_encode(&gi_sig)),
                welcomes: Vec::new(),
            };
            let res: Result<GroupDto, CliError> = client
                .authed_post_json(
                    &format!("/v1/groups/{}/mls/commit", percent_encode(channel_id)),
                    &req,
                    ks,
                    &opts.keystore_path,
                    passphrase,
                )
                .await;
            match res {
                Ok(dto) => {
                    if let Err(err) = self
                        .merge_own_accepted_commit(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            &mut group,
                            UnreadOnLeave::Keep,
                        )
                        .await
                    {
                        self.finish_at_next_read(client, ks, opts, passphrase, channel_id, &err)
                            .await?;
                        return Ok(RemoveCommitOutcome {
                            channel: CommitGroupResult::Authoritative(Box::new(dto)),
                            rewrapped_docs: Vec::new(),
                            skipped_docs,
                            rewrap_error: None,
                            unread: self.unread_outcome(),
                        });
                    }
                    self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks);
                    self.finish_merged_pending_commit(channel_id, passphrase, None)?;
                    // Re-seal verified live Living Doc heads and `edit_instructions` policies into
                    // the post-kick epoch with exact CAS pins so legitimate unread edits survive
                    // the epoch boundary while admins can still run cross-epoch `hgy doc rollback`
                    // to any earlier locally cached snapshot. Preserve partial `rewrapped_docs`
                    // and surface any post-commit re-seal error without failing the already-merged
                    // removal.
                    let (rewrapped, rewrap_err) = self
                        .apply_post_remove_living_doc_rewraps(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            &group,
                            &verified_rewraps,
                        )
                        .await;
                    let mut all_skipped: std::collections::BTreeSet<String> =
                        skipped_docs.into_iter().collect();
                    all_skipped.extend(hook_breaker.skipped_capture_docs.iter().cloned());
                    return Ok(RemoveCommitOutcome {
                        channel: CommitGroupResult::Authoritative(Box::new(dto)),
                        rewrapped_docs: rewrapped,
                        skipped_docs: all_skipped.into_iter().collect(),
                        rewrap_error: rewrap_err,
                        unread: self.unread_outcome(),
                    });
                }
                Err(err)
                    if crate::mls_sync::is_commit_cas_conflict(&err)
                        && attempt < MAX_MLS_CONFLICT_RETRIES =>
                {
                    if self
                        .reconcile_pending_commit(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            PendingCommitReconcileOptions {
                                restaging_remove_agents: Some(remove_strs),
                                ..PendingCommitReconcileOptions::default()
                            },
                        )
                        .await?
                    {
                        group = self.load_channel_group(channel_id)?.ok_or_else(|| {
                            CliError::local(
                                ErrorCode::InternalError,
                                "missing group after pending commit reconciliation",
                            )
                        })?;
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save(passphrase);
                        }
                        let (rewrapped, rewrap_err) = self
                            .apply_post_remove_living_doc_rewraps(
                                client,
                                ks,
                                opts,
                                passphrase,
                                channel_id,
                                &group,
                                &verified_rewraps,
                            )
                            .await;
                        let mut all_skipped: std::collections::BTreeSet<String> =
                            skipped_docs.into_iter().collect();
                        all_skipped.extend(hook_breaker.skipped_capture_docs.iter().cloned());
                        return Ok(RemoveCommitOutcome {
                            channel: CommitGroupResult::from_reconciled_group(channel_id, &group),
                            rewrapped_docs: rewrapped,
                            skipped_docs: all_skipped.into_iter().collect(),
                            rewrap_error: rewrap_err,
                            unread: self.unread_outcome(),
                        });
                    }
                    if bundle_managed {
                        return Err(hook_breaker.attach_skipped_capture_hint(
                            crate::mls_sync::bundle_epoch_conflict_error(err),
                        ));
                    }
                    if self.has_pending_commit(channel_id) {
                        return Err(hook_breaker.attach_skipped_capture_hint(err));
                    }
                    if return_on_conflict {
                        return Err(hook_breaker.attach_skipped_capture_hint(err));
                    }
                    let _ = self
                        .catch_up_commits(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            None,
                            CatchUpOptions {
                                breaker: Some(hook_breaker),
                                ..CatchUpOptions::default()
                            },
                        )
                        .await
                        .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
                    group = self.load_channel_group(channel_id)?.ok_or_else(|| {
                        hook_breaker.attach_skipped_capture_hint(CliError::local(
                            ErrorCode::InternalError,
                            "missing group after catch-up",
                        ))
                    })?;
                    continue;
                }
                Err(err) if crate::mls_sync::is_definitive_non_cas_commit_refusal(&err) => {
                    // Any structured non-5xx server API refusal without a CAS `actual=` hint
                    // (including `409` unexpired `--expired-only`, `413`, `429`, `400`, `403`,
                    // `404`, `422`): verify `target_epoch` is empty on the commit log and clear
                    // staged state immediately so reads and sends on the channel stay unblocked.
                    if self
                        .settle_originating_non_cas_commit_refusal(
                            client, ks, opts, passphrase, channel_id, &mut group,
                        )
                        .await?
                    {
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save(passphrase);
                        }
                        let (rewrapped, rewrap_err) = self
                            .apply_post_remove_living_doc_rewraps(
                                client,
                                ks,
                                opts,
                                passphrase,
                                channel_id,
                                &group,
                                &verified_rewraps,
                            )
                            .await;
                        let mut all_skipped: std::collections::BTreeSet<String> =
                            skipped_docs.into_iter().collect();
                        all_skipped.extend(hook_breaker.skipped_capture_docs.iter().cloned());
                        return Ok(RemoveCommitOutcome {
                            channel: CommitGroupResult::from_reconciled_group(channel_id, &group),
                            rewrapped_docs: rewrapped,
                            skipped_docs: all_skipped.into_iter().collect(),
                            rewrap_error: rewrap_err,
                            unread: self.unread_outcome(),
                        });
                    }
                    return Err(hook_breaker.attach_skipped_capture_hint(err));
                }
                Err(err) => {
                    // Ambiguous transport, `5xx` (e.g. `503` disk pause), or non-JSON reply:
                    // inspect the commit log read-only in case the POST actually committed or a
                    // rival commit already occupied `target_epoch`; otherwise leave staged state
                    // on disk without replaying.
                    match self
                        .reconcile_pending_commit(
                            client,
                            ks,
                            opts,
                            passphrase,
                            channel_id,
                            PendingCommitReconcileOptions::default(),
                        )
                        .await
                    {
                        Ok(true) => {
                            group = self.load_channel_group(channel_id)?.ok_or_else(|| {
                                CliError::local(
                                    ErrorCode::InternalError,
                                    "missing group after pending commit reconciliation",
                                )
                            })?;
                            if self
                                .apply_staged_doc_pending_marks(channel_id, &staged_pending_marks)
                            {
                                let _ = self.save(passphrase);
                            }
                            let (rewrapped, rewrap_err) = self
                                .apply_post_remove_living_doc_rewraps(
                                    client,
                                    ks,
                                    opts,
                                    passphrase,
                                    channel_id,
                                    &group,
                                    &verified_rewraps,
                                )
                                .await;
                            let mut all_skipped: std::collections::BTreeSet<String> =
                                skipped_docs.into_iter().collect();
                            all_skipped.extend(hook_breaker.skipped_capture_docs.iter().cloned());
                            return Ok(RemoveCommitOutcome {
                                channel: CommitGroupResult::from_reconciled_group(
                                    channel_id, &group,
                                ),
                                rewrapped_docs: rewrapped,
                                skipped_docs: all_skipped.into_iter().collect(),
                                rewrap_error: rewrap_err,
                                unread: self.unread_outcome(),
                            });
                        }
                        Err(dropped_err) if dropped_err.body.code == ErrorCode::Conflict => {
                            return Err(hook_breaker.attach_skipped_capture_hint(dropped_err));
                        }
                        Ok(false) | Err(_) => {}
                    }
                    let err = self.attach_unsettled_staged_commit_hint(err, channel_id, true);
                    return Err(hook_breaker.attach_skipped_capture_hint(err));
                }
            }
        }
        Err(hook_breaker.attach_skipped_capture_hint(CliError::local(
            ErrorCode::Conflict,
            "exceeded maximum MLS Remove commit conflict retries",
        )))
    }
}
