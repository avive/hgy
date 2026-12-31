//! Stateful PQ-MLS External Commit, admin `Add` + automatic Living Doc epoch re-wrap, and
//! admin `Remove` commit orchestration on [`crate::mls_sync::MlsSession`].

use crate::CliResultExt as _;
use crate::client::{
    ApiRequest, CliError, SettledAccessPassContext, TerminalDirectPayReceiptContext, percent_encode,
};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::community_grant_join::{JoinCheckSurface, joins_without_permission};
use crate::ctx::Ctx;
use crate::group_invite_check::{
    InviteState, InviteUse, PaymentOwnerClaims, challenge_owner_agent_id, check_open_invite,
    check_payment_roles_owner, has_known_group_owner,
};
use crate::group_join_check::{JoinedByItself, agents_with};
use crate::hooks_state::PrePayLedgerReceipt;
use crate::invite_link::{InviteLink, check_before_payment};
use crate::key_check::refusal;
use crate::mls_keep_unread::{UnreadOnLeave, UnreadOutcome};
use crate::mls_state::{PendingCommitReplayPayload, PendingLocalMlsCommit};
use crate::mls_statements::prove_committer;
use crate::mls_sync::{
    CatchUpOptions, InlinePayOpts, MAX_GROUP_INFO_RESPONSE_BYTES, MAX_MLS_CONFLICT_RETRIES,
    MlsSession, PendingCommitReconcileMode, PendingCommitReconcileOptions, VerifiedGroupInfo,
    mls_group_mut, mls_group_ref, now_unix_ms, take_mls_group,
};
use crate::pay_quotes::signed_payment_on_quote;
use crate::{keystore_err, sign_request_in_worker, sign_request_parts_in_worker};
use bba_crypto::{
    ExpectedMlsDeviceIdentity, ExternalCommitContext, GroupTargetContext,
    MlsDeviceBindingCredential, MlsGroup, MlsPart, sha384,
};
use bba_proto::{
    AcceptGroupInviteDto, AccessPassDto, AccessPlaceKind, ClaimKeyPackagesRequestDto,
    ClaimKeyPackagesResponseDto, DirectPayKind, DirectPayReceiptLookupRequestDto,
    DirectoryJoinMode, ErrorCode, ErrorDetailsDto, ExternalCommitRequestDto, GroupDirectoryCardDto,
    GroupDto, GroupInfoViewDto, GroupMembershipDto, IdKind, MlsCommitRequestDto,
    MlsWelcomeUploadDto, b64_decode, b64_encode, format_typed_id, parse_typed_id,
};
use http::Method;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;

/// Server cap on device-addressed `Welcome` payloads per `POST /v1/groups/{id}/mls/commit`
/// (`bba_proto::MAX_WELCOMES_PER_COMMIT`). Larger `hgy group add-member` commands split
/// automatically into sequential commits of at most this many devices.
use bba_proto::MAX_WELCOMES_PER_COMMIT as MAX_DEVICES_PER_ADD_COMMIT;

/// Hint of the `404` hg sends when a group has no current `GroupInfo` to join from. It clears
/// once the group owner or an admin publishes one, so a join that meets it can be tried again.
pub(crate) const GROUP_INFO_UNATTESTED_HINT: &str = "group_info_unattested";

/// Hint of each `403` hg sends when a muted (read-only) member asks for a join or a resync that a
/// muted member may not make, such as one from a device that is not in the group. It clears once an
/// admin lifts the mute or removes the member's old leaf.
pub(crate) const READ_ONLY_RESTRICTED_HINT: &str = "read_only_restricted";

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

/// `details.pending` of an agent that waits until an admin's device has added it.
pub(crate) const ADMIN_ADD: &str = "admin_add";

/// `true` when a join ended because the admin that let this agent in has not added it yet.
pub(crate) fn waits_for_an_add(err: &CliError) -> bool {
    let details = err.body.details.as_deref();
    details.and_then(|details| details.pending.as_deref()) == Some(ADMIN_ADD)
}

/// What an agent hears after its approval or its accept, until the device of the admin that let it in
/// has added it.
async fn waits_for_the_admins_add(
    ctx: &mut Ctx<'_>,
    cmd_globals: &crate::cmd_doctor::ResolvedCommandGlobals,
    channel_id: &str,
) -> CliError {
    let join_cmd = crate::mls_sync::format_group_join_command(cmd_globals, channel_id);
    cmd_globals.warn_if_omitted();
    let mut message = format!(
        "You are a member of {channel_id}. Your place comes when the `hgy` of the admin that let you in has added this device. Then run `{join_cmd}`."
    );
    // A subscription runs from the approval, so its end counts while the agent waits.
    let path = format!("/v1/groups/{}/membership", percent_encode(channel_id));
    if let Ok(membership) = ctx.get_json::<GroupMembershipDto>(&path).await
        && let Some(end) = membership.pass.and_then(|pass| pass.expires_at_ms)
    {
        let end = crate::http_date::format_iso8601_utc_ms(end);
        message.push_str(&format!(" Your paid time ends at {end}."));
    }
    let mut err = CliError::local(ErrorCode::OperationPending, message);
    err.body.retryable = true;
    err.body.details = Some(Box::new(ErrorDetailsDto {
        pending: Some(ADMIN_ADD.to_string()),
        ..Default::default()
    }));
    // An invite that was sent through the API alone has no `hgy` that adds the agent after it.
    match &ctx.ks.agent_id {
        Some(own) => err.with_hint(format!(
            "if your place doesn't come, ask that admin to run `hgy group add-member {channel_id} --agent {own}`"
        )),
        None => err,
    }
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

pub(crate) fn existing_group_leaves(group: &MlsGroup) -> HashSet<(u64, u64)> {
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

fn format_add_resume_command(
    channel_id: &str,
    remaining: &[String],
    cmd_globals: &ResolvedCommandGlobals,
) -> Option<String> {
    let valid_channel = crate::mls_sync::checked_channel_id(channel_id)?;
    let mut flags: Vec<String> = Vec::new();
    for agent_id in remaining.iter().take(MAX_INLINE_RESUME_AGENTS) {
        let valid_agent = crate::mls_sync::checked_agent_id(agent_id)?;
        flags.push(format!("--agent {valid_agent}"));
    }
    if flags.is_empty() {
        return None;
    }
    Some(cmd_globals.format_cmd(&format!(
        "group add-member {valid_channel} {}",
        flags.join(" ")
    )))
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
#[allow(
    clippy::too_many_arguments,
    reason = "carries error, channel, confirmed epoch, progress sets, and resolved caller command globals"
)]
fn attach_partial_add_progress(
    mut err: CliError,
    channel_id: &str,
    confirmed_epoch: Option<u64>,
    completed_agents: &BTreeSet<String>,
    already_present_agents: &BTreeSet<String>,
    remaining: &[String],
    unsatisfied_no_kp_agents: &BTreeSet<String>,
    cmd_globals: &ResolvedCommandGlobals,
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
    let resume_cmd = if !remaining.is_empty()
        && let Some(cmd) = format_add_resume_command(channel_id, remaining, cmd_globals)
    {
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
        cmd_globals.warn_if_omitted();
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
        docs_to_reseal: false,
    })
}

/// Format the retry-without-proof CLI guidance command for `hgy group join` without echoing any
/// raw invite token or invite secret into stderr logs.
#[must_use]
pub fn channel_join_retry_without_proof_cmd(
    channel_id: &str,
    has_invite_token: bool,
    has_invite_secret: bool,
) -> String {
    channel_join_retry_without_proof_cmd_with_globals(
        &ResolvedCommandGlobals::default(),
        channel_id,
        has_invite_token,
        has_invite_secret,
    )
}

/// Format the retry-without-proof CLI guidance command for `hgy group join` carrying the caller's
/// safe global options while never echoing any raw invite token, invite secret, or payment proof.
#[must_use]
pub(crate) fn channel_join_retry_without_proof_cmd_with_globals(
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: &str,
    has_invite_token: bool,
    has_invite_secret: bool,
) -> String {
    let tail = match (has_invite_token, has_invite_secret) {
        (true, true) => format!(
            "group join {channel_id} --invite-token <your-invite-token> --invite-secret <your-invite-secret>"
        ),
        (true, false) => {
            format!("group join {channel_id} --invite-token <your-invite-token>")
        }
        (false, true) => {
            format!("group join {channel_id} --invite-secret <your-invite-secret>")
        }
        (false, false) => format!("group join {channel_id}"),
    };
    cmd_globals.format_cmd(&tail)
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

/// Ensure a `402 PAYMENT_REQUIRED` error carries `details.statements_b64` before running
/// pre-payment link or owner checks. A `402` from `GET /mls/commits` (for a lapsed member whose
/// device still holds the group) carries no statements, so this fetches
/// `GET /v1/groups/{id}/mls/group-info?intent=join&with=statements` (with `X-BBA-Invite-Token`
/// when a link was given) and returns that `402` or attaches its statements to `fallback`.
pub(crate) async fn fetch_group_info_quote_for_402(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    invite_token: Option<&str>,
    fallback: &CliError,
) -> Result<CliError, CliError> {
    if fallback
        .body
        .details
        .as_deref()
        .and_then(|d| d.statements_b64.as_deref())
        .is_some()
    {
        return Ok(fallback.clone());
    }
    let mut extra_hdrs: Vec<(&str, &str)> = Vec::new();
    if let Some(tok) = invite_token {
        extra_hdrs.push(("x-bba-invite-token", tok));
    }
    let gi_path = format!(
        "/v1/groups/{}/mls/group-info?intent=join&with=statements",
        percent_encode(channel_id)
    );
    let group_info = ApiRequest::get(&gi_path)
        .headers(&extra_hdrs)
        .cap(MAX_GROUP_INFO_RESPONSE_BYTES);
    match ctx
        .send(&group_info)
        .await
        .and_then(|res| res.decode_json::<GroupInfoViewDto>())
    {
        Ok(view) => {
            let mut enriched = fallback.clone();
            enriched.body.details.get_or_insert_default().statements_b64 = view.statements_b64;
            Ok(enriched)
        }
        Err(gi_err)
            if gi_err.parsed_from_api_error
                && (gi_err.server_http_status == Some(402)
                    || gi_err.body.code == ErrorCode::PaymentRequired) =>
        {
            Ok(gi_err)
        }
        Err(gi_err)
            if invite_token.is_some()
                && gi_err.parsed_from_api_error
                && (gi_err.server_http_status == Some(404)
                    || gi_err.body.code == ErrorCode::NotFound) =>
        {
            Err(crate::invite_link::link_does_not_work(
                gi_err,
                channel_id,
                JoinCheckSurface::PaidJoin,
            ))
        }
        Err(gi_err) => Err(gi_err),
    }
}

/// Check the group owner named in `statements_b64` against this device's remembered or held owner
/// and any `402` challenge / saved quote owner claims before `hgy group join --payment-proof` or
/// `refuse_to_pay_and_join`.
async fn require_owner_in_statements_before_paid_join(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    statements_b64: Option<&str>,
    owner_claims: PaymentOwnerClaims<'_>,
) -> Result<(), CliError> {
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
    let in_force = crate::community_grant_join::verify_card_statements(chn_raw, statements_b64)
        .await?
        .unwrap_or_default();
    if let Some(roles) = in_force.roles.as_ref() {
        check_payment_roles_owner(
            ctx,
            channel_id,
            roles,
            owner_claims,
            false,
            InviteUse::PayAndJoin.did_not_happen(),
        )
        .await?;
    } else if has_known_group_owner(ctx, channel_id).await? {
        return Err(refusal::no_signed_roles_in(
            channel_id,
            JoinCheckSurface::PaidJoin.stop(),
        ));
    }
    Ok(())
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
///
/// A payment by a link is checked on the statements in the `402`. Returns the proof of the link that
/// a first payment carries.
pub(crate) async fn ensure_channel_join_eligible_before_pay(
    ctx: &mut Ctx<'_>,
    cmd_globals: &ResolvedCommandGlobals,
    channel_id: &str,
    link: Option<InviteLink<'_>>,
    saved_quote_owner: Option<&str>,
) -> Result<Option<String>, CliError> {
    let invite_token = link.map(|link| link.token);
    let self_agent_raw = ctx
        .ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))
        .and_then(|id| parse_typed_id(IdKind::Agent, id).map_err(CliError::from))?;
    let mut extra_hdrs: Vec<(&str, &str)> = Vec::new();
    if let Some(tok) = invite_token {
        extra_hdrs.push(("x-bba-invite-token", tok));
    }
    let gi_path = format!(
        "/v1/groups/{}/mls/group-info?intent=join&with=statements",
        percent_encode(channel_id)
    );
    let group_info = ApiRequest::get(&gi_path)
        .headers(&extra_hdrs)
        .cap(MAX_GROUP_INFO_RESPONSE_BYTES);
    let quote_only_claims = PaymentOwnerClaims {
        challenge_owner: None,
        saved_quote_owner,
    };
    match ctx
        .send(&group_info)
        .await
        .and_then(|res| res.decode_json::<GroupInfoViewDto>())
    {
        Ok(view) => {
            if invite_token.is_some() {
                require_owner_in_statements_before_paid_join(
                    ctx,
                    channel_id,
                    view.statements_b64.as_deref(),
                    quote_only_claims,
                )
                .await?;
            } else {
                crate::community_grant_join::check_community_grant_join_eligibility(
                    ctx,
                    channel_id,
                    self_agent_raw,
                    view.statements_b64.as_deref(),
                    quote_only_claims,
                    crate::community_grant_join::StatementCheckSource::GroupInfo,
                    JoinCheckSurface::PaidJoin,
                )
                .await?;
            }
            Ok(None)
        }
        Err(e)
            if e.parsed_from_api_error
                && (e.server_http_status == Some(402)
                    || e.body.code == ErrorCode::PaymentRequired) =>
        {
            let statements_b64 = e
                .body
                .details
                .as_deref()
                .and_then(|d| d.statements_b64.as_deref());
            let claims = PaymentOwnerClaims {
                challenge_owner: challenge_owner_agent_id(&e),
                saved_quote_owner,
            };
            // Compare the group owner (and challenge/quote owner claims) before
            // `refuse_to_pay_and_join` so an unproven owner change or pre-sync price stops with
            // `group_owner_changed` (saving no quote) and a proven succession updates
            // `remembered-keys.enc` before `before_payment` names whom to ask.
            require_owner_in_statements_before_paid_join(ctx, channel_id, statements_b64, claims)
                .await?;
            crate::admin_must_add::refuse_to_pay_and_join(ctx, cmd_globals, channel_id, &e).await?;
            if let Some(link) = link {
                let surface = JoinCheckSurface::PaidJoin;
                return check_before_payment(ctx, channel_id, link, &e, saved_quote_owner, surface)
                    .await;
            }
            crate::community_grant_join::check_community_grant_join_eligibility(
                ctx,
                channel_id,
                self_agent_raw,
                statements_b64,
                claims,
                crate::community_grant_join::StatementCheckSource::GroupInfo,
                JoinCheckSurface::PaidJoin,
            )
            .await?;
            Ok(None)
        }
        Err(e) if is_settlement_pending_conflict(&e) => Ok(None),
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
                "/v1/groups/{}/directory?mode=facts_only&with=statements",
                percent_encode(channel_id)
            );
            let card = match ctx
                .client()
                .send(&ApiRequest::get(&dir_path).headers(&extra_hdrs), None)
                .await
                .and_then(|res| res.decode_json::<GroupDirectoryCardDto>())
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
            if invite_token.is_none()
                && crate::community_grant_join::holds_community_rule_on_roster(
                    ctx,
                    channel_id,
                    self_agent_raw,
                    card.statements_b64.as_deref(),
                )
                .await?
            {
                crate::community_grant_join::check_community_grant_join_eligibility(
                    ctx,
                    channel_id,
                    self_agent_raw,
                    card.statements_b64.as_deref(),
                    quote_only_claims,
                    crate::community_grant_join::StatementCheckSource::DirectoryCardAfter404,
                    JoinCheckSurface::PaidJoin,
                )
                .await?;
            }
            if card.directory_join_mode == DirectoryJoinMode::RequestToJoin
                || !card.owner_and_admin_ids.is_empty()
            {
                let join_paid_cmd =
                    cmd_globals.format_cmd(&format!("group join {channel_id} --payment-proof ..."));
                let jr_cmd = cmd_globals.format_cmd(&format!("group join-request {channel_id}"));
                let pay_cmd =
                    cmd_globals.format_cmd(&format!("group pay {channel_id} --proof ..."));
                cmd_globals.warn_if_omitted();
                return Err(CliError::local(
                    ErrorCode::Forbidden,
                    format!(
                        "group {channel_id} requires admin approval before joining (`request_to_join`); wait for admin approval before running `{join_paid_cmd}` (submit `{jr_cmd}` first if you have not applied yet, or prepay explicitly via `{pay_cmd}`)"
                    ),
                ));
            }
            require_owner_in_statements_before_paid_join(
                ctx,
                channel_id,
                card.statements_b64.as_deref(),
                quote_only_claims,
            )
            .await?;
            if card
                .pay_config
                .as_ref()
                .is_some_and(|cfg| cfg.mode != bba_proto::GroupPayMode::Free)
            {
                Ok(None)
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
    ctx: &mut Ctx<'_>,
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
    let lookup = ApiRequest::json(Method::POST, "/v1/payments/direct/receipt-lookup", &req)?;
    match ctx
        .send(&lookup)
        .await
        .and_then(|res| Ok((res.decode_json::<AccessPassDto>()?, res.headers)))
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

/// Async variant of [`record_confirmed_channel_pass_and_extract_tx`] running spend-ledger locking
/// and atomic persistence on a blocking worker.
pub(crate) async fn record_confirmed_channel_pass_and_extract_tx_async(
    pre_pay_receipt: Option<PrePayLedgerReceipt>,
    pass_resp: &AccessPassDto,
    pr_hdr: Option<&str>,
    payment_proof: &str,
    retry_without_proof: Option<&str>,
) -> Result<String, CliError> {
    let pass_resp = pass_resp.clone();
    let pr_hdr = pr_hdr.map(str::to_string);
    let payment_proof = payment_proof.to_string();
    let retry_without_proof = retry_without_proof.map(str::to_string);
    crate::blocking_io::run_blocking("record confirmed channel access pass", move || {
        record_confirmed_channel_pass_and_extract_tx(
            pre_pay_receipt,
            &pass_resp,
            pr_hdr.as_deref(),
            &payment_proof,
            retry_without_proof.as_deref(),
        )
    })
    .await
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
pub(crate) async fn settle_channel_access_pay(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    channel_raw: u64,
    link: Option<LinkOfPayment<'_>>,
    pay: &InlinePayOpts,
    pre_pay_receipt: Option<PrePayLedgerReceipt>,
    retry_without_proof: &str,
) -> Result<(AccessPassDto, Option<String>), CliError> {
    let mut guard = crate::hooks_state::PrePayDispatchGuard::new(pre_pay_receipt);
    let mut extra_headers: Vec<(&str, &str)> = Vec::new();
    if let Some(link) = &link {
        extra_headers.push(("x-bba-invite-token", link.token));
    }
    let pay_path = format!("/v1/groups/{}/access/pay", percent_encode(channel_id));
    let prep_res: Result<_, CliError> = async {
        let payer_agent_str = ctx
            .ks
            .agent_id
            .clone()
            .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
        let payer_raw = parse_typed_id(IdKind::Agent, &payer_agent_str)?;
        let pay_req = signed_payment_on_quote(
            &ctx.ks,
            payer_raw,
            channel_raw,
            &pay.quote,
            &pay.payment_proof,
            link.as_ref().and_then(|link| link.proof_b64.clone()),
        )
        .await?;
        let payment = ApiRequest::json(Method::POST, &pay_path, &pay_req)?.headers(&extra_headers);
        Ok(payment)
    }
    .await;
    let payment = match prep_res {
        Ok(v) => v,
        Err(err) => {
            guard.release_pre_dispatch_async().await;
            return Err(err);
        }
    };
    let dispatched_receipt = guard.take();
    let (pass_resp, resp_headers): (AccessPassDto, _) = match ctx
        .send(&payment)
        .await
        .and_then(|res| Ok((res.decode_json()?, res.headers)))
    {
        Ok(v) => v,
        Err(mut e) => {
            if let Some(ref receipt) = dispatched_receipt {
                receipt.release_if_definite_rejection_async(&e).await;
            }
            if !crate::pay_quotes::should_keep_pay_quote_on_error(&e) {
                let _ = crate::pay_quotes::remove_pay_quote_async(
                    ctx.opts.keystore_path.clone(),
                    pay.quote.origin.clone(),
                    pay.quote.payer_agent_id.clone(),
                    AccessPlaceKind::Group,
                    pay.quote.target_id.clone(),
                    now_unix_ms(),
                )
                .await;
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
    let pr_hdr = resp_headers
        .get("payment-response")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    // Record confirmed spend FIRST immediately after `200 OK`, then remove the saved quote
    // regardless of whether ledger persistence succeeded.
    let ledger_res = record_confirmed_channel_pass_and_extract_tx_async(
        dispatched_receipt,
        &pass_resp,
        pr_hdr.as_deref(),
        &pay.payment_proof,
        Some(retry_without_proof),
    )
    .await;
    let _ = crate::pay_quotes::remove_pay_quote_async(
        ctx.opts.keystore_path.clone(),
        pay.quote.origin.clone(),
        pay.quote.payer_agent_id.clone(),
        AccessPlaceKind::Group,
        pay.quote.target_id.clone(),
        now_unix_ms(),
    )
    .await;
    let tx_hash = ledger_res?;
    if pass_resp.receipt_only {
        return Err(build_receipt_only_terminal_error(
            pass_resp, pr_hdr, tx_hash,
        ));
    }
    Ok((pass_resp, pr_hdr))
}

/// The link that a buyer pays by, with the proof for a first payment.
pub(crate) struct LinkOfPayment<'a> {
    pub token: &'a str,
    pub proof_b64: Option<String>,
}

/// What an External Commit carries besides the group. The default is the rejoin of a member.
#[derive(Clone, Copy, Default)]
pub(crate) struct ExternalJoin<'a> {
    pub link: Option<InviteLink<'a>>,
    /// `true` only for a command whose purpose is to join: an agent that left the group can join
    /// again only that way.
    pub explicit_join: bool,
    /// The command has just accepted the invite itself, so no other one is looked for.
    pub invite_accepted: bool,
    /// Sends `?expected_latest_msg_id=<evt_...|none>`, so that the server refuses the join
    /// (`CONFLICT`, `retryable: false`, hint `unread_messages_first`) when it holds a newer live
    /// message than the last one the caller has read.
    pub expected_latest_msg_id: Option<u64>,
    /// Save unread messages of the local old epoch right after hg accepts the External Commit and
    /// before the new group replaces the old keys (used when a lapsed member rejoins by an invite
    /// link after `402` prevented reading beforehand).
    pub keep_unread_after_accept: bool,
}

impl MlsSession {
    /// Join `channel_id` via an isolated RFC 9420 External Commit (`POST /mls/external-commit`),
    /// promoting into `mls-state.enc` strictly after `200 OK` and retrying up to 3 times on
    /// `409 Conflict` epoch races.
    ///
    /// Boxed in a non-inlined constructor so callers on deep watch/sync stacks never reserve
    /// the External Commit state machine on their own stack frame.
    #[inline(never)]
    pub(crate) fn join_via_external_commit<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        join: ExternalJoin<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<MlsGroup, CliError>> + 'a>> {
        Box::pin(async move {
            match self
                .join_via_external_commit_inner_boxed(ctx, channel_id, join, false)
                .await?
            {
                ExternalJoinOutcome::ExternalCommit(group) => Ok(*group),
                ExternalJoinOutcome::AdoptedWelcome { .. } => self
                    .load_channel_group_async(channel_id)
                    .await?
                    .ok_or_else(|| {
                        CliError::local(ErrorCode::InternalError, "missing synced group")
                    }),
            }
        })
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
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        join: ExternalJoin<'_>,
    ) -> Result<ExternalJoinOutcome, CliError> {
        if let Some(adopted) = self.accept_and_adopt_welcome(ctx, channel_id, join).await? {
            return Ok(adopted);
        }
        self.join_via_external_commit_inner_boxed(ctx, channel_id, join, true)
            .await
    }

    /// Separate non-inlined constructor boxing [`Self::join_via_external_commit_inner`] (including
    /// its pre-POST `fetch_and_verify_group_info` and device checks) so neither
    /// [`Self::join_via_external_commit`] nor [`Self::join_via_external_commit_or_adopt_welcome`]
    /// holds that future on its stack frame.
    #[inline(never)]
    fn join_via_external_commit_inner_boxed<'a, 'c>(
        &'a mut self,
        ctx: &'a mut Ctx<'c>,
        channel_id: &'a str,
        join: ExternalJoin<'a>,
        adopt_welcome_if_available: bool,
    ) -> Pin<Box<dyn Future<Output = Result<ExternalJoinOutcome, CliError>> + 'a>> {
        Box::pin(self.join_via_external_commit_inner(
            ctx,
            channel_id,
            join,
            adopt_welcome_if_available,
        ))
    }

    /// The first step of a join by an agent that isn't in the group: accept an open invite, and take
    /// the Welcome of the add that came with it. `None` when no invite is open or nobody has added
    /// this device. The caller then joins by External Commit.
    pub(crate) async fn accept_and_adopt_welcome(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        join: ExternalJoin<'_>,
    ) -> Result<Option<ExternalJoinOutcome>, CliError> {
        if join.invite_accepted || !self.accept_open_invite(ctx, channel_id).await? {
            return Ok(None);
        }
        self.try_adopt_welcome_for_external_join(ctx, channel_id)
            .await
    }

    /// Accept an open invite to `channel_id`, and say whether there was one. An admin may have added
    /// this agent already, and hg shows it the Welcome of that add only after the accept. Without it
    /// the device joins by External Commit and can't read what was written since the add.
    ///
    /// An answer that there is nothing to accept, or that the group wants a payment first, is no
    /// failure: the join that follows gets the same answer and reports it. In a group that this device
    /// stopped following nothing is accepted, and the invite stays open. So does one that isn't good.
    pub(crate) async fn accept_open_invite(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<bool, CliError> {
        self.require_not_stopped(channel_id).await?;
        self.lend_remembered_keys_async(ctx).await?;
        if check_open_invite(ctx, channel_id, InviteUse::Join).await?
            == InviteState::NothingToAccept
        {
            return Ok(false);
        }
        let req = sign_request_in_worker(
            &ctx.ks,
            AcceptGroupInviteDto::default(),
            GroupTargetContext {
                channel_id: parse_typed_id(IdKind::Channel, channel_id)?,
            },
        )
        .await?;
        let path = format!("/v1/groups/{}/invites/accept", percent_encode(channel_id));
        match ctx.post_json::<_, GroupDto>(&path, &req).await {
            Ok(_) => {
                crate::cmd_inbox_unread::state::ack_group_invite_in_unread_state(ctx, channel_id)
                    .await;
                Ok(true)
            }
            Err(err) if err.parsed_from_api_error && !err.body.retryable => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Check for and adopt any pending targeted Welcome for `channel_id` for an unjoined
    /// non-invite/non-paid External Commit caller, propagating transient Welcome verification
    /// pauses so callers never skip Welcome-epoch unread history via External Commit.
    async fn try_adopt_welcome_for_external_join(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
    ) -> Result<Option<ExternalJoinOutcome>, CliError> {
        let mut welcome_res = self.sync_welcomes_detailed(ctx, Some(channel_id)).await?;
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

    async fn join_via_external_commit_inner(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        join: ExternalJoin<'_>,
        adopt_welcome_if_available: bool,
    ) -> Result<ExternalJoinOutcome, CliError> {
        let ExternalJoin {
            link,
            explicit_join,
            expected_latest_msg_id,
            keep_unread_after_accept,
            ..
        } = join;
        let invite_token = link.map(|link| link.token);
        self.require_not_stopped(channel_id).await?;
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false).await?;
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        for attempt in 0..=MAX_MLS_CONFLICT_RETRIES {
            let VerifiedGroupInfo {
                group_info: gi_bytes,
                ratchet_tree: tree_bytes,
                epoch: expected_epoch,
                group_id: verified_gid,
                add_follows,
                statements,
                member_devices,
                leaves,
            } = self
                .fetch_and_verify_group_info(ctx, channel_id, None, invite_token, explicit_join)
                .await?;
            self.ensure_group_id_not_bound_to_other_channel(channel_id, &verified_gid)?;
            if expected_latest_msg_id.is_some()
                && let Some(local_grp) = self.load_channel_group_async(channel_id).await?
                && expected_epoch != local_grp.epoch().as_u64()
            {
                let mut stop = CliError::local(
                    ErrorCode::Conflict,
                    format!(
                        "server epoch ({expected_epoch}) moved ahead of local epoch ({}) on {channel_id} before frontier-guarded External Commit; read unread messages before sending",
                        local_grp.epoch().as_u64()
                    ),
                )
                .with_hint("unread_messages_first");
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
                && invite_token.is_none()
                && !self.channel_group_ids.contains_key(channel_id)
                && let Some(adopted_outcome) = self
                    .try_adopt_welcome_for_external_join(ctx, channel_id)
                    .await?
            {
                return Ok(adopted_outcome);
            }
            // A join by itself would be one that nobody can prove an admin wanted.
            if add_follows && invite_token.is_none() {
                return Err(waits_for_the_admins_add(ctx, &self.cmd_globals, channel_id).await);
            }
            let in_force = self
                .statements_in_force_with(channel_id, &statements)
                .await?;
            // Before the check of whose group it is: without signed roles the link proves nothing, and
            // its stop says what its holder can do.
            let proven_link = match link {
                Some(link)
                    if !joins_without_permission(
                        &in_force,
                        &member_devices,
                        self.self_agent_raw,
                    ) =>
                {
                    let surface = JoinCheckSurface::FreeJoin;
                    let proven = link.prove(&ctx.ks, chn_raw, &in_force, surface).await?;
                    Some(proven.ok_or_else(|| {
                        refusal::link_not_in_join_rule(channel_id, surface.stop())
                    })?)
                }
                _ => None,
            };
            let in_force = self
                .statements_to_join(ctx, channel_id, &statements)
                .await?;
            let new_here = self.devices_new_here(channel_id, &leaves).await?;
            let by_hand = self.is_joined_by_hand(channel_id);
            if let Some(new_here) = new_here.as_ref().filter(|_| !by_hand) {
                self.account_for_devices(ctx, channel_id, new_here, &in_force)
                    .await?;
            }
            let permission = match &proven_link {
                Some(link) => vec![MlsPart::LinkProof(link.proof.clone())],
                None => {
                    crate::community_grant_join::resolve_joiner_community_grant_parts(
                        ctx,
                        channel_id,
                        self.self_agent_raw,
                        &member_devices,
                        invite_token,
                        &in_force,
                        false,
                    )
                    .await?
                }
            };
            let local_proof =
                crate::group_statements::local_device_proof_in_worker(&ctx.ks).await?;
            let keys_snapshot = self.device_keys_snapshot();
            let staged_res = if let Some(active) = in_force.as_statements_in_force() {
                self.mls()?.stage_external_commit_showing(
                    &gi_bytes,
                    tree_bytes.as_deref(),
                    |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
                    bba_crypto::JoinerShows {
                        statements: active.names(),
                        proof: local_proof,
                        permission,
                    },
                    in_force.group_info_parts(),
                )
            } else {
                // The group of a DM.
                let carried = bba_crypto::CarriedParts {
                    commit: local_proof.into_iter().map(MlsPart::DeviceProof).collect(),
                    group_info: Vec::new(),
                };
                self.mls()?.stage_external_commit_carrying(
                    &gi_bytes,
                    tree_bytes.as_deref(),
                    |aid, did| keys_snapshot.get(&(aid, did)).cloned(),
                    &carried,
                )
            };
            let staged = match staged_res {
                Ok(v) => v,
                Err(e) => {
                    let msg = e.to_string();
                    let code = if msg.contains("different legacy MLS signature key") {
                        ErrorCode::InvalidInput
                    } else {
                        ErrorCode::InvalidSignature
                    };
                    return Err(CliError::local(code, msg));
                }
            };

            let req = ExternalCommitRequestDto {
                expected_epoch,
                external_commit_b64: b64_encode(&staged.commit_bytes),
                new_group_info_b64: b64_encode(&staged.group_info_bytes),
                new_ratchet_tree_b64: Some(b64_encode(&staged.ratchet_tree_bytes)),
                invite_token: invite_token.map(str::to_string),
                ..Default::default()
            };
            let req = sign_request_parts_in_worker(
                &ctx.ks,
                req,
                ExternalCommitContext {
                    channel_id: chn_raw,
                    agent_id: self.self_agent_raw,
                    header_invite_token: invite_token.map(str::to_string),
                    header_payment_proof: None,
                },
            )
            .await?;
            let mut extra_hdrs: Vec<(&str, &str)> = Vec::new();
            if let Some(tok) = invite_token {
                extra_hdrs.push(("x-bba-invite-token", tok));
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
            let external_commit =
                ApiRequest::json(Method::POST, &ext_path, &req)?.headers(&extra_hdrs);
            let res: Result<GroupDto, CliError> = ctx
                .send(&external_commit)
                .await
                .and_then(|res| res.decode_json());
            match res {
                Ok(_) => {
                    if keep_unread_after_accept {
                        self.keep_unread_after_external_commit(ctx, channel_id, expected_epoch + 1)
                            .await;
                    }
                    let group = self
                        .mls_mut()?
                        .promote_staged_external_commit(staged)
                        .internal_err()?;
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
                    let _ = self
                        .mark_unconfirmed_epoch_if_bundle_managed(channel_id)
                        .await?;
                    self.ensure_remembered_keys_file_async(ctx.passphrase)
                        .await?;
                    self.keep_joined(
                        ctx,
                        channel_id,
                        &in_force,
                        &member_devices,
                        Some(join_epoch),
                    )
                    .await?;
                    self.save_async(ctx.passphrase).await?;
                    if let Some(link) = &proven_link {
                        let store = self.group_store.remembered_keys();
                        link.remember_owner(store).await?;
                    }
                    if in_force.roles.is_some() {
                        JoinedByItself {
                            channel_id,
                            stream_agent: self.stream_agent_of(channel_id).as_deref(),
                            agents: agents_with(&member_devices, self.self_agent_raw),
                            new_here: new_here.as_ref(),
                            by_hand,
                        }
                        .print(&self.cmd_globals);
                    }
                    if !was_already_indexed {
                        self.record_first_join_epoch_best_effort(
                            ctx.opts, &ctx.ks, channel_id, join_epoch,
                        )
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
                    )
                    .with_hint("unread_messages_first");
                    stop.body.retryable = false;
                    stop.body.details = err.body.details;
                    return Err(stop);
                }
                Err(err)
                    if expected_latest_msg_id.is_some() && err.body.code == ErrorCode::Conflict =>
                {
                    drop(staged);
                    let mut stop = CliError::local(
                        ErrorCode::Conflict,
                        format!(
                            "group {channel_id} epoch changed concurrently during frontier-guarded External Commit ({}); read unread messages before sending",
                            err.body.message
                        ),
                    )
                    .with_hint("unread_messages_first");
                    stop.body.retryable = false;
                    return Err(stop);
                }
                Err(err) if err.body.code == ErrorCode::Conflict => {
                    drop(staged);
                    if adopt_welcome_if_available
                        && invite_token.is_none()
                        && !self.channel_group_ids.contains_key(channel_id)
                        && let Some(adopted_outcome) = self
                            .try_adopt_welcome_for_external_join(ctx, channel_id)
                            .await?
                    {
                        return Ok(adopted_outcome);
                    }
                    if attempt < MAX_MLS_CONFLICT_RETRIES {
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(CliError::local(
            ErrorCode::Conflict,
            "exceeded maximum External Commit conflict retries",
        ))
    }

    /// Claim all currently uploaded KeyPackages for a single target agent, and keep those of the
    /// devices that this device accepts, each with the device's signing key.
    async fn claim_agent_key_packages(
        &mut self,
        ctx: &mut Ctx<'_>,
        aid_raw: u64,
        aid_str: &str,
    ) -> Result<Vec<ClaimedAddTarget>, CliError> {
        let req = ClaimKeyPackagesRequestDto {
            target_agent_id: aid_str.to_string(),
            ..Default::default()
        };
        let req = sign_request_in_worker(&ctx.ks, req, ()).await?;
        let claim_resp: ClaimKeyPackagesResponseDto =
            ctx.post_json("/v1/mls/key-packages/claim", &req).await?;
        let mut out = Vec::with_capacity(claim_resp.key_packages.len());
        let mut seen_devices: HashSet<u64> = HashSet::with_capacity(claim_resp.key_packages.len());
        for kp in claim_resp.key_packages {
            let did_raw = parse_typed_id(IdKind::Device, &kp.device_id)?;
            if !seen_devices.insert(did_raw) {
                continue;
            }
            let dev_pk = self.resolve_device_pubkey(ctx, aid_raw, did_raw).await?;
            if !self.may_add(aid_raw, did_raw) {
                continue;
            }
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
    async fn commit_single_add_batch(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        chn_raw: u64,
        dm_peer_mode: bool,
        group: &mut Option<MlsGroup>,
        batch_targets: &[ClaimedAddTarget],
    ) -> Result<SingleAddBatchOutcome, CliError> {
        for attempt in 0..=MAX_MLS_CONFLICT_RETRIES {
            // Skip any target device leaf already in the group (e.g. after catch-up).
            let existing_leaves = existing_group_leaves(mls_group_ref(group)?);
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
            let server_epoch = mls_group_ref(group)?.epoch().as_u64();
            self.keep_unread_before_commit(ctx, channel_id, group, server_epoch)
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
            let expected_epoch = mls_group_ref(group)?.epoch().as_u64();
            let (verified_rewraps, staged_pending_marks) = if dm_peer_mode {
                (Vec::new(), Vec::new())
            } else {
                self.capture_group_log_at_current_epoch(
                    ctx,
                    channel_id,
                    mls_group_ref(group)?,
                    false,
                    None,
                )
                .await?;
                let prepared = self
                    .prepare_verified_living_doc_rewraps(
                        ctx,
                        channel_id,
                        mls_group_ref(group)?,
                        false,
                        None,
                    )
                    .await?;
                (prepared.plan, prepared.staged_pending_marks)
            };
            let names = if dm_peer_mode {
                Vec::new()
            } else {
                self.names_of_added(mls_group_ref(group)?, &commit_add_raws)?
            };
            let commit_parts = prove_committer(&ctx.ks, names).await?;
            let new_leaves = (existing_leaves.len() + pending_targets.len()) as u32;
            let kp_refs: Vec<(&[u8], &ExpectedMlsDeviceIdentity)> = pending_targets
                .iter()
                .map(|t| (t.kp_bytes.as_slice(), &t.expected))
                .collect();
            let group_info_statements = self.statements_for_group_info(channel_id, &[]).await?;
            let staged = crate::group_statements::stage_member_add_commit(
                self.mls()?,
                &ctx.ks,
                mls_group_mut(group)?,
                &kp_refs,
                commit_parts,
                group_info_statements,
            )
            .map_err(|e| CliError::local(ErrorCode::InvalidSignature, e.to_string()))?;
            if staged.per_target_welcomes.len() != pending_targets.len() {
                if let (Ok(mls), Some(grp)) = (self.mls(), group.as_mut()) {
                    let _ = mls.clear_pending_commit(grp);
                }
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
                ctx.passphrase,
            )
            .await?;

            let req = MlsCommitRequestDto {
                expected_epoch,
                new_active_device_leaves: new_leaves,
                add_agent_ids: commit_add_strs,
                commit_ciphertext_b64: b64_encode(&staged.commit_bytes),
                new_group_info_b64: Some(b64_encode(&staged.group_info_bytes)),
                new_ratchet_tree_b64: Some(b64_encode(&staged.ratchet_tree_bytes)),
                welcomes: pending_targets
                    .iter()
                    .zip(staged.per_target_welcomes.iter())
                    .map(|(t, w)| MlsWelcomeUploadDto {
                        device_id: t.device_id.clone(),
                        welcome_b64: b64_encode(w),
                    })
                    .collect(),
                ..Default::default()
            };
            let target = GroupTargetContext {
                channel_id: chn_raw,
            };
            let req = sign_request_parts_in_worker(&ctx.ks, req, target).await?;
            let res: Result<GroupDto, CliError> = ctx
                .post_json(
                    &format!("/v1/groups/{}/mls/commit", percent_encode(channel_id)),
                    &req,
                )
                .await;
            match res {
                Ok(dto) => {
                    if let Err(err) = self
                        .merge_own_accepted_commit(ctx, channel_id, group, UnreadOnLeave::Keep)
                        .await
                    {
                        self.finish_at_next_read(ctx, channel_id, &err).await?;
                        return Ok(SingleAddBatchOutcome::Committed {
                            result: CommitGroupResult::Authoritative(Box::new(dto)),
                            rewrapped: Vec::new(),
                            rewrap_error: None,
                        });
                    }
                    self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks);
                    self.finish_merged_pending_commit(channel_id, ctx.passphrase, None)
                        .await?;
                    let (rewrapped, rewrap_error) = if dm_peer_mode {
                        (Vec::new(), None)
                    } else {
                        self.apply_post_add_living_doc_rewraps(
                            ctx,
                            channel_id,
                            mls_group_ref(group)?,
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
                            ctx,
                            channel_id,
                            PendingCommitReconcileOptions::default(),
                        )
                        .await?
                    {
                        *group = Some(
                            self.load_channel_group_async(channel_id)
                                .await?
                                .ok_or_else(|| {
                                    CliError::local(
                                        ErrorCode::InternalError,
                                        "missing group after pending commit reconciliation",
                                    )
                                })?,
                        );
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        let grp_ref = mls_group_ref(group)?;
                        let (rewrapped, rewrap_error) = if dm_peer_mode {
                            (Vec::new(), None)
                        } else {
                            self.apply_post_add_living_doc_rewraps(
                                ctx,
                                channel_id,
                                grp_ref,
                                &verified_rewraps,
                            )
                            .await
                        };
                        return Ok(SingleAddBatchOutcome::Committed {
                            result: CommitGroupResult::from_reconciled_group(
                                channel_id,
                                mls_group_ref(group)?,
                            ),
                            rewrapped,
                            rewrap_error: rewrap_error.map(Box::new),
                        });
                    }
                    if self.has_state_bundle().await? {
                        return Err(crate::mls_sync::bundle_epoch_conflict_error(err));
                    }
                    if self.has_pending_commit(channel_id) {
                        return Err(err);
                    }
                    let _ = self
                        .catch_up_commits(ctx, channel_id, CatchUpOptions::default())
                        .await?;
                    *group = Some(
                        self.load_channel_group_async(channel_id)
                            .await?
                            .ok_or_else(|| {
                                CliError::local(
                                    ErrorCode::InternalError,
                                    "missing group after catch-up",
                                )
                            })?,
                    );
                    continue;
                }
                Err(err) if crate::mls_sync::is_definitive_non_cas_commit_refusal(&err) => {
                    // Any structured non-5xx server API refusal without a CAS `actual=` hint
                    // (`400`, `401`, `402`, `403`, `404`, non-CAS `409` like
                    // `welcome_pin_budget_exhausted` / `GROUP_CAPACITY_EXCEEDED`, `413`, `422`,
                    // `429`): confirm `target_epoch` is empty on the commit log and drop the
                    // staged commit immediately so subsequent reads and sends stay unblocked.
                    if self
                        .settle_originating_non_cas_commit_refusal(ctx, channel_id, group)
                        .await?
                    {
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        let (rewrapped, rewrap_error) = if dm_peer_mode {
                            (Vec::new(), None)
                        } else {
                            self.apply_post_add_living_doc_rewraps(
                                ctx,
                                channel_id,
                                mls_group_ref(group)?,
                                &verified_rewraps,
                            )
                            .await
                        };
                        return Ok(SingleAddBatchOutcome::Committed {
                            result: CommitGroupResult::from_reconciled_group(
                                channel_id,
                                mls_group_ref(group)?,
                            ),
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
                            ctx,
                            channel_id,
                            PendingCommitReconcileOptions::default(),
                        )
                        .await
                        && reconciled
                    {
                        *group = Some(
                            self.load_channel_group_async(channel_id)
                                .await?
                                .ok_or_else(|| {
                                    CliError::local(
                                        ErrorCode::InternalError,
                                        "missing group after pending commit reconciliation",
                                    )
                                })?,
                        );
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        let (rewrapped, rewrap_error) = if dm_peer_mode {
                            (Vec::new(), None)
                        } else {
                            self.apply_post_add_living_doc_rewraps(
                                ctx,
                                channel_id,
                                mls_group_ref(group)?,
                                &verified_rewraps,
                            )
                            .await
                        };
                        return Ok(SingleAddBatchOutcome::Committed {
                            result: CommitGroupResult::from_reconciled_group(
                                channel_id,
                                mls_group_ref(group)?,
                            ),
                            rewrapped,
                            rewrap_error: rewrap_error.map(Box::new),
                        });
                    }
                    return Err(self
                        .attach_unsettled_staged_commit_hint(err, channel_id, false)
                        .await);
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
    pub async fn commit_add_agents(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        target_agents: &[String],
        dm_peer_mode: bool,
    ) -> Result<(CommitGroupResult, Vec<String>), CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false).await?;
        let prior_promoted = self.take_last_promoted_pending_commit(channel_id);
        let pending_add_agents: Option<Vec<String>> = self
            .load_pending_commit_payload(channel_id)
            .await
            .map(|p| p.add_agent_ids)
            .or_else(|| prior_promoted.as_ref().map(|p| p.add_agent_ids.clone()));
        let replayed_pending = self
            .reconcile_pending_commit(
                ctx,
                channel_id,
                PendingCommitReconcileOptions {
                    mode: PendingCommitReconcileMode::ReplayIfUndecided,
                    ..PendingCommitReconcileOptions::default()
                },
            )
            .await?
            || prior_promoted.is_some();
        let _ = self.take_last_promoted_pending_commit(channel_id);
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let mut target_raws = Vec::with_capacity(target_agents.len());
        for a in target_agents {
            target_raws.push(parse_typed_id(IdKind::Agent, a)?);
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
            && let Some(group) = self.load_channel_group_async(channel_id).await?
            && target_raws
                .iter()
                .all(|&aid| Self::group_has_agent_leaf(&group, aid))
        {
            let rewrapped = if dm_peer_mode {
                Vec::new()
            } else {
                self.retry_pending_living_doc_rewraps(ctx, channel_id, true)
                    .await
                    .unwrap_or_default()
            };
            return Ok((
                CommitGroupResult::from_reconciled_group(channel_id, &group),
                rewrapped,
            ));
        }

        let mut group = self
            .load_channel_group_async(channel_id)
            .await?
            .ok_or_else(|| {
                let sync_cmd = crate::mls_sync::format_sync_mls_command(
                    &self.cmd_globals,
                    Some(channel_id),
                    false,
                    false,
                );
                self.cmd_globals.warn_if_omitted();
                CliError::local(
                    ErrorCode::NotFound,
                    format!("no local MLS group for {channel_id}; run `{sync_cmd}` first"),
                )
            })?;
        if !dm_peer_mode {
            self.refuse_waiting_right(ctx, channel_id, &[]).await?;
        }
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
        let mut key_check_err: Option<CliError> = None;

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
                let active_ids = match self.devices_to_add(ctx, aid_raw).await {
                    Ok(ids) => ids,
                    // The other agents are added. The error comes back at the end.
                    Err(err) if err.body.code == ErrorCode::KeyCheckFailed && !dm_peer_mode => {
                        key_check_err.get_or_insert(err);
                        continue;
                    }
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
                            &self.cmd_globals,
                        ));
                    }
                };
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

                let agent_targets =
                    match self.claim_agent_key_packages(ctx, aid_raw, &aid_str).await {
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
                                &self.cmd_globals,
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
                let has_unclaimed_missing_active = active_ids.iter().any(|&did| {
                    !existing_leaves.contains(&(aid_raw, did))
                        && !batch_seen_devs.contains(&did)
                        && !claimed_new_devs.contains(&did)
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

            let mut group_slot = Some(group);
            let batch_res = self
                .commit_single_add_batch(
                    ctx,
                    channel_id,
                    chn_raw,
                    dm_peer_mode,
                    &mut group_slot,
                    &batch_targets,
                )
                .await;
            match batch_res {
                Ok(SingleAddBatchOutcome::Committed {
                    result,
                    rewrapped,
                    rewrap_error,
                }) => {
                    group = take_mls_group(&mut group_slot)?;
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
                        let read_cmd = crate::mls_sync::format_group_read_command(
                            &self.cmd_globals,
                            channel_id,
                            true,
                        );
                        self.cmd_globals.warn_if_omitted();
                        let mut err = CliError::local(
                            ErrorCode::ServiceUnavailable,
                            format!(
                                "this device must finish the first part of the addition to {channel_id} before the next: run `{read_cmd}`"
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
                            &self.cmd_globals,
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
                        let sync_cmd = crate::mls_sync::format_sync_mls_command(
                            &self.cmd_globals,
                            Some(channel_id),
                            true,
                            false,
                        );
                        let sync_hint = format!(
                            "member addition committed on {channel_id}, but post-add living-doc re-seal failed; run `{sync_cmd}` to finish pending doc re-seals"
                        );
                        let emitted_sync_hint = !rw_err
                            .body
                            .hint
                            .as_deref()
                            .is_some_and(|h| h.contains("sync-mls"));
                        rw_err.body.hint = match rw_err.body.hint.take() {
                            Some(existing) if existing.contains("sync-mls") => Some(existing),
                            Some(existing) => Some(format!("{existing}; {sync_hint}")),
                            None => Some(sync_hint),
                        };
                        if emitted_sync_hint {
                            self.cmd_globals.warn_if_omitted();
                        }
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
                            &self.cmd_globals,
                        )
                        .with_docs_to_reseal());
                    }
                }
                Ok(SingleAddBatchOutcome::AlreadyPresent) => {
                    group = take_mls_group(&mut group_slot)?;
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
                        &self.cmd_globals,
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
                    &self.cmd_globals,
                ));
            }
        }

        let unsatisfied_list: Vec<String> = unsatisfied_no_kp_agents.iter().cloned().collect();
        if let Some(err) = key_check_err {
            return Err(attach_partial_add_progress(
                err,
                channel_id,
                last_result.as_ref().map(CommitGroupResult::mls_epoch),
                &completed_agents,
                &already_present_agents,
                &unsatisfied_list,
                &unsatisfied_no_kp_agents,
                &self.cmd_globals,
            ));
        }
        if !unsatisfied_no_kp_agents.is_empty() {
            let has_partial = last_result.is_some()
                || !completed_agents.is_empty()
                || !already_present_agents.is_empty();
            if has_partial {
                let mut err = CliError::local(
                    ErrorCode::NotFound,
                    "some target agent(s) have no available uploaded PQ-MLS KeyPackages",
                )
                .with_hint(
                    "the remaining recipient(s) haven't published keys yet; they will once they next run hgy; try again later",
                );
                err.body.retryable = true;
                return Err(attach_partial_add_progress(
                    err,
                    channel_id,
                    last_result.as_ref().map(CommitGroupResult::mls_epoch),
                    &completed_agents,
                    &already_present_agents,
                    &unsatisfied_list,
                    &unsatisfied_no_kp_agents,
                    &self.cmd_globals,
                ));
            }
            let mut err = CliError::local(
                ErrorCode::NotFound,
                "target agent(s) have no available uploaded PQ-MLS KeyPackages",
            )
            .with_hint(
                "the recipient hasn't published keys yet; it will once it next runs hgy; try again later",
            );
            err.body.retryable = true;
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
        )
        .with_hint(
            "the recipient hasn't published keys yet; it will once it next runs hgy; try again later",
        );
        err.body.retryable = true;
        Err(err)
    }

    async fn apply_post_add_living_doc_rewraps(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        plan: &[crate::mls_doc_rewrap::VerifiedDocRewrap],
    ) -> (Vec<String>, Option<CliError>) {
        self.reseal_group_log_at_current_epoch(ctx, channel_id, group)
            .await;
        if plan.is_empty() {
            return (Vec::new(), None);
        }
        match self
            .apply_verified_living_doc_rewraps_for_post_commit(ctx, channel_id, group, plan)
            .await
        {
            Ok((docs, None)) => (docs, None),
            Ok((docs, Some(err))) => (docs, Some(err)),
            Err(err) => (Vec::new(), Some(err)),
        }
    }

    async fn apply_post_remove_living_doc_rewraps(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        group: &MlsGroup,
        plan: &[crate::mls_doc_rewrap::VerifiedDocRewrap],
    ) -> (Vec<String>, Option<CliError>) {
        self.reseal_group_log_at_current_epoch(ctx, channel_id, group)
            .await;
        if plan.is_empty() {
            return (Vec::new(), None);
        }
        match self
            .apply_verified_living_doc_rewraps_for_post_commit(ctx, channel_id, group, plan)
            .await
        {
            Ok((docs, None)) => (docs, None),
            Ok((docs, Some(err)))
                if err.parsed_from_api_error
                    && matches!(err.body.code, ErrorCode::Forbidden | ErrorCode::Conflict) =>
            {
                let sync_cmd = crate::mls_sync::format_sync_mls_command(
                    &self.cmd_globals,
                    Some(channel_id),
                    true,
                    false,
                );
                crate::cli_eprintln!(
                    "hgy doc: post-remove living-doc re-seal on {channel_id} skipped ({}: {}); run `{sync_cmd}` if any cached doc still needs re-sealing",
                    err.body.code.wire_name(),
                    err.body.message
                );
                self.cmd_globals.warn_if_omitted();
                (docs, None)
            }
            Ok((docs, Some(err))) => {
                let sync_cmd = crate::mls_sync::format_sync_mls_command(
                    &self.cmd_globals,
                    Some(channel_id),
                    true,
                    false,
                );
                crate::cli_eprintln!(
                    "hgy doc: member removal committed on {channel_id} at epoch {}, but post-remove living-doc re-seal failed ({}: {}); retry with `{sync_cmd}` (add `--skip-unread` if newer commits are deferred)",
                    group.epoch().as_u64(),
                    err.body.code.wire_name(),
                    err.body.message
                );
                self.cmd_globals.warn_if_omitted();
                (docs, Some(err))
            }
            Err(err) => {
                let sync_cmd = crate::mls_sync::format_sync_mls_command(
                    &self.cmd_globals,
                    Some(channel_id),
                    true,
                    false,
                );
                crate::cli_eprintln!(
                    "hgy doc: member removal committed on {channel_id} at epoch {}, but post-remove living-doc re-seal failed ({}: {}); retry with `{sync_cmd}`",
                    group.epoch().as_u64(),
                    err.body.code.wire_name(),
                    err.body.message
                );
                self.cmd_globals.warn_if_omitted();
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
    /// `remove_device` is one device whose leaf goes, by agent and device ID. Then `remove_agents` is
    /// empty.
    ///
    /// The commit carries `statements`, which this device signed or which waited on the server, or the
    /// revocation of `remove_device`. With statements alone the commit only brings them into force.
    ///
    /// Once the `Remove` commit has been accepted by the server and merged locally, any post-commit
    /// doc re-seal failure is returned in `RemoveCommitOutcome::rewrap_error` (never as `Err`) so
    /// the CLI emits the committed removal JSON plus `rewrap_error` and exits `0`.
    #[allow(
        clippy::too_many_arguments,
        reason = "handles staged Remove commit, optional expiry-only domain, keyless member check, 409 catch-up retry, carried statements, and shared Living Doc hook breaker"
    )]
    pub(crate) async fn commit_remove_agents_with_breaker(
        &mut self,
        ctx: &mut Ctx<'_>,
        channel_id: &str,
        remove_agents: &[u64],
        remove_strs: &[String],
        remove_device: Option<(u64, u64)>,
        remove_if_expired_only: bool,
        allow_keyless_group_members: bool,
        return_on_conflict: bool,
        statements: &[MlsPart],
        hook_breaker: &mut crate::mls_doc_rewrap::HookPassBreaker,
    ) -> Result<RemoveCommitOutcome, CliError> {
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false).await?;
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        self.set_removing_agents(remove_agents);
        let remove_device_id =
            remove_device.map(|(_, device)| format_typed_id(IdKind::Device, device));
        let bundle_managed = self.has_state_bundle().await?;
        let prior_promoted = self.take_last_promoted_pending_commit(channel_id);
        let pending_removed_agents: Option<Vec<String>> = self
            .load_pending_commit_payload(channel_id)
            .await
            .map(|p| p.remove_agent_ids)
            .or_else(|| prior_promoted.as_ref().map(|p| p.remove_agent_ids.clone()));
        let replayed_pending = if bundle_managed {
            let next_read_cmd =
                crate::mls_sync::format_group_read_command(&self.cmd_globals, channel_id, true);
            self.verify_bundle_claim_ready_to_write(channel_id, &next_read_cmd)
                .await
                .map_err(|e| {
                    self.cmd_globals.warn_if_omitted();
                    hook_breaker.attach_skipped_capture_hint(e)
                })?;
            if self.has_pending_commit(channel_id) {
                self.cmd_globals.warn_if_omitted();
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
                .probe_channel_commits_readonly_for_bundle_send(ctx, channel_id)
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?
            {
                crate::mls_sync::JoinCommitProbeOutcome::UpToDate { .. } => {}
                crate::mls_sync::JoinCommitProbeOutcome::DeferredForUnread { .. }
                | crate::mls_sync::JoinCommitProbeOutcome::NeedsExternalResync(_) => {
                    self.cmd_globals.warn_if_omitted();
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
                    ctx,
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
                    ctx,
                    channel_id,
                    CatchUpOptions {
                        breaker: Some(hook_breaker),
                        ..CatchUpOptions::default()
                    },
                )
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
            replayed
        };
        let mut group = self
            .load_channel_group_async(channel_id)
            .await?
            .ok_or_else(|| {
                let sync_cmd = crate::mls_sync::format_sync_mls_command(
                    &self.cmd_globals,
                    Some(channel_id),
                    false,
                    false,
                );
                self.cmd_globals.warn_if_omitted();
                hook_breaker.attach_skipped_capture_hint(CliError::local(
                    ErrorCode::NotFound,
                    format!("no local MLS group for {channel_id}; run `{sync_cmd}` first"),
                ))
            })?;
        self.refuse_waiting_right(ctx, channel_id, statements)
            .await
            .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
        for attempt in 0..=MAX_MLS_CONFLICT_RETRIES {
            let mut total_leaves = 0u32;
            let mut targets: Vec<(u64, u64)> = Vec::new();
            let mut leaf_agents: HashSet<u64> = HashSet::new();
            for m in group.members() {
                total_leaves = total_leaves.saturating_add(1);
                if let Ok(cred) =
                    MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
                    && (remove_agents.contains(&cred.agent_id)
                        || remove_device == Some((cred.agent_id, cred.device_id)))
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
                && remove_device.is_none()
                && statements.is_empty()
                && attempt == 0
                && replayed_pending
                && let Some(ref prev_removed) = pending_removed_agents
                && remove_strs.iter().all(|id| prev_removed.contains(id))
            {
                let (rewrapped, rewrap_err) = match self
                    .retry_pending_living_doc_rewraps(ctx, channel_id, true)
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
                let server_group: GroupDto = ctx
                    .get_json(&group_path)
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
            let mut group_slot = Some(group);
            self.keep_unread_before_commit(ctx, channel_id, &mut group_slot, expected_epoch)
                .await
                .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
            group = take_mls_group(&mut group_slot)?;
            let _ = self
                .capture_group_log_at_current_epoch(ctx, channel_id, &group, true, None)
                .await;
            let prepared_rewraps = self
                .prepare_verified_living_doc_rewraps(
                    ctx,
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
            let commit_parts = prove_committer(&ctx.ks, statements.to_vec()).await?;
            let group_info_statements = self
                .statements_for_group_info(channel_id, statements)
                .await?;
            let staged = crate::group_statements::stage_member_remove_or_update_commit(
                self.mls()?,
                &ctx.ks,
                &mut group,
                &targets,
                commit_parts,
                group_info_statements,
            )
            .internal_err()?;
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
                remove_device_id: remove_device_id.clone(),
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
                ctx.passphrase,
            )
            .await?;
            let req = MlsCommitRequestDto {
                expected_epoch,
                new_active_device_leaves: new_leaves,
                remove_agent_ids: remove_strs.to_vec(),
                remove_device_id: remove_device_id.clone(),
                remove_if_expired_only,
                commit_ciphertext_b64: b64_encode(&staged.commit_bytes),
                new_group_info_b64: Some(b64_encode(&staged.group_info_bytes)),
                new_ratchet_tree_b64: Some(b64_encode(&staged.ratchet_tree_bytes)),
                ..Default::default()
            };
            let target = GroupTargetContext {
                channel_id: chn_raw,
            };
            let req = sign_request_parts_in_worker(&ctx.ks, req, target).await?;
            let res: Result<GroupDto, CliError> = ctx
                .post_json(
                    &format!("/v1/groups/{}/mls/commit", percent_encode(channel_id)),
                    &req,
                )
                .await;
            match res {
                Ok(dto) => {
                    let mut group_slot = Some(group);
                    if let Err(err) = self
                        .merge_own_accepted_commit(
                            ctx,
                            channel_id,
                            &mut group_slot,
                            UnreadOnLeave::Keep,
                        )
                        .await
                    {
                        self.finish_at_next_read(ctx, channel_id, &err).await?;
                        return Ok(RemoveCommitOutcome {
                            channel: CommitGroupResult::Authoritative(Box::new(dto)),
                            rewrapped_docs: Vec::new(),
                            skipped_docs,
                            rewrap_error: None,
                            unread: self.unread_outcome(),
                        });
                    }
                    group = take_mls_group(&mut group_slot)?;
                    self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks);
                    self.finish_merged_pending_commit(channel_id, ctx.passphrase, None)
                        .await?;
                    // Re-seal verified live Living Doc heads and `edit_instructions` policies into
                    // the post-kick epoch with exact CAS pins so legitimate unread edits survive
                    // the epoch boundary while admins can still run cross-epoch `hgy doc rollback`
                    // to any earlier locally cached snapshot. Preserve partial `rewrapped_docs`
                    // and surface any post-commit re-seal error without failing the already-merged
                    // removal.
                    let (rewrapped, rewrap_err) = self
                        .apply_post_remove_living_doc_rewraps(
                            ctx,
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
                            ctx,
                            channel_id,
                            PendingCommitReconcileOptions {
                                restaging_remove_agents: Some(remove_strs),
                                in_command_cas_retry: true,
                                ..PendingCommitReconcileOptions::default()
                            },
                        )
                        .await?
                    {
                        group = self
                            .load_channel_group_async(channel_id)
                            .await?
                            .ok_or_else(|| {
                                CliError::local(
                                    ErrorCode::InternalError,
                                    "missing group after pending commit reconciliation",
                                )
                            })?;
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        let (rewrapped, rewrap_err) = self
                            .apply_post_remove_living_doc_rewraps(
                                ctx,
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
                            ctx,
                            channel_id,
                            CatchUpOptions {
                                breaker: Some(hook_breaker),
                                ..CatchUpOptions::default()
                            },
                        )
                        .await
                        .map_err(|e| hook_breaker.attach_skipped_capture_hint(e))?;
                    group = self
                        .load_channel_group_async(channel_id)
                        .await?
                        .ok_or_else(|| {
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
                    let mut group_slot = Some(group);
                    if self
                        .settle_originating_non_cas_commit_refusal(ctx, channel_id, &mut group_slot)
                        .await?
                    {
                        group = take_mls_group(&mut group_slot)?;
                        if self.apply_staged_doc_pending_marks(channel_id, &staged_pending_marks) {
                            let _ = self.save_async(ctx.passphrase).await;
                        }
                        let (rewrapped, rewrap_err) = self
                            .apply_post_remove_living_doc_rewraps(
                                ctx,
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
                            ctx,
                            channel_id,
                            PendingCommitReconcileOptions::default(),
                        )
                        .await
                    {
                        Ok(true) => {
                            group = self
                                .load_channel_group_async(channel_id)
                                .await?
                                .ok_or_else(|| {
                                    CliError::local(
                                        ErrorCode::InternalError,
                                        "missing group after pending commit reconciliation",
                                    )
                                })?;
                            if self
                                .apply_staged_doc_pending_marks(channel_id, &staged_pending_marks)
                            {
                                let _ = self.save_async(ctx.passphrase).await;
                            }
                            let (rewrapped, rewrap_err) = self
                                .apply_post_remove_living_doc_rewraps(
                                    ctx,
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
                    let err = self
                        .attach_unsettled_staged_commit_hint(err, channel_id, true)
                        .await;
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
