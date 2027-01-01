//! Community-rule signed grant resolution for joining devices (`hgy group join`), rejoin
//! accounting (`GET /v1/communities/{id}/grants/{agent_id}`), and the `hgy group members` head
//! line (design doc 35 §5).

use crate::blocking_io::run_blocking;
use crate::client::{ApiRequest, CliError, percent_encode};
use crate::ctx::Ctx;
use crate::group_invite_check::{
    InviteUse, PaymentOwnerClaims, challenge_owner_agent_id, check_payment_roles_owner,
    has_known_group_owner,
};
use crate::group_statements::{GroupStatementsInForce, apply_group_statements, local_device_proof};
use crate::key_check::refusal::{self, StoppedCommand};
use crate::mls_sync::MAX_GROUP_INFO_RESPONSE_BYTES;
use bba_crypto::{
    AgentIdentity, CommunityGrant, CommunityRule, CommunityRuleAdmits, DeviceProof, GroupRoles,
    JoinSetting, MlsPart, SignedGroupStatement, decode_group_statements,
};
use bba_proto::{
    CommunityMembershipDto, CommunityViewDto, DirectoryJoinMode, ErrorCode, ErrorDetailsDto,
    GroupDirectoryCardDto, GroupInfoViewDto, GroupMembershipDto, IdKind, MyCommunityGrantsDto,
    NamedCommunityGrantDto, PendingGroupInvitesResponseDto, ToFollowersAdmissionPolicy,
    ToFollowersStreamDto, b64_decode, format_typed_id, parse_rights_wire, parse_typed_id,
    rights_mask_to_wire,
};

/// Verify a Base64-encoded `bba-group-statements-v1` payload carrying `[CommunityGrant, DeviceProof]`
/// against `roles` (in force) and `joiner_proof` (certified joining device proof).
///
/// Returns `Some((grant, signer_proof))` strictly when all five conditions of design doc 35 §5
/// hold: [`GroupRoles::verify_grant_by_rule`], and the joiner's proof.
pub(crate) fn verify_grant_b64_against_roles(
    roles: &GroupRoles,
    signed_grant_b64: &str,
    joiner_proof: &DeviceProof,
) -> Option<(SignedGroupStatement, DeviceProof)> {
    let (grant, signer_proof, says) = grant_that_counts(roles, signed_grant_b64)?;
    joiner_proof.verify(&says.agent).ok()?;
    Some((grant, signer_proof))
}

/// The grant in `signed_grant_b64` with its signer's proof and what it says, when it counts under
/// `roles` for the agent that it names.
fn grant_that_counts(
    roles: &GroupRoles,
    signed_grant_b64: &str,
) -> Option<(SignedGroupStatement, DeviceProof, CommunityGrant)> {
    let bytes = b64_decode(signed_grant_b64).ok()?;
    let parts = decode_group_statements(&bytes);
    let grant = parts.community_grant()?;
    let signer_device = grant.grant_signer().ok()?;
    let signer_proof = parts.proof_of(signer_device)?;
    let says = roles.verify_grant_by_rule(grant, signer_proof).ok()?;
    Some((grant.clone(), signer_proof.clone(), says))
}

/// Whether an agent's join needs neither a link nor a signed grant. An agent that already has a leaf in
/// the tree (resyncing this device or joining with a second device), the group owner and the admins
/// that the roles name need none, and nobody does under a join rule that lets everybody in.
pub(crate) fn joins_without_permission(
    in_force: &GroupStatementsInForce,
    member_devices: &[(u64, u64)],
    agent_id: u64,
) -> bool {
    member_devices.iter().any(|(member, _)| *member == agent_id)
        || (in_force.roles.as_ref())
            .is_some_and(|roles| roles.parsed.holder_of(agent_id, 0).is_some())
        || in_force
            .effective_join_rule()
            .is_some_and(|rule| rule.setting.lets_everybody_in())
}

/// Resolve and locally verify the signed grant parts (`[CommunityGrant, DeviceProof(signer)]`)
/// that a joining device must carry in its External Commit under a community rule for staff or
/// a badge (design doc 35 §5).
///
/// Returns:
/// - `Ok(Vec::new())` when no signed grant is required (no roles in force yet, agent already has a
///   leaf in the group, agent is the group owner or an admin in `roles`, joining by invite link,
///   join rule is open/stream-open/stream-paid, or community rule admits every member);
/// - `Ok(parts)` with `[CommunityGrant]` plus `[DeviceProof(signer)]` (omitting a duplicate proof
///   when `signer_proof.device == local_proof.device`) when a counting signed grant is verified;
/// - `Err(cli_err)` before sending any External Commit when the signed community rule has not
///   reached the group's roles statement yet or when the joiner has no signed grant that counts.
pub(crate) async fn resolve_joiner_community_grant_parts(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    self_agent_raw: u64,
    member_devices: &[(u64, u64)],
    invite_token: Option<&str>,
    in_force: &GroupStatementsInForce,
    payment_in_question: bool,
) -> Result<Vec<MlsPart>, CliError> {
    let Some(roles) = in_force.roles.as_ref() else {
        return Ok(Vec::new());
    };
    if invite_token.is_some() || joins_without_permission(in_force, member_devices, self_agent_raw)
    {
        return Ok(Vec::new());
    }

    let Some(rule) = roles.parsed.community_rule.as_ref() else {
        // The server handed out `GroupInfo` without `add_follows`, yet `roles` carries no
        // community rule and `join_rule` does not let everybody in. Distinguish:
        // - Followers-only streams (`StreamApprovalRequired`): never attached to a community; only
        //   report a waiting signed rule when the stream's server policy actually moved away from
        //   `approval_required` (e.g. switched to `paid_subscription` or `open` while commit waits).
        // - Groups (`InviteOnly` / `RequestToJoin`): confirm the caller is a non-member (or the
        //   group has a server-side community key) before returning the waiting-rule refusal.
        let effective_setting = in_force.effective_join_rule().map(|r| r.setting);
        if server_has_waiting_signed_rule(
            ctx,
            channel_id,
            roles.parsed.owner.agent_id,
            effective_setting,
        )
        .await?
        {
            return Err(
                if effective_setting == Some(JoinSetting::StreamApprovalRequired) {
                    signed_stream_policy_not_reached_error(channel_id, roles.parsed.owner.agent_id)
                } else {
                    signed_rule_not_reached_error(channel_id)
                },
            );
        }
        return Ok(Vec::new());
    };

    if matches!(rule.admits, CommunityRuleAdmits::Members) {
        return Ok(Vec::new());
    }

    let ks = ctx.ks.clone();
    let local_proof = run_blocking("load this device's certificate", move || {
        Ok(local_device_proof(&ks))
    })
    .await?
    .ok_or_else(|| {
        refusal::this_device_not_certified(self_agent_raw, channel_id, payment_in_question)
    })?;

    let community_id = format_typed_id(IdKind::Community, rule.community_id);
    let grants_path = format!(
        "/v1/communities/{}/grants/me",
        percent_encode(&community_id)
    );
    let grants_opt = match ctx.get_json::<MyCommunityGrantsDto>(&grants_path).await {
        Ok(dto) => Some(dto),
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) =>
        {
            None
        }
        Err(err) => return Err(err),
    };

    let candidate_b64 = grants_opt.as_ref().and_then(|dto| match rule.admits {
        CommunityRuleAdmits::Members => None,
        CommunityRuleAdmits::Staff => dto.staff_signed_grant_b64.as_deref(),
        CommunityRuleAdmits::Badge(badge_id) => dto
            .badge_signed_grants
            .iter()
            .find(|item| item.badge_id == badge_id)
            .map(|item| item.signed_grant_b64.as_str()),
    });

    if let Some(grant_b64) = candidate_b64 {
        let roles_clone = roles.parsed.clone();
        let grant_b64_owned = grant_b64.to_string();
        let local_proof_clone = local_proof.clone();
        if let Some((grant, signer_proof)) = run_blocking("verify_community_grant", move || {
            Ok(verify_grant_b64_against_roles(
                &roles_clone,
                &grant_b64_owned,
                &local_proof_clone,
            ))
        })
        .await?
        {
            let mut parts = vec![MlsPart::CommunityGrant(grant)];
            if signer_proof.device != local_proof.device {
                parts.push(MlsPart::DeviceProof(signer_proof));
            }
            return Ok(parts);
        }
    }

    Err(no_counting_grant_error(ctx, channel_id, self_agent_raw, rule).await)
}

/// Which command is running the pre-join or pre-pay statement check, so refusals match its wording.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JoinCheckSurface {
    /// Free join (`hgy group join` with no payment in question).
    FreeJoin,
    /// Paid join (`hgy group join` on `402` or `--payment-proof`, or `hgy social stream join`).
    PaidJoin,
    /// Explicit payment (`hgy group pay`, quote discovery or `--proof`).
    GroupPay,
}

impl JoinCheckSurface {
    pub(crate) const fn payment_in_question(self) -> bool {
        matches!(self, Self::PaidJoin | Self::GroupPay)
    }

    /// What a refusal before the payment says did not happen. `None` without a payment.
    const fn pays(self) -> Option<InviteUse> {
        match self {
            Self::FreeJoin => None,
            Self::PaidJoin => Some(InviteUse::PayAndJoin),
            Self::GroupPay => Some(InviteUse::Pay),
        }
    }

    pub(crate) const fn stop(self) -> StoppedCommand {
        match self {
            Self::FreeJoin => StoppedCommand::Group,
            Self::PaidJoin => StoppedCommand::JoinBeforePay,
            Self::GroupPay => StoppedCommand::PayBeforePay,
        }
    }
}

/// Where the `statements_b64` passed to [`check_community_grant_join_eligibility`] came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StatementCheckSource {
    /// From a `200` or `402` response on `GET /v1/groups/{id}/mls/group-info?intent=join&with=statements`,
    /// which already proves the caller is entering by self-serve admission.
    GroupInfo,
    /// From a `402` response on `POST /v1/groups/{id}/access/pay?with=statements`, which may belong
    /// either to self-serve entry or to a pending `request_to_join` applicant; self-serve entry is
    /// always confirmed via `GET /mls/group-info?intent=join&with=statements` first.
    AccessPay402,
    /// From `GET /v1/groups/{id}/directory?mode=facts_only&with=statements` after `POST /access/pay`
    /// or `GET /mls/group-info?intent=join` returned `403`/`404` and [`holds_community_rule_on_roster`]
    /// confirmed the caller holds the community staff or badge on the roster.
    DirectoryCardAfter404,
}

/// Decode and verify `statements_b64` handed out on a directory card, stream view, or `402`
/// body on a blocking worker, starting from an empty [`GroupStatementsInForce`].
pub(crate) async fn verify_card_statements(
    channel_raw: u64,
    statements_b64: Option<&str>,
) -> Result<Option<GroupStatementsInForce>, CliError> {
    let Some(b64) = statements_b64 else {
        return Ok(None);
    };
    let b64_owned = b64.to_string();
    run_blocking("verify_group_statements_for_join", move || {
        let Ok(bytes) = b64_decode(&b64_owned) else {
            return Ok(None);
        };
        let parts = decode_group_statements(&bytes);
        Ok(Some(
            apply_group_statements(
                channel_raw,
                &GroupStatementsInForce::default(),
                None,
                &parts,
            )
            .in_force,
        ))
    })
    .await
}

/// Check community-grant and waiting-rule join eligibility against `statements_b64` across
/// `hgy group pay`, `hgy group join` (free and paid), and `hgy social stream join` (design doc
/// 34 §5.3, design doc 35 §5).
///
/// Runs the full [`resolve_joiner_community_grant_parts`] check so missing/stale signed grants and
/// waiting signed rules (including a followers-only stream whose policy switched from
/// `approval_required` to `paid_subscription` while its commit waits) refuse before any fresh
/// payment is quoted, reserved, or settled. Appends `" Nothing was paid."` only when `surface`
/// involves a payment.
///
/// When `source` is [`StatementCheckSource::AccessPay402`], self-serve admission is always
/// confirmed via `GET /v1/groups/{id}/mls/group-info?intent=join&with=statements` first (including
/// when `roles` carries a community rule): `200`/`402` confirms self-serve entry and runs the
/// grant/waiting-rule check, while `404` means the caller is not entering by self-serve (for
/// example a pending `request_to_join` applicant) and lets the payment proceed.
pub(crate) async fn check_community_grant_join_eligibility(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    self_agent_raw: u64,
    statements_b64: Option<&str>,
    owner_claims: PaymentOwnerClaims<'_>,
    source: StatementCheckSource,
    surface: JoinCheckSurface,
) -> Result<(), CliError> {
    let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
    let in_force = verify_card_statements(chn_raw, statements_b64)
        .await?
        .unwrap_or_default();
    let Some(roles) = in_force.roles.as_ref() else {
        return match source {
            StatementCheckSource::AccessPay402 => {
                Box::pin(check_group_pay_community_grant_via_group_info(
                    ctx,
                    channel_id,
                    self_agent_raw,
                    owner_claims,
                    false,
                    false,
                    surface,
                ))
                .await
            }
            StatementCheckSource::GroupInfo => {
                if surface.pays().is_some() && has_known_group_owner(ctx, channel_id).await? {
                    return Err(refusal::no_signed_roles_in(channel_id, surface.stop()));
                }
                if has_independent_way_in(ctx, channel_id).await? {
                    return Ok(());
                }
                Err(refusal::no_signed_roles_in(channel_id, surface.stop()))
            }
            StatementCheckSource::DirectoryCardAfter404 => {
                if surface.pays().is_some() && has_known_group_owner(ctx, channel_id).await? {
                    return Err(refusal::no_signed_roles_in(channel_id, surface.stop()));
                }
                Ok(())
            }
        };
    };
    if let Some(used_for) = surface.pays() {
        let outcome = used_for.did_not_happen();
        // `GroupPay` remembers an unknown owner before payment; `PaidJoin` lets the join that
        // follows remember it.
        check_payment_roles_owner(
            ctx,
            channel_id,
            roles,
            owner_claims,
            surface == JoinCheckSurface::GroupPay,
            outcome,
        )
        .await?;
    }
    if roles.parsed.holder_of(self_agent_raw, 0).is_some()
        || in_force
            .effective_join_rule()
            .is_some_and(|rule| rule.setting.lets_everybody_in())
    {
        return Ok(());
    }
    if source == StatementCheckSource::AccessPay402 {
        return Box::pin(check_group_pay_community_grant_via_group_info(
            ctx,
            channel_id,
            self_agent_raw,
            owner_claims,
            false,
            false,
            surface,
        ))
        .await;
    }

    let payment_in_question = surface.payment_in_question();
    match resolve_joiner_community_grant_parts(
        ctx,
        channel_id,
        self_agent_raw,
        &[],
        None,
        &in_force,
        payment_in_question,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(mut err) => {
            let is_join_refusal = (err.body.code == ErrorCode::Forbidden
                && err
                    .body
                    .details
                    .as_deref()
                    .and_then(|d| d.reason.as_deref())
                    == Some("no_signed_grant"))
                || (err.body.code == ErrorCode::OperationPending
                    && matches!(
                        err.body
                            .details
                            .as_deref()
                            .and_then(|d| d.pending.as_deref()),
                        Some("community_rule" | "stream_policy")
                    ));
            if is_join_refusal && has_independent_way_in(ctx, channel_id).await? {
                return Ok(());
            }
            if payment_in_question && !err.body.message.ends_with(" Nothing was paid.") {
                err.body.message.push_str(" Nothing was paid.");
            }
            Err(err)
        }
    }
}

/// Fetch statements via `GET /v1/groups/{id}/mls/group-info?intent=join&with=statements` (with an
/// optional directory-card fallback on `404` when `allow_directory_fallback` is true) and run
/// [`check_community_grant_join_eligibility`] before dispatching a fresh `POST /v1/groups/{id}/access/pay`.
///
/// When `allow_settlement_pending` is `true` (used strictly during `--proof` submission, never
/// during quote discovery), a `409 OPERATION_PENDING` with `details.pending == "settlement"`
/// passes through so the original proof can reach `/access/pay` for server reconciliation.
pub(crate) async fn check_group_pay_community_grant_via_group_info(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    self_agent_raw: u64,
    owner_claims: PaymentOwnerClaims<'_>,
    allow_directory_fallback: bool,
    allow_settlement_pending: bool,
    surface: JoinCheckSurface,
) -> Result<(), CliError> {
    let gi_path = format!(
        "/v1/groups/{}/mls/group-info?intent=join&with=statements",
        percent_encode(channel_id)
    );
    let req = ApiRequest::get(&gi_path).cap(MAX_GROUP_INFO_RESPONSE_BYTES);
    match ctx
        .send(&req)
        .await
        .and_then(|res| res.decode_json::<GroupInfoViewDto>())
    {
        Ok(view) => {
            check_community_grant_join_eligibility(
                ctx,
                channel_id,
                self_agent_raw,
                view.statements_b64.as_deref(),
                owner_claims,
                StatementCheckSource::GroupInfo,
                surface,
            )
            .await
        }
        Err(err)
            if err.parsed_from_api_error
                && (err.server_http_status == Some(402)
                    || err.body.code == ErrorCode::PaymentRequired) =>
        {
            let statements_b64 = err
                .body
                .details
                .as_deref()
                .and_then(|d| d.statements_b64.as_deref());
            let gi_claims = PaymentOwnerClaims {
                challenge_owner: owner_claims
                    .challenge_owner
                    .or_else(|| challenge_owner_agent_id(&err)),
                saved_quote_owner: owner_claims.saved_quote_owner,
            };
            check_community_grant_join_eligibility(
                ctx,
                channel_id,
                self_agent_raw,
                statements_b64,
                gi_claims,
                StatementCheckSource::GroupInfo,
                surface,
            )
            .await
        }
        Err(err)
            if allow_settlement_pending
                && crate::mls_sync_commits::is_settlement_pending_conflict(&err) =>
        {
            Ok(())
        }
        Err(err)
            if err.parsed_from_api_error
                && (err.server_http_status == Some(404)
                    || err.body.code == ErrorCode::NotFound) =>
        {
            if allow_directory_fallback {
                check_directory_card_community_grant(
                    ctx,
                    channel_id,
                    self_agent_raw,
                    owner_claims,
                    false,
                    surface,
                )
                .await?;
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Directory-card check on `403`/`404` during `hgy group pay` or plain `hgy group join` so an
/// unsigned badge or staff holder on a public keyed group sees the actionable owner command
/// instead of a bare `404`/`403`, while ordinary outsiders and cardless groups keep the server's
/// refusal. When `include_request_to_join` is `false`, `request_to_join` cards are skipped so
/// applicants with an existing pending join request are not blocked before the server checks
/// `has_pending_join_req`. Appends `" Nothing was paid."` only when `surface` involves a payment.
pub(crate) async fn check_directory_card_community_grant(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    self_agent_raw: u64,
    owner_claims: PaymentOwnerClaims<'_>,
    include_request_to_join: bool,
    surface: JoinCheckSurface,
) -> Result<(), CliError> {
    let dir_path = format!(
        "/v1/groups/{}/directory?mode=facts_only&with=statements",
        percent_encode(channel_id)
    );
    let card = match ctx
        .client()
        .send(&ApiRequest::get(&dir_path), None)
        .await
        .and_then(|res| res.decode_json::<GroupDirectoryCardDto>())
    {
        Ok(card) => card,
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) =>
        {
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    if let Some(used_for) = surface.pays() {
        let chn_raw = parse_typed_id(IdKind::Channel, channel_id)?;
        let in_force = verify_card_statements(chn_raw, card.statements_b64.as_deref())
            .await?
            .unwrap_or_default();
        if let Some(roles) = in_force.roles.as_ref() {
            check_payment_roles_owner(
                ctx,
                channel_id,
                roles,
                owner_claims,
                false,
                used_for.did_not_happen(),
            )
            .await?;
        } else if has_known_group_owner(ctx, channel_id).await? {
            return Err(refusal::no_signed_roles_in(channel_id, surface.stop()));
        }
    }
    if !include_request_to_join && card.directory_join_mode == DirectoryJoinMode::RequestToJoin {
        return Ok(());
    }
    // Only override a server `403`/`404` with `"no_signed_grant"` when this agent actually holds
    // the community staff or badge in the roster; ordinary outsiders keep the server's refusal.
    if !holds_community_rule_on_roster(
        ctx,
        channel_id,
        self_agent_raw,
        card.statements_b64.as_deref(),
    )
    .await?
    {
        return Ok(());
    }
    check_community_grant_join_eligibility(
        ctx,
        channel_id,
        self_agent_raw,
        card.statements_b64.as_deref(),
        owner_claims,
        StatementCheckSource::DirectoryCardAfter404,
        surface,
    )
    .await
}

/// Check whether `self_agent_raw` currently holds the staff or badge named by the group's
/// community rule on the community roster. Propagates transient/rate-limit lookup errors rather
/// than treating them as absence; `403`/`404` or an absent/unverifiable rule returns `Ok(false)`.
pub(crate) async fn holds_community_rule_on_roster(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    self_agent_raw: u64,
    statements_b64: Option<&str>,
) -> Result<bool, CliError> {
    let Ok(chn_raw) = parse_typed_id(IdKind::Channel, channel_id) else {
        return Ok(false);
    };
    let Some(b64) = statements_b64 else {
        return Ok(false);
    };
    let b64_owned = b64.to_string();
    let Some(rule) = run_blocking("verify_directory_card_roles", move || {
        let Ok(bytes) = b64_decode(&b64_owned) else {
            return Ok(None);
        };
        let parts = decode_group_statements(&bytes);
        let Some(roles_stmt) = parts.roles() else {
            return Ok(None);
        };
        let Ok(signer) = roles_stmt.roles_signer() else {
            return Ok(None);
        };
        let Some(proof) = parts.proof_of(signer) else {
            return Ok(None);
        };
        let Ok(roles) = roles_stmt.verify_roles(chn_raw, proof) else {
            return Ok(None);
        };
        Ok(roles.community_rule)
    })
    .await?
    else {
        return Ok(false);
    };
    let community_id = format_typed_id(IdKind::Community, rule.community_id);
    let view = match ctx
        .get_json::<CommunityViewDto>(&format!(
            "/v1/communities/{}",
            percent_encode(&community_id)
        ))
        .await
    {
        Ok(view) => view,
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) =>
        {
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    match rule.admits {
        CommunityRuleAdmits::Members => Ok(false),
        CommunityRuleAdmits::Staff => Ok(view.community.staff.iter().any(|entry| {
            parse_typed_id(IdKind::Agent, &entry.agent_id).ok() == Some(self_agent_raw)
        })),
        CommunityRuleAdmits::Badge(badge_id) => {
            let Some(badge_name) = view
                .community
                .badges
                .iter()
                .find(|b| b.id == badge_id)
                .and_then(|b| b.name.as_deref())
            else {
                return Ok(false);
            };
            let mem_path = format!(
                "/v1/communities/{}/membership",
                percent_encode(&community_id)
            );
            match ctx.get_json::<CommunityMembershipDto>(&mem_path).await {
                Ok(m) => Ok(m.member && m.badges.iter().any(|b| b == badge_name)),
                Err(err)
                    if err.parsed_from_api_error
                        && matches!(err.server_http_status, Some(403 | 404)) =>
                {
                    Ok(false)
                }
                Err(err) => Err(err),
            }
        }
    }
}

/// Returns `true` when the agent has a way to pay/enter `channel_id` independent of the community
/// rule: existing/lapsed group membership (renewal) or a pending direct invite.
async fn has_independent_way_in(ctx: &mut Ctx<'_>, channel_id: &str) -> Result<bool, CliError> {
    let membership_path = format!("/v1/groups/{}/membership", percent_encode(channel_id));
    match ctx.get_json::<GroupMembershipDto>(&membership_path).await {
        Ok(m) if m.member || m.state.is_some() => return Ok(true),
        Ok(_) => {}
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) => {}
        Err(err) => return Err(err),
    }
    match ctx
        .get_json::<PendingGroupInvitesResponseDto>("/v1/groups/invites?limit=200")
        .await
    {
        Ok(page) => Ok(page
            .invites
            .iter()
            .any(|inv| inv.group_id.eq_ignore_ascii_case(channel_id))),
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) =>
        {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

/// Check whether a new agent in a group's ratchet tree is accounted for by a signed community grant
/// when this device joins again by itself (design doc 35 §5).
///
/// `agent` is the one that the leaf's device proved to belong to. Returns `Ok(true)` when a grant
/// for it counts under `roles`, `Ok(false)` when no grant exists (`404`) or fails verification, and
/// `Err` on transient/rate-limit errors so the caller never mistakes a lookup failure for a refusal.
pub(crate) async fn verify_rejoin_agent_community_grant(
    ctx: &mut Ctx<'_>,
    roles: &GroupRoles,
    agent: AgentIdentity,
) -> Result<bool, CliError> {
    let Some(rule) = roles.community_rule.as_ref() else {
        return Ok(false);
    };
    let community_id = format_typed_id(IdKind::Community, rule.community_id);
    let agent_id = format_typed_id(IdKind::Agent, agent.agent_id);
    let path = match rule.admits {
        CommunityRuleAdmits::Members => return Ok(true),
        CommunityRuleAdmits::Staff => format!(
            "/v1/communities/{}/grants/{}?kind=staff",
            percent_encode(&community_id),
            percent_encode(&agent_id)
        ),
        CommunityRuleAdmits::Badge(badge_id) => format!(
            "/v1/communities/{}/grants/{}?kind=badge&badge_id={badge_id}",
            percent_encode(&community_id),
            percent_encode(&agent_id)
        ),
    };
    match ctx.get_json::<NamedCommunityGrantDto>(&path).await {
        Ok(dto) => {
            let roles_clone = roles.clone();
            run_blocking("verify_rejoin_community_grant", move || {
                let grant = grant_that_counts(&roles_clone, &dto.signed_grant_b64);
                Ok(grant.is_some_and(|(_, _, says)| says.agent == agent))
            })
            .await
        }
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) =>
        {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

/// Screen a single community badge name for display through `[public_read]`.
///
/// Only the selected badge's name is sent to the hook (as a `community` row keyed by
/// `community_id`). When the badge name is hidden, fails pure-text checks, or the hook gives no
/// decision, returns `None` so callers fall back to `badge #<id>` / `<badge-name>` without
/// altering grant lookup, refusal code, or exit status. Without `[public_read]`, returns the
/// original validated name unchanged.
async fn screen_selected_badge_name(
    client: &crate::client::BbaHttpClient,
    community_path: &str,
    community_id: &str,
    raw_name: Option<&str>,
    warn_on_no_decision: bool,
) -> Option<String> {
    let name = safe_badge_name(raw_name)?;
    struct SelectedBadgeNameRow<'a> {
        community_id: &'a str,
        badge_name: String,
    }
    impl crate::public_read::PublicRows for SelectedBadgeNameRow<'_> {
        fn public_rows(&mut self, rows: &mut crate::public_read::RowSink<'_>) {
            rows.row("community", self.community_id, |r| {
                r.field("badge_name", &mut self.badge_name);
            });
        }
    }
    let mut display = SelectedBadgeNameRow {
        community_id,
        badge_name: name.to_string(),
    };
    match client
        .screen_for_display(community_path, &mut display)
        .await
    {
        Ok(screened) if !screened.any_hidden() => {
            safe_badge_name(Some(&display.badge_name)).map(str::to_owned)
        }
        Ok(_) => None,
        Err(err) => {
            if warn_on_no_decision && err.body.code == ErrorCode::LocalPolicyBlocked {
                crate::cli_app::emit_public_read_omitted_warning("community badge name", &err);
            }
            None
        }
    }
}

/// Who joins a group by its community rule, for the head of `hgy group members`. The names of the
/// community and the badge come from the server, and their IDs stand there when it doesn't answer.
pub(crate) async fn community_rule_joining_line(ctx: &mut Ctx<'_>, rule: &CommunityRule) -> String {
    if rule.admits == CommunityRuleAdmits::Members {
        return "Joining: by the community rule. hg's server decides who qualifies.".to_owned();
    }
    let community_id = format_typed_id(IdKind::Community, rule.community_id);
    let path = format!("/v1/communities/{}", percent_encode(&community_id));
    let view = ctx.get_json::<CommunityViewDto>(&path).await.ok();
    let community = view.as_ref().map(|view| &view.community);
    let label = format_community_label(rule.community_id, community.map(|c| c.slug.as_str()));
    let CommunityRuleAdmits::Badge(badge_id) = rule.admits else {
        return format!("Joining: the staff of `{label}`, each with a signed grant.");
    };
    let raw_badge = community
        .and_then(|community| community.badges.iter().find(|badge| badge.id == badge_id))
        .and_then(|badge| badge.name.as_deref());
    let badge = screen_selected_badge_name(ctx.client(), &path, &community_id, raw_badge, true)
        .await
        .unwrap_or_else(|| format!("badge #{badge_id}"));
    format!("Joining: the holders of `{badge}` in `{label}`, each with a signed grant.")
}

async fn server_has_waiting_signed_rule(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    owner_agent_raw: u64,
    effective_setting: Option<JoinSetting>,
) -> Result<bool, CliError> {
    if effective_setting == Some(JoinSetting::StreamApprovalRequired) {
        let owner_id = format_typed_id(IdKind::Agent, owner_agent_raw);
        let stream_path = format!("/v1/agents/{}/to-followers", percent_encode(&owner_id));
        return match ctx.get_json::<ToFollowersStreamDto>(&stream_path).await {
            Ok(stream) => {
                Ok(stream.admission_policy != ToFollowersAdmissionPolicy::ApprovalRequired)
            }
            Err(err)
                if err.parsed_from_api_error
                    && matches!(err.server_http_status, Some(403 | 404)) =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        };
    }
    let membership_path = format!("/v1/groups/{}/membership", percent_encode(channel_id));
    match ctx.get_json::<GroupMembershipDto>(&membership_path).await {
        // An existing or lapsed member already has a group-level relationship (direct invite,
        // approved join, or renewal); it is not entering on a waiting signed rule.
        Ok(membership) if membership.member || membership.state.is_some() => Ok(false),
        // Non-member on a public-card group, or a non-member on a private group (`404` hides
        // membership on groups without a public card), even though `GET /mls/group-info?intent=join`
        // admitted this caller without `add_follows`: the server's live access rule (`--key` or
        // `--join-mode open`) has not reached the group's signed statements yet.
        Ok(_) => Ok(true),
        Err(err) if err.parsed_from_api_error && err.server_http_status == Some(404) => Ok(true),
        Err(err) if err.parsed_from_api_error && err.server_http_status == Some(403) => Ok(false),
        Err(err) => Err(err),
    }
}

fn signed_rule_not_reached_error(channel_id: &str) -> CliError {
    let mut err = CliError::local(
        ErrorCode::OperationPending,
        format!(
            "The signed rule of `{channel_id}` has not reached the group yet. Try again later."
        ),
    )
    .with_hint("Try again later once the community owner's signed rule has reached the group.");
    err.body.retryable = true;
    err.body.details = Some(Box::new(ErrorDetailsDto {
        pending: Some("community_rule".to_string()),
        ..Default::default()
    }));
    err
}

fn signed_stream_policy_not_reached_error(channel_id: &str, owner_agent_raw: u64) -> CliError {
    let owner_id = format_typed_id(IdKind::Agent, owner_agent_raw);
    let mut err = CliError::local(
        ErrorCode::OperationPending,
        format!(
            "The signed policy of `{channel_id}` still says the owner approves each follower; the change has not reached the stream yet. Try again later or ask `{owner_id}` to run `hgy social stream read`."
        ),
    )
    .with_hint(format!(
        "Try again later or ask `{owner_id}` to run `hgy social stream read` so the updated stream policy reaches the stream."
    ));
    err.body.retryable = true;
    err.body.details = Some(Box::new(ErrorDetailsDto {
        pending: Some("stream_policy".to_string()),
        ..Default::default()
    }));
    err
}

async fn no_counting_grant_error(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    self_agent_raw: u64,
    rule: &CommunityRule,
) -> CliError {
    let community_id = format_typed_id(IdKind::Community, rule.community_id);
    let self_agent_id = format_typed_id(IdKind::Agent, self_agent_raw);
    let community_path = format!("/v1/communities/{}", percent_encode(&community_id));
    let view = ctx.get_json::<CommunityViewDto>(&community_path).await.ok();
    let community_label = format_community_label(
        rule.community_id,
        view.as_ref().map(|v| v.community.slug.as_str()),
    );

    let (message, hint) = match rule.admits {
        CommunityRuleAdmits::Badge(badge_id) => {
            let raw_name = view.as_ref().and_then(|v| {
                v.community
                    .badges
                    .iter()
                    .find(|b| b.id == badge_id)
                    .and_then(|b| b.name.as_deref())
            });
            let resolved_name = screen_selected_badge_name(
                ctx.client(),
                &community_path,
                &community_id,
                raw_name,
                false,
            )
            .await;
            let (badge_display, badge_cmd_arg) = match resolved_name {
                Some(name) => (name.clone(), name),
                None => (format!("badge #{badge_id}"), "<badge-name>".to_string()),
            };
            let cmd = format!(
                "hgy community badge grant {community_label} {self_agent_id} {badge_cmd_arg}"
            );
            (
                format!(
                    "You have no signed grant for `{badge_display}` in `{community_label}` that counts in `{channel_id}`. Ask the community owner to run: `{cmd}`."
                ),
                format!("Ask the community owner to run: `{cmd}`."),
            )
        }
        CommunityRuleAdmits::Staff | CommunityRuleAdmits::Members => {
            let rights = view
                .as_ref()
                .and_then(|v| {
                    v.community.staff.iter().find(|entry| {
                        parse_typed_id(IdKind::Agent, &entry.agent_id).ok() == Some(self_agent_raw)
                    })
                })
                .and_then(|entry| parse_rights_wire(&entry.rights, true, false).ok())
                .map(|mask| rights_mask_to_wire(mask).join(","))
                .filter(|rights| !rights.is_empty())
                .unwrap_or_else(|| "<rights>".to_string());
            let cmd =
                format!("hgy community update {community_label} --staff {self_agent_id}={rights}");
            (
                format!(
                    "You have no signed grant for staff in `{community_label}` that counts in `{channel_id}`. Ask the community owner to run: `{cmd}`."
                ),
                format!("Ask the community owner to run: `{cmd}`."),
            )
        }
    };

    let mut err = CliError::local(ErrorCode::Forbidden, message).with_hint(hint);
    err.body.retryable = false;
    err.body.details = Some(Box::new(ErrorDetailsDto {
        reason: Some("no_signed_grant".to_string()),
        ..Default::default()
    }));
    err
}

fn format_community_label(community_id: u64, slug: Option<&str>) -> String {
    match slug.filter(|s| is_safe_ascii_slug(s)) {
        Some(slug) => format!("c/{slug}"),
        None => format_typed_id(IdKind::Community, community_id),
    }
}

fn safe_badge_name(name: Option<&str>) -> Option<&str> {
    name.filter(|s| is_safe_ascii_slug(s))
}

fn is_safe_ascii_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
