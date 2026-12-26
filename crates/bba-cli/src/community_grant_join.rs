//! Community-rule signed grant resolution for joining devices (`hgy group join`), rejoin
//! accounting (`GET /v1/communities/{id}/grants/{agent_id}`), and the `hgy group members` head
//! line (design doc 35 §5).

use crate::client::{CliError, percent_encode};
use crate::ctx::Ctx;
use crate::group_statements::{GroupStatementsInForce, local_device_proof};
use bba_crypto::{
    CommunityRule, CommunityRuleAdmits, DeviceProof, GroupRoles, JoinSetting, MlsPart,
    SignedGroupStatement, decode_group_statements,
};
use bba_proto::{
    CommunityViewDto, ErrorCode, ErrorDetailsDto, GroupAccessDto, GroupMembershipDto, IdKind,
    MyCommunityGrantsDto, NamedCommunityGrantDto, b64_decode, format_typed_id, parse_rights_wire,
    parse_typed_id, rights_mask_to_wire,
};

/// Whether a join rule lets any agent join by itself without an invite or community rule.
fn join_rule_lets_everybody_in(setting: JoinSetting) -> bool {
    matches!(
        setting,
        JoinSetting::Open | JoinSetting::StreamOpen | JoinSetting::StreamPaidSubscription
    )
}

/// Verify a Base64-encoded `bba-group-statements-v1` payload carrying `[CommunityGrant, DeviceProof]`
/// against `roles` (in force) and `joiner_proof` (certified joining device proof).
///
/// Returns `Some((grant, signer_proof))` strictly when all five conditions of design doc 35 §5
/// hold via [`GroupRoles::verify_joiner_grant`].
pub(crate) fn verify_grant_b64_against_roles(
    roles: &GroupRoles,
    signed_grant_b64: &str,
    joiner_proof: &DeviceProof,
) -> Option<(SignedGroupStatement, DeviceProof)> {
    let bytes = b64_decode(signed_grant_b64).ok()?;
    let parts = decode_group_statements(&bytes);
    let grant = parts.community_grant()?;
    let signer_device = grant.grant_signer().ok()?;
    let signer_proof = parts.proof_of(signer_device)?;
    roles
        .verify_joiner_grant(grant, signer_proof, joiner_proof)
        .ok()?;
    Some((grant.clone(), signer_proof.clone()))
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
) -> Result<Vec<MlsPart>, CliError> {
    let Some(roles) = in_force.roles.as_ref() else {
        return Ok(Vec::new());
    };
    // An agent that already has a leaf in the tree (resyncing this device or joining with a
    // second device) and the group owner / admins named in `roles` need no signed grant.
    if member_devices.iter().any(|(aid, _)| *aid == self_agent_raw)
        || roles.parsed.holder_of(self_agent_raw, 0).is_some()
        || invite_token.is_some()
    {
        return Ok(Vec::new());
    }
    if in_force
        .effective_join_rule()
        .is_some_and(|rule| join_rule_lets_everybody_in(rule.setting))
    {
        return Ok(Vec::new());
    }

    let Some(rule) = roles.parsed.community_rule.as_ref() else {
        // The server handed out `GroupInfo` without `add_follows`, yet `roles` carries no
        // community rule and `join_rule` does not let everybody in. Confirm this is an unpropagated
        // community rule (non-member admitted by server key, or member of a server-keyed group)
        // before returning the waiting-rule refusal so unrelated invite-only flows stay unaffected.
        if server_expects_community_rule(ctx, channel_id).await? {
            return Err(signed_rule_not_reached_error(channel_id));
        }
        return Ok(Vec::new());
    };

    if matches!(rule.admits, CommunityRuleAdmits::Members) {
        return Ok(Vec::new());
    }

    let local_proof = local_device_proof(&ctx.ks).ok_or_else(|| {
        CliError::local(
            ErrorCode::KeyCheckFailed,
            format!(
                "This device has no valid certificate to verify a signed grant for `{channel_id}`. Nothing was sent."
            ),
        )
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

    if let Some(grant_b64) = candidate_b64
        && let Some((grant, signer_proof)) =
            verify_grant_b64_against_roles(&roles.parsed, grant_b64, &local_proof)
    {
        let mut parts = vec![MlsPart::CommunityGrant(grant)];
        if signer_proof.device != local_proof.device {
            parts.push(MlsPart::DeviceProof(signer_proof));
        }
        return Ok(parts);
    }

    Err(no_counting_grant_error(ctx, channel_id, self_agent_raw, rule).await)
}

/// Check whether a new agent in a group's ratchet tree is accounted for by a signed community grant
/// when this device joins again by itself (design doc 35 §5).
///
/// Returns `Ok(true)` when a grant counts under `roles` and `joiner_proof`, `Ok(false)` when no
/// grant exists (`404`) or fails verification, and `Err` on transient/rate-limit errors so the
/// caller never mistakes a lookup failure for a refusal.
#[expect(dead_code, reason = "used by B5 commit 3 rejoin check")]
pub(crate) async fn verify_rejoin_agent_community_grant(
    ctx: &mut Ctx<'_>,
    roles: &GroupRoles,
    joiner_proof: &DeviceProof,
) -> Result<bool, CliError> {
    let Some(rule) = roles.community_rule.as_ref() else {
        return Ok(false);
    };
    let community_id = format_typed_id(IdKind::Community, rule.community_id);
    let agent_id = format_typed_id(IdKind::Agent, joiner_proof.device.agent_id);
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
        Ok(dto) => Ok(
            verify_grant_b64_against_roles(roles, &dto.signed_grant_b64, joiner_proof).is_some(),
        ),
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) =>
        {
            Ok(false)
        }
        Err(err) => Err(err),
    }
}

/// Format the community-rule joining line for the head of `hgy group members` (design doc 35 §5).
///
/// Returns `None` for `CommunityRuleAdmits::Members` so the caller emits design doc 34 §5.10's
/// every-member line instead.
#[expect(dead_code, reason = "used by B5 commit 2 group members head")]
pub(crate) fn format_community_rule_joining_line(
    rule: &CommunityRule,
    community_slug: Option<&str>,
    badge_name: Option<&str>,
) -> Option<String> {
    let community_label = format_community_label(rule.community_id, community_slug);
    match rule.admits {
        CommunityRuleAdmits::Members => None,
        CommunityRuleAdmits::Staff => Some(format!(
            "Joining: the staff of `{community_label}`, each with a signed grant."
        )),
        CommunityRuleAdmits::Badge(badge_id) => {
            let badge_label = safe_badge_name(badge_name)
                .map(str::to_string)
                .unwrap_or_else(|| format!("badge #{badge_id}"));
            Some(format!(
                "Joining: the holders of `{badge_label}` in `{community_label}`, each with a signed grant."
            ))
        }
    }
}

async fn server_expects_community_rule(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
) -> Result<bool, CliError> {
    let membership_path = format!("/v1/groups/{}/membership", percent_encode(channel_id));
    match ctx.get_json::<GroupMembershipDto>(&membership_path).await {
        Ok(membership) if !membership.member => Ok(true),
        Ok(_) => {
            let access_path = format!("/v1/groups/{}/access", percent_encode(channel_id));
            match ctx.get_json::<GroupAccessDto>(&access_path).await {
                Ok(access) => Ok(access.key.is_some()),
                Err(err)
                    if err.parsed_from_api_error
                        && matches!(err.server_http_status, Some(403 | 404)) =>
                {
                    Ok(false)
                }
                Err(err) => Err(err),
            }
        }
        Err(err)
            if err.parsed_from_api_error && matches!(err.server_http_status, Some(403 | 404)) =>
        {
            Ok(true)
        }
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

async fn no_counting_grant_error(
    ctx: &mut Ctx<'_>,
    channel_id: &str,
    self_agent_raw: u64,
    rule: &CommunityRule,
) -> CliError {
    let community_id = format_typed_id(IdKind::Community, rule.community_id);
    let self_agent_id = format_typed_id(IdKind::Agent, self_agent_raw);
    let view = ctx
        .get_json::<CommunityViewDto>(&format!(
            "/v1/communities/{}",
            percent_encode(&community_id)
        ))
        .await
        .ok();
    let community_label = format_community_label(
        rule.community_id,
        view.as_ref().map(|v| v.community.slug.as_str()),
    );

    let (message, hint) = match rule.admits {
        CommunityRuleAdmits::Badge(badge_id) => {
            let resolved_name = view.as_ref().and_then(|v| {
                v.community
                    .badges
                    .iter()
                    .find(|b| b.id == badge_id)
                    .and_then(|b| safe_badge_name(b.name.as_deref()))
            });
            let (badge_display, badge_cmd_arg) = match resolved_name {
                Some(name) => (name.to_string(), name.to_string()),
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
