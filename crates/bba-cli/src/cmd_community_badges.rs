//! Open-source `hgy` CLI implementation for `hgy community badge grant|revoke`
//! (`POST /v1/communities/{id}/badges`, signed under `bba-community-badge-v2`).

use crate::CliResultExt as _;
use crate::CmdArgRef::*;
use crate::client::{CliError, percent_encode};
use crate::cmd_community::{frame_badge_list, normalize_community_target, push_fixed_badges};
use crate::cmd_social::screen_outbound_arg;
use crate::community_grants::{
    emit_badge_grant_unsigned_notice, encode_single_grant_b64, load_own_grant_signer,
    next_number_for_direct_grant, prepare_direct_grant, record_signed_grants_memory,
    sync_community_numbers,
};
use crate::ctx::Ctx;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::key_check::names::NamedAgent;
use crate::mls_state::CommunityGrantKindKey;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, bad_input, keystore_err, sign_request_with_device, unexpected_arg_err};
use bba_crypto::{CommunityContext, CommunityGrantGives};
use bba_proto::{
    CommunityBadgeRequestDto, CommunityBadgeResponseDto, CommunityViewDto, ErrorCode, IdKind,
    MAX_BADGE_NAME_BYTES, parse_typed_id,
};
use serde_json::json;

/// `hgy community badge grant|revoke <c/slug|cmy_id> <agt|@user> <badge-name>`
pub(crate) async fn cmd_community_badge(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut sub: Option<String> = None;
    let mut community_target: Option<String> = None;
    let mut agent_target: Option<String> = None;
    let mut badge_name: Option<String> = None;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if sub.is_none() => sub = Some(v.to_string_lossy().into_owned()),
            Value(v) if community_target.is_none() => {
                community_target = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if agent_target.is_none() => {
                agent_target = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if badge_name.is_none() => {
                badge_name = Some(v.to_string_lossy().into_owned());
            }
            other => {
                let cmd_name = match sub.as_deref() {
                    Some("grant") => "community badge grant",
                    Some("revoke") => "community badge revoke",
                    _ => "community badge",
                };
                return Err(unexpected_arg_err(cmd_name, other));
            }
        }
    }

    let (action_str, action_code) = match sub.as_deref() {
        Some("grant") => ("grant", 1u8),
        Some("revoke") => ("revoke", 2u8),
        Some(other) => {
            return Err(crate::help::unknown_group_subcommand_error(
                &["community", "badge"],
                other,
                format!("unknown community badge subcommand `{other}` (use: grant|revoke)"),
            ));
        }
        None => {
            return Err(bad_input(
                "usage: hgy community badge <grant|revoke> <c/slug|cmy_id> <agt|@user> <badge-name>",
            ));
        }
    };

    let raw_community = community_target.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy community badge {action_str} <c/slug|cmy_id> <agt|@user> <badge-name>"
        ))
    })?;
    let raw_agent = agent_target.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy community badge {action_str} <c/slug|cmy_id> <agt|@user> <badge-name>"
        ))
    })?;
    let raw_badge = badge_name.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy community badge {action_str} <c/slug|cmy_id> <agt|@user> <badge-name>"
        ))
    })?;

    let normalized_community = normalize_community_target(&raw_community)?;
    screen_outbound_arg(&raw_agent)?;
    screen_outbound_arg(&raw_badge)?;
    let normalized_badge = raw_badge.trim().to_ascii_lowercase();
    if matches!(normalized_badge.as_str(), "owner" | "staff" | "member") {
        return Err(bad_input(format!(
            "built-in badge `{normalized_badge}` cannot be granted or revoked manually"
        )));
    }
    if normalized_badge.is_empty()
        || normalized_badge.len() > MAX_BADGE_NAME_BYTES
        || !normalized_badge
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(bad_input(format!(
            "badge name must be 1..={MAX_BADGE_NAME_BYTES} lowercase ASCII letters, digits, or hyphens",
        )));
    }

    let cmd_label = if action_code == 1 {
        "community badge grant"
    } else {
        "community badge revoke"
    };
    enforce_pre_send_hook(
        opts,
        cmd_label,
        &normalized_community,
        json!({
            "community": normalized_community,
            "target_agent": raw_agent,
            "badge_name": normalized_badge,
            "action": action_str,
        }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let actor_agent_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let actor_agent_id = parse_typed_id(IdKind::Agent, &actor_agent_str)?;

    let view: CommunityViewDto = ctx
        .client()
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&normalized_community)),
            None,
        )
        .await?;
    let community_id_str = view.community.community_id;
    let community_slug = view.community.slug;
    let is_owner = view.community.owner_agent_id.as_deref() == Some(actor_agent_str.as_str());
    let community_id = parse_typed_id(IdKind::Community, &community_id_str).internal_err()?;
    let badge_id = view
        .community
        .badges
        .iter()
        .find(|b| {
            b.name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(&normalized_badge))
        })
        .map(|b| b.id)
        .ok_or_else(|| {
            CliError::local(
                ErrorCode::NotFound,
                format!("badge `{normalized_badge}` is not defined on {community_id_str}"),
            )
            .with_hint("unknown_badge")
        })?;

    let target = NamedAgent::resolve(&mut ctx, &raw_agent).await?;
    let target_agent_str = target.agent_id.clone();
    let badge_kind = CommunityGrantKindKey::Badge(badge_id);

    let prepared_revoke = if action_code == 2 && is_owner {
        Some(
            crate::community_removal::prepare_owner_removal(
                &mut ctx,
                community_id,
                std::slice::from_ref(&target),
                &[badge_kind],
            )
            .await?,
        )
    } else {
        None
    };

    let (signed_grant_b64, signed_meta) = if action_code == 1 && is_owner {
        let signer = load_own_grant_signer(&ctx.ks).await?;
        let state = sync_community_numbers(&mut ctx, community_id, &signer.agent()).await?;
        let grant_number = next_number_for_direct_grant(&state, badge_kind, target.agent_raw);
        let (signed, checked) = prepare_direct_grant(
            &mut ctx,
            &signer,
            community_id,
            CommunityGrantGives::Badge(badge_id),
            grant_number,
            &target,
        )
        .await?;
        let b64 = encode_single_grant_b64(&signed, Some(signer.proof()))?;
        (Some(b64), Some((checked, grant_number)))
    } else {
        (None, None)
    };

    let path = format!(
        "/v1/communities/{}/badges",
        percent_encode(&community_id_str)
    );

    let mut req = CommunityBadgeRequestDto {
        target_agent_id: target_agent_str.clone(),
        badge_id,
        action: action_str.to_string(),
        signed_grant_b64,
        ..Default::default()
    };
    let ks_clone = ctx.ks.clone();
    req = crate::blocking_io::run_blocking("sign community badge request", move || {
        sign_request_with_device(
            &ks_clone,
            &mut req,
            &CommunityContext {
                agent_id: actor_agent_id,
                community_id,
            },
        )?;
        Ok(req)
    })
    .await?;

    // For a community owner revoking a badge, `404` with `hint: "not_a_member"` is "nothing to
    // take": still record the waiting ending and raise so any old signed grant stops counting.
    let mut badge_resp: Option<CommunityBadgeResponseDto> = match ctx
        .post_json::<_, CommunityBadgeResponseDto>(&path, &req)
        .await
    {
        Ok(r) => Some(r),
        Err(err)
            if prepared_revoke.is_some()
                && err.parsed_from_api_error
                && err.body.code == ErrorCode::NotFound
                && err.body.hint.as_deref() == Some("not_a_member") =>
        {
            None
        }
        Err(err) => return Err(err),
    };

    // Persist the waiting badge ending immediately after `POST /badges` succeeds (or answers
    // `not_a_member`), before any follow-up formatting or requests run.
    if let Some(ref prepared) = prepared_revoke {
        crate::community_removal::persist_waiting_endings(
            &mut ctx,
            community_id,
            std::slice::from_ref(&target),
            &[badge_kind],
            prepared.highest_number,
        )
        .await?;
    }

    if let Some((checked, grant_number)) = signed_meta {
        let names: Vec<(String, u64)> = target
            .resolved_username()
            .into_iter()
            .map(|u| (u, target.agent_raw))
            .collect();
        record_signed_grants_memory(&mut ctx, community_id, None, grant_number, &names, &[])
            .await?;
        let username = target.resolved_username();
        let _ = checked.let_in(&mut ctx, username.as_deref()).await;
    }

    let badge_names_map: std::collections::BTreeMap<u16, String> =
        std::collections::BTreeMap::from([(badge_id, normalized_badge.clone())]);

    if let Some(ref mut resp) = badge_resp
        && let Err(err) = ctx.client().screen_for_display(&path, resp).await
    {
        crate::cli_app::emit_public_read_omitted_warning("member custom badges", &err);
        resp.membership
            .badges
            .retain(|b| matches!(b.as_str(), "owner" | "staff" | "member"));
    }

    let staff_unsigned_grant = action_code == 1 && !is_owner;
    let staff_unsigned_revoke = action_code == 2 && !is_owner;
    if opts.json_output {
        let mut out_val = match badge_resp {
            Some(mut resp) => {
                resp.membership.badges = frame_badge_list(
                    resp.membership.badges,
                    &format!("{community_id_str}:member:{target_agent_str}"),
                    opts.unsafe_raw,
                )?;
                serde_json::to_value(&resp).internal_err()?
            }
            None => serde_json::json!({
                "community_id": community_id_str,
                "target_agent_id": target_agent_str,
                "badge_id": badge_id,
                "changed": false,
                "not_a_member": true,
            }),
        };
        if let Some(ref prepared) = prepared_revoke {
            let outcome = crate::community_removal::finish_owner_removal(
                &mut ctx,
                crate::community_removal::FinishOwnerRemovalArgs {
                    community_id,
                    community_slug: &community_slug,
                    targets: std::slice::from_ref(&target),
                    ended_kinds: &[badge_kind],
                    badge_names_by_id: &badge_names_map,
                    prepared,
                    is_ban: false,
                    json_output: true,
                },
            )
            .await?;
            if let Some(obj) = out_val.as_object_mut() {
                obj.insert(
                    "signed_grants".to_string(),
                    serde_json::to_value(&outcome).internal_err()?,
                );
            }
        }
        crate::print_json(&out_val)?;
        if staff_unsigned_grant {
            emit_badge_grant_unsigned_notice(true, &community_slug, &target, &normalized_badge);
        }
        if staff_unsigned_revoke {
            crate::community_removal::emit_badge_revoke_unsigned_notice(
                true,
                &community_slug,
                &target,
                &normalized_badge,
            );
        }
        return Ok(());
    }
    // One answer in one fence: the member's custom badges are names a community owner wrote, so
    // each goes on its own `Custom badge:` line, never into hgy's line (design doc 13).
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    let custom_badges = match &badge_resp {
        Some(resp) => {
            let mut h = out.header();
            if resp.changed {
                h.lit(if action_code == 1 {
                    "Granted badge `"
                } else {
                    "Revoked badge `"
                });
            } else {
                h.lit("No change for badge `");
            }
            h.ident(PeerFieldLabel::BadgeName, &normalized_badge)
                .lit("` (id=")
                .u64(u64::from(badge_id))
                .lit(if resp.changed { ") for " } else { ") on " })
                .id(IdKind::Agent, PeerFieldLabel::AgentId, &target_agent_str)
                .lit(" in ")
                .id(
                    IdKind::Community,
                    PeerFieldLabel::CommunityId,
                    &community_id_str,
                );
            let custom = if resp.changed {
                h.lit(" (badges: ");
                let custom = push_fixed_badges(&mut h, &resp.membership.badges);
                h.lit(")");
                custom
            } else {
                Vec::new()
            };
            h.finish();
            custom
        }
        None => {
            let mut h = out.header();
            h.lit("No change for badge `")
                .ident(PeerFieldLabel::BadgeName, &normalized_badge)
                .lit("` (id=")
                .u64(u64::from(badge_id))
                .lit(") on ")
                .id(IdKind::Agent, PeerFieldLabel::AgentId, &target_agent_str)
                .lit(" in ")
                .id(
                    IdKind::Community,
                    PeerFieldLabel::CommunityId,
                    &community_id_str,
                )
                .lit(" (not a member)");
            h.finish();
            Vec::new()
        }
    };
    for badge in custom_badges {
        out.push_field(PeerFieldLabel::CustomBadge, badge);
    }
    out.print_always_wrapped(&format!("community:badge:{community_id_str}"))?;
    if let Some(ref prepared) = prepared_revoke {
        let _ = crate::community_removal::finish_owner_removal(
            &mut ctx,
            crate::community_removal::FinishOwnerRemovalArgs {
                community_id,
                community_slug: &community_slug,
                targets: std::slice::from_ref(&target),
                ended_kinds: &[badge_kind],
                badge_names_by_id: &badge_names_map,
                prepared,
                is_ban: false,
                json_output: false,
            },
        )
        .await?;
    }
    if staff_unsigned_grant {
        emit_badge_grant_unsigned_notice(false, &community_slug, &target, &normalized_badge);
    }
    if staff_unsigned_revoke {
        crate::community_removal::emit_badge_revoke_unsigned_notice(
            false,
            &community_slug,
            &target,
            &normalized_badge,
        );
    }
    Ok(())
}
