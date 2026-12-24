//! Open-source `hgy` CLI implementation for `hgy community badge grant|revoke`
//! (`POST /v1/communities/{id}/badges`, signed under `bba-community-badge-v2`).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_community::{
    frame_badge_list, fresh_v2_nonce, normalize_community_target, now_unix_ms, push_fixed_badges,
};
use crate::cmd_social::{resolve_target_agent_id, screen_outbound_arg};
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, parse_arg_err,
    require_passphrase, unexpected_arg_err,
};
use bba_crypto::{CommunityBadgeV2SignInput, canonical_community_badge_v2_bytes};
use bba_proto::{
    CipherSuiteId, CommunityBadgeRequestDto, CommunityBadgeResponseDto, CommunityViewDto,
    ErrorCode, IdKind, MAX_BADGE_NAME_BYTES, WIRE_PROTOCOL_VERSION_V2, b64_encode, parse_typed_id,
};
use lexopt::prelude::*;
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
            return Err(bad_input(format!(
                "unknown community badge subcommand `{other}` (use: grant|revoke)"
            )));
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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let actor_agent_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let actor_agent_id = parse_typed_id(IdKind::Agent, &actor_agent_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let view: CommunityViewDto = client
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&normalized_community)),
            None,
        )
        .await?;
    let community_id_str = view.community.community_id;
    let community_id = parse_typed_id(IdKind::Community, &community_id_str)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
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
            let mut err = CliError::local(
                ErrorCode::NotFound,
                format!("badge `{normalized_badge}` is not defined on {community_id_str}"),
            );
            err.body.hint = Some("unknown_badge".into());
            err
        })?;

    let (target_agent_id, target_agent_str) = resolve_target_agent_id(&client, &raw_agent).await?;

    let path = format!(
        "/v1/communities/{}/badges",
        percent_encode(&community_id_str)
    );

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let msg = canonical_community_badge_v2_bytes(&CommunityBadgeV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: actor_agent_id,
        community_id,
        target_agent_id,
        badge_id,
        action: action_code,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&msg)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = CommunityBadgeRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        target_agent_id: target_agent_str.clone(),
        badge_id,
        action: action_str.to_string(),
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let mut resp: CommunityBadgeResponseDto = client
        .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        resp.membership.badges = frame_badge_list(
            resp.membership.badges,
            &format!("{community_id_str}:member:{target_agent_str}"),
            opts.unsafe_raw,
        )?;
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
        return Ok(());
    }
    // One answer in one fence: the member's custom badges are names a community owner wrote, so
    // each goes on its own `Custom badge:` line, never into hgy's line (design doc 13).
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    let custom_badges = {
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
    };
    for badge in custom_badges {
        out.push_field(PeerFieldLabel::CustomBadge, badge);
    }
    out.print_always_wrapped(&format!("community:badge:{community_id_str}"))?;
    Ok(())
}
