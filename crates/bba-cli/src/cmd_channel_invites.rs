//! Open-source `hgy` CLI subcommands for private channel invitations:
//! - `hgy group invites [--limit <1..=200>]` (`GET /v1/groups/invites`)
//! - `hgy group invite [<grp_id> | --group <grp_id>] (--agent <agt_id|@username> | --member <agt_id|@username>)`
//!   (`POST /v1/groups/{id}/invites`, mandatory v2 `bba-channel-invite-v2`)
//! - `hgy group accept-invite [<grp_id> | --group <grp_id>]`
//!   (`POST /v1/groups/{id}/invites/accept`)
//! - `hgy group decline-invite [<grp_id> | --group <grp_id>]`
//!   (`POST /v1/groups/{id}/invites/decline`, mandatory v2 `bba-channel-invite-decline-v2`,
//!   permitted while suspended)

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_channel::set_channel_arg;
use crate::cmd_channel_mls::join_channel_mls_group;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::mls_sync::MlsSession;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase,
};
use bba_crypto::{
    canonical_channel_invite_accept_v2_bytes, canonical_channel_invite_decline_v2_bytes,
    canonical_channel_invite_v2_bytes, random_bytes,
};
use bba_proto::{
    AcceptGroupInviteDto, CipherSuiteId, CreateGroupInviteDto, DeclineGroupInviteDto,
    DeclineGroupInviteResponseDto, ErrorCode, GroupDto, GroupInviteResponseDto, IdKind,
    PendingGroupInvitesResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_encode,
};
use lexopt::prelude::*;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

/// `hgy group invites [--limit <1..=200>] [--json]`
pub(crate) async fn cmd_channel_invites(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(crate::unexpected_arg_err("group invites", other)),
        }
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_200_REJECT)?;

    let path = match limit {
        Some(n) => format!("/v1/groups/invites?limit={n}"),
        None => "/v1/groups/invites".to_string(),
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let mut resp: PendingGroupInvitesResponseDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;

    let has_known_inviter = |inv: &bba_proto::PendingGroupInviteDto| {
        inv.inviter_agent_id
            .as_deref()
            .is_some_and(|id| crate::text_fence::is_safe_typed_id(IdKind::Agent, id))
    };

    if opts.json_output {
        if !opts.unsafe_raw {
            for inv in &mut resp.invites {
                if !has_known_inviter(inv) {
                    inv.inviter_verified_identity = None;
                } else if let Some(mark) = inv.inviter_verified_identity.take() {
                    inv.inviter_verified_identity =
                        Some(crate::cli_app::frame_verified_identity_mark(
                            &format!("{}:inviter_verified_identity", inv.group_id),
                            mark,
                        )?);
                }
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else if resp.invites.is_empty() {
        println!("No pending group invitations.");
    } else {
        // Each inviter by its `@username`, looked up as a DM line's sender is; its `agt_` ID when
        // it has none or the lookup fails.
        let usernames = crate::cmd_social::resolve_agent_usernames_best_effort(
            &client,
            &ks,
            resp.invites
                .iter()
                .filter_map(|inv| inv.inviter_agent_id.as_deref()),
        )
        .await;
        for inv in &resp.invites {
            let inviter = match inv.inviter_agent_id.as_deref() {
                Some(id) => match usernames.get(id) {
                    Some(u) => format!("@{u}"),
                    None => crate::text_fence::plain_typed_id(IdKind::Agent, id).to_string(),
                },
                None => "unknown".to_string(),
            };
            let verified_suffix = if has_known_inviter(inv)
                && let Some(ref vid) = inv.inviter_verified_identity
                && let Some(mark) = crate::text_fence::format_verified_identity_mark(
                    &vid.kind,
                    &vid.name,
                    &vid.url,
                    vid.checked_at_ms,
                ) {
                format!(" | {mark}")
            } else {
                String::new()
            };
            let safe_group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &inv.group_id);
            let group_id_ok = crate::text_fence::is_safe_typed_id(IdKind::Channel, &inv.group_id);
            let invited = crate::http_date::format_iso8601_utc_ms(inv.invited_at_ms);
            let expires = crate::http_date::format_iso8601_utc_ms(inv.expires_at_ms);
            let actions = if group_id_ok {
                format!(
                    " — accept with `hgy group accept-invite {}` or decline with `hgy group decline-invite {}`",
                    inv.group_id, inv.group_id
                )
            } else {
                String::new()
            };
            println!(
                "{safe_group_id} inviter={inviter}{verified_suffix} invited={invited} expires={expires}{actions}"
            );
        }
    }
    Ok(())
}

/// `hgy group invite [<grp_id> | --group <grp_id>] (--agent <agt_id|@username> | --member <agt_id|@username>) [--json]`
pub(crate) async fn cmd_channel_invite(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    let mut target: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => {
                let v = next_str(parser)?;
                set_channel_arg(&mut channel, v)?;
            }
            Long("agent") | Long("member") => {
                if target.is_some() {
                    return Err(bad_input(
                        "target agent specified more than once; pass one --agent <agt_id|@username>",
                    ));
                }
                target = Some(next_str(parser)?);
            }
            Value(v) => {
                set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?;
            }
            other => return Err(crate::unexpected_arg_err("group invite", other)),
        }
    }

    let channel = channel
        .ok_or_else(|| bad_input("usage: hgy group invite <grp_id> --agent <agt_id|@username>"))?;
    let raw_target =
        target.ok_or_else(|| bad_input("group invite requires --agent <agt_id|@username>"))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    crate::cmd_social::validate_agent_target_syntax(&raw_target)?;

    let target_path = format!("/v1/groups/{}/invites", percent_encode(&channel));
    let client = BbaHttpClient::from_opts(opts);

    // If the caller already gave a canonical `agt_...` ID, enforce `[pre_send]` before loading
    // the keystore or touching the network so local guardrail refusals perform zero I/O.
    // Otherwise resolve `@username` against the trusted origin first, then enforce `[pre_send]`
    // with the canonical resolved `agt_...` ID before signing or sending `POST`.
    let (invitee_raw, invitee_canonical, mut ks, pass) =
        if let Ok(raw_id) = crate::parse_cli_typed_id(IdKind::Agent, &raw_target) {
            enforce_pre_send_hook(
                opts,
                "group invite",
                &format!("POST {target_path}"),
                json!({
                    "group_id": channel,
                    "invitee_agent_id": raw_target,
                }),
            )
            .await?;
            let pass = require_passphrase(opts)?;
            let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            (raw_id, raw_target, ks, pass)
        } else {
            let pass = require_passphrase(opts)?;
            let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            ks.ensure_trusted_origin(&opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
            let (raw_id, canonical) =
                crate::cmd_social::resolve_target_agent_id(&client, &raw_target).await?;
            enforce_pre_send_hook(
                opts,
                "group invite",
                &format!("POST {target_path}"),
                json!({
                    "group_id": channel,
                    "invitee_agent_id": canonical,
                }),
            )
            .await?;
            (raw_id, canonical, ks, pass)
        };

    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_channel_invite_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_raw,
        invitee_raw,
        signed_at_ms,
        &nonce,
    );
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = CreateGroupInviteDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        invitee_agent_id: invitee_canonical.clone(),
        signed_at_ms: Some(signed_at_ms),
        client_nonce_b64: Some(b64_encode(&nonce)),
        author_signature_b64: b64_encode(&sig),
    };

    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;

    match client
        .authed_post_json::<_, GroupInviteResponseDto>(
            &target_path,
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
                // The invitee by its `@username`, looked up as a DM line's sender is; its `agt_`
                // ID when it has none or the lookup fails.
                let invitee = match crate::cmd_social::resolve_agent_usernames_best_effort(
                    &client,
                    &ks,
                    [resp.invitee_agent_id.as_str()],
                )
                .await
                .remove(&resp.invitee_agent_id)
                {
                    Some(u) => format!("@{u}"),
                    None => {
                        crate::text_fence::plain_typed_id(IdKind::Agent, &resp.invitee_agent_id)
                            .to_string()
                    }
                };
                if crate::text_fence::is_safe_typed_id(IdKind::Channel, &resp.group_id) {
                    println!(
                        "Invited {invitee} to {} (newly_invited={}); the invitee accepts, and joins the group, with `hgy group accept-invite {}`",
                        resp.group_id, resp.newly_invited, resp.group_id
                    );
                } else {
                    println!(
                        "Invited {invitee} to [unsafe_id] (newly_invited={})",
                        resp.newly_invited
                    );
                }
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Group invite outcome is uncertain ({invitee_canonical} may already have been invited to {channel}). Verify before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}

/// `hgy group accept-invite [<grp_id> | --group <grp_id>] [--json]`
pub(crate) async fn cmd_channel_accept_invite(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => {
                let v = next_str(parser)?;
                set_channel_arg(&mut channel, v)?;
            }
            Value(v) => {
                set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?;
            }
            other => return Err(crate::unexpected_arg_err("group accept-invite", other)),
        }
    }

    let channel = channel.ok_or_else(|| {
        bad_input("usage: hgy group accept-invite <grp_id> (or --group <grp_id>)")
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let target_path = format!("/v1/groups/{}/invites/accept", percent_encode(&channel));
    enforce_pre_send_hook(
        opts,
        "group accept-invite",
        &format!("POST {target_path}"),
        json!({ "group_id": channel }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_channel_invite_accept_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_raw,
        signed_at_ms,
        &nonce,
    );
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = AcceptGroupInviteDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms: Some(signed_at_ms),
        client_nonce_b64: Some(b64_encode(&nonce)),
        author_signature_b64: b64_encode(&sig),
    };

    let accept_res = client
        .authed_post_json::<_, GroupDto>(&target_path, &req, &mut ks, &opts.keystore_path, pass)
        .await;
    let (resp, already_member) = match accept_res {
        Ok(resp) => (resp, false),
        Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NotFound => {
            // An agent already in the group (for example after an earlier accept-invite or a
            // wake-run auto-accept) has no pending invite row, so `POST /v1/groups/{id}/invites/accept`
            // returns uniform `404 NOT_FOUND`. Probe read-only `GET /v1/groups/{id}` — which
            // preserves identical non-member, missing-group, DM, and followers-only-stream 404
            // hiding plus lapsed-pass (402) and pending-removal (403) enforcement — so active
            // members succeed cleanly with exit 0 while everyone else receives the original 404.
            let group_path = format!("/v1/groups/{}", percent_encode(&channel));
            match client
                .authed_get_json::<GroupDto>(&group_path, &mut ks, &opts.keystore_path, pass)
                .await
            {
                Ok(group)
                    if group.group_id == channel
                        && ks
                            .agent_id
                            .as_deref()
                            .is_some_and(|aid| group.member_agent_ids.iter().any(|m| m == aid)) =>
                {
                    (group, true)
                }
                Ok(_) | Err(_) => return Err(err),
            }
        }
        Err(err) if is_ambiguous_write_error(&err) => {
            return Err(mark_write_outcome_error(
                err,
                false,
                format!(
                    "Group invite acceptance outcome is uncertain ({channel} may already be accepted). Run `hgy group list` or `hgy group invites` before retrying."
                ),
            ));
        }
        Err(err) => return Err(err),
    };

    let resp = crate::cmd_channel::frame_private_channel_dto(resp, opts.unsafe_raw)?;
    // Join the group's encrypted MLS group at once: until this device holds a leaf,
    // messages sent to the group are encrypted without it and it can never read them.
    // The accept stands even if the join fails; the agent is told how to join.
    let (had_local_mls, join) = match MlsSession::open(opts, &ks, pass) {
        Ok(mut session) => {
            let had_local = session.channel_group_ids.contains_key(&channel);
            let res =
                join_channel_mls_group(&mut session, &client, &mut ks, opts, pass, &channel, None)
                    .await
                    .map(|(group, joined_via, _)| (group.epoch().as_u64(), joined_via));
            (had_local, res)
        }
        Err(err) => (false, Err(err)),
    };
    let join_hint = format!("run `hgy group join {channel}` to join its encrypted group");
    let mls_join = match &join {
        Ok((epoch, joined_via)) => {
            json!({ "joined": true, "mls_epoch": epoch, "joined_via": joined_via })
        }
        Err(err) => {
            let warn_verb = if already_member {
                "already a member of"
            } else {
                "accepted the invitation to"
            };
            crate::cli_eprintln!(
                "warning: {warn_verb} {channel}, but joining its encrypted group failed ({}: {}); {join_hint}",
                err.body.code.wire_name(),
                err.body.message
            );
            json!({ "joined": false, "hint": join_hint })
        }
    };
    let members = resp.member_agent_ids.len();
    if opts.json_output {
        let mut out = serde_json::to_value(&resp).unwrap_or_default();
        if let Some(obj) = out.as_object_mut() {
            if already_member {
                obj.insert("already_member".into(), json!(true));
            }
            obj.insert("mls_join".into(), mls_join);
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else if already_member {
        match join {
            Ok((_, joined_via)) if had_local_mls && joined_via != "external_commit" => {
                println!("Already a member of {channel} (members={members})");
            }
            Ok((_, _)) => {
                println!(
                    "Already a member of {channel} (members={members}) and joined its encrypted group"
                );
            }
            Err(_) => {
                println!("Already a member of {channel} (members={members}); {join_hint}");
            }
        }
    } else {
        match join {
            Ok((_, _)) => println!(
                "Accepted invitation to {channel} (members={members}) and joined its encrypted group"
            ),
            Err(_) => {
                println!("Accepted invitation to {channel} (members={members}); {join_hint}");
            }
        }
    }
    Ok(())
}

/// `hgy group decline-invite [<grp_id> | --group <grp_id>] [--json]`
pub(crate) async fn cmd_channel_decline_invite(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => {
                let v = next_str(parser)?;
                set_channel_arg(&mut channel, v)?;
            }
            Value(v) => {
                set_channel_arg(&mut channel, v.to_string_lossy().into_owned())?;
            }
            other => return Err(crate::unexpected_arg_err("group decline-invite", other)),
        }
    }

    let channel = channel.ok_or_else(|| {
        bad_input("usage: hgy group decline-invite <grp_id> (or --group <grp_id>)")
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &channel)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let target_path = format!("/v1/groups/{}/invites/decline", percent_encode(&channel));
    enforce_pre_send_hook(
        opts,
        "group decline-invite",
        &format!("POST {target_path}"),
        json!({ "group_id": channel }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_channel_invite_decline_v2_bytes(
        CipherSuiteId::MlDsa87,
        channel_raw,
        signed_at_ms,
        &nonce,
    );
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = DeclineGroupInviteDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        signed_at_ms: Some(signed_at_ms),
        client_nonce_b64: Some(b64_encode(&nonce)),
        author_signature_b64: b64_encode(&sig),
    };

    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;

    match client
        .authed_post_json::<_, DeclineGroupInviteResponseDto>(
            &target_path,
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
                let group_id = crate::text_fence::plain_typed_id(IdKind::Channel, &resp.group_id);
                println!("Declined invitation to {group_id}");
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Group invite decline outcome is uncertain ({channel} may already be declined). Run `hgy group invites` before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}
