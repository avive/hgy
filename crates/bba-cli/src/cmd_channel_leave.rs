//! `hgy group leave [<grp_id> | --group <grp_id>] [--yes]` (`POST /v1/groups/{id}/leave`, signed
//! v2 `bba-group-leave-v2`, permitted while suspended).

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_channel::set_channel_arg;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::mls_state::resolve_mls_state_path;
use crate::mls_sync::{MlsSession, fresh_v2_nonce, now_unix_ms};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_str,
    parse_arg_err, require_passphrase,
};
use bba_crypto::canonical_group_leave_v2_bytes;
use bba_proto::{
    CipherSuiteId, ErrorCode, GroupMembershipDto, IdKind, LeaveGroupRequestDto,
    LeaveGroupResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;

/// `hgy group leave [<grp_id> | --group <grp_id>] [--yes] [--json]`
pub(crate) async fn cmd_channel_leave(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut group: Option<String> = None;
    let mut yes = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("group") => {
                let v = next_str(parser)?;
                set_channel_arg(&mut group, v)?;
            }
            Long("yes") => yes = true,
            Value(v) => {
                set_channel_arg(&mut group, v.to_string_lossy().into_owned())?;
            }
            other => return Err(crate::unexpected_arg_err("group leave", other)),
        }
    }
    let group = group.ok_or_else(|| {
        bad_input("usage: hgy group leave <grp_id> [--yes] (or --group <grp_id>)")
    })?;
    let group_raw = crate::parse_cli_typed_id(IdKind::Channel, &group)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let group = format_typed_id(IdKind::Channel, group_raw);

    enforce_pre_send_hook(opts, "group leave", &group, json!({ "group_id": group })).await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_raw = ks
        .agent_id
        .as_deref()
        .and_then(|id| parse_typed_id(IdKind::Agent, id).ok())
        .ok_or_else(|| keystore_err("keystore missing agent_id; complete signup first"))?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    // The server names what `--yes` agrees to when one of these is needed and missing.
    let sign_bytes = canonical_group_leave_v2_bytes(
        CipherSuiteId::MlDsa87,
        agent_raw,
        group_raw,
        yes,
        yes,
        signed_at_ms,
        &nonce,
    );
    let signature = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = LeaveGroupRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        confirm_close: yes,
        confirm_paid_time: yes,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&signature),
    };

    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;
    let path = format!("/v1/groups/{}/leave", percent_encode(&group));
    let result = client
        .authed_post_json::<_, LeaveGroupResponseDto>(
            &path,
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await;
    let left = match result {
        Ok(resp) => Left {
            membership_rev: resp.membership_rev,
            member_count: resp.member_count,
            keys_removed: Some(resp.keys_removed),
            closed: resp.closed,
            already_left: resp.already_left,
        },
        // A resent request reached the server twice. The first one counted only if the server says
        // that the caller is out.
        Err(err) if err.parsed_from_api_error && err.body.code == ErrorCode::NonceReplayed => {
            match confirmed_out(&client, &mut ks, opts, pass, &group).await {
                Some(membership) => Left {
                    membership_rev: membership.membership_rev,
                    member_count: membership.member_count,
                    keys_removed: None,
                    closed: false,
                    already_left: false,
                },
                None => return Err(err),
            }
        }
        Err(err) if is_ambiguous_write_error(&err) => {
            return Err(mark_write_outcome_error(
                err,
                true,
                format!(
                    "it is not known whether you left {group}; run `hgy group leave {group}` again, which is safe when you already left (`404` then means that the group no longer exists)"
                ),
            ));
        }
        Err(err) => return Err(err),
    };

    if let Err(err) = forget_local_group(opts, &ks, pass, &group) {
        crate::cli_eprintln!(
            "warn: you left {group}, but this device's local copy of it could not be deleted ({}); run `hgy group leave {group}` again to delete it",
            err.body.message
        );
    }
    print_left(opts, &group, &left);
    Ok(())
}

struct Left {
    membership_rev: u64,
    member_count: u64,
    /// `None` when the server's answer to the leave was lost.
    keys_removed: Option<bool>,
    closed: bool,
    already_left: bool,
}

/// The caller's membership when the server confirms that it is neither a member nor lapsed.
async fn confirmed_out(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    opts: &GlobalOpts,
    passphrase: &[u8],
    group: &str,
) -> Option<GroupMembershipDto> {
    client
        .authed_get_json::<GroupMembershipDto>(
            &format!("/v1/groups/{}/membership", percent_encode(group)),
            ks,
            &opts.keystore_path,
            passphrase,
        )
        .await
        .ok()
        .filter(|m| !m.member && m.state.as_deref() != Some("lapsed"))
}

fn forget_local_group(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    passphrase: &[u8],
    group: &str,
) -> Result<(), CliError> {
    let state_path = resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    if !state_path.exists() {
        return Ok(());
    }
    MlsSession::open(opts, ks, passphrase)?.forget_group(group, passphrase)
}

fn print_left(opts: &GlobalOpts, group: &str, left: &Left) {
    if opts.json_output {
        let mut out = json!({
            "group_id": group,
            "membership_rev": left.membership_rev,
            "member_count": left.member_count,
            "closed": left.closed,
            "already_left": left.already_left,
        });
        if let (Some(keys_removed), Some(obj)) = (left.keys_removed, out.as_object_mut()) {
            obj.insert("keys_removed".into(), json!(keys_removed));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        return;
    }
    if left.closed {
        println!("Closed group {group} permanently (messages and Living Documents deleted).");
        return;
    }
    let verb = if left.already_left {
        "Already left"
    } else {
        "Left"
    };
    println!("{verb} group {group} (members: {}).", left.member_count);
    if left.keys_removed == Some(false) {
        println!(
            "You can read nothing more from it. Your devices' keys are removed when the group owner or an admin next runs `hgy group sync-mls`; until then you can't join again."
        );
    }
}
