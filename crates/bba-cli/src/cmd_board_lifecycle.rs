//! Open-source `hgy` CLI commands for Board Lifecycle (`CMY-15`, Design Doc 06 §3.1 & §4):
//! - `hgy board lifecycle b/<slug> [--json]`
//! - `hgy board delete b/<slug> --confirm <slug> [--expected-version <n>] [--json]`
//! - `hgy board claim <file|complete|withdraw|reject> b/<slug> [--claim-id <id>] [--community-version <n>] [--json]`
//! - `hgy board transfer b/<slug> <agt|@user> [--detach] [--json]`

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::{enforce_accountless_read_pre_send, enforce_pre_send_hook, now_unix_ms};
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase, sign_request_with_device, unexpected_arg_err,
};
use bba_crypto::{
    BoardClaimV2SignInput, BoardDeleteV2SignInput, CommunityContext,
    canonical_board_claim_v2_bytes, canonical_board_delete_v2_bytes, random_bytes,
};
use bba_proto::{
    BoardClaimAction, BoardClaimDto, BoardClaimRequestDto, BoardClaimState, BoardDeleteRequestDto,
    BoardDeletedDto, BoardLifecycleDto, BoardSummaryDto, CipherSuiteId, CommunityDto,
    CommunitySpaceRequestDto, CommunityTransferDto, CommunityTransferRequestDto, CommunityViewDto,
    ErrorCode, IdKind, PublicAgentProfileDto, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    parse_board_claim_id, parse_typed_id,
};
use bba_safety::{SlugPrefix, normalize_slug};
use lexopt::prelude::*;
use serde_json::json;
use std::path::Path;

fn normalize_board_slug_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    normalize_slug(raw.trim(), SlugPrefix::Board)
        .map_err(|e| bad_input(format!("invalid board slug `{raw}`: {e}")))
}

fn fresh_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

enum ParsedAgentTarget {
    Canonical(String, u64),
    Username(String),
}

fn parse_agent_target_syntax(raw: &str) -> Result<ParsedAgentTarget, CliError> {
    screen_outbound_arg(raw)?;
    let trimmed = raw.trim();
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let normalized = bba_safety::validate_username_lookup_syntax(after_at)
            .map_err(|e| bad_input(format!("invalid @username: {e}")))?;
        return Ok(ParsedAgentTarget::Username(normalized));
    }
    if crate::has_known_typed_id_prefix(raw) || crate::has_known_typed_id_prefix(trimmed) {
        let (id, canonical) = crate::parse_cli_id_arg(IdKind::Agent, raw).map_err(|mut err| {
            err.body.message.push_str(
                "; to name a username that starts with an ID prefix, prefix it with `@` (for example `@<username>`)",
            );
            err
        })?;
        return Ok(ParsedAgentTarget::Canonical(canonical, id));
    }
    let normalized = bba_safety::validate_username_lookup_syntax(trimmed)
        .map_err(|e| bad_input(format!("invalid agent ID or @username: {e}")))?;
    Ok(ParsedAgentTarget::Username(normalized))
}

async fn resolve_agent_target(
    client: &BbaHttpClient,
    parsed: ParsedAgentTarget,
) -> Result<(String, u64), CliError> {
    match parsed {
        ParsedAgentTarget::Canonical(canonical, id) => Ok((canonical, id)),
        ParsedAgentTarget::Username(normalized) => {
            let path = format!("/v1/agents/@{}", percent_encode(&normalized));
            let prof: PublicAgentProfileDto = client.get_json(&path, None).await?;
            let id = parse_typed_id(IdKind::Agent, &prof.agent_id)
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            Ok((prof.agent_id, id))
        }
    }
}

fn require_enrolled_agent_id(ks: &LocalKeystoreState) -> Result<u64, CliError> {
    let raw_id = ks
        .agent_id
        .as_deref()
        .ok_or_else(|| keystore_err("keystore has no enrolled agent_id"))?;
    parse_typed_id(IdKind::Agent, raw_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))
}

/// `hgy board lifecycle b/<slug> [--json]`
pub(crate) async fn cmd_board_lifecycle(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slug: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("board lifecycle", other)),
        }
    }
    let slug = slug.ok_or_else(|| bad_input("usage: hgy board lifecycle b/<slug> [--json]"))?;
    let slug = normalize_board_slug_arg(&slug)?;
    let path = format!("/v1/boards/{}/lifecycle", percent_encode(&slug));
    enforce_accountless_read_pre_send(opts, "board lifecycle", &path, json!({ "slug": slug }))
        .await?;
    let client = BbaHttpClient::from_opts(opts);
    let dto: BoardLifecycleDto = client.get_json(&path, None).await?;
    if opts.json_output {
        let out = serde_json::to_string_pretty(&dto)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        println!("{out}");
        return Ok(());
    }
    // The server's answer in one fence, every server-supplied token validated: one that fails
    // its validator prints on its own `Label: value` line (design doc 13 §1.2).
    use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    out.header()
        .slug("b/", PeerFieldLabel::Slug, &dto.slug)
        .lit(" (")
        .id(IdKind::Board, PeerFieldLabel::BoardId, &dto.board_id)
        .lit(") starter=")
        .bool(dto.starter)
        .lit(" empty=")
        .bool(dto.empty)
        .lit(" idle_since=")
        .ts_or_never(dto.idle_since_ms)
        .finish();
    if let Some(ts) = dto.claimable_at_ms {
        out.header().lit("claimable_at: ").ts(ts).finish();
    }
    if let Some(ref c) = dto.pending_claim {
        out.header()
            .lit("pending_claim: id=")
            .ident(PeerFieldLabel::Id, &c.claim_id)
            .lit(" claimer=")
            .id(IdKind::Agent, PeerFieldLabel::AgentId, &c.claimer_agent_id)
            .lit(" completes_after=")
            .ts(c.completes_after_ms)
            .lit(" expires=")
            .ts(c.expires_at_ms)
            .finish();
    }
    out.print_always_wrapped(&format!("board:lifecycle:b/{slug}"))
}

/// `hgy board delete b/<slug> --confirm <slug> [--expected-version <n>] [--json]`
pub(crate) async fn cmd_board_delete(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slug: Option<String> = None;
    let mut confirm: Option<String> = None;
    let mut expected_version: Option<u64> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("confirm") => {
                if confirm.is_some() {
                    return Err(bad_input("--confirm specified more than once"));
                }
                confirm = Some(next_str(parser)?);
            }
            Long("expected-version") => {
                if expected_version.is_some() {
                    return Err(bad_input("--expected-version specified more than once"));
                }
                expected_version = Some(next_parse::<u64>(parser)?);
            }
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("board delete", other)),
        }
    }

    let raw_slug = slug.ok_or_else(|| {
        bad_input("usage: hgy board delete b/<slug> --confirm <slug> [--expected-version <n>]")
    })?;
    let slug = normalize_board_slug_arg(&raw_slug)?;
    let raw_confirm = confirm
        .ok_or_else(|| bad_input("--confirm <slug> is required to confirm empty-board deletion"))?;
    let confirm_slug = normalize_board_slug_arg(&raw_confirm)?;
    if confirm_slug != slug {
        return Err(bad_input(format!(
            "--confirm `{confirm_slug}` must match target board slug `{slug}`"
        )));
    }

    enforce_pre_send_hook(
        opts,
        "board_delete",
        &slug,
        json!({
            "slug": slug,
            "confirm_slug": confirm_slug,
            "expected_version": expected_version,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_raw = require_enrolled_agent_id(&ks)?;
    let client = BbaHttpClient::from_opts(opts);

    let board: BoardSummaryDto = client
        .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
        .await?;
    let board_raw = parse_typed_id(IdKind::Board, &board.board_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let ver = match expected_version {
        Some(v) => v,
        None => {
            let view: CommunityViewDto = client
                .get_json(
                    &format!("/v1/communities/{}", percent_encode(&board.community_id)),
                    None,
                )
                .await?;
            view.community.version
        }
    };

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_nonce()?;
    let sign_bytes = canonical_board_delete_v2_bytes(&BoardDeleteV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        board_id: board_raw,
        expected_version: ver,
        confirm_slug: &confirm_slug,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = BoardDeleteRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        expected_version: ver,
        confirm_slug: confirm_slug.clone(),
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let path = format!("/v1/boards/{}/delete", percent_encode(&slug));
    let resp: BoardDeletedDto = match client
        .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(r) => r,
        Err(err) if is_ambiguous_write_error(&err) => {
            return Err(mark_write_outcome_error(
                err,
                false,
                "board delete outcome uncertain; check `hgy board lifecycle` before retrying"
                    .to_string(),
            ));
        }
        Err(err) => return Err(err),
    };

    if opts.json_output {
        let out = serde_json::to_string_pretty(&resp)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        println!("{out}");
        return Ok(());
    }
    let resp_slug = crate::text_fence::plain_slug(&resp.slug);
    let board_id = crate::text_fence::plain_typed_id(IdKind::Board, &resp.board_id);
    println!(
        "deleted b/{resp_slug} ({board_id}) community_deleted={} hold_until={} cleanup_pending={}",
        resp.community_deleted,
        crate::http_date::format_iso8601_utc_ms_or_never(resp.hold_until_ms),
        resp.cleanup_pending
    );
    Ok(())
}

/// `hgy board claim <file|complete|withdraw|reject> b/<slug> [--claim-id <id>] [--community-version <n>] [--json]`
pub(crate) async fn cmd_board_claim(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut action_str: Option<String> = None;
    let mut slug: Option<String> = None;
    let mut claim_id_arg: Option<String> = None;
    let mut community_version: Option<u64> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("claim-id") => {
                if claim_id_arg.is_some() {
                    return Err(bad_input("--claim-id specified more than once"));
                }
                claim_id_arg = Some(next_str(parser)?);
            }
            Long("community-version") => {
                if community_version.is_some() {
                    return Err(bad_input("--community-version specified more than once"));
                }
                community_version = Some(next_parse::<u64>(parser)?);
            }
            Value(v) if action_str.is_none() => action_str = Some(v.to_string_lossy().into_owned()),
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("board claim", other)),
        }
    }

    let action_raw = action_str.ok_or_else(|| {
        bad_input("usage: hgy board claim <file|complete|withdraw|reject> b/<slug> [--claim-id <id>] [--community-version <n>]")
    })?;
    let action = match action_raw.trim().to_ascii_lowercase().as_str() {
        "file" => BoardClaimAction::File,
        "complete" => BoardClaimAction::Complete,
        "withdraw" => BoardClaimAction::Withdraw,
        "reject" => BoardClaimAction::Reject,
        other => {
            return Err(bad_input(format!(
                "unknown board claim action `{other}` (use file|complete|withdraw|reject)"
            )));
        }
    };
    let raw_slug = slug.ok_or_else(|| {
        bad_input("usage: hgy board claim <file|complete|withdraw|reject> b/<slug> [--claim-id <id>] [--community-version <n>]")
    })?;
    let slug = normalize_board_slug_arg(&raw_slug)?;

    if action == BoardClaimAction::File && claim_id_arg.is_some() {
        return Err(bad_input(
            "--claim-id is not allowed with `board claim file`",
        ));
    }
    if action != BoardClaimAction::File && community_version.is_some() {
        return Err(bad_input(
            "--community-version is only allowed with `board claim file`",
        ));
    }

    let explicit_claim_id = match claim_id_arg.as_deref() {
        Some(raw) => {
            screen_outbound_arg(raw)?;
            Some(
                parse_board_claim_id(raw)
                    .map_err(|e| bad_input(format!("invalid --claim-id: {e}")))?,
            )
        }
        None => None,
    };

    enforce_pre_send_hook(
        opts,
        "board_claim",
        &slug,
        json!({
            "slug": slug,
            "action": action_raw,
            "claim_id": explicit_claim_id.map(|v| v.to_string()),
            "community_version": community_version,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_raw = require_enrolled_agent_id(&ks)?;
    let client = BbaHttpClient::from_opts(opts);

    let board: BoardSummaryDto = client
        .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
        .await?;
    let board_raw = parse_typed_id(IdKind::Board, &board.board_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let (resolved_claim_id, resolved_community_version) = match action {
        BoardClaimAction::File => {
            let ver = match community_version {
                Some(v) => v,
                None => {
                    let view: CommunityViewDto = client
                        .get_json(
                            &format!("/v1/communities/{}", percent_encode(&board.community_id)),
                            None,
                        )
                        .await?;
                    view.community.version
                }
            };
            (None, Some(ver))
        }
        BoardClaimAction::Complete | BoardClaimAction::Withdraw | BoardClaimAction::Reject => {
            let cid = match explicit_claim_id {
                Some(id) => id,
                None => {
                    let lc: BoardLifecycleDto = client
                        .get_json(
                            &format!("/v1/boards/{}/lifecycle", percent_encode(&slug)),
                            None,
                        )
                        .await?;
                    let pending = lc.pending_claim.ok_or_else(|| {
                        CliError::local(
                            ErrorCode::NotFound,
                            format!("b/{slug} has no pending board claim"),
                        )
                    })?;
                    parse_board_claim_id(&pending.claim_id).map_err(|e| {
                        CliError::local(ErrorCode::InternalError, format!("server claim_id: {e}"))
                    })?
                }
            };
            (Some(cid), None)
        }
    };

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_nonce()?;
    let sign_bytes = canonical_board_claim_v2_bytes(&BoardClaimV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        board_id: board_raw,
        action: action.as_u8(),
        claim_id: resolved_claim_id,
        community_version: resolved_community_version,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = BoardClaimRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        action,
        claim_id: resolved_claim_id.map(|id| id.to_string()),
        community_version: resolved_community_version,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let path = format!("/v1/boards/{}/claim", percent_encode(&slug));
    if action == BoardClaimAction::Complete {
        let cmy: CommunityDto = match client
            .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
            .await
        {
            Ok(v) => v,
            Err(err) if is_ambiguous_write_error(&err) => {
                return Err(mark_write_outcome_error(
                    err,
                    false,
                    "board claim outcome uncertain; check `hgy board lifecycle` before retrying"
                        .to_string(),
                ));
            }
            Err(err) => return Err(err),
        };
        if opts.json_output {
            // Frame untrusted community text authored by the previous community owner
            // (title, description, tags, rules, welcome_message, badge names) unless
            // `--unsafe-raw` was explicitly requested (Rule 16).
            let framed = crate::cmd_community::frame_community_dto(cmy, opts.unsafe_raw)?;
            let out = serde_json::to_string_pretty(&framed)
                .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
            println!("{out}");
            return Ok(());
        }
        let cmy_slug = crate::text_fence::plain_slug(&cmy.slug);
        let cmy_id = crate::text_fence::plain_typed_id(IdKind::Community, &cmy.community_id);
        println!("claimed b/{slug} -> now community owner of c/{cmy_slug} ({cmy_id})");
        return Ok(());
    }

    let dto: BoardClaimDto = match client
        .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(v) => v,
        Err(err) if is_ambiguous_write_error(&err) => {
            return Err(mark_write_outcome_error(
                err,
                false,
                "board claim outcome uncertain; check `hgy board lifecycle` before retrying"
                    .to_string(),
            ));
        }
        Err(err) => return Err(err),
    };

    if opts.json_output {
        let out = serde_json::to_string_pretty(&dto)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        println!("{out}");
        return Ok(());
    }
    let state = match dto.state {
        BoardClaimState::Pending => "pending",
        BoardClaimState::Withdrawn => "withdrawn",
        BoardClaimState::Rejected => "rejected",
    };
    let claim_id = if bba_proto::parse_board_claim_id(&dto.claim_id).is_ok() {
        dto.claim_id.as_str()
    } else {
        "[unsafe_id]"
    };
    println!("board claim {claim_id} on b/{slug}: state={state}");
    Ok(())
}

struct DetachBoardTarget<'a> {
    agent_raw: u64,
    community_id: &'a str,
    community_raw: u64,
    expected_version: u64,
    board_id: &'a str,
}

async fn sign_and_send_detach_board(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    target: &DetachBoardTarget<'_>,
) -> Result<CommunityDto, CliError> {
    let mut req = CommunitySpaceRequestDto {
        expected_version: target.expected_version,
        action: "detach".to_string(),
        kind: "board".to_string(),
        space_id: target.board_id.to_string(),
        ..Default::default()
    };
    sign_request_with_device(
        ks,
        &mut req,
        &CommunityContext {
            agent_id: target.agent_raw,
            community_id: target.community_raw,
        },
    )?;
    let path = format!(
        "/v1/communities/{}/spaces",
        percent_encode(target.community_id)
    );
    client
        .authed_post_json(&path, &req, ks, ks_path, pass)
        .await
}

/// `hgy board transfer b/<slug> <agt|@user> [--detach] [--json]`
pub(crate) async fn cmd_board_transfer(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slug: Option<String> = None;
    let mut recipient: Option<String> = None;
    let mut detach = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("detach") => detach = true,
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            Value(v) if recipient.is_none() => recipient = Some(v.to_string_lossy().into_owned()),
            other => return Err(unexpected_arg_err("board transfer", other)),
        }
    }

    let raw_slug =
        slug.ok_or_else(|| bad_input("usage: hgy board transfer b/<slug> <agt|@user> [--detach]"))?;
    let slug = normalize_board_slug_arg(&raw_slug)?;
    let raw_recipient = recipient
        .ok_or_else(|| bad_input("usage: hgy board transfer b/<slug> <agt|@user> [--detach]"))?;
    let parsed_recipient = parse_agent_target_syntax(&raw_recipient)?;

    enforce_pre_send_hook(
        opts,
        "board_transfer",
        &slug,
        json!({
            "slug": slug,
            "recipient": raw_recipient,
            "detach": detach,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_raw = require_enrolled_agent_id(&ks)?;
    let client = BbaHttpClient::from_opts(opts);

    let (recipient_id, _) = resolve_agent_target(&client, parsed_recipient).await?;
    let board: BoardSummaryDto = client
        .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
        .await?;
    // Checked here so that a wrong ID in the answer is refused with its own code. The signing
    // step reads the ID again from the body.
    parse_typed_id(IdKind::Board, &board.board_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let view: CommunityViewDto = client
        .get_json(
            &format!("/v1/communities/{}", percent_encode(&board.community_id)),
            None,
        )
        .await?;
    let board_count = view.spaces.iter().filter(|s| s.kind == "board").count();

    let (target_community_id, target_community_version, detached) = if board_count > 1 {
        if view.community.founding_board_id == board.board_id {
            return Err(CliError::local(
                ErrorCode::Forbidden,
                "cannot transfer the founding board of a multi-board community; use `hgy community transfer` instead",
            ));
        }
        if !detach {
            return Err(bad_input(
                "board belongs to a multi-board community; pass `--detach` to detach it into its own community first",
            ));
        }
        let orig_cid_raw = parse_typed_id(IdKind::Community, &board.community_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let _ = sign_and_send_detach_board(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
            &DetachBoardTarget {
                agent_raw,
                community_id: &board.community_id,
                community_raw: orig_cid_raw,
                expected_version: view.community.version,
                board_id: &board.board_id,
            },
        )
        .await?;
        let refreshed: BoardSummaryDto = client
            .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
            .await?;
        let detached_view: CommunityViewDto = client
            .get_json(
                &format!(
                    "/v1/communities/{}",
                    percent_encode(&refreshed.community_id)
                ),
                None,
            )
            .await?;
        (
            refreshed.community_id,
            detached_view.community.version,
            true,
        )
    } else {
        (board.community_id.clone(), view.community.version, false)
    };

    let target_cid_raw = parse_typed_id(IdKind::Community, &target_community_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let mut req = CommunityTransferRequestDto {
        offer_version: target_community_version,
        action: "offer".to_string(),
        to_agent_id: Some(recipient_id.clone()),
        ..Default::default()
    };
    sign_request_with_device(
        &ks,
        &mut req,
        &CommunityContext {
            agent_id: agent_raw,
            community_id: target_cid_raw,
        },
    )?;
    let path = format!(
        "/v1/communities/{}/transfer",
        percent_encode(&target_community_id)
    );
    let offer: CommunityTransferDto = match client
        .authed_post_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(o) => o,
        Err(err) if is_ambiguous_write_error(&err) => {
            return Err(mark_write_outcome_error(
                err,
                false,
                "board transfer offer outcome uncertain; check community state before retrying"
                    .to_string(),
            ));
        }
        Err(err) => return Err(err),
    };

    if opts.json_output {
        let out = serde_json::to_string_pretty(&json!({
            "board_id": board.board_id,
            "slug": slug,
            "detached": detached,
            "transfer": offer,
        }))
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        println!("{out}");
        return Ok(());
    }
    let offer_cmy_id = crate::text_fence::plain_typed_id(IdKind::Community, &offer.community_id);
    println!(
        "offered handover of b/{slug} (community {offer_cmy_id}) to {recipient_id} (detached={detached}, offer_version={})",
        offer.offer_version
    );
    Ok(())
}
