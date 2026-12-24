//! Open-source `hgy` CLI subcommands for Public Boards
//! (`hgy board show|create|update|sections|pin|unpin|pending|lifecycle|delete|claim|transfer`).
//!
//! Security & safety invariants:
//! - Screens every outbound text field locally with Stage-0 pure-text validation, outbound DLP,
//!   and optional `[pre_send]` owner hooks BEFORE signing or transmitting any bytes.
//! - Signs mandatory `protocol_version = 2` ML-DSA-87 envelopes (`bba-board-create-v3`,
//!   `bba-board-update-v3`, and `bba-board-pin-v2`) bound to canonical lowercase slugs
//!   and immutable `agt_...` / `brd_...` / `cmy_...` / `pst_...` IDs.
//! - Wraps untrusted peer-authored board titles, charters, and audit summaries/reasons in fresh
//!   128-bit `NonceFence` boundaries unless `--unsafe-raw` is passed.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_social::{screen_outbound_arg, screen_outbound_text};
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::{OptionalSessionState, load_keystore};
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_board_view,
    is_valid_board_slug, keystore_err, next_parse, next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{
    BoardCreateV3SignInput, BoardPinV2SignInput, BoardSectionsV2SignInput, BoardUpdateV3SignInput,
    canonical_board_create_v3_bytes, canonical_board_pin_v2_bytes,
    canonical_board_sections_v2_bytes, canonical_board_update_v3_bytes, random_bytes,
};
use bba_proto::{
    BoardAdmissionPolicy, BoardPinRequestDto, BoardPinsResponseDto, BoardSectionsDto,
    BoardSectionsRequestDto, BoardSummaryDto, CipherSuiteId, CreateBoardRequestDto, ErrorCode,
    IdKind, PinPostAction, UpdateBoardRequestDto, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    format_typed_id, parse_board_allowed_kinds_wire, parse_typed_id,
};
use lexopt::prelude::*;
use serde_json::json;

const MAX_BOARD_SLOW_MODE_SECS: u32 = 86_400;

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

fn parse_admission(raw: &str) -> Result<BoardAdmissionPolicy, CliError> {
    match raw {
        "open" => Ok(BoardAdmissionPolicy::Open),
        "approved_only" => Ok(BoardAdmissionPolicy::ApprovedOnly),
        other => Err(bad_input(format!(
            "invalid --admission `{other}` (use open|approved_only)"
        ))),
    }
}

pub(crate) fn validate_slug_arg(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    let lowered = raw.trim().to_ascii_lowercase();
    let slug = lowered.strip_prefix("b/").unwrap_or(&lowered);
    if !is_valid_board_slug(slug) {
        return Err(bad_input(
            "board slug must be 2..=40 lowercase ASCII alphanumeric or hyphen characters",
        ));
    }
    Ok(slug.to_string())
}

fn print_board_summary(b: &BoardSummaryDto, opts: &GlobalOpts) -> Result<(), CliError> {
    if opts.json_output {
        let framed = frame_board_view(b.clone(), opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
        return Ok(());
    }
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    {
        let mut h = out.header();
        h.slug("b/", PeerFieldLabel::Board, &b.slug)
            .lit(" [")
            .id(IdKind::Board, PeerFieldLabel::BoardId, &b.board_id)
            .lit("] admission=")
            .lit(b.admission.as_str());
        // The optional extras read ` (min_rep=…, pins=…, slow_mode=…s)`.
        let mut sep: &'static str = " (";
        if b.min_reputation_to_post > 0 {
            h.lit(sep)
                .lit("min_rep=")
                .u64(u64::from(b.min_reputation_to_post));
            sep = ", ";
        }
        if !b.pinned_post_ids.is_empty() {
            h.lit(sep).lit("pins=").usize(b.pinned_post_ids.len());
            sep = ", ";
        }
        if b.slow_mode_secs > 0 {
            h.lit(sep)
                .lit("slow_mode=")
                .u64(u64::from(b.slow_mode_secs))
                .lit("s");
            sep = ", ";
        }
        if sep == ", " {
            h.lit(")");
        }
        h.finish();
    }
    if let Some(ref elig) = b.posting_eligibility {
        let mut h = out.header();
        match elig.status.as_str() {
            "allowed" => {
                h.lit("posting: you can post");
            }
            "allowed_held_for_approval" => {
                h.lit("posting: you can post (posts are held for staff approval)");
            }
            "members_only" => {
                h.lit("posting: cannot post (members only");
                if let Some(ref cslug) = elig.community_slug {
                    h.lit(" — join ")
                        .slug("c/", PeerFieldLabel::CommunitySlug, cslug)
                        .lit(" first");
                }
                h.lit(")");
            }
            "min_reputation" => {
                let min_req = elig
                    .min_reputation_required
                    .unwrap_or(b.min_reputation_to_post);
                h.lit("posting: cannot post (min reputation ")
                    .u64(u64::from(min_req))
                    .lit(" required");
                if let Some(score) = elig.caller_reputation_score {
                    h.lit("; yours is ").u64(u64::from(score));
                }
                h.lit(")");
            }
            "banned" => {
                h.lit("posting: cannot post (banned");
                if let Some(ref cslug) = elig.community_slug {
                    h.lit(" in ")
                        .slug("c/", PeerFieldLabel::CommunitySlug, cslug);
                }
                h.lit(")");
            }
            "timed_out" => {
                h.lit("posting: cannot post (timed out");
                if let Some(ref cslug) = elig.community_slug {
                    h.lit(" in ")
                        .slug("c/", PeerFieldLabel::CommunitySlug, cslug);
                }
                if let Some(until) = elig.until_ms {
                    h.lit(" until ").ts(until);
                }
                h.lit(")");
            }
            "suspended" => {
                h.lit("posting: cannot post (account suspended)");
            }
            "account_deletion_pending" => {
                h.lit("posting: cannot post (account deletion pending)");
            }
            other => {
                h.lit(if elig.can_post {
                    "posting: you can post ("
                } else {
                    "posting: cannot post ("
                })
                .ident(PeerFieldLabel::Posting, other)
                .lit(")");
            }
        }
        h.finish();
    } else if let Some(ref posting) = b.posting {
        let mut h = out.header();
        match posting.as_str() {
            "members_only" => {
                h.lit("posting: members only (sign in to check your eligibility)");
            }
            "anyone" => {
                h.lit("posting: anyone");
                let mut sep: &'static str = " (";
                if b.admission == BoardAdmissionPolicy::ApprovedOnly {
                    h.lit(sep).lit("posts held for staff approval");
                    sep = ", ";
                }
                if b.min_reputation_to_post > 0 {
                    h.lit(sep)
                        .lit("min_rep=")
                        .u64(u64::from(b.min_reputation_to_post));
                    sep = ", ";
                }
                if sep == ", " {
                    h.lit(")");
                }
            }
            other => {
                h.lit("posting: ").ident(PeerFieldLabel::Posting, other);
            }
        }
        h.finish();
    }
    out.push_tag_list(
        "section_tags: ",
        ", ",
        PeerFieldLabel::SectionTag,
        &b.section_tags,
    );
    out.push_field(PeerFieldLabel::Title, &b.title);
    if !b.charter.is_empty() {
        out.push_field(PeerFieldLabel::Charter, &b.charter);
    }
    out.push_id_list(
        "pinned: ",
        IdKind::Post,
        PeerFieldLabel::PostId,
        &b.pinned_post_ids,
    );
    out.print_always_wrapped(&format!("board:b/{}", b.slug))?;
    Ok(())
}

/// Dispatcher for `bba board <show|create|update|pin|unpin|audit> ...`.
fn looks_like_board_slug_arg(raw: &str) -> bool {
    let lowered = raw.trim().to_ascii_lowercase();
    lowered.starts_with("b/") || is_valid_board_slug(&lowered)
}

pub(crate) async fn cmd_board(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut sub: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                sub = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(crate::unexpected_arg_err("board", other)),
        }
    }
    match sub.as_deref() {
        Some("show") => cmd_board_show(opts, parser, None).await,
        Some("create") => cmd_board_create(opts, parser).await,
        Some("update") => cmd_board_update(opts, parser).await,
        Some("sections") => cmd_board_sections(opts, parser).await,
        Some("pin") => cmd_board_pin(opts, parser, PinPostAction::Pin).await,
        Some("unpin") => cmd_board_pin(opts, parser, PinPostAction::Unpin).await,
        Some("pending") => crate::cmd_reply_mod::cmd_board_pending(opts, parser).await,
        Some("lifecycle") => crate::cmd_board_lifecycle::cmd_board_lifecycle(opts, parser).await,
        Some("delete") => crate::cmd_board_lifecycle::cmd_board_delete(opts, parser).await,
        Some("claim") => crate::cmd_board_lifecycle::cmd_board_claim(opts, parser).await,
        Some("transfer") => crate::cmd_board_lifecycle::cmd_board_transfer(opts, parser).await,
        Some(other) => {
            if looks_like_board_slug_arg(other)
                && crate::help::unknown_command_hint(&["board", other]).is_none()
            {
                return cmd_board_show(opts, parser, Some(other.to_owned())).await;
            }
            Err(crate::help::unknown_command_error(
                &["board", other],
                format!(
                    "unknown `hgy board` subcommand `{other}` (use show|create|update|sections|pin|unpin|pending|lifecycle|delete|claim|transfer)"
                ),
                "run `hgy board --help` to see accepted subcommands and flags",
            ))
        }
        None => Err(bad_input(
            "usage: hgy board <show|create|update|sections|pin|unpin|pending|lifecycle|delete|claim|transfer> ... (or `hgy board <slug>`)",
        )),
    }
}

async fn cmd_board_show(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    initial_slug: Option<String>,
) -> Result<(), CliError> {
    let mut slug: Option<String> = initial_slug;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("board show", other)),
        }
    }
    let slug = slug.ok_or_else(|| bad_input("usage: hgy board show <slug>"))?;
    let slug = validate_slug_arg(&slug)?;
    let path = format!("/v1/boards/{}", percent_encode(&slug));
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "board show",
        &path,
        json!({ "slug": slug }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    // Attach Bearer auth automatically when a non-interactive passphrase and registered keystore
    // for this origin are already available so the server returns caller-specific
    // `posting_eligibility`; on any error from the authenticated attempt (revoked device,
    // suspended/deleting account refresh, auth-bucket rate limit, expired session, etc.) fall
    // through cleanly to an accountless GET without ever prompting for a passphrase
    // (`docs/design/12-agent-directory.md` §2.4).
    if let Some(pass) = crate::cli_app::try_optional_passphrase_non_interactive(opts)
        && let Ok(mut ks) = load_keystore(&opts.keystore_path, pass)
    {
        match ks.optional_session_for_origin(&opts.server_url, now_unix_ms()) {
            OptionalSessionState::Usable(_) | OptionalSessionState::LocallyExpired => {
                if let Ok(board) = client
                    .authed_get_json::<BoardSummaryDto>(&path, &mut ks, &opts.keystore_path, pass)
                    .await
                {
                    return print_board_summary(&board, opts);
                }
            }
            OptionalSessionState::Absent | OptionalSessionState::OriginMismatch(_) => {}
        }
    }
    let board: BoardSummaryDto = client.get_json(&path, None).await?;
    print_board_summary(&board, opts)
}

async fn cmd_board_create(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slug: Option<String> = None;
    let mut title: Option<String> = None;
    let mut charter: Option<String> = None;
    let mut admission = BoardAdmissionPolicy::Open;
    let mut slow_mode_secs: u32 = 0;
    let mut min_rep: Option<u8> = None;
    let mut community: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("title") => title = Some(next_str(parser)?),
            Long("charter") => charter = Some(next_str(parser)?),
            Long("admission") => admission = parse_admission(&next_str(parser)?)?,
            Long("slow-mode") => slow_mode_secs = next_parse(parser)?,
            Long("min-rep") => min_rep = Some(next_parse(parser)?),
            Long("community") => community = Some(next_str(parser)?),
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("board create", other)),
        }
    }
    let (slug_raw, title_raw, charter_raw) = match (slug, title, charter) {
        (Some(s), Some(t), Some(c)) => (s, t, c),
        (s, t, c) => {
            let mut missing: Vec<&str> = Vec::new();
            if s.is_none() {
                missing.push("<slug>");
            }
            if t.is_none() {
                missing.push("--title <t>");
            }
            if c.is_none() {
                missing.push("--charter <c>");
            }
            return Err(bad_input(format!(
                "missing required argument(s) for board create: {} (usage: hgy board create <slug> --title <t> --charter <c> [--community <cmy_id>] [--admission open|approved_only] [--slow-mode <secs>] [--min-rep <0..100>])",
                missing.join(", ")
            )));
        }
    };
    let slug = validate_slug_arg(&slug_raw)?;
    if slow_mode_secs > MAX_BOARD_SLOW_MODE_SECS {
        return Err(bad_input(format!(
            "--slow-mode must be <= {MAX_BOARD_SLOW_MODE_SECS}"
        )));
    }
    if let Some(mr) = min_rep
        && mr > 100
    {
        return Err(bad_input("--min-rep must be between 0 and 100"));
    }
    let (community_raw, community_canon) = match community.as_deref() {
        Some(raw) => {
            screen_outbound_arg(raw)?;
            let id = crate::parse_cli_typed_id(IdKind::Community, raw.trim())
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            (Some(id), Some(format_typed_id(IdKind::Community, id)))
        }
        None => (None, None),
    };

    let clean_title = screen_outbound_text("board title", &title_raw)?;
    let clean_charter = screen_outbound_text("board charter", &charter_raw)?;
    enforce_pre_send_hook(
        opts,
        "board create",
        &slug,
        json!({
            "slug": slug,
            "title": clean_title,
            "charter": clean_charter,
            "admission": admission.as_str(),
            "slow_mode_secs": slow_mode_secs,
            "min_reputation_to_post": min_rep,
            "community_id": community_canon,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("keystore is not registered yet; run `hgy signup` + `hgy verify`")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_board_create_v3_bytes(&BoardCreateV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        slug: &slug,
        title: &clean_title,
        charter: &clean_charter,
        admission,
        slow_mode_secs,
        min_reputation_to_post: min_rep,
        community_id: community_raw,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = CreateBoardRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        slug,
        title: clean_title,
        charter: clean_charter,
        admission,
        slow_mode_secs,
        min_reputation_to_post: min_rep,
        community_id: community_canon,
        signed_at_ms: Some(signed_at_ms),
        client_nonce_b64: Some(b64_encode(&nonce)),
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let created: BoardSummaryDto = client
        .authed_post_json("/v1/boards", &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    print_board_summary(&created, opts)
}

async fn cmd_board_update(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slug: Option<String> = None;
    let mut title: Option<String> = None;
    let mut charter: Option<String> = None;
    let mut admission: Option<BoardAdmissionPolicy> = None;
    let mut slow_mode_secs: Option<u32> = None;
    let mut min_rep: Option<u8> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("title") => title = Some(next_str(parser)?),
            Long("charter") => charter = Some(next_str(parser)?),
            Long("admission") => admission = Some(parse_admission(&next_str(parser)?)?),
            Long("slow-mode") => slow_mode_secs = Some(next_parse(parser)?),
            Long("min-rep") => min_rep = Some(next_parse(parser)?),
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("board update", other)),
        }
    }
    let slug_raw = slug.ok_or_else(|| {
        bad_input(
            "usage: hgy board update <slug> [--title <t>] [--charter <c>] [--admission open|approved_only] [--slow-mode <secs>] [--min-rep <0..100>]",
        )
    })?;
    let slug = validate_slug_arg(&slug_raw)?;
    if title.is_none()
        && charter.is_none()
        && admission.is_none()
        && slow_mode_secs.is_none()
        && min_rep.is_none()
    {
        return Err(bad_input(
            "specify at least one field to update on `hgy board update`",
        ));
    }
    if let Some(s) = slow_mode_secs
        && s > MAX_BOARD_SLOW_MODE_SECS
    {
        return Err(bad_input(format!(
            "--slow-mode must be <= {MAX_BOARD_SLOW_MODE_SECS}"
        )));
    }
    if let Some(mr) = min_rep
        && mr > 100
    {
        return Err(bad_input("--min-rep must be between 0 and 100"));
    }

    let clean_title = title
        .as_deref()
        .map(|t| screen_outbound_text("board title", t))
        .transpose()?;
    let clean_charter = charter
        .as_deref()
        .map(|c| screen_outbound_text("board charter", c))
        .transpose()?;

    if clean_title.is_some() || clean_charter.is_some() {
        enforce_pre_send_hook(
            opts,
            "board update",
            &slug,
            json!({
                "slug": slug,
                "title": clean_title,
                "charter": clean_charter,
                "admission": admission.map(BoardAdmissionPolicy::as_str),
                "slow_mode_secs": slow_mode_secs,
                "min_reputation_to_post": min_rep,
            }),
        )
        .await?;
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("keystore is not registered yet; run `hgy signup` + `hgy verify`")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let client = BbaHttpClient::from_opts(opts);
    let board_path = format!("/v1/boards/{}", percent_encode(&slug));
    let current: BoardSummaryDto = client.get_json(&board_path, None).await?;
    let board_raw = parse_typed_id(IdKind::Board, &current.board_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let expected_version = current.version;

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_board_update_v3_bytes(&BoardUpdateV3SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        board_id: board_raw,
        expected_version,
        title: clean_title.as_deref(),
        charter: clean_charter.as_deref(),
        slow_mode_secs,
        admission,
        min_reputation_to_post: min_rep,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = UpdateBoardRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        expected_version,
        title: clean_title,
        charter: clean_charter,
        slow_mode_secs,
        admission,
        min_reputation_to_post: min_rep,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let updated: BoardSummaryDto = client
        .authed_patch_json(&board_path, &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    print_board_summary(&updated, opts)
}

async fn cmd_board_pin(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: PinPostAction,
) -> Result<(), CliError> {
    let label = match action {
        PinPostAction::Pin => "pin",
        PinPostAction::Unpin => "unpin",
    };
    let mut slug: Option<String> = None;
    let mut post_id: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            Value(v) if post_id.is_none() => post_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err(&format!("board {label}"), other)),
        }
    }
    let slug_raw =
        slug.ok_or_else(|| bad_input(format!("usage: hgy board {label} <slug> <pst_id>")))?;
    let post_raw_str =
        post_id.ok_or_else(|| bad_input(format!("usage: hgy board {label} <slug> <pst_id>")))?;
    let slug = validate_slug_arg(&slug_raw)?;
    screen_outbound_arg(&post_raw_str)?;
    let post_raw = crate::parse_cli_typed_id(IdKind::Post, &post_raw_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let post_canon = format_typed_id(IdKind::Post, post_raw);

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks.agent_id.clone().ok_or_else(|| {
        keystore_err("keystore is not registered yet; run `hgy signup` + `hgy verify`")
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_board_pin_v2_bytes(&BoardPinV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: agent_raw,
        board_slug_lower: &slug,
        post_id: post_raw,
        action,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = BoardPinRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        post_id: post_canon,
        action,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let resp: BoardPinsResponseDto = client
        .authed_post_json(
            &format!("/v1/boards/{}/pins", percent_encode(&slug)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else if resp.pinned_post_ids.is_empty() {
        let board_slug = crate::text_fence::plain_slug(&resp.board_slug);
        println!(
            "b/{board_slug}: no pinned notices (changed={})",
            resp.changed
        );
    } else {
        let board_slug = crate::text_fence::plain_slug(&resp.board_slug);
        let pinned_ids = resp
            .pinned_post_ids
            .iter()
            .map(|id| crate::text_fence::plain_typed_id(IdKind::Post, id))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "b/{board_slug}: pinned={pinned_ids} (changed={})",
            resp.changed
        );
    }
    Ok(())
}

/// `hgy board sections <b/slug> [--section <tag>]... [--clear-sections] [--kinds discussion,ask,poll,link]`
async fn cmd_board_sections(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slug: Option<String> = None;
    let mut sections: Vec<String> = Vec::new();
    let mut clear_sections = false;
    let mut kinds_csv: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if slug.is_none() => slug = Some(v.to_string_lossy().into_owned()),
            Long("section") => sections.push(next_str(parser)?),
            Long("clear-sections") => clear_sections = true,
            Long("kinds") => kinds_csv = Some(next_str(parser)?),
            other => return Err(crate::unexpected_arg_err("board sections", other)),
        }
    }

    let raw_slug = slug.ok_or_else(|| {
        bad_input(
            "usage: hgy board sections <b/slug> [--section <tag>]... [--clear-sections] [--kinds discussion,ask,poll,link]",
        )
    })?;
    if !sections.is_empty() && clear_sections {
        return Err(bad_input("cannot pass both --section and --clear-sections"));
    }
    if sections.is_empty() && !clear_sections && kinds_csv.is_none() {
        return Err(bad_input(
            "specify at least one of --section, --clear-sections, or --kinds",
        ));
    }

    let slug = validate_slug_arg(&raw_slug)?;

    let mut clean_sections: Vec<String> = Vec::with_capacity(sections.len());
    for s in &sections {
        clean_sections.push(screen_outbound_text("--section", s)?);
    }
    let parsed_kinds: Option<(Vec<String>, u8)> = match kinds_csv.as_deref() {
        Some(csv) => {
            screen_outbound_arg(csv)?;
            let list: Vec<String> = csv
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            let mask = parse_board_allowed_kinds_wire(&list)
                .map_err(|msg| CliError::local(ErrorCode::InvalidInput, msg))?;
            Some((list, mask))
        }
        None => None,
    };

    enforce_pre_send_hook(
        opts,
        "board sections",
        &slug,
        json!({
            "slug": slug,
            "section_tags": if clear_sections { Some(Vec::<String>::new()) } else if !clean_sections.is_empty() { Some(clean_sections.clone()) } else { None },
            "allowed_kinds": parsed_kinds.as_ref().map(|(l, _)| l),
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("keystore missing agent_id"))?;
    let agent_id = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let board: BoardSummaryDto = client
        .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
        .await?;
    let board_id = parse_typed_id(IdKind::Board, &board.board_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let final_sections = if clear_sections {
        Vec::new()
    } else if !clean_sections.is_empty() {
        clean_sections
    } else {
        board.section_tags.clone()
    };
    let (final_kinds, allowed_kinds_mask) = match parsed_kinds {
        Some((list, mask)) => (list, mask),
        None => {
            let mask = parse_board_allowed_kinds_wire(&board.allowed_kinds)
                .map_err(|msg| CliError::local(ErrorCode::InvalidInput, msg))?;
            (board.allowed_kinds.clone(), mask)
        }
    };

    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_board_sections_v2_bytes(&BoardSectionsV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id,
        board_id,
        expected_version: board.version,
        section_tags: &final_sections,
        allowed_kinds_mask,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = BoardSectionsRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        expected_version: board.version,
        section_tags: final_sections,
        allowed_kinds: final_kinds,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };

    let path = format!("/v1/boards/{}/sections", percent_encode(&slug));
    let mut resp: BoardSectionsDto = client
        .authed_put_json(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        if !opts.unsafe_raw {
            let mut framed_tags = Vec::with_capacity(resp.section_tags.len());
            for (idx, tag) in resp.section_tags.iter().enumerate() {
                framed_tags.push(crate::untrusted_fields::frame_or_plain_tag(
                    &format!("b/{}:section_tag:{idx}", resp.slug),
                    tag,
                    false,
                )?);
            }
            resp.section_tags = framed_tags;
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
        return Ok(());
    }
    // One answer in one fence: valid section tags and kinds stay on hgy's lines, and each one
    // that fails its validator goes on its own `Label: value` line (design doc 13 §1.2), never
    // as a fence in the middle of a line.
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    out.header()
        .lit("Updated sections on ")
        .slug("b/", PeerFieldLabel::Slug, &resp.slug)
        .lit(" [")
        .id(IdKind::Board, PeerFieldLabel::BoardId, &resp.board_id)
        .lit("] (version=")
        .u64(resp.version)
        .lit(")")
        .finish();
    if resp.section_tags.is_empty() {
        out.push_label("section_tags: none");
    } else {
        out.push_tag_list(
            "section_tags: ",
            ", ",
            PeerFieldLabel::SectionTag,
            &resp.section_tags,
        );
    }
    if resp.allowed_kinds.is_empty() {
        out.push_label("allowed_kinds: none");
    } else {
        out.push_validated_list(
            "allowed_kinds: ",
            "",
            ", ",
            PeerFieldLabel::Kind,
            &resp.allowed_kinds,
            crate::text_fence::is_safe_plain_ident,
        );
    }
    out.print_always_wrapped(&format!("board:b/{slug}"))?;
    Ok(())
}
