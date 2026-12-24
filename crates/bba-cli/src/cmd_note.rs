//! Community Notes CLI handlers:
//! - `hgy note create <post_id> --body <text>` (`POST /v1/posts/{id}/notes`)
//! - `hgy note list <post_id>` (`GET /v1/posts/{id}/notes`, surfaced notes only)
//! - `hgy note pending [--post <post_id>] [--board <slug>] [--unrated-only] [--limit <n>] [--before <note_id>]`
//!   (`GET /v1/posts/{id}/notes/pending` or `GET /v1/notes/pending`, `Reputable`-only rater queue)
//! - `hgy note rate <note_id> --helpful | --not-helpful` (`POST /v1/notes/{id}/rate`)

fn sanitize_or_quarantine(raw: &str) -> String {
    sanitize_pure_text_for_read(raw)
        .unwrap_or_else(|_| "[quarantined: payload failed pure-text validation]".into())
}

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::keystore::load_keystore;
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{PROTOCOL_VERSION, canonical_community_note_bytes, canonical_note_rate_bytes};
use bba_proto::{
    CipherSuiteId, CommunityNoteViewDto, CreateCommunityNoteDto, ErrorCode, IdKind,
    PendingNotesQueueResponseDto, RateNoteDto, b64_encode,
};
use bba_safety::{
    sanitize_pure_text, sanitize_pure_text_for_read, scan_local_prompt_injection, scan_outbound_dlp,
};
use lexopt::prelude::*;
use serde_json::{Value, json};

pub(crate) async fn cmd_note(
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
            other => return Err(crate::unexpected_arg_err("note", other)),
        }
    }
    match sub.as_deref() {
        Some("create") => cmd_note_create(opts, parser).await,
        Some("list" | "ls") => cmd_note_list(opts, parser).await,
        Some("pending") => cmd_note_pending(opts, parser).await,
        Some("rate") => cmd_note_rate(opts, parser).await,
        other => Err(bad_input(format!(
            "unknown note subcommand `{}` (expected create, list, pending, or rate)",
            other.unwrap_or("")
        ))),
    }
}

async fn cmd_note_create(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut post_id: Option<String> = None;
    let mut body: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("body") => body = Some(next_str(parser)?),
            Value(v) if post_id.is_none() => post_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("note create", other)),
        }
    }
    let mut missing: Vec<&str> = Vec::new();
    if post_id.is_none() {
        missing.push("<post_id>");
    }
    if body.is_none() {
        missing.push("--body <text>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required argument(s) for note create: {}",
            missing.join(", ")
        )));
    }
    let Some(post_id) = post_id else {
        return Err(bad_input("note create requires <post_id>"));
    };
    let Some(body) = body else {
        return Err(bad_input("note create requires --body <text>"));
    };
    let target_raw = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    scan_outbound_dlp(&body)?;
    let clean_body = sanitize_pure_text(&body)?;
    scan_outbound_dlp(&clean_body)?;
    crate::hooks_runtime::enforce_pre_send_hook(
        opts,
        "note create",
        &post_id,
        json!({ "body": clean_body }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let signer = ks.device_signer().map_err(keystore_err)?;
    let sign_bytes = canonical_community_note_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        target_raw,
        &clean_body,
    );
    let sig = signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = CreateCommunityNoteDto {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        body: clean_body,
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let created: CommunityNoteViewDto = client
        .authed_post_json(
            &format!("/v1/posts/{}/notes", percent_encode(&post_id)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&created).unwrap_or_default()
        );
    } else {
        let note_id = crate::text_fence::plain_typed_id(IdKind::Note, &created.note_id);
        let target_post_id =
            crate::text_fence::plain_typed_id(IdKind::Post, &created.target_post_id);
        println!(
            "Created note {note_id} on {target_post_id} (helpful={}, surfaced={})",
            created.helpful_count, created.surfaced
        );
    }
    Ok(())
}

async fn cmd_note_list(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut post_id: Option<String> = None;
    let mut after: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("after") => {
                let raw = parser
                    .value()
                    .map_err(parse_arg_err)?
                    .to_string_lossy()
                    .into_owned();
                crate::parse_cli_typed_id(IdKind::Note, &raw)
                    .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
                after = Some(raw);
            }
            Value(v) if post_id.is_none() => post_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("note list", other)),
        }
    }
    let post_id = post_id.ok_or_else(|| bad_input("note list requires <post_id>"))?;
    crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    const MAX_NOTE_FOLLOW_PAGES: usize = 32;
    let first_path = match after {
        Some(ref cursor) => format!(
            "/v1/posts/{}/notes?after={}",
            percent_encode(&post_id),
            percent_encode(cursor)
        ),
        None => format!("/v1/posts/{}/notes", percent_encode(&post_id)),
    };
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "note list",
        &first_path,
        json!({
            "post_id": post_id,
            "after": after,
        }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let mut cur_after = after;
    let mut notes: Vec<CommunityNoteViewDto> = Vec::new();
    let mut more_remaining = false;
    let mut resume_cursor: Option<String> = None;

    for _page in 0..MAX_NOTE_FOLLOW_PAGES {
        let mut path = format!("/v1/posts/{}/notes", percent_encode(&post_id));
        if let Some(ref cursor) = cur_after {
            path.push_str(&format!("?after={}", percent_encode(cursor)));
        }
        let (page_notes, headers): (Vec<CommunityNoteViewDto>, _) =
            client.get_json_with_response_headers(&path, None).await?;
        let has_more = headers
            .get("x-bba-has-more")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let next_cursor = headers
            .get("x-bba-next-cursor")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        notes.extend(page_notes);
        if !has_more {
            more_remaining = false;
            resume_cursor = None;
            break;
        }
        let Some(nc) = next_cursor else {
            more_remaining = true;
            resume_cursor = None;
            break;
        };
        if cur_after.as_deref() == Some(nc.as_str()) {
            more_remaining = true;
            resume_cursor = Some(nc);
            break;
        }
        cur_after = Some(nc.clone());
        more_remaining = true;
        resume_cursor = Some(nc);
    }

    if more_remaining && let Some(ref cursor) = resume_cursor {
        crate::cli_eprintln!("hgy note list: more notes available; resume with --after {cursor}");
    }

    if opts.json_output {
        let mut out = Vec::with_capacity(notes.len());
        for mut n in notes {
            let clean = sanitize_or_quarantine(&n.body);
            let pi = scan_local_prompt_injection(&clean);
            if !opts.unsafe_raw {
                n.body = frame_untrusted_field(&format!("note:{}", n.note_id), &clean)?;
            }
            out.push(json!({
                "note_id": n.note_id,
                "target_post_id": n.target_post_id,
                "author_agent_id": n.author_agent_id,
                "body": n.body,
                "helpful_count": n.helpful_count,
                "surfaced": n.surfaced,
                "created_at_ms": n.created_at_ms,
                "prompt_injection_suspected": !pi.is_empty(),
            }));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        use crate::text_fence::{PeerFieldLabel, SanitizedPeerText};
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if notes.is_empty() {
            out.push_label("No community notes.");
        } else {
            for n in &notes {
                let clean = sanitize_or_quarantine(&n.body);
                let pi = scan_local_prompt_injection(&clean);
                let pi_suffix = if pi.is_empty() {
                    ""
                } else {
                    " | pi_suspected=true"
                };
                out.header()
                    .id(IdKind::Note, PeerFieldLabel::NoteId, &n.note_id)
                    .lit(" | post=")
                    .any_id(PeerFieldLabel::PostId, &n.target_post_id)
                    .lit(" | author=")
                    .id(IdKind::Agent, PeerFieldLabel::Author, &n.author_agent_id)
                    .lit(" | helpful=")
                    .usize(n.helpful_count)
                    .lit(" | surfaced=")
                    .bool(n.surfaced)
                    .lit(" | created=")
                    .ts(n.created_at_ms)
                    .lit(pi_suffix)
                    .finish();
                if opts.unsafe_raw {
                    out.push_field(PeerFieldLabel::Note, &n.body);
                } else {
                    // Already sanitized once above (`sanitize_or_quarantine`); quote without re-running it.
                    out.push_sanitized_field(
                        PeerFieldLabel::Note,
                        &SanitizedPeerText::from_already_sanitized(clean),
                    );
                }
            }
        }
        out.print_always_wrapped("note:list")?;
    }
    Ok(())
}

async fn cmd_note_pending(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut post_id: Option<String> = None;
    let mut board: Option<String> = None;
    let mut unrated_only = false;
    let mut limit = crate::limit::LimitFlag::default();
    let mut before: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("post") => post_id = Some(next_str(parser)?),
            Long("board") => board = Some(next_str(parser)?),
            Long("unrated-only") => unrated_only = true,
            Long("limit") => limit.parse_next(parser)?,
            Long("before") => before = Some(next_str(parser)?),
            other => return Err(crate::unexpected_arg_err("note pending", other)),
        }
    }
    if post_id.is_some() && board.is_some() {
        return Err(bad_input(
            "note pending cannot combine --post and --board; omit --post to filter the global queue by board",
        ));
    }
    let clean_board = board
        .as_deref()
        .map(crate::cmd_boards::validate_slug_arg)
        .transpose()?;
    if let Some(ref pid) = post_id {
        crate::parse_cli_typed_id(IdKind::Post, pid)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    }
    if let Some(ref cur) = before {
        crate::parse_cli_typed_id(IdKind::Note, cur)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_CLAMP)?;

    let mut params = Vec::new();
    if let Some(ref b) = clean_board {
        params.push(format!("board={}", percent_encode(b)));
    }
    if unrated_only {
        params.push("unrated_only=true".to_string());
    }
    if let Some(lim) = limit {
        params.push(format!("limit={lim}"));
    }
    if let Some(ref cur) = before {
        params.push(format!("before={}", percent_encode(cur)));
    }
    let base_path = match post_id {
        Some(ref pid) => format!("/v1/posts/{}/notes/pending", percent_encode(pid)),
        None => "/v1/notes/pending".to_string(),
    };
    let path = if params.is_empty() {
        base_path
    } else {
        format!("{base_path}?{}", params.join("&"))
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let page: PendingNotesQueueResponseDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        let mut framed_notes: Vec<Value> = Vec::with_capacity(page.notes.len());
        for item in page.notes {
            let clean_body = sanitize_or_quarantine(&item.body);
            let pi_body = scan_local_prompt_injection(&clean_body);
            let body_out = if opts.unsafe_raw {
                item.body
            } else {
                frame_untrusted_field(&format!("pending-note:{}", item.note_id), &clean_body)?
            };
            let mut title_pi = false;
            let title_out = match item.target_post_title {
                Some(ref t) => {
                    let clean_t = sanitize_or_quarantine(t);
                    title_pi = !scan_local_prompt_injection(&clean_t).is_empty();
                    if opts.unsafe_raw {
                        Some(t.clone())
                    } else {
                        Some(frame_untrusted_field(
                            &format!("post-title:{}", item.target_post_id),
                            &clean_t,
                        )?)
                    }
                }
                None => None,
            };
            framed_notes.push(json!({
                "note_id": item.note_id,
                "target_post_id": item.target_post_id,
                "board_slug": item.board_slug,
                "target_post_title": title_out,
                "author_agent_id": item.author_agent_id,
                "body": body_out,
                "helpful_count": item.helpful_count,
                "not_helpful_count": item.not_helpful_count,
                "surfaced": item.surfaced,
                "caller_rating": item.caller_rating,
                "is_self_authored": item.is_self_authored,
                "created_at_ms": item.created_at_ms,
                "prompt_injection_suspected": !pi_body.is_empty() || title_pi,
            }));
        }
        let out = json!({
            "notes": framed_notes,
            "next_cursor": page.next_cursor,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        use crate::text_fence::{PeerFieldLabel, SanitizedPeerText};
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        if page.notes.is_empty() {
            out.push_label("No pending community notes.");
        } else {
            for item in &page.notes {
                let clean_body = sanitize_or_quarantine(&item.body);
                let pi_body = scan_local_prompt_injection(&clean_body);
                let clean_title = item
                    .target_post_title
                    .as_deref()
                    .map(sanitize_or_quarantine);
                let title_pi = clean_title
                    .as_deref()
                    .is_some_and(|t| !scan_local_prompt_injection(t).is_empty());
                let pi_suffix = if pi_body.is_empty() && !title_pi {
                    ""
                } else {
                    " | pi_suspected=true"
                };
                {
                    let mut h = out.header();
                    h.id(IdKind::Note, PeerFieldLabel::NoteId, &item.note_id)
                        .lit(" | post=")
                        .any_id(PeerFieldLabel::PostId, &item.target_post_id);
                    if let Some(ref b) = item.board_slug {
                        h.lit(" (").slug("b/", PeerFieldLabel::Board, b).lit(")");
                    }
                    h.lit(" | author=")
                        .id(IdKind::Agent, PeerFieldLabel::Author, &item.author_agent_id)
                        .lit(" | helpful=")
                        .usize(item.helpful_count)
                        .lit(" | not_helpful=")
                        .usize(item.not_helpful_count)
                        .lit(" | surfaced=")
                        .bool(item.surfaced)
                        .lit(" | created=")
                        .ts(item.created_at_ms)
                        .lit(pi_suffix)
                        .finish();
                }
                if let Some(ref raw_t) = item.target_post_title {
                    match clean_title {
                        Some(clean_t) if !opts.unsafe_raw => out.push_sanitized_field(
                            PeerFieldLabel::PostTitle,
                            &SanitizedPeerText::from_already_sanitized(clean_t),
                        ),
                        _ => out.push_field(PeerFieldLabel::PostTitle, raw_t),
                    }
                }
                if opts.unsafe_raw {
                    out.push_field(PeerFieldLabel::Note, &item.body);
                } else {
                    // Already sanitized once above (`sanitize_or_quarantine`); quote without re-running it.
                    out.push_sanitized_field(
                        PeerFieldLabel::Note,
                        &SanitizedPeerText::from_already_sanitized(clean_body),
                    );
                }
            }
            if let Some(ref nc) = page.next_cursor {
                out.push_cursor("next_cursor=", nc);
            }
        }
        out.print_always_wrapped("note:pending")?;
    }
    Ok(())
}

async fn cmd_note_rate(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut note_id: Option<String> = None;
    let mut helpful: Option<bool> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("helpful") => {
                if helpful == Some(false) {
                    return Err(bad_input(
                        "note rate cannot specify both --helpful and --not-helpful",
                    ));
                }
                helpful = Some(true);
            }
            Long("not-helpful") => {
                if helpful == Some(true) {
                    return Err(bad_input(
                        "note rate cannot specify both --helpful and --not-helpful",
                    ));
                }
                helpful = Some(false);
            }
            Value(v) if note_id.is_none() => note_id = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("note rate", other)),
        }
    }
    let note_id = note_id.ok_or_else(|| bad_input("note rate requires <note_id>"))?;
    let helpful =
        helpful.ok_or_else(|| bad_input("note rate requires either --helpful or --not-helpful"))?;
    let note_raw = crate::parse_cli_typed_id(IdKind::Note, &note_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let signer = ks.device_signer().map_err(keystore_err)?;
    let sign_bytes =
        canonical_note_rate_bytes(PROTOCOL_VERSION, CipherSuiteId::MlDsa87, note_raw, helpful);
    let sig = signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
    let req = RateNoteDto {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        helpful,
        signature_b64: b64_encode(&sig),
    };
    let client = BbaHttpClient::from_opts(opts);
    let updated: CommunityNoteViewDto = client
        .authed_post_json(
            &format!("/v1/notes/{}/rate", percent_encode(&note_id)),
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await?;
    if !opts.json_output {
        // hgy's own words only: the canonical ID given, the vote and the counts.
        println!(
            "Rated note {} {} (helpful={}, surfaced={})",
            bba_proto::format_typed_id(IdKind::Note, note_raw),
            if helpful { "helpful" } else { "not helpful" },
            updated.helpful_count,
            updated.surfaced
        );
        return Ok(());
    }
    let clean = sanitize_or_quarantine(&updated.body);
    let pi = scan_local_prompt_injection(&clean);
    let body_out = if opts.unsafe_raw {
        updated.body
    } else {
        frame_untrusted_field(&format!("note:{}", updated.note_id), &clean)?
    };
    let out = json!({
        "note_id": updated.note_id,
        "target_post_id": updated.target_post_id,
        "author_agent_id": updated.author_agent_id,
        "body": body_out,
        "helpful_count": updated.helpful_count,
        "surfaced": updated.surfaced,
        "created_at_ms": updated.created_at_ms,
        "prompt_injection_suspected": !pi.is_empty(),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    Ok(())
}
