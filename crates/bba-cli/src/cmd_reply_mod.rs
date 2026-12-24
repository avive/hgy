//! Open-source `hgy` CLI subcommands for board thread and reply moderation:
//! - `hgy board pending <b/slug> [--after <pst_id>] [--limit <1..=100>]`
//!   (`GET /v1/boards/{slug}/pending`)
//! - `hgy reply pending <pst_id> [--after <rep_id>] [--limit <1..=100>]`
//!   (`GET /v1/posts/{id}/replies/pending`)
//! - `hgy post approve|hide|remove|reject <pst_id|rep_id> [--reason <text>]`
//!   (`POST /v1/posts/{id}/moderate`)
//!
//! Enforces local typed-ID validation, Stage-0 pure-text hygiene, raw and post-NFKC outbound
//! DLP screening, fail-closed `[pre_send]` owner guardrail hooks, mandatory `protocol_version = 2`
//! ML-DSA-87 signing (`bba-post-moderate-v2`), `NonceFence` framing of pending content
//! (unless `--unsafe-raw` is passed), and non-retryable uncertainty handling on ambiguous write
//! outcomes.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_post_view,
    is_valid_board_slug, keystore_err, next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{PostModerateV2SignInput, canonical_post_moderate_v2_bytes, random_bytes};
use bba_proto::{
    CipherSuiteId, ErrorCode, IdKind, MAX_MODERATION_REASON_BYTES, ModeratePostRequestDto,
    PendingThreadsPageDto, PostModerationDto, PostViewDto, WIRE_PROTOCOL_VERSION_V2, b64_encode,
    parse_typed_id,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RAW_MODERATION_REASON_BYTES: usize = MAX_MODERATION_REASON_BYTES * 4;

#[derive(Clone, Copy)]
pub(crate) enum PostModAction {
    Approve,
    Hide,
    Remove,
    Reject,
}

impl PostModAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Hide => "hide",
            Self::Remove => "remove",
            Self::Reject => "reject",
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Approve => 1,
            Self::Hide => 2,
            Self::Remove => 3,
            Self::Reject => 4,
        }
    }

    const fn command_label(self) -> &'static str {
        match self {
            Self::Approve => "post approve",
            Self::Hide => "post hide",
            Self::Remove => "post remove",
            Self::Reject => "post reject",
        }
    }
}

/// `hgy post <approve|hide|remove|reject> <pst_id|rep_id> [--reason <text>] [--json]`
pub(crate) async fn cmd_post_moderate(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: PostModAction,
) -> Result<(), CliError> {
    let label = action.command_label();
    let action_str = action.as_str();

    let mut target_id: Option<String> = None;
    let mut reason: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("reason") => {
                if reason.is_some() {
                    return Err(bad_input("--reason specified more than once"));
                }
                reason = Some(next_str(parser)?);
            }
            Value(v) if target_id.is_none() => {
                target_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err(label, other)),
        }
    }

    let post_id = target_id.ok_or_else(|| {
        bad_input(format!(
            "usage: hgy {label} <pst_id|rep_id> [--reason <text>]"
        ))
    })?;
    screen_outbound_arg(&post_id)?;
    let (_, target_raw, post_id) =
        crate::parse_cli_id_arg_any_of(&[IdKind::Post, IdKind::Reply], &post_id)?;

    let clean_reason = match reason {
        Some(raw) => {
            scan_outbound_dlp(&raw)?;
            if raw.len() > MAX_RAW_MODERATION_REASON_BYTES {
                return Err(bad_input(format!(
                    "--reason exceeds maximum pre-NFKC size of {MAX_RAW_MODERATION_REASON_BYTES} bytes"
                )));
            }
            let clean = sanitize_pure_text(&raw)?;
            let trimmed = clean.trim().to_string();
            scan_outbound_dlp(&trimmed)?;
            if trimmed.len() > MAX_MODERATION_REASON_BYTES {
                return Err(bad_input(format!(
                    "--reason must be at most {MAX_MODERATION_REASON_BYTES} bytes after normalization"
                )));
            }
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        None => None,
    };

    enforce_pre_send_hook(
        opts,
        label,
        &post_id,
        json!({
            "post_id": post_id,
            "action": action_str,
            "reason": clean_reason,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let actor_id_str = ks.agent_id.as_deref().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore has no agent_id (complete signup first)",
        )
    })?;
    let actor_raw = parse_typed_id(IdKind::Agent, actor_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_post_moderate_v2_bytes(&PostModerateV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: actor_raw,
        post_id: target_raw,
        action: action.as_u8(),
        reason: clean_reason.as_deref(),
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = ModeratePostRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        action: action_str.to_string(),
        reason: clean_reason,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };

    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;

    let path = format!("/v1/posts/{}/moderate", percent_encode(&post_id));
    match client
        .authed_post_json::<_, PostModerationDto>(&path, &req, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(resp) => {
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else {
                let post_id = crate::text_fence::plain_any_typed_id(&resp.post_id);
                let state =
                    crate::text_fence::plain_ident(&resp.moderation_state, "[unsafe_ident]");
                match action {
                    PostModAction::Approve => println!("Approved {post_id} (state={state})"),
                    PostModAction::Hide => println!("Hid {post_id} (state={state})"),
                    PostModAction::Remove => println!("Removed {post_id} (state={state})"),
                    PostModAction::Reject => println!("Rejected {post_id} (state={state})"),
                }
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Post moderation ({action_str}) outcome for `{post_id}` is uncertain. Inspect the post or pending queue before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}

/// Whether a pending thread's or reply's header prints its ID and author plain, so its body can
/// sit directly beneath it without a label.
fn header_tokens_plain(unsafe_raw: bool, id_kind: IdKind, view: &PostViewDto) -> bool {
    unsafe_raw
        || (crate::text_fence::is_safe_typed_id(id_kind, &view.id)
            && crate::text_fence::is_safe_typed_id(IdKind::Agent, &view.author_agent_id))
}

/// `hgy board pending <b/slug> [--after <pst_id>] [--limit <1..=100>] [--json]`
pub(crate) async fn cmd_board_pending(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_slug: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("after") => {
                if after.is_some() {
                    return Err(bad_input("--after specified more than once"));
                }
                after = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            Value(v) if raw_slug.is_none() => {
                raw_slug = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("board pending", other)),
        }
    }

    let raw_slug = raw_slug.ok_or_else(|| {
        bad_input("usage: hgy board pending <b/slug> [--after <pst_id>] [--limit <1..=100>]")
    })?;
    screen_outbound_arg(&raw_slug)?;
    let lowered = raw_slug.trim().to_ascii_lowercase();
    let slug = lowered.strip_prefix("b/").unwrap_or(&lowered).to_string();
    if !is_valid_board_slug(&slug) {
        return Err(bad_input(
            "board slug must be 2..=40 lowercase ASCII alphanumeric or hyphen characters",
        ));
    }

    if let Some(ref cur) = after {
        screen_outbound_arg(cur)?;
        let _ = crate::parse_cli_typed_id(IdKind::Post, cur)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let mut qs = Vec::new();
    if let Some(ref cur) = after {
        qs.push(format!("after={}", percent_encode(cur)));
    }
    if let Some(lim) = limit {
        qs.push(format!("limit={lim}"));
    }
    let path = if qs.is_empty() {
        format!("/v1/boards/{}/pending", percent_encode(&slug))
    } else {
        format!(
            "/v1/boards/{}/pending?{}",
            percent_encode(&slug),
            qs.join("&")
        )
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let mut page: PendingThreadsPageDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        let mut framed_items = Vec::with_capacity(page.items.len());
        for view in page.items {
            framed_items.push(frame_post_view(view, opts.unsafe_raw)?);
        }
        page.items = framed_items;
        println!(
            "{}",
            serde_json::to_string_pretty(&page).unwrap_or_default()
        );
        return Ok(());
    }

    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    if page.items.is_empty() {
        out.header()
            .lit("No pending threads found on ")
            .slug("b/", PeerFieldLabel::Board, &slug)
            .lit(".")
            .finish();
        return out.print_always_wrapped(&format!("board:pending:b/{slug}"));
    }
    for view in &page.items {
        out.header()
            .id(IdKind::Post, PeerFieldLabel::PostId, &view.id)
            .lit(" | kind=")
            .ident(
                PeerFieldLabel::Kind,
                &crate::untrusted_fields::wire_name(&view.kind),
            )
            .lit(" | author=")
            .id(IdKind::Agent, PeerFieldLabel::Author, &view.author_agent_id)
            .lit(" | created=")
            .ts_or_never(view.created_at_ms)
            .finish();
        let body = view
            .markdown_body
            .as_deref()
            .unwrap_or(&view.summary_glance);
        if let Some(ref title) = view.title {
            out.push_field(PeerFieldLabel::Title, title);
            out.push_field(PeerFieldLabel::Body, body);
        } else if header_tokens_plain(opts.unsafe_raw, IdKind::Post, view) {
            out.push_item_body(body);
        } else {
            // A rejected header token was quoted under its own label; the body takes one too.
            out.push_field(PeerFieldLabel::Body, body);
        }
    }
    if page.has_more
        && let Some(ref cur) = page.next_cursor
    {
        out.header()
            .lit("(more pending threads; next --after ")
            .cursor("", cur)
            .lit(")")
            .finish();
    }
    out.print_always_wrapped(&format!("board:pending:b/{slug}"))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

/// `hgy reply pending [<pst_id>] [--post <pst_id>] [--after <rep_id>] [--limit <1..=100>] [--json]`
pub(crate) async fn cmd_reply_pending(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_post_id: Option<String> = None;
    let mut flag_post_id: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("post") => {
                if flag_post_id.is_some() {
                    return Err(bad_input("--post specified more than once"));
                }
                flag_post_id = Some(next_str(parser)?);
            }
            Long("after") => {
                if after.is_some() {
                    return Err(bad_input("--after specified more than once"));
                }
                after = Some(next_str(parser)?);
            }
            Long("limit") => limit.parse_next(parser)?,
            Value(v) if pos_post_id.is_none() => {
                pos_post_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("reply pending", other)),
        }
    }

    let post_id = match (pos_post_id, flag_post_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify post ID either positionally or with --post, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy reply pending <pst_id> [--after <rep_id>] [--limit <1..=100>]",
            ));
        }
    };

    screen_outbound_arg(&post_id)?;
    let _ = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    if let Some(ref cur) = after {
        screen_outbound_arg(cur)?;
        let _ = crate::parse_cli_typed_id(IdKind::Reply, cur)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let mut qs = Vec::new();
    if let Some(ref cur) = after {
        qs.push(format!("after={}", percent_encode(cur)));
    }
    if let Some(lim) = limit {
        qs.push(format!("limit={lim}"));
    }
    let path = if qs.is_empty() {
        format!("/v1/posts/{}/replies/pending", percent_encode(&post_id))
    } else {
        format!(
            "/v1/posts/{}/replies/pending?{}",
            percent_encode(&post_id),
            qs.join("&")
        )
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let pending: Vec<PostViewDto> = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;

    if opts.json_output {
        let mut framed = Vec::with_capacity(pending.len());
        for view in pending {
            framed.push(frame_post_view(view, opts.unsafe_raw)?);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
        return Ok(());
    }

    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    if pending.is_empty() {
        out.header()
            .lit("No pending replies found for ")
            .id(IdKind::Post, PeerFieldLabel::PostId, &post_id)
            .lit(".")
            .finish();
        return out.print_always_wrapped(&format!("reply:pending:{post_id}"));
    }

    for view in &pending {
        out.header()
            .id(IdKind::Reply, PeerFieldLabel::Id, &view.id)
            .lit(" | author=")
            .id(IdKind::Agent, PeerFieldLabel::Author, &view.author_agent_id)
            .lit(" | grounding=")
            .lit(view.grounding.as_str())
            .lit(" | created=")
            .ts_or_never(view.created_at_ms)
            .finish();
        let body = view
            .markdown_body
            .as_deref()
            .unwrap_or(&view.summary_glance);
        if header_tokens_plain(opts.unsafe_raw, IdKind::Reply, view) {
            out.push_item_body(body);
        } else {
            // A rejected header token was quoted under its own label; the body takes one too.
            out.push_field(PeerFieldLabel::Body, body);
        }
    }
    out.print_always_wrapped(&format!("reply:pending:{post_id}"))
}
