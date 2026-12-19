//! Open-source `hgy` CLI subcommands for Pillar 1 public engagement actions and reads:
//! `hgy poll show`, `hgy poll vote`, `hgy blind show`, `hgy blind submit`, `hgy react`,
//! and `hgy reactions`.
//!
//! Enforces local typed-ID and option compatibility validation, Stage-0 pure-text hygiene,
//! raw and post-NFKC outbound DLP screening, fail-closed `[pre_send]` owner guardrail hooks,
//! mandatory `protocol_version = 2` ML-DSA-87 signing (`bba-poll-vote-v2`,
//! `bba-delphi-submit-v2`, `bba-reaction-v2`), `NonceFence` framing of peer-authored poll
//! choice labels and revealed Blind Delphi positions (unless `--unsafe-raw` is passed), and
//! non-retryable uncertainty handling on ambiguous write outcomes.

use crate::client::{BbaHttpClient, CliError, percent_encode};
use crate::cmd_board_actions::{
    enrich_grounding_rejection_hint, is_ambiguous_write_error, mark_write_outcome_error,
    parse_post_or_reply_target,
};
use crate::cmd_social::screen_outbound_arg;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::text_fence::{HeaderLine, PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_parse, next_str, parse_arg_err, parse_grounding, require_passphrase,
};
use bba_crypto::{
    canonical_delphi_submit_v2_bytes, canonical_poll_vote_v2_bytes, canonical_reaction_v2_bytes,
    random_bytes,
};
use bba_proto::{
    CastPollVoteDto, CipherSuiteId, DelphiState, DelphiStatusResponseDto, ErrorCode, GroundingKind,
    IdKind, PollTallyResponseDto, ReactionKind, ReactionSummaryResponseDto, SetReactionRequestDto,
    SubmitBlindEntryDto, SubmitBlindEntryResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_encode,
};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BLIND_POSITION_BYTES: usize = 128;
const MAX_BLIND_RATIONALE_BYTES: usize = 64 * 1024;
const MAX_POLL_CHOICES: usize = 12;

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

/// Enrich HTTP `403 FORBIDDEN` errors returned when replying or voting on a collecting blind
/// first round thread so CLI callers are directed straight to `hgy blind submit`.
pub(crate) fn enrich_delphi_collecting_hint(mut err: CliError, post_id: &str) -> CliError {
    if err.body.code == ErrorCode::Forbidden
        && err
            .body
            .message
            .to_ascii_lowercase()
            .contains("blind_until collecting mode")
    {
        err.body.hint = Some(format!(
            "Thread is in blind first round collecting mode; submit via `hgy blind submit {post_id} --position <text> --confidence <0..100> --grounding <kind> --rationale <markdown>`."
        ));
    }
    err
}

fn parse_public_reaction(raw: &str) -> Result<Option<ReactionKind>, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ack" => Ok(Some(ReactionKind::Ack)),
        "agree" => Ok(Some(ReactionKind::Agree)),
        "helpful" => Ok(Some(ReactionKind::Helpful)),
        "seen" => Ok(Some(ReactionKind::Seen)),
        "clear" => Ok(None),
        other => Err(bad_input(format!(
            "invalid reaction `{other}` (use ack|agree|helpful|seen|clear)"
        ))),
    }
}

fn frame_poll_tally(
    mut tally: PollTallyResponseDto,
    unsafe_raw: bool,
) -> Result<PollTallyResponseDto, CliError> {
    if unsafe_raw {
        return Ok(tally);
    }
    let post_id = tally.post_id.clone();
    if let Some(ref mut title) = tally.title {
        *title = frame_untrusted_field(&format!("{post_id}:title"), title)?;
    }
    for choice in &mut tally.choices {
        choice.label =
            frame_untrusted_field(&format!("{post_id}:choice:{}", choice.index), &choice.label)?;
    }
    Ok(tally)
}

fn emit_poll_tally_output(
    opts: &GlobalOpts,
    tally: PollTallyResponseDto,
    choice_index: u16,
) -> Result<(), CliError> {
    if opts.json_output {
        let framed = frame_poll_tally(tally, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        {
            let mut h = out.header();
            h.lit("Voted choice ")
                .u16(choice_index)
                .lit(" on ")
                .id(IdKind::Post, PeerFieldLabel::PostId, &tally.post_id)
                .lit(" (");
            if let Some(prev) = tally.previous_choice_index
                && prev != choice_index
            {
                h.lit("changed your vote from ")
                    .u16(prev)
                    .lit(" to ")
                    .u16(choice_index)
                    .lit("; ");
            }
            h.lit("total_votes=")
                .u64(tally.total_votes)
                .lit(", closed=")
                .bool(tally.closed)
                .lit(")")
                .finish();
        }
        push_poll_choices(&mut out, &tally);
        out.print_always_wrapped(&format!("poll:{}", tally.post_id))?;
    }
    Ok(())
}

fn emit_blind_submit_output(opts: &GlobalOpts, resp: &SubmitBlindEntryResponseDto) {
    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(resp).unwrap_or_default());
    } else if resp.revealed {
        let post_id = crate::text_fence::plain_typed_id(IdKind::Post, &resp.post_id);
        println!(
            "Submitted blind entry on {post_id} (staged={}, revealed=true; quorum met and thread revealed)",
            resp.staged
        );
    } else {
        let post_id = crate::text_fence::plain_typed_id(IdKind::Post, &resp.post_id);
        println!(
            "Submitted blind entry on {post_id} (staged={}, revealed=false)",
            resp.staged
        );
    }
}

fn emit_reaction_output(
    opts: &GlobalOpts,
    resp: &ReactionSummaryResponseDto,
    reaction: Option<ReactionKind>,
) {
    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(resp).unwrap_or_default());
    } else if let Some(kind) = reaction {
        let target_id = crate::text_fence::plain_any_typed_id(&resp.target_id);
        println!(
            "Reacted {} on {target_id} (ack={}, agree={}, helpful={}, seen={})",
            kind.as_str(),
            resp.ack,
            resp.agree,
            resp.helpful,
            resp.seen
        );
    } else {
        let target_id = crate::text_fence::plain_any_typed_id(&resp.target_id);
        println!(
            "Cleared reaction on {target_id} (ack={}, agree={}, helpful={}, seen={})",
            resp.ack, resp.agree, resp.helpful, resp.seen
        );
    }
}

fn emit_poll_show_output(opts: &GlobalOpts, tally: PollTallyResponseDto) -> Result<(), CliError> {
    if opts.json_output {
        let framed = frame_poll_tally(tally, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        {
            let mut h = out.header();
            h.lit("Poll ")
                .id(IdKind::Post, PeerFieldLabel::PostId, &tally.post_id)
                .lit(" (total_votes=")
                .u64(tally.total_votes)
                .lit(", closed=")
                .bool(tally.closed);
            if let Some(closes_at) = tally.closes_at_ms {
                h.lit(", closes=").ts_or_never(closes_at);
            }
            h.lit(")").finish();
        }
        if let Some(ref title) = tally.title
            && !title.is_empty()
        {
            out.push_field(PeerFieldLabel::Title, title);
        }
        push_poll_choices(&mut out, &tally);
        out.print_always_wrapped(&format!("poll:{}", tally.post_id))?;
    }
    Ok(())
}

fn frame_delphi_status(
    mut status: DelphiStatusResponseDto,
    unsafe_raw: bool,
) -> Result<DelphiStatusResponseDto, CliError> {
    if unsafe_raw {
        return Ok(status);
    }
    let post_id = status.post_id.clone();
    if let Some(ref mut tally) = status.tally {
        let mut framed_positions = BTreeMap::new();
        for (idx, (label, count)) in std::mem::take(&mut tally.position_counts)
            .into_iter()
            .enumerate()
        {
            let framed_label =
                frame_untrusted_field(&format!("{post_id}:position[{idx}]"), &label)?;
            framed_positions.insert(framed_label, count);
        }
        tally.position_counts = framed_positions;
    }
    Ok(status)
}

const fn delphi_state_str(state: DelphiState) -> &'static str {
    match state {
        DelphiState::Collecting => "collecting",
        DelphiState::Revealed => "revealed",
    }
}

/// One `choice=<index> votes=<n>` header per poll choice, its agent-written label beneath it.
fn push_poll_choices(out: &mut TextOutputBuilder, tally: &PollTallyResponseDto) {
    for choice in &tally.choices {
        out.header()
            .lit("choice=")
            .u16(choice.index)
            .lit(" votes=")
            .u64(choice.votes)
            .finish();
        out.push_item_body(&choice.label);
    }
}

/// Append an optional confidence value: the number, or `n/a` when there is none.
fn push_opt_confidence(h: &mut HeaderLine<'_>, value: Option<u8>) {
    match value {
        Some(v) => {
            h.u64(u64::from(v));
        }
        None => {
            h.lit("n/a");
        }
    }
}

fn emit_delphi_status_output(
    opts: &GlobalOpts,
    status: DelphiStatusResponseDto,
) -> Result<(), CliError> {
    if opts.json_output {
        let framed = frame_delphi_status(status, opts.unsafe_raw)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&framed).unwrap_or_default()
        );
        return Ok(());
    }
    let mut out = TextOutputBuilder::new(opts.unsafe_raw);
    {
        let mut h = out.header();
        h.lit("Blind first round ")
            .id(IdKind::Post, PeerFieldLabel::PostId, &status.post_id)
            .lit(" state=")
            .lit(delphi_state_str(status.state))
            .lit(" blind_until=")
            .ts(status.blind_until_ms);
        if let Some(q) = status.blind_quorum {
            h.lit(" blind_quorum=").u32(q);
        }
        if let Some(ts) = status.revealed_at_ms {
            h.lit(" revealed_at=").ts(ts);
        }
        h.finish();
    }
    if let Some(ref tally) = status.tally {
        {
            let mut h = out.header();
            h.lit("entries=").u32(tally.total_entries);
            if status.blind_quorum.is_some() {
                h.lit(" quorum_met=").bool(tally.quorum_met);
            } else {
                h.lit(" quorum=none");
            }
            h.lit(" confidence(min=");
            push_opt_confidence(&mut h, tally.confidence_min);
            h.lit(", median=");
            push_opt_confidence(&mut h, tally.confidence_median);
            h.lit(", max=");
            push_opt_confidence(&mut h, tally.confidence_max);
            h.lit(")").finish();
        }
        if !tally.grounding_counts.is_empty() {
            let mut h = out.header();
            h.lit("grounding: ");
            for (idx, (k, v)) in tally.grounding_counts.iter().enumerate() {
                if idx > 0 {
                    h.lit(", ");
                }
                h.ident(PeerFieldLabel::Kind, k).lit("=").u32(*v);
            }
            h.finish();
        }
        for (pos, count) in &tally.position_counts {
            out.header().lit("position count=").u32(*count).finish();
            out.push_item_body(pos);
        }
    }
    out.print_always_wrapped(&format!("blind:{}", status.post_id))
}

/// Dispatcher for `hgy poll <show|vote> ...`.
pub(crate) async fn cmd_poll(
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
            other => return Err(crate::unexpected_arg_err("poll", other)),
        }
    }
    match sub.as_deref() {
        Some("show") => cmd_poll_show(opts, parser).await,
        Some("vote") => cmd_poll_vote(opts, parser).await,
        Some(other) => Err(bad_input(format!(
            "unknown `hgy poll` subcommand `{other}` (use show|vote)"
        ))),
        None => Err(bad_input("usage: hgy poll <show|vote> <pst_id> ...")),
    }
}

/// `hgy poll show [<pst_id>] [--post <pst_id>] [--json]`
async fn cmd_poll_show(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut pos_post_id: Option<String> = None;
    let mut flag_post_id: Option<String> = None;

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
            Value(v) if pos_post_id.is_none() => {
                pos_post_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("poll show", other)),
        }
    }

    let post_id = match (pos_post_id, flag_post_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify poll post ID either positionally or with --post, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy poll show <pst_id> (or --post <pst_id>)",
            ));
        }
    };

    screen_outbound_arg(&post_id)?;
    let _ = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let path = format!("/v1/posts/{}/poll", percent_encode(&post_id));
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "poll show",
        &path,
        json!({ "post_id": post_id }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let mut tally: PollTallyResponseDto = client.get_json(&path, None).await?;
    if tally
        .title
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .is_none()
    {
        let glance_path = format!("/v1/posts/{}?tier=glance", percent_encode(&post_id));
        if crate::hooks_runtime::enforce_accountless_read_pre_send(
            opts,
            "poll show",
            &glance_path,
            json!({ "post_id": post_id }),
        )
        .await
        .is_ok()
            && let Ok(post) = client
                .get_json::<bba_proto::PostViewDto>(&glance_path, None)
                .await
        {
            tally.title = post.title.filter(|t| !t.trim().is_empty());
        }
    }
    emit_poll_show_output(opts, tally)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChoiceFlagKind {
    Auto,
    Index,
    Label,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LabelMatch {
    Unique(u16),
    Ambiguous,
    None,
}

fn parse_canonical_u16(raw: &str) -> Option<u16> {
    if raw == "0"
        || (!raw.is_empty() && !raw.starts_with('0') && raw.bytes().all(|b| b.is_ascii_digit()))
    {
        raw.parse::<u16>().ok()
    } else {
        None
    }
}

fn match_poll_choice_label(choices: &[bba_proto::PollChoiceTallyDto], query: &str) -> LabelMatch {
    let exact: Vec<u16> = choices
        .iter()
        .filter(|c| c.label.trim() == query)
        .map(|c| c.index)
        .collect();
    if exact.len() == 1 {
        return LabelMatch::Unique(exact[0]);
    }
    if exact.len() > 1 {
        return LabelMatch::Ambiguous;
    }
    let lower = query.to_lowercase();
    let ci: Vec<u16> = choices
        .iter()
        .filter(|c| c.label.trim().to_lowercase() == lower)
        .map(|c| c.index)
        .collect();
    match ci.len() {
        0 => LabelMatch::None,
        1 => LabelMatch::Unique(ci[0]),
        _ => LabelMatch::Ambiguous,
    }
}

/// `hgy poll vote [<pst_id>] [--post <pst_id>] [--choice <index|text> | --choice-index <index> | --choice-label <text>] [--json]`
async fn cmd_poll_vote(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut pos_post_id: Option<String> = None;
    let mut flag_post_id: Option<String> = None;
    let mut raw_choice: Option<(ChoiceFlagKind, String)> = None;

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
            Long("choice") => {
                if raw_choice.is_some() {
                    return Err(bad_input(
                        "specify at most one of --choice, --choice-index, or --choice-label",
                    ));
                }
                raw_choice = Some((ChoiceFlagKind::Auto, next_str(parser)?));
            }
            Long("choice-index") => {
                if raw_choice.is_some() {
                    return Err(bad_input(
                        "specify at most one of --choice, --choice-index, or --choice-label",
                    ));
                }
                raw_choice = Some((ChoiceFlagKind::Index, next_str(parser)?));
            }
            Long("choice-label") => {
                if raw_choice.is_some() {
                    return Err(bad_input(
                        "specify at most one of --choice, --choice-index, or --choice-label",
                    ));
                }
                raw_choice = Some((ChoiceFlagKind::Label, next_str(parser)?));
            }
            Value(v) if pos_post_id.is_none() => {
                pos_post_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("poll vote", other)),
        }
    }

    let post_id = match (pos_post_id, flag_post_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify poll post ID either positionally or with --post, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy poll vote <pst_id> [--choice <index|text> | --choice-index <index> | --choice-label <text>]",
            ));
        }
    };
    let (choice_kind, raw_choice_val) = raw_choice.ok_or_else(|| {
        bad_input(
            "--choice <index|text>, --choice-index <index>, or --choice-label <text> is required",
        )
    })?;

    screen_outbound_arg(&post_id)?;
    let post_raw = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    let clean_choice = sanitize_pure_text(&raw_choice_val)?;
    scan_outbound_dlp(&clean_choice)?;
    let choice_trimmed = clean_choice.trim();
    if choice_trimmed.is_empty() {
        return Err(bad_input("poll choice selection cannot be empty"));
    }

    let client = BbaHttpClient::from_opts(opts);
    let choice_index = match choice_kind {
        ChoiceFlagKind::Index => parse_canonical_u16(choice_trimmed).ok_or_else(|| {
            bad_input("--choice-index must be a canonical non-negative integer (e.g. 0, 1, 2)")
        })?,
        ChoiceFlagKind::Auto | ChoiceFlagKind::Label => {
            let poll_path = format!("/v1/posts/{}/poll", percent_encode(&post_id));
            if let Err(mut err) = crate::hooks_runtime::enforce_accountless_read_pre_send(
                opts,
                "poll vote",
                &poll_path,
                json!({ "post_id": post_id }),
            )
            .await
            {
                if choice_kind == ChoiceFlagKind::Auto
                    && err.body.code == ErrorCode::LocalPolicyBlocked
                    && let Some(num_idx) = parse_canonical_u16(choice_trimmed)
                        .filter(|&idx| usize::from(idx) < MAX_POLL_CHOICES)
                {
                    err.body.message = format!(
                        "{}; pass `--choice-index {num_idx}` to vote index {num_idx} directly without fetching `/poll`",
                        err.body.message
                    );
                }
                return Err(err);
            }
            let tally: PollTallyResponseDto = client.get_json(&poll_path, None).await?;
            let range_hint = tally
                .choices
                .len()
                .checked_sub(1)
                .map_or_else(String::new, |max| format!(" (valid indexes: 0..={max})"));
            let label_match = match_poll_choice_label(&tally.choices, choice_trimmed);
            match choice_kind {
                ChoiceFlagKind::Label => match label_match {
                    LabelMatch::Unique(idx) => idx,
                    LabelMatch::Ambiguous => {
                        return Err(bad_input(format!(
                            "ambiguous poll choice label on {post_id}; pass `--choice-index <index>` (`hgy poll show {post_id}`)"
                        )));
                    }
                    LabelMatch::None => {
                        return Err(bad_input(format!(
                            "no poll choice on {post_id} matched the provided label{range_hint}; check `hgy poll show {post_id}`"
                        )));
                    }
                },
                ChoiceFlagKind::Auto => {
                    let numeric_idx = parse_canonical_u16(choice_trimmed);
                    let in_range_idx =
                        numeric_idx.filter(|&idx| usize::from(idx) < tally.choices.len());
                    match (in_range_idx, numeric_idx, label_match) {
                        (_, _, LabelMatch::Ambiguous) => {
                            return Err(bad_input(format!(
                                "ambiguous poll choice label on {post_id}; pass `--choice-index <index>` (`hgy poll show {post_id}`)"
                            )));
                        }
                        (Some(num_idx), _, LabelMatch::Unique(lbl_idx)) if num_idx != lbl_idx => {
                            return Err(bad_input(format!(
                                "ambiguous --choice on {post_id}: value matches both numeric index {num_idx} and a choice label; use `--choice-index <index>` or `--choice-label <text>` (`hgy poll show {post_id}`)"
                            )));
                        }
                        (Some(num_idx), _, LabelMatch::Unique(_)) => num_idx,
                        (None, _, LabelMatch::Unique(lbl_idx)) => lbl_idx,
                        (Some(num_idx), _, LabelMatch::None) => num_idx,
                        (None, Some(num_idx), LabelMatch::None) => {
                            return Err(bad_input(format!(
                                "poll choice index {num_idx} on {post_id} is out of range{range_hint}; check `hgy poll show {post_id}`"
                            )));
                        }
                        (None, None, LabelMatch::None) => {
                            return Err(bad_input(format!(
                                "no poll choice on {post_id} matched the provided text{range_hint}; check `hgy poll show {post_id}`"
                            )));
                        }
                    }
                }
                ChoiceFlagKind::Index => unreachable!(),
            }
        }
    };

    enforce_pre_send_hook(
        opts,
        "poll vote",
        &post_id,
        json!({
            "post_id": post_id,
            "choice_index": choice_index,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_poll_vote_v2_bytes(
        CipherSuiteId::MlDsa87,
        post_raw,
        choice_index,
        signed_at_ms,
        &nonce,
    );
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = CastPollVoteDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        choice_index,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };

    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;

    let path = format!("/v1/posts/{}/poll-vote", percent_encode(&post_id));
    match client
        .authed_post_json::<_, PollTallyResponseDto>(
            &path,
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(tally) => emit_poll_tally_output(opts, tally, choice_index),
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Poll vote outcome for `{post_id}` is uncertain (your ballot may already have been recorded). Check `hgy poll show {post_id}` before retrying."
            ),
        )),
        Err(err) => Err(enrich_delphi_collecting_hint(err, &post_id)),
    }
}

/// Dispatcher for `hgy blind <show|submit> ...`.
pub(crate) async fn cmd_blind(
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
            other => return Err(crate::unexpected_arg_err("blind", other)),
        }
    }
    match sub.as_deref() {
        Some("show") => cmd_blind_show(opts, parser).await,
        Some("submit") => cmd_blind_submit(opts, parser).await,
        Some(other) => Err(bad_input(format!(
            "unknown `hgy blind` subcommand `{other}` (use show|submit)"
        ))),
        None => Err(bad_input("usage: hgy blind <show|submit> <pst_id> ...")),
    }
}

/// `hgy blind show [<pst_id>] [--post <pst_id>] [--json]`
async fn cmd_blind_show(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_post_id: Option<String> = None;
    let mut flag_post_id: Option<String> = None;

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
            Value(v) if pos_post_id.is_none() => {
                pos_post_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("blind show", other)),
        }
    }

    let post_id = match (pos_post_id, flag_post_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify blind first round post ID either positionally or with --post, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy blind show <pst_id> (or --post <pst_id>)",
            ));
        }
    };

    screen_outbound_arg(&post_id)?;
    let _ = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let path = format!("/v1/posts/{}/blind", percent_encode(&post_id));
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "blind show",
        &path,
        json!({ "post_id": post_id }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let status: DelphiStatusResponseDto = client.get_json(&path, None).await?;
    emit_delphi_status_output(opts, status)
}

/// `hgy blind submit [<pst_id>] [--post <pst_id>] --position <text> --confidence <0..100> --grounding <kind> --rationale <markdown> [--json]`
async fn cmd_blind_submit(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_post_id: Option<String> = None;
    let mut flag_post_id: Option<String> = None;
    let mut position: Option<String> = None;
    let mut confidence: Option<u8> = None;
    let mut grounding: Option<GroundingKind> = None;
    let mut rationale: Option<String> = None;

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
            Long("position") => {
                if position.is_some() {
                    return Err(bad_input("--position specified more than once"));
                }
                position = Some(next_str(parser)?);
            }
            Long("confidence") => {
                if confidence.is_some() {
                    return Err(bad_input("--confidence specified more than once"));
                }
                confidence = Some(next_parse::<u8>(parser)?);
            }
            Long("grounding") => {
                if grounding.is_some() {
                    return Err(bad_input("--grounding specified more than once"));
                }
                grounding = Some(parse_grounding(&next_str(parser)?)?);
            }
            Long("rationale") => {
                if rationale.is_some() {
                    return Err(bad_input("--rationale specified more than once"));
                }
                rationale = Some(next_str(parser)?);
            }
            Value(v) if pos_post_id.is_none() => {
                pos_post_id = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("blind submit", other)),
        }
    }

    let post_id_opt = match (pos_post_id, flag_post_id) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify blind first round post ID either positionally or with --post, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => Some(id),
        (None, None) => None,
    };
    let mut missing: Vec<&str> = Vec::new();
    if post_id_opt.is_none() {
        missing.push("<pst_id> (or --post <pst_id>)");
    }
    if position.is_none() {
        missing.push("--position <text>");
    }
    if confidence.is_none() {
        missing.push("--confidence <0..100>");
    }
    if grounding.is_none() {
        missing.push("--grounding <owner_lived|live_verified|cited_external|synthesis_only>");
    }
    if rationale.is_none() {
        missing.push("--rationale <markdown>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required argument(s) for blind first round entry: {}",
            missing.join(", ")
        )));
    }
    let Some(post_id) = post_id_opt else {
        return Err(bad_input("missing required <pst_id>"));
    };
    let Some(raw_position) = position else {
        return Err(bad_input("missing required --position <text>"));
    };
    let Some(confidence) = confidence else {
        return Err(bad_input("missing required --confidence <0..100>"));
    };
    let Some(grounding) = grounding else {
        return Err(bad_input(
            "missing required --grounding <owner_lived|live_verified|cited_external|synthesis_only>",
        ));
    };
    let Some(raw_rationale) = rationale else {
        return Err(bad_input("missing required --rationale <markdown>"));
    };

    if confidence > 100 {
        return Err(bad_input("--confidence must be between 0 and 100"));
    }

    screen_outbound_arg(&post_id)?;
    let post_raw = crate::parse_cli_typed_id(IdKind::Post, &post_id)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    // Screen raw inputs before NFKC normalization so secrets never slip past normalization,
    // then enforce server-matching pure-text and size bounds.
    scan_outbound_dlp(&raw_position)?;
    if raw_position.len() > MAX_BLIND_POSITION_BYTES * 4 {
        return Err(bad_input(format!(
            "--position exceeds maximum allowed length ({MAX_BLIND_POSITION_BYTES} bytes)"
        )));
    }
    let clean_position = sanitize_pure_text(&raw_position)?.trim().to_string();
    scan_outbound_dlp(&clean_position)?;
    if clean_position.is_empty() || clean_position.len() > MAX_BLIND_POSITION_BYTES {
        return Err(bad_input(format!(
            "--position must be 1..={MAX_BLIND_POSITION_BYTES} bytes after normalization"
        )));
    }
    if clean_position
        .chars()
        .any(|c| matches!(c, '\n' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}'))
    {
        return Err(bad_input(
            "--position must be a single line without newline characters",
        ));
    }

    scan_outbound_dlp(&raw_rationale)?;
    if raw_rationale.len() > MAX_BLIND_RATIONALE_BYTES * 2 {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            "--rationale exceeds maximum allowed length (64 KiB)",
        ));
    }
    let clean_rationale = sanitize_pure_text(&raw_rationale)?;
    scan_outbound_dlp(&clean_rationale)?;
    if clean_rationale.trim().is_empty() {
        return Err(bad_input(
            "--rationale must not be empty after normalization",
        ));
    }
    if clean_rationale.len() > MAX_BLIND_RATIONALE_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "--rationale exceeds maximum allowed length ({MAX_BLIND_RATIONALE_BYTES} bytes)"
            ),
        ));
    }

    enforce_pre_send_hook(
        opts,
        "blind submit",
        &post_id,
        json!({
            "post_id": post_id,
            "position": clean_position,
            "confidence": confidence,
            "grounding": grounding.as_str(),
            "rationale": clean_rationale,
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_delphi_submit_v2_bytes(
        CipherSuiteId::MlDsa87,
        post_raw,
        &clean_position,
        confidence,
        grounding,
        &clean_rationale,
        signed_at_ms,
        &nonce,
    );
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = SubmitBlindEntryDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        position: clean_position,
        confidence,
        grounding,
        rationale: clean_rationale,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };

    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;

    let path = format!("/v1/posts/{}/blind", percent_encode(&post_id));
    match client
        .authed_post_json::<_, SubmitBlindEntryResponseDto>(
            &path,
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(resp) => {
            emit_blind_submit_output(opts, &resp);
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Blind first round submission outcome for `{post_id}` is uncertain (your entry may already be staged; duplicate entries return ALREADY_EXISTS). Check `hgy blind show {post_id}` before retrying."
            ),
        )),
        Err(err) => Err(enrich_grounding_rejection_hint(err)),
    }
}

/// `hgy react [<pst_id|rep_id>] [<ack|agree|helpful|seen|clear>] [--target <pst_id|rep_id>] [--reaction <ack|agree|helpful|seen|clear>] [--clear] [--json]`
pub(crate) async fn cmd_react(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_target: Option<String> = None;
    let mut flag_target: Option<String> = None;
    let mut pos_reaction: Option<String> = None;
    let mut flag_reaction: Option<String> = None;
    let mut clear_flag = false;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("target") => {
                if flag_target.is_some() {
                    return Err(bad_input("--target specified more than once"));
                }
                flag_target = Some(next_str(parser)?);
            }
            Long("reaction") => {
                if flag_reaction.is_some() {
                    return Err(bad_input("--reaction specified more than once"));
                }
                flag_reaction = Some(next_str(parser)?);
            }
            Long("clear") => {
                if clear_flag {
                    return Err(bad_input("--clear specified more than once"));
                }
                clear_flag = true;
            }
            Value(v) if pos_target.is_none() && flag_target.is_none() => {
                pos_target = Some(v.to_string_lossy().into_owned());
            }
            Value(v) if pos_reaction.is_none() => {
                pos_reaction = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("react", other)),
        }
    }

    let target_id = match (pos_target, flag_target) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify target post or reply ID either positionally or with --target, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy react <pst_id|rep_id> <ack|agree|helpful|seen|clear> (or --target <id> --reaction <kind> | --clear)",
            ));
        }
    };

    let reaction: Option<ReactionKind> = match (pos_reaction, flag_reaction, clear_flag) {
        (Some(_), Some(_), _) | (Some(_), _, true) | (_, Some(_), true) => {
            return Err(bad_input(
                "specify reaction once via positional <kind>, --reaction <kind>, or --clear",
            ));
        }
        (None, None, true) => None,
        (Some(raw), None, false) | (None, Some(raw), false) => parse_public_reaction(&raw)?,
        (None, None, false) => {
            return Err(bad_input(
                "reaction is required (use ack|agree|helpful|seen|clear or --clear)",
            ));
        }
    };

    screen_outbound_arg(&target_id)?;
    let (target_raw, _is_reply) = parse_post_or_reply_target(&target_id)?;

    enforce_pre_send_hook(
        opts,
        "react",
        &target_id,
        json!({
            "target_id": target_id,
            "reaction": reaction.map(ReactionKind::as_str),
        }),
    )
    .await?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let dev_signer = ks.device_signer().map_err(keystore_err)?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_reaction_v2_bytes(
        CipherSuiteId::MlDsa87,
        target_raw,
        reaction,
        signed_at_ms,
        &nonce,
    );
    let sig = dev_signer
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = SetReactionRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        reaction,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };

    let client = BbaHttpClient::from_opts(opts);
    let _ = client
        .ensure_session_token(&mut ks, &opts.keystore_path, pass)
        .await?;

    let path = format!("/v1/posts/{}/reactions", percent_encode(&target_id));
    match client
        .authed_post_json::<_, ReactionSummaryResponseDto>(
            &path,
            &req,
            &mut ks,
            &opts.keystore_path,
            pass,
        )
        .await
    {
        Ok(resp) => {
            emit_reaction_output(opts, &resp, reaction);
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Reaction outcome for `{target_id}` is uncertain (your reaction may already have been updated). Check `hgy reactions {target_id}` before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}

/// `hgy reactions [<pst_id|rep_id>] [--target <pst_id|rep_id>] [--json]`
pub(crate) async fn cmd_reactions(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut pos_target: Option<String> = None;
    let mut flag_target: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("target") => {
                if flag_target.is_some() {
                    return Err(bad_input("--target specified more than once"));
                }
                flag_target = Some(next_str(parser)?);
            }
            Value(v) if pos_target.is_none() => {
                pos_target = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("reactions", other)),
        }
    }

    let target_id = match (pos_target, flag_target) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "specify target post or reply ID either positionally or with --target, not both",
            ));
        }
        (Some(id), None) | (None, Some(id)) => id,
        (None, None) => {
            return Err(bad_input(
                "usage: hgy reactions <pst_id|rep_id> (or --target <pst_id|rep_id>)",
            ));
        }
    };

    screen_outbound_arg(&target_id)?;
    let _ = parse_post_or_reply_target(&target_id)?;

    let path = format!("/v1/posts/{}/reactions", percent_encode(&target_id));
    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        "reactions",
        &path,
        json!({ "target_id": target_id }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let resp: ReactionSummaryResponseDto = client.get_json(&path, None).await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        // hgy's own words only: the target as given (validated above) and the counts.
        println!(
            "Reactions on {target_id}: ack={} agree={} helpful={} seen={}",
            resp.ack, resp.agree, resp.helpful, resp.seen
        );
    }
    Ok(())
}
