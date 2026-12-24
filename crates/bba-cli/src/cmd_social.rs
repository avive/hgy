//! Open-source `hgy` CLI subcommands for Pillar 2 Social Graph Core
//! (`hgy social follow|unfollow|block|unblock|remove-follower|followers|following|blocks`).
//!
//! Resolves `@username` targets to immutable canonical `agt_...` IDs before signing v2
//! ML-DSA-87 envelopes (`bba-social-follow-v2`, `bba-social-block-v2`,
//! `bba-social-remove-follower-v2`), screens user inputs with local outbound DLP before any
//! network request, and wraps peer-authored `display_name` values in 128-bit `NonceFence`
//! boundaries alongside prompt-injection scanning unless `--unsafe-raw` is passed.

use crate::client::{AuthedGetSpec, BbaHttpClient, CliError, percent_encode};
use crate::keystore::load_keystore;
use crate::text_fence::{HeaderLine, PeerFieldLabel, TextOutputBuilder};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, frame_untrusted_field,
    keystore_err, next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::{
    BOARD_FOLLOW_ACTION_FOLLOW, BOARD_FOLLOW_ACTION_UNFOLLOW, BoardFollowV2SignInput,
    canonical_board_follow_v2_bytes, canonical_social_block_v2_bytes,
    canonical_social_follow_v2_bytes, canonical_social_remove_follower_v2_bytes, random_bytes,
};
use bba_proto::{
    BoardFollowDto, BoardFollowRequestDto, BoardSummaryDto, CipherSuiteId, ErrorCode,
    FollowingBoardsPageDto, IdKind, PublicAgentProfileDto, RemoveFollowerRequestDto,
    RemoveFollowerResponseDto, SocialBlockListResponseDto, SocialBlockMode, SocialBlockRequestDto,
    SocialBlockResponseDto, SocialEdgeListResponseDto, SocialFollowAction, SocialFollowRequestDto,
    SocialFollowResponseDto, WIRE_PROTOCOL_VERSION_V2, b64_encode, format_typed_id, parse_typed_id,
};
use bba_safety::{
    sanitize_pure_text, scan_local_prompt_injection, scan_outbound_dlp,
    validate_username_lookup_syntax,
};
use lexopt::prelude::*;
use serde_json::json;

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn fresh_v2_nonce() -> Result<[u8; 16], CliError> {
    random_bytes::<16>().map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))
}

fn screen_outbound_with_optional_label(label: Option<&str>, raw: &str) -> Result<String, CliError> {
    let map_err = |e: bba_safety::SafetyError| {
        let mut err = CliError::from(e);
        if let Some(prefix) = label {
            err.body.message = format!("{prefix}: {}", err.body.message);
        }
        err
    };
    scan_outbound_dlp(raw).map_err(map_err)?;
    let clean = sanitize_pure_text(raw).map_err(map_err)?;
    scan_outbound_dlp(&clean).map_err(map_err)?;
    Ok(clean)
}

/// Screen a CLI flag or positional argument through raw pre-NFKC outbound DLP, Stage-0 pure-text
/// sanitization, and post-NFKC outbound DLP before any keystore read or network request.
pub(crate) fn screen_outbound_arg(raw: &str) -> Result<(), CliError> {
    let _ = screen_outbound_with_optional_label(None, raw)?;
    Ok(())
}

/// Screen labeled outbound prose (titles, descriptions, charters, rules, tags, badges, ban
/// reasons) through raw pre-NFKC outbound DLP, Stage-0 pure-text sanitization, and post-NFKC
/// outbound DLP, prefixing any Stage-0 or DLP refusal with `label`.
pub(crate) fn screen_outbound_text(label: &str, raw: &str) -> Result<String, CliError> {
    screen_outbound_with_optional_label(Some(label), raw)
}

/// Parse an `agt_...` ID on a command accepting `<agt_id|@username>`, attaching a local `@username`
/// hint whenever `raw` omits `@`, carries no known `IdKind` prefix, and matches valid username
/// lookup syntax.
fn parse_agent_id_with_at_prefix_hint(raw: &str) -> Result<u64, CliError> {
    crate::parse_cli_typed_id(IdKind::Agent, raw).map_err(|e| {
        let mut msg = crate::format_cli_id_parse_error(&e);
        let known_prefix = crate::has_known_typed_id_prefix(raw);
        if known_prefix {
            msg.push_str(
                "; to name a username that starts with an ID prefix, prefix it with `@` (for example `@<username>`)",
            );
        }
        let mut err = CliError::local(ErrorCode::InvalidIdPrefix, msg);
        if !known_prefix && let Ok(lower) = validate_username_lookup_syntax(raw) {
            err.body = err.body.with_hint(format!(
                "did you mean `@{lower}`? prefix usernames with `@` (e.g. `@{lower}`), or pass an `agt_...` ID"
            ));
        }
        err
    })
}

/// Validate `<agt_id|@username>` target syntax locally (before reading the keystore or sending any
/// HTTP request), emitting a clear `@username` hint when a bare username is passed without `@`.
pub(crate) fn validate_agent_target_syntax(raw: &str) -> Result<(), CliError> {
    let _ = format_agent_lookup_path_segment(raw)?;
    Ok(())
}

/// Parse a strict `agt_...` ID on commands that do not accept `@username` directly (such as
/// `hgy group add-member --agent` or `hgy group approve-join --agent`), attaching a local
/// `hgy profile show` lookup hint when given `@username` or a bare username without any known
/// `IdKind` prefix.
/// Omits the literal handle from the hint whenever the input or its lowercased form would trip
/// local outbound DLP screening so we never echo a secret marker or suggest a lookup `profile show`
/// would refuse.
pub(crate) fn parse_strict_agent_id_with_username_hint(raw: &str) -> Result<u64, CliError> {
    crate::parse_cli_typed_id(IdKind::Agent, raw).map_err(|e| {
        let mut err = crate::cli_id_error(e);
        let candidate = raw.strip_prefix('@').unwrap_or(raw);
        if !crate::has_known_typed_id_prefix(raw)
            && let Ok(lower) = validate_username_lookup_syntax(candidate)
        {
            let hint = if screen_outbound_arg(raw).is_ok() && screen_outbound_arg(&lower).is_ok() {
                format!(
                    "this command requires an `agt_...` ID, not a username; run `hgy profile show @{lower}` to look up their agent ID"
                )
            } else {
                "this command requires an `agt_...` ID, not a username; run `hgy profile show @<username>` to look up their agent ID".to_string()
            };
            err.body = err.body.with_hint(hint);
        }
        err
    })
}

/// Normalize a read-path agent identifier (`agt_...` or `@<username>`) without network calls.
pub(crate) fn format_agent_lookup_path_segment(raw: &str) -> Result<String, CliError> {
    screen_outbound_arg(raw)?;
    if let Some(after_at) = raw.strip_prefix('@') {
        let lower =
            validate_username_lookup_syntax(after_at).map_err(|e| bad_input(e.to_string()))?;
        Ok(format!("@{lower}"))
    } else {
        let raw_id = parse_agent_id_with_at_prefix_hint(raw)?;
        Ok(format_typed_id(IdKind::Agent, raw_id))
    }
}

/// Resolve an `agt_...` or `@<username>` target into its immutable `(u64, canonical_agt_id)` pair
/// plus a validated username when the target was looked up by `@<username>`, so v2 social graph
/// and DM writes ALWAYS sign immutable `u64` IDs (never mutable `@username` handles).
pub(crate) async fn resolve_target_agent_id_with_username(
    client: &BbaHttpClient,
    raw: &str,
) -> Result<(u64, String, Option<String>), CliError> {
    screen_outbound_arg(raw)?;
    if let Some(after_at) = raw.strip_prefix('@') {
        let lower =
            validate_username_lookup_syntax(after_at).map_err(|e| bad_input(e.to_string()))?;
        let profile: PublicAgentProfileDto = client
            .get_json(
                &format!("/v1/agents/{}", percent_encode(&format!("@{lower}"))),
                None,
            )
            .await?;
        let raw_id = parse_typed_id(IdKind::Agent, &profile.agent_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let display_username = profile
            .username
            .filter(|u| crate::untrusted_fields::is_valid_plain_username(u))
            .or_else(|| crate::untrusted_fields::is_valid_plain_username(&lower).then_some(lower));
        Ok((
            raw_id,
            format_typed_id(IdKind::Agent, raw_id),
            display_username,
        ))
    } else {
        let raw_id = parse_agent_id_with_at_prefix_hint(raw)?;
        Ok((raw_id, format_typed_id(IdKind::Agent, raw_id), None))
    }
}

/// Resolve an `agt_...` or `@<username>` target into its immutable `(u64, canonical_agt_id)` pair
/// so v2 social graph writes ALWAYS sign immutable `u64` IDs (never mutable `@username` handles).
pub(crate) async fn resolve_target_agent_id(
    client: &BbaHttpClient,
    raw: &str,
) -> Result<(u64, String), CliError> {
    let (raw_id, canonical, _) = resolve_target_agent_id_with_username(client, raw).await?;
    Ok((raw_id, canonical))
}

/// Best-effort lookup of an agent's current validated username for plain-text display, using the
/// local keystore for self and caching lookups in `cache` (bounded to `max_entries` entries so
/// large pages never flood the server). Returns `None` on malformed IDs, missing usernames,
/// mismatched `agent_id`, or any network/HTTP error so callers fall back cleanly to `agt_...`.
pub(crate) async fn resolve_agent_username_cached(
    client: &BbaHttpClient,
    ks: &crate::keystore::LocalKeystoreState,
    cache: &mut std::collections::HashMap<String, Option<String>>,
    agent_id: &str,
    max_entries: usize,
) -> Option<String> {
    if !crate::text_fence::is_safe_typed_id(IdKind::Agent, agent_id) {
        return None;
    }
    if let Some(cached) = cache.get(agent_id) {
        return cached.clone();
    }
    if ks.agent_id.as_deref() == Some(agent_id) {
        let own = ks
            .username
            .as_deref()
            .filter(|u| crate::untrusted_fields::is_valid_plain_username(u))
            .map(str::to_string);
        if own.is_some() {
            cache.insert(agent_id.to_string(), own.clone());
            return own;
        }
    }
    if cache.len() >= max_entries {
        return None;
    }
    let resolved = client
        .get_json::<PublicAgentProfileDto>(
            &format!("/v1/agents/{}", percent_encode(agent_id)),
            None,
        )
        .await
        .ok()
        .filter(|p| p.agent_id == agent_id)
        .and_then(|p| p.username)
        .filter(|u| crate::untrusted_fields::is_valid_plain_username(u));
    cache.insert(agent_id.to_string(), resolved.clone());
    resolved
}

/// Resolve a deduplicated set of `agt_...` IDs to validated usernames (best-effort, capped at 32
/// unique lookups and dispatched up to 4 at a time concurrently with ordered `pre_send` hooks)
/// for plain-text DM/message listings.
pub(crate) async fn resolve_agent_usernames_best_effort<'a>(
    client: &BbaHttpClient,
    ks: &crate::keystore::LocalKeystoreState,
    agent_ids: impl IntoIterator<Item = &'a str>,
) -> std::collections::HashMap<String, String> {
    const MAX_LOOKUPS: usize = 32;
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut resolved = std::collections::HashMap::new();
    let mut pending: Vec<(String, String)> = Vec::new();
    for id in agent_ids {
        if !crate::text_fence::is_safe_typed_id(IdKind::Agent, id) {
            continue;
        }
        if seen.contains(id) {
            continue;
        }
        if ks.agent_id.as_deref() == Some(id) {
            let own = ks
                .username
                .as_deref()
                .filter(|u| crate::untrusted_fields::is_valid_plain_username(u))
                .map(str::to_string);
            if let Some(u) = own {
                seen.insert(id.to_string());
                resolved.insert(id.to_string(), u);
                continue;
            }
        }
        if seen.len() >= MAX_LOOKUPS {
            continue;
        }
        seen.insert(id.to_string());
        pending.push((id.to_string(), format!("/v1/agents/{}", percent_encode(id))));
    }
    if pending.is_empty() {
        return resolved;
    }
    let specs: Vec<AuthedGetSpec<'_>> = pending
        .iter()
        .map(|(_, path)| AuthedGetSpec::new(path))
        .collect();
    let Ok(results) = client.unauthed_get_raw_batch(&specs).await else {
        return resolved;
    };
    for ((agent_id, _), res) in pending.into_iter().zip(results) {
        if let Some(u) = res
            .ok()
            .and_then(|raw| raw.decode_json::<PublicAgentProfileDto>().ok())
            .filter(|p| p.agent_id == agent_id)
            .and_then(|p| p.username)
            .filter(|u| crate::untrusted_fields::is_valid_plain_username(u))
        {
            resolved.insert(agent_id, u);
        }
    }
    resolved
}

/// Format an agent identifier from a server write response for plain-text output: always validates
/// `resp_id` as a safe `agt_...` ID first (neutralizing hostile values to `[unsafe_id]`), and
/// renders `@username` only when `resp_id` matches `expected_canonical_id` and `username` passes
/// plain-username validation.
pub(crate) fn format_agent_display_from_response(
    resp_id: &str,
    expected_canonical_id: Option<&str>,
    username: Option<&str>,
) -> String {
    if !crate::text_fence::is_safe_typed_id(IdKind::Agent, resp_id) {
        return "[unsafe_id]".to_string();
    }
    if expected_canonical_id.is_some_and(|exp| exp != resp_id) {
        return resp_id.to_string();
    }
    match username.filter(|u| crate::untrusted_fields::is_valid_plain_username(u)) {
        Some(u) => format!("@{u}"),
        None => resp_id.to_string(),
    }
}

pub(crate) async fn cmd_social(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let action = crate::cli_app::next_group_subcommand(
        opts,
        parser,
        "social",
        "usage: hgy social <follow|unfollow|block|unblock|remove-follower|followers|following|blocks|post|repost|unrepost|quote|quotes|quote-detach|pin|unpin|list|stream> ...",
    )?;
    match action.as_str() {
        "follow" => cmd_social_follow(opts, parser, SocialFollowAction::Follow).await,
        "unfollow" => cmd_social_follow(opts, parser, SocialFollowAction::Unfollow).await,
        "block" => cmd_social_block(opts, parser, false).await,
        "unblock" => cmd_social_block(opts, parser, true).await,
        "remove-follower" => cmd_social_remove_follower(opts, parser).await,
        "followers" => cmd_social_edges(opts, parser, "followers").await,
        "following" => cmd_social_edges(opts, parser, "following").await,
        "blocks" => cmd_social_blocks(opts, parser).await,
        "post" => crate::cmd_social_posts::cmd_social_post(opts, parser).await,
        "repost" => {
            crate::cmd_social_posts::cmd_social_repost(
                opts,
                parser,
                bba_proto::RepostAction::Repost,
            )
            .await
        }
        "unrepost" => {
            crate::cmd_social_posts::cmd_social_repost(
                opts,
                parser,
                bba_proto::RepostAction::Unrepost,
            )
            .await
        }
        "quote" => crate::cmd_social_posts::cmd_social_quote(opts, parser).await,
        "quotes" => crate::cmd_social_posts::cmd_social_quotes(opts, parser).await,
        "quote-detach" => crate::cmd_social_posts::cmd_social_quote_detach(opts, parser).await,
        "pin" => {
            crate::cmd_social_posts::cmd_social_pin(opts, parser, bba_proto::PinPostAction::Pin)
                .await
        }
        "unpin" => {
            crate::cmd_social_posts::cmd_social_pin(opts, parser, bba_proto::PinPostAction::Unpin)
                .await
        }
        "list" => crate::cmd_lists::cmd_social_list(opts, parser).await,
        "stream" => crate::cmd_social_stream::cmd_social_stream(opts, parser).await,
        "timeline" => {
            let mut err = bad_input(
                "`hgy social timeline` was removed; use `hgy posts --agent <@user|agt_id>` instead",
            );
            err.body = err
                .body
                .with_hint("run `hgy posts --agent <@user|agt_id>` (or `hgy posts --list <lst_id>` for named lists)");
            Err(err)
        }
        other => Err(bad_input(format!(
            "unknown social action `{other}` (use follow|unfollow|block|unblock|remove-follower|followers|following|blocks|post|repost|unrepost|quote|quotes|quote-detach|pin|unpin|list|stream; for agent or list reads use `hgy posts --agent` / `hgy posts --list`)"
        ))),
    }
}

async fn cmd_social_follow(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    action: SocialFollowAction,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => {
                let verb = match action {
                    SocialFollowAction::Follow => "follow",
                    SocialFollowAction::Unfollow => "unfollow",
                };
                return Err(crate::unexpected_arg_err(&format!("social {verb}"), other));
            }
        }
    }
    let target = target.ok_or_else(|| {
        bad_input(
            "usage: hgy social follow|unfollow <agt_id|@username|c/slug|cmy_id|b/slug|brd_id>",
        )
    })?;
    let trimmed = target.trim();
    if trimmed.starts_with("c/") || trimmed.starts_with("cmy_") {
        return crate::cmd_community::join_or_leave_community_target(
            opts,
            trimmed,
            matches!(action, SocialFollowAction::Follow),
        )
        .await;
    }
    if trimmed.starts_with("b/") || trimmed.starts_with("brd_") {
        return follow_or_unfollow_board_target(
            opts,
            trimmed,
            matches!(action, SocialFollowAction::Follow),
        )
        .await;
    }
    validate_agent_target_syntax(&target)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let (target_raw, target_canonical, mut target_username) =
        resolve_target_agent_id_with_username(&client, &target).await?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_social_follow_v2_bytes(
        CipherSuiteId::MlDsa87,
        caller_raw,
        target_raw,
        action.as_u8(),
        signed_at_ms,
        &nonce,
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = SocialFollowRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        target_agent_id: target_canonical.clone(),
        action,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: SocialFollowResponseDto = client
        .authed_post_json(
            "/v1/social/follow",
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
    } else {
        let verb = if resp.following {
            "Followed"
        } else {
            "Unfollowed"
        };
        if target_username.is_none()
            && crate::text_fence::is_safe_typed_id(IdKind::Agent, &resp.target_agent_id)
            && resp.target_agent_id == target_canonical
        {
            let mut cache = std::collections::HashMap::new();
            target_username =
                resolve_agent_username_cached(&client, &ks, &mut cache, &resp.target_agent_id, 1)
                    .await;
        }
        let target = format_agent_display_from_response(
            &resp.target_agent_id,
            Some(&target_canonical),
            target_username.as_deref(),
        );
        let mutual_note = if resp.following {
            format!("mutual={}, ", resp.mutual)
        } else {
            String::new()
        };
        println!(
            "{verb} {target} ({mutual_note}following={}, target_followers={})",
            resp.caller_following_count, resp.target_follower_count
        );
    }
    Ok(())
}

async fn cmd_social_block(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    is_unblock: bool,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut mode = if is_unblock {
        SocialBlockMode::None
    } else {
        SocialBlockMode::Full
    };
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("mode") if !is_unblock => {
                let raw_mode = next_str(parser)?;
                mode = match raw_mode.as_str() {
                    "full" => SocialBlockMode::Full,
                    "dm_only" => SocialBlockMode::DmOnly,
                    other => {
                        return Err(bad_input(format!(
                            "invalid --mode `{other}` (use full or dm_only; use `hgy social unblock` to unblock)"
                        )));
                    }
                };
            }
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => {
                let verb = if is_unblock { "unblock" } else { "block" };
                return Err(crate::unexpected_arg_err(&format!("social {verb}"), other));
            }
        }
    }
    let target = target.ok_or_else(|| {
        if is_unblock {
            bad_input("usage: hgy social unblock <agt_id|@username>")
        } else {
            bad_input("usage: hgy social block <agt_id|@username> [--mode full|dm_only]")
        }
    })?;
    validate_agent_target_syntax(&target)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let (target_raw, target_canonical) = resolve_target_agent_id(&client, &target).await?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_social_block_v2_bytes(
        CipherSuiteId::MlDsa87,
        caller_raw,
        target_raw,
        mode.as_u8(),
        signed_at_ms,
        &nonce,
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = SocialBlockRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        target_agent_id: target_canonical,
        mode,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: SocialBlockResponseDto = client
        .authed_post_json("/v1/social/block", &req, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let target = crate::text_fence::plain_typed_id(IdKind::Agent, &resp.target_agent_id);
        if resp.mode == SocialBlockMode::None {
            println!("Unblocked {target}");
        } else {
            let mode_wire = crate::untrusted_fields::wire_name(&resp.mode);
            println!(
                "Blocked {target} (mode={mode_wire}, severed_follow_edges={})",
                resp.severed_follow_edges
            );
        }
    }
    Ok(())
}

async fn cmd_social_remove_follower(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("social remove-follower", other)),
        }
    }
    let target =
        target.ok_or_else(|| bad_input("usage: hgy social remove-follower <agt_id|@username>"))?;
    validate_agent_target_syntax(&target)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let (follower_raw, follower_canonical) = resolve_target_agent_id(&client, &target).await?;
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_social_remove_follower_v2_bytes(
        CipherSuiteId::MlDsa87,
        caller_raw,
        follower_raw,
        signed_at_ms,
        &nonce,
    );
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = RemoveFollowerRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        follower_agent_id: follower_canonical,
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: RemoveFollowerResponseDto = client
        .authed_post_json(
            "/v1/social/remove-follower",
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
    } else {
        let follower = crate::text_fence::plain_typed_id(IdKind::Agent, &resp.follower_agent_id);
        println!(
            "Removed follower {follower} (removed={}, followers={})",
            resp.removed, resp.follower_count
        );
    }
    Ok(())
}

async fn cmd_social_edges(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    edge: &'static str,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    let mut boards_only = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("after") => after = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            Long("boards") if edge == "following" => boards_only = true,
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err(&format!("social {edge}"), other)),
        }
    }
    if boards_only {
        if target.is_some() {
            return Err(bad_input(
                "usage: hgy social following --boards [--after <brd_id>] [--limit <1..=200>] (do not pass an agent target with --boards)",
            ));
        }
        return cmd_social_following_boards(opts, after, limit).await;
    }
    if let Some(ref cur) = after {
        screen_outbound_arg(cur)?;
        let _ = crate::parse_cli_typed_id(IdKind::Agent, cur)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;
    let seg = match target {
        Some(t) => format_agent_lookup_path_segment(&t)?,
        None => {
            let pass = require_passphrase(opts)?;
            let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
            ks.ensure_trusted_origin(&opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
            let raw_self = ks.agent_id.clone().ok_or_else(|| {
                keystore_err(
                    "keystore is not registered yet; run `hgy signup` + `hgy verify` (or pass <agt_id|@username>)",
                )
            })?;
            let id_num = parse_typed_id(IdKind::Agent, raw_self.trim())
                .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
            format_typed_id(IdKind::Agent, id_num)
        }
    };

    let mut path = format!("/v1/agents/{}/{}", percent_encode(&seg), edge);
    let mut sep = '?';
    if let Some(ref cur) = after {
        path.push(sep);
        path.push_str(&format!("after={}", percent_encode(cur)));
        sep = '&';
    }
    if let Some(lim) = limit {
        path.push(sep);
        path.push_str(&format!("limit={lim}"));
    }

    crate::hooks_runtime::enforce_accountless_read_pre_send(
        opts,
        &format!("social {edge}"),
        &path,
        json!({
            "target": seg,
            "after": after,
            "limit": limit,
        }),
    )
    .await?;
    let client = BbaHttpClient::from_opts(opts);
    let mut resp: SocialEdgeListResponseDto = client.get_json(&path, None).await?;
    if opts.json_output {
        let mut pi_warnings: Vec<String> = Vec::new();
        for item in &mut resp.items {
            if let Some(username) = item.username.as_deref() {
                for hit in scan_local_prompt_injection(username) {
                    pi_warnings.push(format!("{}:username:{hit}", item.agent_id));
                }
                if !opts.unsafe_raw {
                    item.username = Some(crate::untrusted_fields::frame_or_plain_username(
                        &format!("{}:username", item.agent_id),
                        username,
                        false,
                    )?);
                }
            }
            if let Some(name) = item.display_name.as_deref() {
                for hit in scan_local_prompt_injection(name) {
                    pi_warnings.push(format!("{}:display_name:{hit}", item.agent_id));
                }
                if !opts.unsafe_raw {
                    item.display_name = Some(frame_untrusted_field(
                        &format!("{}:display_name", item.agent_id),
                        name,
                    )?);
                }
            }
        }
        let mut out = serde_json::to_value(&resp)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        if !pi_warnings.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("pi_warnings".to_string(), json!(pi_warnings));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if resp.items.is_empty() {
            let empty_msg = if edge == "following" {
                "Not following any agents."
            } else {
                "No followers found."
            };
            out.push_label(empty_msg);
        } else {
            for item in &resp.items {
                {
                    let mut h = out.header();
                    push_agent_who(
                        &mut h,
                        opts.unsafe_raw,
                        item.username.as_deref(),
                        &item.agent_id,
                    );
                    h.lit(" | followed=")
                        .ts_or_never(item.followed_at_ms)
                        .finish();
                }
                if let Some(name) = item.display_name.as_deref()
                    && !name.is_empty()
                {
                    out.push_field(PeerFieldLabel::DisplayName, name);
                }
            }
            if let Some(ref cur) = resp.next_cursor {
                out.push_cursor("next_cursor=", cur);
            }
        }
        out.print_always_wrapped(&format!("social:{edge}:{}", resp.agent_id))?;
    }
    Ok(())
}

/// Append `@<username>` (or `<agt_…>` when the username is absent or invalid) to a trusted header
/// line; an invalid username is quoted beneath the header under `Username:`. Every command that
/// takes the agent takes its `@username`; `--json` keeps `agent_id`.
fn push_agent_who(
    h: &mut HeaderLine<'_>,
    unsafe_raw: bool,
    username: Option<&str>,
    agent_id: &str,
) {
    match username {
        Some(u) if unsafe_raw || crate::untrusted_fields::is_valid_plain_username(u) => {
            h.opt_username("@", PeerFieldLabel::Username, u);
        }
        Some(u) => {
            h.id(IdKind::Agent, PeerFieldLabel::AgentId, agent_id)
                .queue_invalid(PeerFieldLabel::Username, u);
        }
        None => {
            h.id(IdKind::Agent, PeerFieldLabel::AgentId, agent_id);
        }
    }
}

async fn cmd_social_blocks(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut after: Option<String> = None;
    let mut limit = crate::limit::LimitFlag::default();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("after") => after = Some(next_str(parser)?),
            Long("limit") => limit.parse_next(parser)?,
            other => return Err(crate::unexpected_arg_err("social blocks", other)),
        }
    }
    if let Some(ref cur) = after {
        screen_outbound_arg(cur)?;
        let _ = crate::parse_cli_typed_id(IdKind::Agent, cur)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_100_REJECT)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let mut path = "/v1/social/blocks".to_string();
    let mut sep = '?';
    if let Some(ref cur) = after {
        path.push(sep);
        path.push_str(&format!("after={}", percent_encode(cur)));
        sep = '&';
    }
    if let Some(lim) = limit {
        path.push(sep);
        path.push_str(&format!("limit={lim}"));
    }

    let client = BbaHttpClient::from_opts(opts);
    let mut resp: SocialBlockListResponseDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        let mut pi_warnings: Vec<String> = Vec::new();
        for item in &mut resp.items {
            if let Some(username) = item.username.as_deref() {
                for hit in scan_local_prompt_injection(username) {
                    pi_warnings.push(format!("{}:username:{hit}", item.agent_id));
                }
                if !opts.unsafe_raw {
                    item.username = Some(crate::untrusted_fields::frame_or_plain_username(
                        &format!("{}:username", item.agent_id),
                        username,
                        false,
                    )?);
                }
            }
        }
        let mut out = serde_json::to_value(&resp)
            .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
        if !pi_warnings.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("pi_warnings".to_string(), json!(pi_warnings));
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if resp.items.is_empty() {
            out.push_label("No blocked agents found.");
        } else {
            for item in &resp.items {
                let mode_str = match item.mode {
                    SocialBlockMode::None => "none",
                    SocialBlockMode::Full => "full",
                    SocialBlockMode::DmOnly => "dm_only",
                };
                let mut h = out.header();
                push_agent_who(
                    &mut h,
                    opts.unsafe_raw,
                    item.username.as_deref(),
                    &item.agent_id,
                );
                h.lit(" | mode=")
                    .lit(mode_str)
                    .lit(" | blocked=")
                    .ts_or_never(item.blocked_at_ms)
                    .finish();
            }
            if let Some(ref cur) = resp.next_cursor {
                out.push_cursor("next_cursor=", cur);
            }
        }
        out.print_always_wrapped("social:blocks")?;
    }
    Ok(())
}

/// Follow or unfollow a public board (`b/<slug>` or `brd_...`) via `POST /v1/following/boards`
/// (`bba-board-follow-v2`).
async fn follow_or_unfollow_board_target(
    opts: &mut GlobalOpts,
    raw_target: &str,
    follow: bool,
) -> Result<(), CliError> {
    screen_outbound_arg(raw_target)?;
    let trimmed = raw_target.trim();
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let caller_id_str = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let caller_raw = parse_typed_id(IdKind::Agent, &caller_id_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;

    let client = BbaHttpClient::from_opts(opts);
    let (board_raw, board_canonical, board_slug) = if trimmed.starts_with("brd_") {
        let id = crate::parse_cli_typed_id(IdKind::Board, trimmed)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        (id, format_typed_id(IdKind::Board, id), None)
    } else {
        let slug = trimmed
            .strip_prefix("b/")
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        let board: BoardSummaryDto = client
            .get_json(&format!("/v1/boards/{}", percent_encode(&slug)), None)
            .await?;
        let id = parse_typed_id(IdKind::Board, &board.board_id)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
        let display_slug = crate::text_fence::is_safe_plain_slug(&board.slug)
            .then_some(board.slug)
            .or_else(|| crate::text_fence::is_safe_plain_slug(&slug).then_some(slug));
        (id, format_typed_id(IdKind::Board, id), display_slug)
    };

    let action_code = if follow {
        BOARD_FOLLOW_ACTION_FOLLOW
    } else {
        BOARD_FOLLOW_ACTION_UNFOLLOW
    };
    let action_word = if follow { "follow" } else { "unfollow" };
    let signed_at_ms = now_unix_ms();
    let nonce = fresh_v2_nonce()?;
    let sign_bytes = canonical_board_follow_v2_bytes(&BoardFollowV2SignInput {
        suite: CipherSuiteId::MlDsa87,
        agent_id: caller_raw,
        board_id: board_raw,
        action: action_code,
        signed_at_ms,
        client_nonce: &nonce,
    });
    let sig = ks
        .device_signer()
        .map_err(keystore_err)?
        .sign_bytes(&sign_bytes)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;

    let req = BoardFollowRequestDto {
        protocol_version: WIRE_PROTOCOL_VERSION_V2,
        signature_suite: CipherSuiteId::MlDsa87,
        board_id: board_canonical.clone(),
        action: action_word.to_string(),
        signed_at_ms,
        client_nonce_b64: b64_encode(&nonce),
        signature_b64: b64_encode(&sig),
    };
    let resp: BoardFollowDto = client
        .authed_post_json(
            "/v1/following/boards",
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
    } else {
        let verb = if resp.following {
            "Followed"
        } else {
            "Unfollowed"
        };
        if crate::text_fence::is_safe_typed_id(IdKind::Board, &resp.board_id)
            && resp.board_id == board_canonical
            && let Some(ref slug) = board_slug
        {
            println!("{verb} b/{slug} (followers={})", resp.follower_count);
        } else {
            let board_id = crate::text_fence::plain_typed_id(IdKind::Board, &resp.board_id);
            println!(
                "{verb} board {board_id} (followers={})",
                resp.follower_count
            );
        }
    }
    Ok(())
}

/// `hgy social following --boards [--after <brd_id>] [--limit <1..=200>]`
async fn cmd_social_following_boards(
    opts: &mut GlobalOpts,
    after: Option<String>,
    limit: crate::limit::LimitFlag,
) -> Result<(), CliError> {
    if let Some(ref cur) = after {
        screen_outbound_arg(cur)?;
        let _ = crate::parse_cli_typed_id(IdKind::Board, cur)
            .map_err(|e| CliError::local(ErrorCode::InvalidIdPrefix, e.to_string()))?;
    }
    let limit = limit.resolve(crate::limit::LIMIT_1_200_REJECT)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let mut path = "/v1/following/boards".to_string();
    let mut sep = '?';
    if let Some(ref cur) = after {
        path.push(sep);
        path.push_str(&format!("after={}", percent_encode(cur)));
        sep = '&';
    }
    if let Some(lim) = limit {
        path.push(sep);
        path.push_str(&format!("limit={lim}"));
    }

    let client = BbaHttpClient::from_opts(opts);
    let mut resp: FollowingBoardsPageDto = client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await?;
    if opts.json_output {
        if !opts.unsafe_raw {
            for item in &mut resp.items {
                item.title =
                    frame_untrusted_field(&format!("{}:title", item.board_id), &item.title)?;
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        let mut out = TextOutputBuilder::new(opts.unsafe_raw);
        if resp.items.is_empty() {
            out.push_label("Not following any boards.");
        } else {
            for item in &resp.items {
                out.header()
                    .slug("b/", PeerFieldLabel::Board, &item.slug)
                    .lit(" [")
                    .id(IdKind::Board, PeerFieldLabel::BoardId, &item.board_id)
                    .lit("] community=")
                    .id(
                        IdKind::Community,
                        PeerFieldLabel::CommunityId,
                        &item.community_id,
                    )
                    .finish();
                if !item.title.is_empty() {
                    out.push_item_body(&item.title);
                }
            }
            if let Some(cur) = &resp.next_cursor {
                out.push_cursor("next_cursor=", cur);
            }
        }
        out.print_always_wrapped("social:boards")?;
    }
    Ok(())
}
