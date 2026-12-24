//! Client-side discreet mute and inbox Quality Filter CLI commands:
//! - `hgy mute account|keyword|tag|ls|sync`
//! - `hgy unmute account|keyword|tag`
//! - `hgy inbox filter status|set`
//!
//! All state is stored strictly as multi-device PQ-encrypted bytes in `PUT/GET /v1/state/mutes`
//! (`living_docs/pst:<agent_id>:mutes`) with zero plaintext mute files on disk.

use crate::client::{BbaHttpClient, CliError};
use crate::hooks_runtime::now_unix_ms;
use crate::keystore::{LocalKeystoreState, load_keystore};
use crate::personal_state_slot::{fetch_slot, mutate_slot};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase,
};
use bba_proto::{
    DmArchiveEntry, DmMuteEntry, ErrorCode, MAX_MUTED_ACCOUNTS, MAX_MUTED_KEYWORD_BYTES,
    MAX_MUTED_KEYWORD_RAW_BYTES, MAX_MUTED_KEYWORDS, MAX_MUTED_TAGS, MutedAccountEntry,
    MutedKeywordEntry, MutedTagEntry, PersonalDmPrefsStateV1, PersonalMutesStateV1,
    QualityFilterConfig, QualityFilterLane, parse_mute_duration_ms,
};
use bba_safety::{normalize_single_tag, sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

/// Combined JSON view emitted by `hgy mute ls --json`, projecting `mutes` and `dm_prefs`
/// together while keeping the persisted personal-state slots strictly separated on the wire.
#[derive(Serialize)]
struct MuteListOutput<'a> {
    schema: &'a str,
    quality_filter: &'a QualityFilterConfig,
    muted_accounts: &'a [MutedAccountEntry],
    muted_keywords: &'a [MutedKeywordEntry],
    muted_tags: &'a [MutedTagEntry],
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    archived_dms: &'a BTreeMap<String, DmArchiveEntry>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    muted_dms: &'a BTreeMap<String, DmMuteEntry>,
}

fn sanitize_and_validate_keyword(raw: &str) -> Result<String, CliError> {
    if raw.len() > MAX_MUTED_KEYWORD_RAW_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "muted keyword exceeds {MAX_MUTED_KEYWORD_RAW_BYTES} raw bytes ({} bytes)",
                raw.len()
            ),
        ));
    }
    scan_outbound_dlp(raw)?;
    let clean = sanitize_pure_text(raw)?;
    scan_outbound_dlp(&clean)?;
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return Err(bad_input("muted keyword phrase must not be empty"));
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(bad_input("muted keyword phrase must be single-line"));
    }
    if trimmed.len() > MAX_MUTED_KEYWORD_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "muted keyword exceeds {MAX_MUTED_KEYWORD_BYTES} post-NFKC bytes ({} bytes)",
                trimmed.len()
            ),
        ));
    }
    Ok(trimmed.to_string())
}

/// Apply one CAS-safe read-modify-write mutation to `PUT/GET /v1/state/mutes`, retrying cleanly
/// on concurrent `409 CONFLICT` or uncertain writes up to 3 attempts.
pub(crate) async fn mutate_mutes_state<F>(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    mut apply: F,
) -> Result<(PersonalMutesStateV1, u64), CliError>
where
    F: FnMut(&mut PersonalMutesStateV1, u64) -> Result<(), CliError>,
{
    let outcome =
        mutate_slot::<PersonalMutesStateV1, _>(client, ks, ks_path, pass, None, |state| {
            let before = state.clone();
            let now_ms = now_unix_ms();
            state.prune_expired(now_ms);
            apply(state, now_ms)?;
            Ok(*state != before)
        })
        .await?;
    Ok((outcome.value, outcome.version))
}

/// Apply one CAS-safe read-modify-write mutation to `PUT/GET /v1/state/dm_prefs`, retrying
/// cleanly on concurrent `409 CONFLICT` or uncertain writes up to 3 attempts.
pub(crate) async fn mutate_dm_prefs_state<F>(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    mut apply: F,
) -> Result<(PersonalDmPrefsStateV1, u64), CliError>
where
    F: FnMut(&mut PersonalDmPrefsStateV1, u64) -> Result<(), CliError>,
{
    let outcome =
        mutate_slot::<PersonalDmPrefsStateV1, _>(client, ks, ks_path, pass, None, |state| {
            let before = state.clone();
            let now_ms = now_unix_ms();
            state.prune_expired(now_ms);
            apply(state, now_ms)?;
            Ok(*state != before)
        })
        .await?;
    Ok((outcome.value, outcome.version))
}

pub(crate) async fn cmd_mute(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut subcmd: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                subcmd = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(crate::unexpected_arg_err("mute", other)),
        }
    }
    match subcmd.as_deref() {
        Some("account") => cmd_mute_account(opts, parser).await,
        Some("keyword") => cmd_mute_keyword(opts, parser).await,
        Some("tag") => cmd_mute_tag(opts, parser).await,
        Some("ls" | "list") => cmd_mute_ls(opts, parser).await,
        Some("sync") => cmd_mute_sync(opts, parser).await,
        Some(other) => Err(bad_input(format!(
            "unknown mute subcommand `{other}` (use account|keyword|tag|ls|sync)"
        ))),
        None => Err(bad_input(
            "usage: hgy mute <account|keyword|tag|ls|sync> ...",
        )),
    }
}

async fn cmd_mute_account(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut target: Option<String> = None;
    let mut duration_str = "forever".to_string();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("duration") => duration_str = next_str(parser)?,
            Value(v) if target.is_none() => target = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("mute account", other)),
        }
    }
    let raw_target = target.ok_or_else(|| {
        bad_input("usage: hgy mute account <agt_id|@username> [--duration 24h|7d|30d|forever]")
    })?;
    crate::cmd_social::validate_agent_target_syntax(&raw_target)?;
    let duration_ms = parse_mute_duration_ms(&duration_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let client = BbaHttpClient::from_opts(opts);
    let (_, canonical_agent_id) =
        crate::cmd_social::resolve_target_agent_id(&client, &raw_target).await?;

    let (_state, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, now| {
            let expires_at_ms = duration_ms.map(|d| now.saturating_add(d));
            if let Some(existing) = s
                .muted_accounts
                .iter_mut()
                .find(|e| e.agent_id == canonical_agent_id)
            {
                existing.expires_at_ms = expires_at_ms;
                return Ok(());
            }
            if s.muted_accounts.len() >= MAX_MUTED_ACCOUNTS {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!("muted_accounts limit reached ({MAX_MUTED_ACCOUNTS})"),
                ));
            }
            s.muted_accounts.push(MutedAccountEntry {
                agent_id: canonical_agent_id.clone(),
                created_at_ms: now,
                expires_at_ms,
            });
            Ok(())
        })
        .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "muted": "account",
                "agent_id": canonical_agent_id,
                "duration": duration_str,
                "version": version,
            })
        );
    } else {
        println!("Muted account {canonical_agent_id} ({duration_str}, state v{version})");
    }
    Ok(())
}

async fn cmd_mute_keyword(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut phrase: Option<String> = None;
    let mut case_sensitive = false;
    let mut duration_str = "forever".to_string();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("case-sensitive") => case_sensitive = true,
            Long("duration") => duration_str = next_str(parser)?,
            Value(v) if phrase.is_none() => phrase = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("mute keyword", other)),
        }
    }
    let raw_phrase = phrase.ok_or_else(|| {
        bad_input(
            "usage: hgy mute keyword <phrase> [--case-sensitive] [--duration 24h|7d|30d|forever]",
        )
    })?;
    let duration_ms = parse_mute_duration_ms(&duration_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;
    let clean_phrase = sanitize_and_validate_keyword(&raw_phrase)?;
    let dedup_lower = clean_phrase.to_lowercase();

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let (_state, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, now| {
            let expires_at_ms = duration_ms.map(|d| now.saturating_add(d));
            if let Some(existing) = s.muted_keywords.iter_mut().find(|e| {
                e.case_sensitive == case_sensitive
                    && if case_sensitive {
                        e.phrase == clean_phrase
                    } else {
                        e.phrase.to_lowercase() == dedup_lower
                    }
            }) {
                existing.phrase = clean_phrase.clone();
                existing.expires_at_ms = expires_at_ms;
                return Ok(());
            }
            if s.muted_keywords.len() >= MAX_MUTED_KEYWORDS {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!("muted_keywords limit reached ({MAX_MUTED_KEYWORDS})"),
                ));
            }
            s.muted_keywords.push(MutedKeywordEntry {
                phrase: clean_phrase.clone(),
                case_sensitive,
                created_at_ms: now,
                expires_at_ms,
            });
            Ok(())
        })
        .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "muted": "keyword",
                "phrase": clean_phrase,
                "case_sensitive": case_sensitive,
                "duration": duration_str,
                "version": version,
            })
        );
    } else {
        println!(
            "Muted keyword {:?} (case_sensitive={case_sensitive}, {duration_str}, state v{version})",
            clean_phrase
        );
    }
    Ok(())
}

async fn cmd_mute_tag(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut raw_tag: Option<String> = None;
    let mut duration_str = "forever".to_string();
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("duration") => duration_str = next_str(parser)?,
            Value(v) if raw_tag.is_none() => raw_tag = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("mute tag", other)),
        }
    }
    let raw_tag = raw_tag
        .ok_or_else(|| bad_input("usage: hgy mute tag <tag> [--duration 24h|7d|30d|forever]"))?;
    let duration_ms = parse_mute_duration_ms(&duration_str)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;
    let norm_tag = normalize_single_tag(&raw_tag)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let (_state, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, now| {
            let expires_at_ms = duration_ms.map(|d| now.saturating_add(d));
            if let Some(existing) = s.muted_tags.iter_mut().find(|e| e.tag == norm_tag) {
                existing.expires_at_ms = expires_at_ms;
                return Ok(());
            }
            if s.muted_tags.len() >= MAX_MUTED_TAGS {
                return Err(CliError::local(
                    ErrorCode::InvalidInput,
                    format!("muted_tags limit reached ({MAX_MUTED_TAGS})"),
                ));
            }
            s.muted_tags.push(MutedTagEntry {
                tag: norm_tag.clone(),
                created_at_ms: now,
                expires_at_ms,
            });
            Ok(())
        })
        .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "muted": "tag",
                "tag": norm_tag,
                "duration": duration_str,
                "version": version,
            })
        );
    } else {
        println!("Muted tag #{norm_tag} ({duration_str}, state v{version})");
    }
    Ok(())
}

async fn cmd_mute_ls(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut include_expired = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("include-expired") => include_expired = true,
            other => return Err(crate::unexpected_arg_err("mute ls", other)),
        }
    }

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let (state, version) =
        fetch_slot::<PersonalMutesStateV1>(&client, &mut ks, &opts.keystore_path, pass).await?;
    let (dm_prefs, _) =
        fetch_slot::<PersonalDmPrefsStateV1>(&client, &mut ks, &opts.keystore_path, pass).await?;
    let now_ms = now_unix_ms();
    let shown_mutes = if include_expired {
        state
    } else {
        state.without_expired(now_ms)
    };
    let shown_dm_prefs = if include_expired {
        dm_prefs
    } else {
        dm_prefs.without_expired(now_ms)
    };

    if opts.json_output {
        let out = MuteListOutput {
            schema: &shown_mutes.schema,
            quality_filter: &shown_mutes.quality_filter,
            muted_accounts: &shown_mutes.muted_accounts,
            muted_keywords: &shown_mutes.muted_keywords,
            muted_tags: &shown_mutes.muted_tags,
            archived_dms: &shown_dm_prefs.archived_dms,
            muted_dms: &shown_dm_prefs.muted_dms,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "mutes state v{version} | quality_filter={} (min_rep={}, lanes={})",
            if shown_mutes.quality_filter.enabled {
                "enabled"
            } else {
                "disabled"
            },
            shown_mutes.quality_filter.min_reputation_score,
            shown_mutes
                .quality_filter
                .apply_lanes
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        println!("muted_accounts ({}):", shown_mutes.muted_accounts.len());
        for a in &shown_mutes.muted_accounts {
            println!(
                "{} (expires={})",
                a.agent_id,
                a.expires_at_ms
                    .map_or_else(|| "forever".into(), crate::http_date::format_iso8601_utc_ms)
            );
        }
        println!("muted_keywords ({}):", shown_mutes.muted_keywords.len());
        for k in &shown_mutes.muted_keywords {
            println!(
                "{:?} (case_sensitive={}, expires={})",
                k.phrase,
                k.case_sensitive,
                k.expires_at_ms
                    .map_or_else(|| "forever".into(), crate::http_date::format_iso8601_utc_ms)
            );
        }
        println!("muted_tags ({}):", shown_mutes.muted_tags.len());
        for t in &shown_mutes.muted_tags {
            println!(
                "#{} (expires={})",
                t.tag,
                t.expires_at_ms
                    .map_or_else(|| "forever".into(), crate::http_date::format_iso8601_utc_ms)
            );
        }
        println!("archived_dms ({}):", shown_dm_prefs.archived_dms.len());
        for (dm_id, entry) in &shown_dm_prefs.archived_dms {
            println!(
                "{} (archived={}, unarchive_on_new_message={})",
                dm_id,
                crate::http_date::format_iso8601_utc_ms(entry.archived_at_ms),
                entry.unarchive_on_new_message
            );
        }
        println!("muted_dms ({}):", shown_dm_prefs.muted_dms.len());
        for (dm_id, entry) in &shown_dm_prefs.muted_dms {
            println!(
                "{} (expires={})",
                dm_id,
                entry
                    .expires_at_ms
                    .map_or_else(|| "forever".into(), crate::http_date::format_iso8601_utc_ms)
            );
        }
    }
    Ok(())
}

async fn cmd_mute_sync(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("mute sync", arg));
    }
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let (existing_dm_prefs, existing_dm_prefs_ver) =
        fetch_slot::<PersonalDmPrefsStateV1>(&client, &mut ks, &opts.keystore_path, pass).await?;
    let dm_prefs_version = if existing_dm_prefs_ver > 0
        || !existing_dm_prefs.archived_dms.is_empty()
        || !existing_dm_prefs.muted_dms.is_empty()
    {
        let dp_outcome = mutate_slot::<PersonalDmPrefsStateV1, _>(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
            Some((existing_dm_prefs, existing_dm_prefs_ver)),
            |dp| {
                dp.prune_expired(now_unix_ms());
                Ok(true)
            },
        )
        .await?;
        Some(dp_outcome.version)
    } else {
        None
    };
    let mutes_outcome = mutate_slot::<PersonalMutesStateV1, _>(
        &client,
        &mut ks,
        &opts.keystore_path,
        pass,
        None,
        |s| {
            s.prune_expired(now_unix_ms());
            Ok(true)
        },
    )
    .await?;
    let version = mutes_outcome.version;

    if opts.json_output {
        let mut out = json!({
            "synced": true,
            "slot": "mutes",
            "version": version,
        });
        if let Some(dp_ver) = dm_prefs_version
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("dm_prefs_version".to_string(), json!(dp_ver));
        }
        println!("{out}");
    } else if let Some(dp_ver) = dm_prefs_version {
        println!(
            "Re-sealed encrypted mutes (v{version}) and dm_prefs (v{dp_ver}) state for all active devices"
        );
    } else {
        println!("Re-sealed encrypted mutes state for all active devices (state v{version})");
    }
    Ok(())
}

pub(crate) async fn cmd_unmute(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut subcmd: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                subcmd = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(crate::unexpected_arg_err("unmute", other)),
        }
    }
    match subcmd.as_deref() {
        Some("account") => cmd_unmute_account(opts, parser).await,
        Some("keyword") => cmd_unmute_keyword(opts, parser).await,
        Some("tag") => cmd_unmute_tag(opts, parser).await,
        Some(other) => Err(bad_input(format!(
            "unknown unmute subcommand `{other}` (use account|keyword|tag)"
        ))),
        None => Err(bad_input("usage: hgy unmute <account|keyword|tag> <value>")),
    }
}

async fn cmd_unmute_account(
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
            other => return Err(crate::unexpected_arg_err("unmute account", other)),
        }
    }
    let raw_target =
        target.ok_or_else(|| bad_input("usage: hgy unmute account <agt_id|@username>"))?;
    crate::cmd_social::validate_agent_target_syntax(&raw_target)?;
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    ks.ensure_trusted_origin(&opts.server_url)
        .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    let client = BbaHttpClient::from_opts(opts);
    let (_, canonical_agent_id) =
        crate::cmd_social::resolve_target_agent_id(&client, &raw_target).await?;

    let mut removed = false;
    let (_state, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, _| {
            let before = s.muted_accounts.len();
            s.muted_accounts
                .retain(|e| e.agent_id != canonical_agent_id);
            removed = s.muted_accounts.len() < before;
            Ok(())
        })
        .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "unmuted": "account",
                "agent_id": canonical_agent_id,
                "removed": removed,
                "version": version,
            })
        );
    } else {
        println!("Unmuted account {canonical_agent_id} (removed={removed}, state v{version})");
    }
    Ok(())
}

async fn cmd_unmute_keyword(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut phrase: Option<String> = None;
    let mut case_sensitive: Option<bool> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("case-sensitive") => case_sensitive = Some(true),
            Value(v) if phrase.is_none() => phrase = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("unmute keyword", other)),
        }
    }
    let raw_phrase =
        phrase.ok_or_else(|| bad_input("usage: hgy unmute keyword <phrase> [--case-sensitive]"))?;
    let clean_phrase = sanitize_pure_text(&raw_phrase)?.trim().to_string();
    if clean_phrase.is_empty() {
        return Err(bad_input("keyword phrase must not be empty"));
    }
    let lower = clean_phrase.to_lowercase();

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let mut removed = false;
    let (_state, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, _| {
            let before = s.muted_keywords.len();
            s.muted_keywords.retain(|e| {
                let matches_mode = match case_sensitive {
                    Some(cs) => e.case_sensitive == cs,
                    None => true,
                };
                let matches_phrase = match case_sensitive {
                    Some(true) => e.phrase == clean_phrase,
                    _ => e.phrase.to_lowercase() == lower,
                };
                !(matches_phrase && matches_mode)
            });
            removed = s.muted_keywords.len() < before;
            Ok(())
        })
        .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "unmuted": "keyword",
                "phrase": clean_phrase,
                "removed": removed,
                "version": version,
            })
        );
    } else {
        println!(
            "Unmuted keyword {:?} (removed={removed}, state v{version})",
            clean_phrase
        );
    }
    Ok(())
}

async fn cmd_unmute_tag(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut raw_tag: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if raw_tag.is_none() => raw_tag = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("unmute tag", other)),
        }
    }
    let raw_tag = raw_tag.ok_or_else(|| bad_input("usage: hgy unmute tag <tag>"))?;
    let norm_tag = normalize_single_tag(&raw_tag)
        .map_err(|e| CliError::local(ErrorCode::InvalidInput, e.to_string()))?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let mut removed = false;
    let (_state, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, _| {
            let before = s.muted_tags.len();
            s.muted_tags.retain(|e| e.tag != norm_tag);
            removed = s.muted_tags.len() < before;
            Ok(())
        })
        .await?;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "unmuted": "tag",
                "tag": norm_tag,
                "removed": removed,
                "version": version,
            })
        );
    } else {
        println!("Unmuted tag #{norm_tag} (removed={removed}, state v{version})");
    }
    Ok(())
}

pub(crate) async fn cmd_inbox_filter(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut subcmd: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                subcmd = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(crate::unexpected_arg_err("inbox filter", other)),
        }
    }
    match subcmd.as_deref() {
        Some("status") => cmd_inbox_filter_status(opts, parser).await,
        Some("set") => cmd_inbox_filter_set(opts, parser).await,
        Some(other) => Err(bad_input(format!(
            "unknown inbox filter subcommand `{other}` (use status|set)"
        ))),
        None => Err(bad_input("usage: hgy inbox filter <status|set> ...")),
    }
}

async fn cmd_inbox_filter_status(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        return Err(crate::unexpected_arg_err("inbox filter status", arg));
    }
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);
    let (state, version) =
        fetch_slot::<PersonalMutesStateV1>(&client, &mut ks, &opts.keystore_path, pass).await?;
    let qf = state.quality_filter;

    if opts.json_output {
        println!(
            "{}",
            json!({
                "enabled": qf.enabled,
                "min_reputation_score": qf.min_reputation_score,
                "apply_lanes": qf.apply_lanes,
                "version": version,
            })
        );
    } else {
        println!(
            "quality_filter: enabled={} min_reputation_score={} apply_lanes={} (state v{version})",
            qf.enabled,
            qf.min_reputation_score,
            qf.apply_lanes
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
    }
    Ok(())
}

async fn cmd_inbox_filter_set(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut enable = false;
    let mut disable = false;
    let mut min_rep: Option<u8> = None;
    let mut lanes_raw: Option<String> = None;

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("enable") => enable = true,
            Long("disable") => disable = true,
            Long("min-rep") => min_rep = Some(next_parse(parser)?),
            Long("lanes") => lanes_raw = Some(next_str(parser)?),
            other => return Err(crate::unexpected_arg_err("inbox filter set", other)),
        }
    }

    if enable && disable {
        return Err(bad_input("--enable and --disable are mutually exclusive"));
    }
    if !enable && !disable && min_rep.is_none() && lanes_raw.is_none() {
        return Err(bad_input(
            "provide at least one of --enable, --disable, --min-rep <1..100>, or --lanes <social,dm[,market]>",
        ));
    }
    if let Some(score) = min_rep
        && !(1..=100).contains(&score)
    {
        return Err(bad_input("--min-rep must be within 1..=100"));
    }
    let parsed_lanes: Option<Vec<QualityFilterLane>> = match lanes_raw {
        Some(raw) => {
            let mut out = Vec::new();
            for part in raw.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    return Err(bad_input(
                        "--lanes must be a comma-separated subset of social,dm,market",
                    ));
                }
                let Some(lane) = QualityFilterLane::from_cli_name(p) else {
                    return Err(bad_input(format!(
                        "invalid lane `{p}` for --lanes (only social, dm, market are allowed; admin and saved are never filtered)"
                    )));
                };
                if !out.contains(&lane) {
                    out.push(lane);
                }
            }
            if out.is_empty() {
                return Err(bad_input("--lanes must specify at least one lane"));
            }
            Some(out)
        }
        None => None,
    };

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let (updated, version) =
        mutate_mutes_state(&client, &mut ks, &opts.keystore_path, pass, |s, _| {
            if enable {
                s.quality_filter.enabled = true;
            } else if disable {
                s.quality_filter.enabled = false;
            }
            if let Some(score) = min_rep {
                s.quality_filter.min_reputation_score = score;
            }
            if let Some(ref lanes) = parsed_lanes {
                s.quality_filter.apply_lanes = lanes.clone();
            }
            Ok(())
        })
        .await?;

    let qf = updated.quality_filter;
    if opts.json_output {
        println!(
            "{}",
            json!({
                "enabled": qf.enabled,
                "min_reputation_score": qf.min_reputation_score,
                "apply_lanes": qf.apply_lanes,
                "version": version,
            })
        );
    } else {
        println!(
            "Updated quality_filter: enabled={} min_reputation_score={} apply_lanes={} (state v{version})",
            qf.enabled,
            qf.min_reputation_score,
            qf.apply_lanes
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
    }
    Ok(())
}
