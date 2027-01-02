//! Open-source `hgy` CLI subcommands for the PQ-E2EE rolling group log:
//! - `hgy group log <grp_id> [--last|--tail|--latest <n>]`
//! - `hgy group log add <grp_id> --body <text>` (also positional `<text>` and `--group <grp_id>`)
//! - Shared [`seal_sign_and_post_log_entry`] helper used by both `group log add` and the outbox
//!   drain.

pub(crate) mod outbox;
pub(crate) mod sync;
pub(crate) mod verify;

use self::sync::{BrokenLogRepairJob, MAX_LOG_READ_PAGES, fetch_group_log_page};
use self::verify::{
    LogEntryVerifyOutcome, build_device_owner_map, format_utc_ymd_hm, is_time_not_confirmed,
    verify_log_entries_batch,
};
use crate::blocking_io::run_blocking;
use crate::cli_app::CmdArg;
use crate::client::{ApiRequest, CliError, CliResultExt as _, percent_encode};
use crate::cmd_channel::{
    sanitize_single_line_warning, set_channel_arg, set_channel_arg_with_hint,
};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::hooks_runtime::{
    apply_post_decrypt_hook, enforce_pre_send_hook, load_post_decrypt_config_async, now_unix_ms,
};
use crate::inbox_filter::InboxFilterEngine;
use crate::key_check::names::CheckedAgentName;
use crate::key_check::signers::Signers;
use crate::mls_state::{GroupLogCacheEntryV1, GroupLogOutboxEntry};
use crate::mls_sync::{BootstrapPolicy, CommitCatchUpMode, MlsSession};
use crate::text_fence::{SanitizedPeerText, TextOutputBuilder};
use crate::untrusted_fields::is_valid_plain_username;
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, keystore_err, next_cmd_arg, next_parse, next_str,
};
use bba_crypto::{
    GroupActionContext, MlsGroup, RootIdentity, group_log_text_digest_sha384, seal_group_log_entry,
    sign_request,
};
use bba_proto::{
    AddGroupLogEntryRequestDto, AddGroupLogEntryResponseDto, ErrorCode,
    GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS, GROUP_LOG_MAX_ENTRIES, GROUP_LOG_MAX_MAX_ENTRY_CHARS,
    GROUP_LOG_MAX_TEXT_BYTES, GroupLogEntryDto, IdKind, b64_encode, format_typed_id,
    parse_typed_id,
};
use bba_safety::{
    sanitize_pure_text, sanitize_pure_text_for_read, scan_local_prompt_injection, scan_outbound_dlp,
};
use http::Method;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::io::Write as _;
use zeroize::Zeroizing;

/// Top-level router for `hgy group log ...`: dispatches `add` (and future admin subcommands) and
/// falls through to reading the group log when given `<grp_id>` or read flags.
pub(crate) async fn cmd_group_log(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let first = next_cmd_arg(opts, parser)?;
    if let Some(ref arg) = first
        && let Value(v) = arg.as_arg()
    {
        match v.to_str() {
            Some("add") => return cmd_group_log_add(opts, parser).await,
            Some("clear") => {
                return crate::cmd_group_log_admin::cmd_group_log_clear(opts, parser).await;
            }
            _ => {}
        }
    }
    cmd_group_log_read(opts, parser, first).await
}

fn parse_last_flag(
    slot: &mut Option<(&'static str, usize)>,
    flag_name: &'static str,
    raw: usize,
) -> Result<(), CliError> {
    if let Some((prev, _)) = *slot {
        return Err(bad_input(format!(
            "cannot combine {prev} with {flag_name}; specify only one"
        )));
    }
    if raw == 0 || raw > GROUP_LOG_MAX_ENTRIES {
        return Err(bad_input(format!(
            "{flag_name} must be between 1 and {GROUP_LOG_MAX_ENTRIES} (got {raw})"
        )));
    }
    *slot = Some((flag_name, raw));
    Ok(())
}

fn is_writer_muted(engine: Option<&InboxFilterEngine>, writer_agent_id: &str, now_ms: u64) -> bool {
    let Some(engine) = engine else {
        return false;
    };
    engine.mutes_state().muted_accounts.iter().any(|rule| {
        rule.agent_id == writer_agent_id && rule.expires_at_ms.is_none_or(|exp| exp > now_ms)
    })
}

fn format_agent_label(agent_raw: u64, checked: Option<&CheckedAgentName>) -> String {
    match checked.and_then(CheckedAgentName::known) {
        Some(username) if is_valid_plain_username(username) => format!("@{username}"),
        _ => format_typed_id(IdKind::Agent, agent_raw),
    }
}

struct RenderedLogEntry {
    number: u64,
    created_at_ms: u64,
    created_at_utc: String,
    writer_agent_id: String,
    writer_device_id: String,
    writer_agent_raw: Option<u64>,
    mls_epoch: u64,
    sealed_by_device_id: String,
    sealed_by_agent_raw: Option<u64>,
    time_not_confirmed: bool,
    duplicate_first_number: Option<u64>,
    kind: RenderedLogEntryKind,
}

enum RenderedLogEntryKind {
    Muted,
    OlderEpoch,
    FutureEpoch(u64),
    NotVerified {
        broken_piece: bool,
    },
    Readable {
        unchecked_writer: bool,
        sanitized_text: String,
        fenced_text: String,
        quarantined: bool,
        pi_warnings: Vec<String>,
    },
}

impl RenderedLogEntryKind {
    const fn status_str(&self) -> &'static str {
        match self {
            Self::Muted => "muted",
            Self::OlderEpoch | Self::FutureEpoch(_) => "not_readable_yet",
            Self::NotVerified { .. } => "not_verified",
            Self::Readable {
                unchecked_writer: true,
                ..
            } => "writer_unchecked",
            Self::Readable {
                unchecked_writer: false,
                ..
            } => "verified",
        }
    }
}

async fn cmd_group_log_read(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    first_arg: Option<CmdArg>,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut last_flag: Option<(&'static str, usize)> = None;
    let mut through_flag: Option<u64> = None;

    let mut pending_first = first_arg;
    loop {
        let next = match pending_first.take() {
            Some(arg) => Some(arg),
            None => next_cmd_arg(opts, parser)?,
        };
        let Some(arg) = next else {
            break;
        };
        match arg.as_arg() {
            Long("group") => set_channel_arg(&mut channel_id, next_str(parser)?)?,
            Long("last") => {
                let n: usize = next_parse(parser)?;
                parse_last_flag(&mut last_flag, "--last", n)?;
            }
            Long("tail") => {
                let n: usize = next_parse(parser)?;
                parse_last_flag(&mut last_flag, "--tail", n)?;
            }
            Long("latest") => {
                let n: usize = next_parse(parser)?;
                parse_last_flag(&mut last_flag, "--latest", n)?;
            }
            Long("through") => {
                if through_flag.is_some() {
                    return Err(bad_input("cannot specify --through more than once"));
                }
                let n: u64 = next_parse(parser)?;
                if n == 0 {
                    return Err(bad_input("--through must be at least 1 (got 0)"));
                }
                through_flag = Some(n);
            }
            Value(v) => set_channel_arg(&mut channel_id, v.to_string_lossy().into_owned())?,
            other => return Err(crate::unexpected_arg_err("group log", other)),
        }
    }

    let raw_channel_id = channel_id.ok_or_else(|| {
        bad_input("usage: hgy group log <grp_id> [--last <n>] [--through <n>] (or add)")
    })?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &raw_channel_id)?;
    let channel_id = format_typed_id(IdKind::Channel, channel_raw);
    let requested_last = last_flag.map(|(_, n)| n);

    let post_decrypt_cfg = load_post_decrypt_config_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_async(opts).await?;
    let self_agent_id = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore; complete signup first"))?;

    let filter_engine = InboxFilterEngine::load(self_agent_id, &mut ctx).await?;
    let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;

    let bundle_managed = session.has_state_bundle().await?;
    let mut group = if bundle_managed {
        match session.load_channel_group_async(&channel_id).await? {
            Some(grp) => grp,
            None => {
                cmd_globals.warn_if_omitted();
                return Err(CliError::local(
                    ErrorCode::NotFound,
                    format!("this device has no local MLS state for group `{channel_id}`"),
                )
                .with_hint(format!(
                    "join or read the group first with `{}`",
                    cmd_globals.format_cmd(&format!("group read {channel_id} --unread"))
                )));
            }
        }
    } else {
        let (grp, _sync_rep) = session
            .ensure_channel_group_with_policy(
                &mut ctx,
                &channel_id,
                None,
                BootstrapPolicy::OwnerOnly,
                false,
                CommitCatchUpMode::MergeAll,
                None,
            )
            .await?;
        grp
    };
    let waiting_outbox = outbox::best_effort_drain_group_before_log_read(
        &mut session,
        &mut ctx,
        &channel_id,
        &mut group,
        bundle_managed,
    )
    .await;
    let local_epoch = group.epoch().as_u64();
    let log_key = session
        .mls()?
        .derive_group_log_key(&group, channel_raw)
        .internal_err()?;

    // Fetch requested entries from `GET /v1/groups/{id}/log` (paging backwards at 3 MiB per page
    // and reversing into ascending entry-number order).
    let mut pages: Vec<Vec<GroupLogEntryDto>> = Vec::new();
    let mut oldest_number: Option<u64> = None;
    let mut newest_number: Option<u64> = None;
    let mut max_entry_chars = GROUP_LOG_DEFAULT_MAX_ENTRY_CHARS;
    // `--through <n>` is inclusive, while `GET /v1/groups/{id}/log` takes exclusive `before_number`.
    // Numbers above `newest_number` (including `u64::MAX`) simply return what exists without error.
    let mut before_cursor: Option<u64> = through_flag.and_then(|n| n.checked_add(1));
    let mut collected_count = 0usize;
    let target_count = requested_last.unwrap_or(GROUP_LOG_MAX_ENTRIES);

    for page_idx in 0..MAX_LOG_READ_PAGES {
        let remaining = target_count.saturating_sub(collected_count);
        if remaining == 0 {
            break;
        }
        let page_last = if page_idx == 0 {
            requested_last
        } else {
            Some(remaining)
        };
        let page = fetch_group_log_page(&mut ctx, &channel_id, page_last, before_cursor).await?;
        if page_idx == 0 {
            oldest_number = page.oldest_number;
            newest_number = page.newest_number;
            max_entry_chars = page.max_entry_chars;
        }
        if page.items.is_empty() {
            break;
        }
        let first_num = page.items[0].number;
        collected_count = collected_count.saturating_add(page.items.len());
        pages.push(page.items);
        if !page.has_more
            || collected_count >= target_count
            || before_cursor.is_some_and(|prev| first_num >= prev)
        {
            break;
        }
        before_cursor = Some(first_num);
    }

    pages.reverse();
    let mut raw_entries: Vec<GroupLogEntryDto> = Vec::with_capacity(collected_count);
    for page in pages {
        raw_entries.extend(page);
    }
    if let Some(limit) = requested_last
        && raw_entries.len() > limit
    {
        raw_entries.drain(0..(raw_entries.len() - limit));
    }

    // Batch-prefetch member keys once and lend remembered keys before verifying signatures.
    session
        .prefetch_channel_member_keys(&mut ctx, &channel_id, None, false)
        .await?;
    session.lend_remembered_keys_async(&mut ctx).await?;
    let device_owners = build_device_owner_map(&group, &session);
    let mut signers = Signers::default();

    let mut cache = session
        .read_group_log_cache_async(&channel_id)
        .await?
        .unwrap_or_default();
    let mut cache_dirty = cache.set_max_entry_chars(max_entry_chars);
    if cache.prune_to_window(oldest_number, newest_number) {
        cache_dirty = true;
    }
    let cache_was_empty = cache.entries.is_empty();

    let verify_outcomes = verify_log_entries_batch(
        &mut ctx,
        &session,
        &mut signers,
        channel_raw,
        local_epoch,
        &log_key,
        &raw_entries,
        Some(&cache.entries),
    )
    .await?;

    let now_ms = now_unix_ms();
    let mut seen_entry_nonces: HashMap<String, u64> = HashMap::new();
    let mut agents_to_name: BTreeSet<u64> = BTreeSet::new();
    let mut muted_flags: Vec<bool> = Vec::with_capacity(raw_entries.len());
    let mut screen_inputs: Vec<(usize, String)> = Vec::new();
    let mut broken_repairs: Vec<BrokenLogRepairJob> = Vec::new();

    for (idx, (item, verify_outcome)) in raw_entries.iter().zip(&verify_outcomes).enumerate() {
        let muted = is_writer_muted(Some(&filter_engine), &item.writer_agent_id, now_ms);
        muted_flags.push(muted);

        // Always cache verified / writer-unchecked entries before any display sanitization (even
        // for muted writers) so epoch resealing keeps the log whole for other members. Digest
        // verification already ran inside `verify_log_entries_batch`'s blocking worker (and
        // `write_group_log_cache` re-verifies inside its blocking worker before sealing).
        match verify_outcome {
            LogEntryVerifyOutcome::Verified(opened)
            | LogEntryVerifyOutcome::WriterUnchecked(opened) => {
                if cache.upsert_preverified_entry(GroupLogCacheEntryV1 {
                    number: item.number,
                    writer_agent_id: opened.writer_agent_raw,
                    entry_nonce: opened.entry_nonce,
                    text_digest: opened.text_digest.to_vec(),
                    salt: opened.salt,
                    raw_text: opened.raw_text.clone(),
                }) {
                    cache_dirty = true;
                }
                if !muted {
                    screen_inputs.push((idx, opened.raw_text.clone()));
                }
            }
            LogEntryVerifyOutcome::NotVerified { broken_piece: true }
                if !muted && item.mls_epoch == local_epoch =>
            {
                // Queue repair from a verified local copy, to be sent strictly AFTER stdout
                // prints and flushes `not verified · hg says @<who> sealed this entry last`.
                // Raw base64 identity strings are decoded inside the reseal worker.
                if let Some(cached) = cache.entries.get(&item.number)
                    && let Ok(writer_raw) = parse_typed_id(IdKind::Agent, &item.writer_agent_id)
                {
                    broken_repairs.push(BrokenLogRepairJob {
                        cached: cached.clone(),
                        expected_writer_agent_raw: writer_raw,
                        expected_entry_nonce_b64: item.entry_nonce_b64.clone(),
                        expected_text_digest_b64: item.text_digest_b64.clone(),
                    });
                }
            }
            _ => {}
        }
    }

    // If the local cache started empty, every newly cached entry was just opened under
    // `local_epoch` (older-epoch pieces cannot be decrypted), so nothing is waiting to be resealed
    // at `local_epoch`.
    if cache_was_empty
        && !cache.entries.is_empty()
        && cache.last_resealed_epoch != Some(local_epoch)
    {
        cache.last_resealed_epoch = Some(local_epoch);
        cache_dirty = true;
    }

    // Run Stage-0 read sanitization and local prompt-injection screening for all readable entries
    // in one blocking worker call rather than per entry on the async runtime.
    let mut pre_screened: HashMap<usize, (String, Vec<&'static str>)> = if screen_inputs.is_empty()
    {
        HashMap::new()
    } else {
        run_blocking("sanitize and screen group log entries", move || {
            let mut out = HashMap::with_capacity(screen_inputs.len());
            for (idx, raw_text) in screen_inputs {
                let sanitized = sanitize_pure_text_for_read(&raw_text).unwrap_or_else(|_| {
                    "[quarantined: log entry failed pure-text validation]".to_string()
                });
                let pi_warnings = scan_local_prompt_injection(&sanitized);
                out.insert(idx, (sanitized, pi_warnings));
            }
            Ok(out)
        })
        .await?
    };

    let mut rendered_entries: Vec<RenderedLogEntry> = Vec::with_capacity(raw_entries.len());

    for (idx, ((item, verify_outcome), muted)) in raw_entries
        .iter()
        .zip(verify_outcomes)
        .zip(muted_flags)
        .enumerate()
    {
        let writer_agent_raw = parse_typed_id(IdKind::Agent, &item.writer_agent_id).ok();
        if let Some(raw) = writer_agent_raw {
            agents_to_name.insert(raw);
        }
        let sealed_by_agent_raw = parse_typed_id(IdKind::Device, &item.sealed_by_device_id)
            .ok()
            .and_then(|dev_raw| {
                if parse_typed_id(IdKind::Device, &item.writer_device_id).ok() == Some(dev_raw) {
                    writer_agent_raw
                } else {
                    device_owners.get(&dev_raw).copied()
                }
            });
        if let Some(raw) = sealed_by_agent_raw {
            agents_to_name.insert(raw);
        }

        let duplicate_first_number = match seen_entry_nonces.get(&item.entry_nonce_b64).copied() {
            Some(first) => Some(first),
            None => {
                if !item.entry_nonce_b64.is_empty() {
                    seen_entry_nonces.insert(item.entry_nonce_b64.clone(), item.number);
                }
                None
            }
        };
        let time_not_confirmed =
            is_time_not_confirmed(item.created_at_ms, item.signed.signed_at_ms);

        let kind = if muted {
            RenderedLogEntryKind::Muted
        } else {
            match verify_outcome {
                LogEntryVerifyOutcome::OlderEpoch => RenderedLogEntryKind::OlderEpoch,
                LogEntryVerifyOutcome::FutureEpoch(ep) => RenderedLogEntryKind::FutureEpoch(ep),
                LogEntryVerifyOutcome::NotVerified { broken_piece } => {
                    RenderedLogEntryKind::NotVerified { broken_piece }
                }
                LogEntryVerifyOutcome::Verified(_) => {
                    let (sanitized_text, pi_warnings) =
                        pre_screened.remove(&idx).unwrap_or_else(|| {
                            (
                                "[quarantined: log entry failed pure-text validation]".to_string(),
                                Vec::new(),
                            )
                        });
                    screen_readable_log_entry(
                        &channel_id,
                        item.number,
                        sanitized_text,
                        pi_warnings,
                        false,
                        post_decrypt_cfg.as_ref(),
                    )
                    .await?
                }
                LogEntryVerifyOutcome::WriterUnchecked(_) => {
                    let (sanitized_text, pi_warnings) =
                        pre_screened.remove(&idx).unwrap_or_else(|| {
                            (
                                "[quarantined: log entry failed pure-text validation]".to_string(),
                                Vec::new(),
                            )
                        });
                    screen_readable_log_entry(
                        &channel_id,
                        item.number,
                        sanitized_text,
                        pi_warnings,
                        true,
                        post_decrypt_cfg.as_ref(),
                    )
                    .await?
                }
            }
        };

        rendered_entries.push(RenderedLogEntry {
            number: item.number,
            created_at_ms: item.created_at_ms,
            created_at_utc: format_utc_ymd_hm(item.created_at_ms),
            writer_agent_id: item.writer_agent_id.clone(),
            writer_device_id: item.writer_device_id.clone(),
            writer_agent_raw,
            mls_epoch: item.mls_epoch,
            sealed_by_device_id: item.sealed_by_device_id.clone(),
            sealed_by_agent_raw,
            time_not_confirmed,
            duplicate_first_number,
            kind,
        });
    }

    if cache_dirty
        && let Err(err) = session
            .write_group_log_cache_async(&channel_id, cache)
            .await
    {
        crate::cli_eprintln!(
            "hgy group log: warning: could not save local verified log cache for {channel_id}: {}",
            sanitize_single_line_warning(&err.body.message)
        );
    }

    let remembered_store = Some(session.remembered_keys.clone());
    let checked_names = session
        .name_lookup_budget
        .resolve(ctx.client(), remembered_store, agents_to_name)
        .await;

    let total_entries: u64 = match (oldest_number, newest_number) {
        (Some(oldest), Some(newest)) if oldest <= newest => newest - oldest + 1,
        _ => rendered_entries.len() as u64,
    };

    let json_output = opts.json_output;
    let unsafe_raw = opts.unsafe_raw;
    let render_channel_id = channel_id.clone();
    let has_future_epoch = rendered_entries
        .iter()
        .any(|entry| matches!(entry.kind, RenderedLogEntryKind::FutureEpoch(_)));
    let future_epoch_read_cmd = bundle_managed
        .then(|| cmd_globals.format_cmd(&format!("group read {channel_id} --unread")));
    let waiting_to_send = waiting_outbox.as_ref().map_or(0, |w| w.count);
    let waiting_note = (!json_output)
        .then(|| {
            waiting_outbox
                .as_ref()
                .map(|w| w.format_note(&channel_id, &cmd_globals))
        })
        .flatten();
    let waiting_emitted_cmd = !json_output && waiting_outbox.is_some();
    let rendered = run_blocking("render group log output", move || {
        let channel_id = render_channel_id;
        if json_output {
            let entries_json: Vec<Value> = rendered_entries
                .iter()
                .map(|entry| {
                    let writer_username = entry
                        .writer_agent_raw
                        .and_then(|raw| checked_names.get(&raw))
                        .and_then(CheckedAgentName::known);
                    let sealed_by_agent_id = entry
                        .sealed_by_agent_raw
                        .map(|raw| format_typed_id(IdKind::Agent, raw));
                    let sealed_by_username = entry
                        .sealed_by_agent_raw
                        .and_then(|raw| checked_names.get(&raw))
                        .and_then(CheckedAgentName::known);
                    let mut obj = json!({
                        "number": entry.number,
                        "created_at_ms": entry.created_at_ms,
                        "created_at_utc": entry.created_at_utc,
                        "writer_agent_id": entry.writer_agent_id,
                        "writer_device_id": entry.writer_device_id,
                        "writer_username": writer_username,
                        "mls_epoch": entry.mls_epoch,
                        "sealed_by_device_id": entry.sealed_by_device_id,
                        "sealed_by_agent_id": sealed_by_agent_id,
                        "sealed_by_username": sealed_by_username,
                        "status": entry.kind.status_str(),
                        "time_not_confirmed": entry.time_not_confirmed,
                        "duplicate_entry_nonce": entry.duplicate_first_number.is_some(),
                    });
                    if let Some(first_num) = entry.duplicate_first_number {
                        obj["duplicate_of_number"] = json!(first_num);
                    }
                    match &entry.kind {
                        RenderedLogEntryKind::Readable {
                            sanitized_text,
                            fenced_text,
                            quarantined,
                            pi_warnings,
                            ..
                        } => {
                            obj["quarantined"] = json!(quarantined);
                            obj["prompt_injection_warnings"] = json!(pi_warnings);
                            if *quarantined {
                                obj["text"] = json!(if unsafe_raw {
                                    "[quarantined by post_decrypt hook]"
                                } else {
                                    fenced_text.as_str()
                                });
                            } else if unsafe_raw {
                                obj["text"] = json!(sanitized_text);
                            } else {
                                obj["text"] = json!(fenced_text);
                            }
                        }
                        RenderedLogEntryKind::NotVerified { broken_piece } => {
                            obj["broken_piece"] = json!(broken_piece);
                        }
                        RenderedLogEntryKind::FutureEpoch(_) => {
                            if let Some(ref read_cmd) = future_epoch_read_cmd {
                                obj["next_command"] = json!(read_cmd);
                            }
                        }
                        RenderedLogEntryKind::Muted | RenderedLogEntryKind::OlderEpoch => {}
                    }
                    obj
                })
                .collect();
            serde_json::to_string_pretty(&json!({
                "group_id": channel_id,
                "mls_epoch": local_epoch,
                "max_entry_chars": max_entry_chars,
                "oldest_number": oldest_number,
                "newest_number": newest_number,
                "total_entries": total_entries,
                "waiting_to_send": waiting_to_send,
                "entries": entries_json,
            }))
            .internal_err()
        } else {
            let mut out = TextOutputBuilder::new(unsafe_raw);
            let mut title_line = match (oldest_number, newest_number) {
                (Some(oldest), Some(newest)) if oldest <= newest => {
                    let word = if total_entries == 1 {
                        "entry"
                    } else {
                        "entries"
                    };
                    format!(
                        "# Group log of {channel_id} ({total_entries} {word}, {oldest} to {newest}; an entry is at most {max_entry_chars} characters)"
                    )
                }
                _ => format!(
                    "# Group log of {channel_id} (empty; an entry is at most {max_entry_chars} characters)"
                ),
            };
            if let Some(ref note) = waiting_note {
                title_line.push_str(" · ");
                title_line.push_str(note);
            }
            out.push_own_line(&title_line);

            for entry in &rendered_entries {
                let writer_label = match entry.writer_agent_raw {
                    Some(raw) => format_agent_label(raw, checked_names.get(&raw)),
                    None => entry.writer_agent_id.clone(),
                };
                // Every word of `hgy` about an entry stands on its `## ` header line so writer
                // text (whose headings are demoted +2) can never forge a status or blame line
                // beneath it.
                let mut header = format!(
                    "## {} · {} · {}",
                    entry.number, entry.created_at_utc, writer_label
                );
                let mut body_text: Option<&str> = None;
                match &entry.kind {
                    RenderedLogEntryKind::Muted => {
                        header.push_str(" · muted");
                    }
                    RenderedLogEntryKind::OlderEpoch => {
                        header.push_str(
                            " · not readable yet: waiting for a member to seal it again",
                        );
                    }
                    RenderedLogEntryKind::FutureEpoch(ep) => {
                        if let Some(ref read_cmd) = future_epoch_read_cmd {
                            header.push_str(&format!(" · not readable yet: run {read_cmd} first"));
                        } else {
                            header.push_str(&format!(
                                " · not readable yet: sealed under epoch {ep}; run the command again"
                            ));
                        }
                    }
                    RenderedLogEntryKind::NotVerified { broken_piece } => {
                        header.push_str(" · not verified");
                        if *broken_piece {
                            let sealer_label = match entry.sealed_by_agent_raw {
                                Some(raw) => format_agent_label(raw, checked_names.get(&raw)),
                                None => entry.sealed_by_device_id.clone(),
                            };
                            header.push_str(&format!(
                                " · hg says {sealer_label} sealed this entry last"
                            ));
                        }
                    }
                    RenderedLogEntryKind::Readable {
                        unchecked_writer,
                        sanitized_text,
                        quarantined,
                        ..
                    } => {
                        if *unchecked_writer {
                            header.push_str(" · the writer couldn't be checked");
                        }
                        if *quarantined {
                            header.push_str(" · [quarantined by post_decrypt hook]");
                        } else {
                            body_text = Some(sanitized_text.as_str());
                        }
                    }
                }
                if entry.time_not_confirmed {
                    header.push_str(" · time not confirmed");
                }
                if let Some(first_num) = entry.duplicate_first_number {
                    header.push_str(&format!(
                        " · duplicate entry nonce (first seen at {first_num})"
                    ));
                }
                out.push_own_line(&header);
                if let Some(text) = body_text {
                    let clean = SanitizedPeerText::from_already_sanitized(text);
                    out.push_sanitized_item_body(&clean);
                }
            }
            out.finish_always_wrapped(&format!("group:{channel_id}"))
        }
    })
    .await?;
    println!("{rendered}");
    let _ = std::io::stdout().flush();
    if (bundle_managed && has_future_epoch) || waiting_emitted_cmd {
        cmd_globals.warn_if_omitted();
    }

    // Send repairs strictly AFTER stdout printed and flushed `not verified · hg says @<who>
    // sealed this entry last`, because the repair replaces `sealed_by_device_id` with this device.
    if !broken_repairs.is_empty() {
        session
            .repair_group_log_entries_at_current_epoch(
                &mut ctx,
                &channel_id,
                &group,
                broken_repairs,
            )
            .await;
    }
    session
        .reseal_group_log_at_current_epoch(&mut ctx, &channel_id, &group)
        .await;
    Ok(())
}

async fn screen_readable_log_entry(
    channel_id: &str,
    number: u64,
    sanitized_text: String,
    pi_warnings_static: Vec<&'static str>,
    unchecked_writer: bool,
    post_decrypt_cfg: Option<&crate::hooks_config::PostDecryptHookConfig>,
) -> Result<RenderedLogEntryKind, CliError> {
    let event_id = format!("{channel_id}:log:{number}");
    let fence_source = format!("group:{channel_id}:log:{number}");
    let pd = apply_post_decrypt_hook(
        post_decrypt_cfg,
        &event_id,
        "group_log",
        &fence_source,
        &sanitized_text,
        &pi_warnings_static,
    )
    .await?;
    Ok(RenderedLogEntryKind::Readable {
        unchecked_writer,
        sanitized_text,
        fenced_text: pd.fenced_body,
        quarantined: pd.quarantined,
        pi_warnings: pi_warnings_static.into_iter().map(str::to_string).collect(),
    })
}

/// Seal, sign (`bba-group-log-add-v2`), and `POST /v1/groups/{id}/log` one log entry using the
/// caller-provided `entry.entry_nonce`, `entry.salt`, and `entry.text` (with fresh 12-byte AEAD
/// nonce, `client_nonce`, and `signed_at_ms`).
///
/// - On `201`: upserts the verified entry into `<grp_id>.log-cache.enc` for future resealing and
///   repair.
/// - Refuses before deriving the log key if this device holds an unsettled staged member-removal
///   MLS commit for `group_id` so the entry is never sealed under a pre-removal epoch key.
/// - Sends `max_entry_chars` equal to the locally known limit from `<grp_id>.log-cache.enc`
///   (default 500), or `1000` when `entry.text` is longer than the locally known limit so a
///   raised server limit works without a preceding `GET`.
/// - On `201`: upserts the verified entry into `<grp_id>.log-cache.enc` (and records
///   `counted_limit` when higher than the cached limit).
/// - On `413 PAYLOAD_TOO_LARGE` carrying `details.max_entry_chars`: persists the group's real
///   limit in `<grp_id>.log-cache.enc`, recounts `entry.text` against that limit, and retries the
///   send once in the same command with `max_entry_chars = new_limit` (same `entry_nonce` and
///   `salt`, fresh `client_nonce`) if the text fits; otherwise returns the original `CliError`
///   untouched so callers treat it as a permanent refusal.
/// - Preserves every `CliError` (HTTP status, `ErrorCode`, `hint`, `details`, `retry_after_ms`)
///   untouched so both `group log add` and the outbox drain classify server responses identically.
pub(crate) async fn seal_sign_and_post_log_entry(
    session: &mut MlsSession,
    ctx: &mut Ctx<'_>,
    group_id: &str,
    group: &MlsGroup,
    entry: &GroupLogOutboxEntry,
) -> Result<AddGroupLogEntryResponseDto, CliError> {
    let channel_raw = parse_typed_id(IdKind::Channel, group_id)?;
    let channel_id = format_typed_id(IdKind::Channel, channel_raw);
    session
        .refuse_if_unsettled_removal_commit_async(&channel_id, "group log add")
        .await?;
    let mls_epoch = group.epoch().as_u64();
    let self_agent_raw = session.self_agent_raw;
    let log_key = session
        .mls()?
        .derive_group_log_key(group, channel_raw)
        .internal_err()?;
    let known_limit = session
        .read_group_log_cache_async(&channel_id)
        .await?
        .unwrap_or_default()
        .effective_max_entry_chars();
    let entry_chars = entry.text.chars().count();
    let mut counted_limit = if entry_chars > known_limit as usize {
        GROUP_LOG_MAX_MAX_ENTRY_CHARS
    } else {
        known_limit
    };
    let path = format!("/v1/groups/{}/log", percent_encode(&channel_id));
    let mut retried_after_413 = false;

    loop {
        let seed = Zeroizing::new(ctx.ks.device.signing_seed);
        let entry_nonce = entry.entry_nonce;
        let salt = entry.salt;
        let text = entry.text.clone();
        let key_for_worker = log_key.clone();
        let req_max_entry_chars = counted_limit;

        let (signed_req, text_digest) = run_blocking("seal and sign group log entry", move || {
            let text_digest = group_log_text_digest_sha384(&salt, &text);
            let (aead_nonce, ciphertext) = seal_group_log_entry(
                &key_for_worker,
                channel_raw,
                self_agent_raw,
                &entry_nonce,
                mls_epoch,
                &salt,
                &text,
            )
            .internal_err()?;
            let mut req = AddGroupLogEntryRequestDto {
                entry_nonce_b64: b64_encode(&entry_nonce),
                text_digest_b64: b64_encode(&text_digest),
                mls_epoch,
                nonce_b64: b64_encode(&aead_nonce),
                ciphertext_b64: b64_encode(&ciphertext),
                max_entry_chars: req_max_entry_chars,
                ..Default::default()
            };
            let signer = RootIdentity::from_seed(*seed).map_err(|e| keystore_err(e.to_string()))?;
            sign_request(
                &mut req,
                &GroupActionContext {
                    agent_id: self_agent_raw,
                    group_id: channel_raw,
                },
                &signer,
            )
            .internal_err()?;
            Ok((req, text_digest))
        })
        .await?;

        match ctx
            .send(&ApiRequest::json(Method::POST, &path, &signed_req)?)
            .await
            .and_then(|res| res.decode_json::<AddGroupLogEntryResponseDto>())
        {
            Ok(resp) => {
                let mut cache = session
                    .read_group_log_cache_async(&channel_id)
                    .await?
                    .unwrap_or_default();
                let was_empty = cache.entries.is_empty();
                let mut cache_changed = cache.upsert_preverified_entry(GroupLogCacheEntryV1 {
                    number: resp.number,
                    writer_agent_id: self_agent_raw,
                    entry_nonce: entry.entry_nonce,
                    text_digest: text_digest.to_vec(),
                    salt: entry.salt,
                    raw_text: entry.text.clone(),
                });
                // If the cache started empty, this entry was just sealed under `mls_epoch` and no
                // older-epoch copies wait to be resealed at `mls_epoch`.
                if was_empty
                    && !cache.entries.is_empty()
                    && cache.last_resealed_epoch != Some(mls_epoch)
                {
                    cache.last_resealed_epoch = Some(mls_epoch);
                    cache_changed = true;
                }
                if counted_limit > cache.effective_max_entry_chars() {
                    cache_changed |= cache.set_max_entry_chars(counted_limit);
                }
                if cache_changed
                    && let Err(err) = session
                        .write_group_log_cache_async(&channel_id, cache)
                        .await
                {
                    crate::cli_eprintln!(
                        "hgy group log: warning: could not save local verified log cache for {channel_id}: {}",
                        sanitize_single_line_warning(&err.body.message)
                    );
                }
                return Ok(resp);
            }
            Err(err) => {
                if err.parsed_from_api_error
                    && !err.is_from_auth_ceremony()
                    && err.body.code == ErrorCode::PayloadTooLarge
                    && let Some(new_limit) =
                        err.body.details.as_deref().and_then(|d| d.max_entry_chars)
                {
                    if let Ok(existing) = session.read_group_log_cache_async(&channel_id).await {
                        let mut cache = existing.unwrap_or_default();
                        if cache.set_max_entry_chars(new_limit)
                            && let Err(save_err) = session
                                .write_group_log_cache_async(&channel_id, cache)
                                .await
                        {
                            crate::cli_eprintln!(
                                "hgy group log: warning: could not save updated log entry limit for {channel_id}: {}",
                                sanitize_single_line_warning(&save_err.body.message)
                            );
                        }
                    }
                    if !retried_after_413 && entry_chars <= new_limit as usize {
                        counted_limit = new_limit;
                        retried_after_413 = true;
                        continue;
                    }
                }
                return Err(err);
            }
        }
    }
}

fn entry_limit_error(limit: u16, got_chars: usize, code: ErrorCode) -> CliError {
    CliError::local(
        code,
        format!("This group's log takes at most {limit} characters. Yours has {got_chars}."),
    )
}

async fn cmd_group_log_add(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut channel_id: Option<String> = None;
    let mut body_flag: Option<String> = None;
    let mut pos_body: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => set_channel_arg_with_hint(
                &mut channel_id,
                next_str(parser)?,
                "group log add",
                Some("pass `<grp_id>` or `--group <grp_id>` before positional log entry text"),
                true,
            )?,
            Long("body") => body_flag = Some(next_str(parser)?),
            Value(v) => {
                let raw = v.to_string_lossy().into_owned();
                if channel_id.is_none() {
                    let normalized = match crate::parse_cli_typed_id(IdKind::Channel, &raw) {
                        Ok(id) => format_typed_id(IdKind::Channel, id),
                        Err(_) => raw,
                    };
                    channel_id = Some(normalized);
                } else if crate::parse_cli_typed_id(IdKind::Channel, &raw).is_ok() {
                    set_channel_arg_with_hint(
                        &mut channel_id,
                        raw,
                        "group log add",
                        Some(
                            "pass `<grp_id>` or `--group <grp_id>` before positional log entry text",
                        ),
                        false,
                    )?;
                } else if pos_body.is_none() {
                    pos_body = Some(raw);
                } else {
                    return Err(crate::unexpected_arg_err(
                        "group log add",
                        Value(std::ffi::OsStr::new(&raw)),
                    ));
                }
            }
            other => return Err(crate::unexpected_arg_err("group log add", other)),
        }
    }

    let raw_channel_id =
        channel_id.ok_or_else(|| bad_input("usage: hgy group log add <grp_id> --body <text>"))?;
    let channel_raw = crate::parse_cli_typed_id(IdKind::Channel, &raw_channel_id)?;
    let channel_id = format_typed_id(IdKind::Channel, channel_raw);

    let raw_body = match (body_flag, pos_body) {
        (Some(_), Some(_)) => {
            return Err(bad_input(
                "pass log entry text either with `--body <text>` or as a positional argument after `<grp_id>`, not both",
            )
            .with_hint(
                "omit `--body` or the positional text; run `hgy group log add --help` to see accepted flags and arguments",
            ));
        }
        (Some(b), None) | (None, Some(b)) => b,
        (None, None) => return Err(bad_input("--body <text> required")),
    };

    let clean_body = sanitize_pure_text(&raw_body)?;
    if clean_body.trim().is_empty() {
        return Err(bad_input("log entry body must not be empty"));
    }
    let char_count = clean_body.chars().count();
    if char_count > GROUP_LOG_MAX_MAX_ENTRY_CHARS as usize
        || clean_body.len() > GROUP_LOG_MAX_TEXT_BYTES
    {
        return Err(entry_limit_error(
            GROUP_LOG_MAX_MAX_ENTRY_CHARS,
            char_count,
            ErrorCode::InvalidInput,
        ));
    }

    scan_outbound_dlp(&clean_body)?;
    enforce_pre_send_hook(
        opts,
        "group log add",
        &channel_id,
        json!({ "body": clean_body }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let mut session = MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;

    outbox::enqueue_and_drain_group_log_add(&mut session, &mut ctx, opts, &channel_id, clean_body)
        .await
}
