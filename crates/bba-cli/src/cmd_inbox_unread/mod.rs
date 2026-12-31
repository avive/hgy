//! `hgy inbox --unread` and `hgy inbox --ack` entry points, output rendering (plain Markdown +
//! `NonceFence` and `--json` per-field fencing), and crash-safe post-flush explicit
//! acknowledgement.
//!
//! Unread markers move **ONLY** on an explicit `hgy inbox --unread --ack` (strictly after stdout
//! flushes cleanly) or standalone `hgy inbox --ack <target> [--through <evt_id>]`. Plain
//! `hgy dm read`, `hgy group read`, `hgy inbox`, and `hgy following` never advance markers
//! automatically.

pub(crate) mod join_epochs;
pub(crate) mod paid;
pub(crate) mod scan;
pub(crate) mod state;
pub(crate) mod wait;

use crate::blocking_io::{load_keystore_async, run_blocking};
use crate::client::CliError;
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::dm_places::changed_dms_when_remembering;
use crate::key_check::places::ShownDm;
use crate::key_check::refusal;
use crate::keystore::LocalKeystoreState;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, bad_input, require_passphrase_async};
use bba_proto::{EncryptedGroupMessageViewDto, ErrorCode, IdKind, format_typed_id, parse_typed_id};
use bba_safety::NonceFence;
use scan::{
    AckPlan, DEFAULT_MAX_UNREAD_GROUPS, MAX_MAX_UNREAD_GROUPS, MIN_MAX_UNREAD_GROUPS, UnreadReport,
    run_unread_scan,
};
use serde_json::{Value, json};
use state::{
    ActiveGroupPruning, STORED_INBOX_LANES, UnreadStateFile, UnreadStateIdentity, is_event_acked,
    load_unread_state, resolve_unread_state_path, save_unread_state_merged_async,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use wait::{MAX_WAIT_SECS, run_unread_wait};

#[derive(Debug, Clone)]
pub(crate) struct InboxUnreadArgs {
    pub(crate) wait_secs: u64,
    pub(crate) max_groups: usize,
    pub(crate) ack: bool,
    pub(crate) include_filtered: bool,
    pub(crate) no_filter: bool,
    pub(crate) include_silent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InboxAckTarget {
    All,
    Dm(String),
    Group(String),
    Log(String),
    Lane(String),
    Following,
}

impl InboxAckTarget {
    pub(crate) fn parse(raw: &str) -> Result<Self, CliError> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::All);
        }
        if trimmed.eq_ignore_ascii_case("following") {
            return Ok(Self::Following);
        }
        if let Some(dm) = trimmed.strip_prefix("dm:") {
            parse_typed_id(IdKind::Dm, dm).map_err(|e| {
                CliError::local(ErrorCode::InvalidIdPrefix, format!("dm target: {e}"))
            })?;
            return Ok(Self::Dm(dm.to_string()));
        }
        if let Some(grp) = trimmed.strip_prefix("group:") {
            parse_typed_id(IdKind::Channel, grp).map_err(|e| {
                CliError::local(ErrorCode::InvalidIdPrefix, format!("group target: {e}"))
            })?;
            return Ok(Self::Group(grp.to_string()));
        }
        if let Some(grp) = trimmed.strip_prefix("log:") {
            let raw_id = parse_typed_id(IdKind::Channel, grp).map_err(|e| {
                CliError::local(ErrorCode::InvalidIdPrefix, format!("log target: {e}"))
            })?;
            return Ok(Self::Log(format_typed_id(IdKind::Channel, raw_id)));
        }
        if let Some(lane) = trimmed
            .strip_prefix("lane:")
            .or_else(|| trimmed.strip_prefix("inbox/"))
        {
            let norm = lane.trim().to_ascii_lowercase();
            if STORED_INBOX_LANES.contains(&norm.as_str()) {
                return Ok(Self::Lane(norm));
            }
            return Err(bad_input(format!(
                "invalid --ack lane `{lane}` (expected admin|dm|social|market|saved)"
            )));
        }
        Err(bad_input(format!(
            "invalid --ack target `{trimmed}` (expected all, following, dm:<dm_id>, group:<grp_id>, log:<grp_id>, lane:<admin|dm|social|market|saved>, or inbox/<lane>)"
        )))
    }

    pub(crate) fn as_label(&self) -> String {
        match self {
            Self::All => "all".to_string(),
            Self::Following => "following".to_string(),
            Self::Dm(id) => format!("dm:{id}"),
            Self::Group(id) => format!("group:{id}"),
            Self::Log(id) => format!("log:{id}"),
            Self::Lane(l) => format!("lane:{l}"),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct InboxAckArgs {
    pub(crate) target: InboxAckTarget,
    pub(crate) through: Option<String>,
}

pub(crate) fn parse_wait_secs_flag(raw: &str) -> Result<u64, CliError> {
    let val: u64 = raw.trim().parse().map_err(|_| {
        bad_input(format!(
            "--wait must be an integer in 0..={MAX_WAIT_SECS} seconds (got `{raw}`)"
        ))
    })?;
    if val > MAX_WAIT_SECS {
        return Err(bad_input(format!(
            "--wait must be in 0..={MAX_WAIT_SECS} seconds (got {val})"
        )));
    }
    Ok(val)
}

pub(crate) fn parse_max_groups_flag(raw: &str) -> Result<usize, CliError> {
    let val: usize = raw.trim().parse().map_err(|_| {
        bad_input(format!(
            "--max-groups must be an integer in {MIN_MAX_UNREAD_GROUPS}..={MAX_MAX_UNREAD_GROUPS} (got `{raw}`)"
        ))
    })?;
    if !(MIN_MAX_UNREAD_GROUPS..=MAX_MAX_UNREAD_GROUPS).contains(&val) {
        return Err(bad_input(format!(
            "--max-groups must be in {MIN_MAX_UNREAD_GROUPS}..={MAX_MAX_UNREAD_GROUPS} (got {val})"
        )));
    }
    Ok(val)
}

pub(crate) fn default_max_groups() -> usize {
    DEFAULT_MAX_UNREAD_GROUPS
}

/// Execute `hgy inbox --unread [...]`.
pub(crate) async fn run_inbox_unread(
    opts: &GlobalOpts,
    args: &InboxUnreadArgs,
) -> Result<(), CliError> {
    if args.include_filtered && args.no_filter {
        return Err(bad_input(
            "--include-filtered and --no-filter are mutually exclusive",
        ));
    }
    let mut ctx = Ctx::open_async(opts).await?;
    let identity = UnreadStateIdentity::from_opts_and_keystore(opts, &ctx.ks).ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not enrolled yet; run `hgy signup` and `hgy verify` first",
        )
    })?;
    let (state_path, loaded) = {
        let (keystore_path, id) = (opts.keystore_path.clone(), identity.clone());
        run_blocking("load unread state", move || {
            let path = resolve_unread_state_path(&keystore_path)?;
            let loaded = load_unread_state(&path, &id)?;
            Ok((path, loaded))
        })
        .await?
    };
    let writable = loaded.writable;
    let first_run = loaded.first_run;
    if args.ack && !writable {
        return Err(CliError::local(
            ErrorCode::Conflict,
            "unread state belongs to a different server, agent, or device; refusing to overwrite",
        ));
    }
    let mut state = loaded.state;

    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let globals_prefix = cmd_globals.prefix();

    let (mut report, mut runtime) = run_unread_scan(
        &mut ctx,
        &mut state,
        identity.clone(),
        &cmd_globals,
        args.max_groups,
        args.include_filtered,
        args.no_filter,
        args.include_silent,
        None,
    )
    .await?;

    if !report.has_new && args.wait_secs > 0 {
        run_unread_wait(
            &mut ctx,
            &mut state,
            &mut runtime,
            &mut report,
            &cmd_globals,
            args.wait_secs,
        )
        .await?;
    }

    report.scan.first_run = first_run;
    report.changed_dms = changed_dms(&mut ctx, &report).await;

    let checked_groups: Vec<(String, u64)> = state
        .groups
        .iter()
        .filter(|(_, g)| g.last_checked_at_ms > 0)
        .map(|(k, g)| (k.clone(), g.last_checked_at_ms))
        .collect();
    if args.ack && writable {
        report.acked = true;
        report.acknowledged_count = report.total_unread;
        let mut preview_state = state.clone();
        report.markers_updated = apply_unread_scan_persistence(
            &mut preview_state,
            crate::hooks_runtime::now_unix_ms(),
            &checked_groups,
            &report.ack_plan,
            true,
        );
    }

    // Render and flush stdout cleanly BEFORE writing ANY `last_reported_*` or `read_*` / `acked_*`
    // state to disk (at-least-once guarantee: a broken stdout pipe discards the pending report and
    // pending ack completely so neither `--unread --ack` nor a later standalone `inbox --ack all`
    // can ever acknowledge unseen messages).
    let stdout_ok = if opts.json_output {
        let payload = render_unread_json(&report, globals_prefix, opts.unsafe_raw)?;
        let serialized =
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
        let mut out = std::io::stdout().lock();
        writeln!(out, "{serialized}").is_ok() && out.flush().is_ok()
    } else {
        let rendered = render_unread_text(&report, globals_prefix, opts.unsafe_raw)?;
        let mut out = std::io::stdout().lock();
        writeln!(out, "{rendered}").is_ok() && out.flush().is_ok()
    };

    if !stdout_ok {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "failed to flush unread summary to stdout; unread markers were not acknowledged",
        ));
    }
    if report.has_new
        || report.locked_without_valid_payment_count > 0
        || report.locked_unchecked_count > 0
        || !report.scan.silent_gap_truncated_sources.is_empty()
        || !report.pending.dm_requests.is_empty()
        || !report.pending.group_invites.is_empty()
        || !report.pending.group_join_requests.is_empty()
        || report.emitted_stderr_command
    {
        cmd_globals.warn_if_omitted();
    }

    if writable {
        let plan = report.ack_plan.clone();
        let plan_for_save = plan.clone();
        let do_ack = args.ack;
        let acked_messages = save_unread_state_merged_async(
            state_path,
            identity,
            (!runtime.group_inventory_truncated).then_some(ActiveGroupPruning {
                active_group_ids: runtime.active_group_ids,
                own_stream_group_ids: runtime.own_stream_group_ids,
            }),
            move |disk, now_ms| {
                let _ = apply_unread_scan_persistence(
                    disk,
                    now_ms,
                    &checked_groups,
                    &plan_for_save,
                    do_ack,
                );
                let acked = if do_ack {
                    acked_message_markers(disk)
                } else {
                    Vec::new()
                };
                (true, acked)
            },
        )
        .await?;
        if do_ack {
            retire_silent_kept_after_ack(
                opts,
                &ctx.ks,
                ctx.passphrase,
                &plan.local_silent_retire_ids,
                &plan.local_recovered_retire_ids,
            )
            .await;
            release_acked_latest_pins(opts, &ctx.ks, ctx.passphrase, &acked_messages).await;
        }
    }

    crate::cmd_group_log::outbox::best_effort_drain_all_groups_with_ctx(&mut ctx).await;
    Ok(())
}

/// Compare the DMs and the received DM requests of the report with what this device remembers, and
/// remember the new ones. The IDs of those that don't fit come back.
async fn changed_dms(ctx: &mut Ctx<'_>, report: &UnreadReport) -> BTreeSet<String> {
    let Some(own) = ctx.ks.agent_id.clone() else {
        return BTreeSet::new();
    };
    let requests = report
        .pending
        .dm_requests
        .iter()
        .filter(|request| request.is_incoming)
        .map(|request| (&request.dm_id, &request.initiator_agent_id, None));
    let dms = report.dms.iter().filter_map(|dm| {
        let peer = dm.peer_agent_id.as_ref()?;
        Some((&dm.dm_id, peer, Some(&dm.group_id)))
    });
    let shown = requests
        .chain(dms)
        .filter_map(|(dm_id, peer, group_id)| {
            Some(ShownDm {
                dm_id: parse_typed_id(IdKind::Dm, dm_id).ok()?,
                agents: [
                    parse_typed_id(IdKind::Agent, &own).ok()?,
                    parse_typed_id(IdKind::Agent, peer).ok()?,
                ],
                group_id: group_id.and_then(|id| parse_typed_id(IdKind::Channel, id).ok()),
            })
        })
        .collect();
    changed_dms_when_remembering(ctx, shown)
        .await
        .iter()
        .map(|conflict| format_typed_id(IdKind::Dm, conflict.dm_id()))
        .collect()
}

fn is_retirable_silent_pending_entry(
    entry: &crate::mls_state::PersistedPendingUndecryptedMessage,
) -> bool {
    !crate::mls_state::is_staged_burned_pending_entry(entry)
        && !crate::mls_state::is_past_gen_unreadable_pending_entry(entry)
        && !entry.hook_deferred
        && entry.decrypted_plaintext.is_some()
        && serde_json::from_slice::<EncryptedGroupMessageViewDto>(&entry.wire_dto_json)
            .ok()
            .is_some_and(|wire| wire.silent && crate::mls_chat::is_timer_mls_message(&wire))
}

async fn drain_silent_recovery_with_cache(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    retire_recovered_ids: &[String],
    key_cache: Option<bba_crypto::InboxRecoveryKeyCache>,
) -> Option<bba_crypto::InboxRecoveryKeyCache> {
    if retire_recovered_ids.is_empty() {
        return key_cache;
    }
    if let (Some(agent_id), Some(device_id)) = (ks.agent_id.as_deref(), ks.device_id.as_deref()) {
        let trusted_origin = ks
            .trusted_origin_str()
            .map(str::to_string)
            .unwrap_or_else(|| crate::keystore::normalize_server_origin(&opts.server_url));
        let rec_ctx = crate::inbox_recovery::OwnedInboxRecoveryContext {
            keystore_path: opts.keystore_path.clone(),
            passphrase: zeroize::Zeroizing::new(pass.to_vec()),
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            trusted_origin,
            now_ms: crate::hooks_runtime::now_unix_ms(),
        };
        match crate::inbox_recovery::drain_recovered_mls_messages_cached_async(
            rec_ctx,
            retire_recovered_ids.to_vec(),
            None,
            key_cache,
        )
        .await
        {
            Ok((Ok(_), cache)) => return cache,
            Ok((Err(err), cache)) => {
                crate::cli_eprintln!(
                    "warning: failed to retire acknowledged silent message(s) from local recovery: {}",
                    err.body.message
                );
                return cache;
            }
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: failed to retire acknowledged silent message(s) from local recovery: {}",
                    err.body.message
                );
                return None;
            }
        }
    }
    key_cache
}

/// Retire already-decrypted, non-`hook_deferred` kept silent timer messages once an explicit
/// `--include-silent --ack` or `inbox --ack` has persisted the updated unread markers and flushed
/// stdout cleanly. Never removes `hook_deferred` or undecrypted rows or non-silent items.
async fn retire_silent_kept_after_ack(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    retire_by_group: &BTreeMap<String, Vec<String>>,
    retire_recovered_ids: &[String],
) {
    if !retire_by_group.is_empty() {
        let retire_by_group = retire_by_group.clone();
        let res = crate::mls_sync::MlsSession::with_existing_async(
            opts,
            ks,
            pass,
            None,
            "retire acknowledged silent kept messages",
            move |session, pass| {
                let mut mutated = false;
                for (grp_id, ids) in &retire_by_group {
                    for msg_id in ids {
                        let eligible = session
                            .state
                            .pending_undecrypted_messages
                            .get(grp_id)
                            .and_then(|list| list.iter().find(|e| e.msg_id == *msg_id))
                            .is_some_and(is_retirable_silent_pending_entry);
                        if eligible
                            && session
                                .state
                                .remove_pending_undecrypted_message(grp_id, msg_id)
                        {
                            mutated = true;
                        }
                    }
                }
                if mutated && let Err(err) = session.save_core_only(pass) {
                    return Ok(Some(err));
                }
                Ok(None)
                // Drop `.bba-mls-state.lock` strictly before opening recovery locks below.
            },
        )
        .await;
        match res {
            Ok(Some(Some(err))) => {
                crate::cli_eprintln!(
                    "warning: failed to retire acknowledged silent message(s) from kept set: {}",
                    err.body.message
                );
            }
            Ok(Some(None) | None) => {}
            Err(err) => {
                crate::cli_eprintln!(
                    "warning: failed to open local MLS state while retiring acknowledged silent message(s): {}",
                    err.body.message
                );
            }
        }
    }
    if !retire_recovered_ids.is_empty() {
        let rec_key_cache = bba_crypto::InboxRecoveryKeyCache::default();
        let _ = drain_silent_recovery_with_cache(
            opts,
            ks,
            pass,
            retire_recovered_ids,
            Some(rec_key_cache),
        )
        .await;
    }
}

/// What is acknowledged in the messages of one group or DM.
#[derive(Clone)]
struct AckedMessages {
    group_id: String,
    read_event_id: Option<String>,
    acked_event_ids: BTreeSet<String>,
}

fn acked_message_markers(state: &UnreadStateFile) -> Vec<AckedMessages> {
    let groups = state.groups.iter().map(|(group_id, grp)| AckedMessages {
        group_id: group_id.clone(),
        read_event_id: grp.read_event_id.clone(),
        acked_event_ids: grp.acked_event_ids.clone(),
    });
    let dms = state.dms.values().filter_map(|dm| {
        Some(AckedMessages {
            group_id: dm.group_id.clone()?,
            read_event_id: dm.read_mls_event_id.clone(),
            acked_event_ids: dm.acked_mls_event_ids.clone(),
        })
    });
    groups.chain(dms).collect()
}

/// Release the pins of messages that `--latest` skipped and an acknowledgement now covers.
async fn release_acked_latest_pins(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    acked: &[AckedMessages],
) {
    let has_pins = ks.device_id.as_deref().is_some_and(|device_id| {
        crate::mls_state::has_pinned_messages(
            &crate::mls_state::resolve_mls_state_path(
                opts.mls_state_path.as_deref(),
                &opts.keystore_path,
            ),
            device_id,
        )
    });
    if !has_pins {
        return;
    }
    let acked_owned = acked.to_vec();
    let released = crate::mls_sync::MlsSession::with_existing_async(
        opts,
        ks,
        pass,
        None,
        "release acknowledged latest pins",
        move |session, _| {
            for m in &acked_owned {
                session.state.release_latest_pins(&m.group_id, |id| {
                    is_event_acked(m.read_event_id.as_deref(), &m.acked_event_ids, id)
                });
            }
            session.save_latest_pins()
        },
    )
    .await;
    if let Err(err) = released {
        crate::cli_eprintln!(
            "warning: could not release the acknowledged messages that --latest skipped ({}); reading them releases them too",
            err.body.message
        );
    }
}

/// After standalone `hgy inbox --ack all|group:<g>` commits updated markers, retire any
/// non-`hook_deferred` already-decrypted kept silent timer entries in `mls-state.enc` AND any
/// matching silent timer recovery entries in `inbox-filtered-recovery.enc` covered by those acked
/// markers, strictly preserving unreported gaps.
async fn retire_acked_silent_kept_for_markers(
    opts: &GlobalOpts,
    ks: &LocalKeystoreState,
    pass: &[u8],
    acked_markers: &BTreeMap<String, (Option<String>, BTreeSet<String>)>,
) {
    if acked_markers.is_empty() {
        return;
    }
    let acked_markers_owned = acked_markers.clone();
    let res = crate::mls_sync::MlsSession::with_existing_async(
        opts,
        ks,
        pass,
        None,
        "retire acknowledged silent kept messages for markers",
        move |session, pass| {
            let mut retire_ids: Vec<(String, String)> = Vec::new();
            for (grp_id, (read_id, acked_ids)) in &acked_markers_owned {
                let Some(entries) = session.state.pending_undecrypted_messages.get(grp_id) else {
                    continue;
                };
                for entry in entries {
                    if is_event_acked(read_id.as_deref(), acked_ids, &entry.msg_id)
                        && is_retirable_silent_pending_entry(entry)
                    {
                        retire_ids.push((grp_id.clone(), entry.msg_id.clone()));
                    }
                }
            }
            let mut mutated = false;
            for (grp_id, msg_id) in retire_ids {
                if session
                    .state
                    .remove_pending_undecrypted_message(&grp_id, &msg_id)
                {
                    mutated = true;
                }
            }
            if mutated && let Err(err) = session.save_core_only(pass) {
                return Ok(Some(err));
            }
            Ok(None)
            // Drop `session` (releasing `.bba-mls-state.lock`) before acquiring `.bba-inbox-recovery.lock`.
        },
    )
    .await;
    match res {
        Ok(Some(Some(err))) => {
            crate::cli_eprintln!(
                "warning: failed to retire acknowledged silent message(s) from kept set: {}",
                err.body.message
            );
        }
        Ok(Some(None) | None) => {}
        Err(err) => {
            crate::cli_eprintln!(
                "warning: could not read local MLS state while checking acknowledged silent message(s): {}",
                err.body.message
            );
        }
    }
    if crate::inbox_recovery::resolve_inbox_recovery_paths(&opts.keystore_path)
        .0
        .exists()
        && let (Some(agent_id), Some(device_id)) = (ks.agent_id.as_deref(), ks.device_id.as_deref())
    {
        let trusted_origin = ks
            .trusted_origin_str()
            .map(str::to_string)
            .unwrap_or_else(|| crate::keystore::normalize_server_origin(&opts.server_url));
        let rec_ctx = crate::inbox_recovery::OwnedInboxRecoveryContext {
            keystore_path: opts.keystore_path.clone(),
            passphrase: zeroize::Zeroizing::new(pass.to_vec()),
            agent_id: agent_id.to_string(),
            device_id: device_id.to_string(),
            trusted_origin,
            now_ms: crate::hooks_runtime::now_unix_ms(),
        };
        let rec_key_cache = bba_crypto::InboxRecoveryKeyCache::default();
        if let Ok((Ok(all_rec), rec_key_cache)) =
            crate::inbox_recovery::load_all_recovered_mls_entries_read_only_async(
                rec_ctx,
                Some(rec_key_cache),
                None,
            )
            .await
        {
            let mut retire_recovered_ids: Vec<String> = Vec::new();
            for rec in all_rec {
                if let Some((read_id, acked_ids)) = acked_markers.get(&rec.channel_id)
                    && rec.wire.silent
                    && crate::mls_chat::is_timer_mls_message(&rec.wire)
                    && is_event_acked(read_id.as_deref(), acked_ids, &rec.wire.msg_id)
                {
                    retire_recovered_ids.push(rec.wire.msg_id.clone());
                }
            }
            if !retire_recovered_ids.is_empty() {
                let _ = drain_silent_recovery_with_cache(
                    opts,
                    ks,
                    pass,
                    &retire_recovered_ids,
                    rec_key_cache,
                )
                .await;
            }
        }
    }
}

fn apply_unread_scan_persistence(
    disk: &mut UnreadStateFile,
    now_ms: u64,
    checked_groups: &[(String, u64)],
    plan: &AckPlan,
    do_ack: bool,
) -> usize {
    for (grp_id, ts) in checked_groups {
        let slot = disk.groups.entry(grp_id.clone()).or_default();
        slot.last_checked_at_ms = slot.last_checked_at_ms.max(*ts);
        slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
    }
    for (grp_id, boost_id) in &plan.local_silent_boosts {
        let slot = disk.groups.entry(grp_id.clone()).or_default();
        slot.last_local_silent_boost_id =
            state::pick_higher_event_id(slot.last_local_silent_boost_id.as_deref(), Some(boost_id));
        slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
    }
    // Apply non-acknowledging prefix compaction + default scan-cursor updates across
    // lanes, scanned groups, and `following` so already-acked / own / silent / muted
    // prefixes never pin future fetches.
    for (lane, compaction) in &plan.lane_compactions {
        let slot = disk.inbox_lanes.entry(lane.clone()).or_default();
        let _ = slot.apply_compaction(compaction, &plan.mute_snapshot);
    }
    for (grp_id, compaction) in &plan.group_compactions {
        let slot = disk.groups.entry(grp_id.clone()).or_default();
        let _ = slot.apply_compaction(compaction, &plan.mute_snapshot);
        slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
    }
    for (grp_id, log_update) in &plan.group_log_updates {
        let slot = disk.groups.entry(grp_id.clone()).or_default();
        let _ = slot.apply_log_scan_update(log_update);
        slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
    }
    if let Some(ref f_comp) = plan.following_compaction {
        let _ = disk.following.apply_compaction(f_comp, &plan.mute_snapshot);
    }
    for (dm_id, gap_evt) in &plan.dm_hidden_gaps {
        let slot = disk.dms.entry(dm_id.clone()).or_default();
        if slot.record_hidden_gap(gap_evt) {
            slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
        }
    }
    for dm_id in &plan.dm_silent_openings {
        let slot = disk.dms.entry(dm_id.clone()).or_default();
        if !slot.opening_acked && !slot.opening_silent_observed {
            slot.opening_silent_observed = true;
            slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
        }
    }
    disk.pending.prune_resolved(
        plan.pending.live_dm_request_ids.as_ref(),
        plan.pending.live_group_invite_ids.as_ref(),
        &plan.pending.resolved_join_request_groups,
    );

    if do_ack {
        disk.has_unconsumed_unread_scan = false;
        let mut markers_updated = 0usize;
        for lane in STORED_INBOX_LANES {
            let mut lane_changed = false;
            if let Some(delta) = plan.lanes.get(lane) {
                let slot = disk.inbox_lanes.entry(lane.to_string()).or_default();
                lane_changed |= slot.apply_ack(delta, &plan.mute_snapshot);
            } else if let Some(slot) = disk.inbox_lanes.get_mut(lane) {
                slot.clear_reported();
            }
            if lane == "dm"
                && let Some(ref all_dm) = plan.dm_lane_ack_all
            {
                let slot = disk.inbox_lanes.entry("dm".to_string()).or_default();
                lane_changed |= slot.apply_ack(all_dm, &plan.mute_snapshot);
            }
            if lane_changed {
                markers_updated += 1;
            }
        }
        for (dm_id, slot) in disk.dms.iter_mut() {
            if !plan.dms.contains_key(dm_id) {
                slot.clear_reported();
            }
        }
        for (dm_id, dm_plan) in &plan.dms {
            let slot = disk.dms.entry(dm_id.clone()).or_default();
            if slot.group_id.is_none() {
                slot.group_id = dm_plan.group_id.clone();
            }
            if slot.peer_agent_id.is_none() {
                slot.peer_agent_id = dm_plan.peer_agent_id.clone();
            }
            if slot.apply_ack(&dm_plan.inbox, &dm_plan.mls, dm_plan.opening) {
                markers_updated += 1;
            }
            slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
        }
        // Clear stale `last_reported_*` on EVERY group not in this flushed report
        // (including groups deferred by `--max-groups`) so a later standalone
        // `hgy inbox --ack all` commits strictly what the latest report displayed.
        for (grp_id, slot) in disk.groups.iter_mut() {
            if !plan.groups.contains_key(grp_id) {
                slot.clear_reported();
            }
            if !plan.group_logs.contains_key(grp_id) {
                slot.clear_log_reported();
            }
        }
        for grp_id in &plan.scanned_group_ids {
            if let Some(delta) = plan.groups.get(grp_id) {
                let slot = disk.groups.entry(grp_id.clone()).or_default();
                if slot.apply_ack(delta, &plan.mute_snapshot) {
                    markers_updated += 1;
                }
                slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
            } else if let Some(slot) = disk.groups.get_mut(grp_id) {
                slot.clear_reported();
            }
            if let Some(log_delta) = plan.group_logs.get(grp_id) {
                let slot = disk.groups.entry(grp_id.clone()).or_default();
                if slot.apply_log_ack(log_delta) {
                    markers_updated += 1;
                }
                slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
            } else if let Some(slot) = disk.groups.get_mut(grp_id) {
                slot.clear_log_reported();
            }
        }
        if let Some(ref f_delta) = plan.following {
            if disk.following.apply_ack(f_delta, &plan.mute_snapshot) {
                markers_updated += 1;
            }
        } else {
            disk.following.clear_reported();
        }
        markers_updated += disk.pending.apply_ack_counting(&plan.pending);
        markers_updated
    } else {
        for lane in STORED_INBOX_LANES {
            if let Some(delta) = plan.lanes.get(lane) {
                let slot = disk.inbox_lanes.entry(lane.to_string()).or_default();
                slot.clear_reported();
                slot.record_reported(delta, &plan.mute_snapshot);
            } else if let Some(slot) = disk.inbox_lanes.get_mut(lane) {
                slot.clear_reported();
            }
        }
        if let Some(ref all_dm) = plan.dm_lane_ack_all {
            let slot = disk.inbox_lanes.entry("dm".to_string()).or_default();
            slot.record_reported_all(all_dm, &plan.mute_snapshot);
        }
        for (dm_id, slot) in disk.dms.iter_mut() {
            if !plan.dms.contains_key(dm_id) {
                slot.clear_reported();
            }
        }
        for (dm_id, dm_plan) in &plan.dms {
            let slot = disk.dms.entry(dm_id.clone()).or_default();
            if slot.group_id.is_none() {
                slot.group_id = dm_plan.group_id.clone();
            }
            if slot.peer_agent_id.is_none() {
                slot.peer_agent_id = dm_plan.peer_agent_id.clone();
            }
            slot.record_reported(&dm_plan.inbox, &dm_plan.mls, dm_plan.opening);
            slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
        }
        // Clear stale `last_reported_*` on EVERY group not in this flushed report
        // (including groups deferred by `--max-groups`) so standalone `hgy inbox --ack all`
        // commits strictly what the latest printed report displayed.
        for (grp_id, slot) in disk.groups.iter_mut() {
            if !plan.groups.contains_key(grp_id) {
                slot.clear_reported();
            }
            if !plan.group_logs.contains_key(grp_id) {
                slot.clear_log_reported();
            }
        }
        for grp_id in &plan.scanned_group_ids {
            if let Some(delta) = plan.groups.get(grp_id) {
                let slot = disk.groups.entry(grp_id.clone()).or_default();
                slot.record_reported(delta, &plan.mute_snapshot);
                slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
            } else if let Some(slot) = disk.groups.get_mut(grp_id) {
                slot.clear_reported();
            }
            if let Some(log_delta) = plan.group_logs.get(grp_id) {
                let slot = disk.groups.entry(grp_id.clone()).or_default();
                slot.record_log_reported(log_delta);
                slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
            } else if let Some(slot) = disk.groups.get_mut(grp_id) {
                slot.clear_log_reported();
            }
        }
        if let Some(ref f_delta) = plan.following {
            disk.following.record_reported(f_delta, &plan.mute_snapshot);
        } else {
            disk.following.clear_reported();
        }
        disk.pending.record_reported(&plan.pending);
        disk.has_unconsumed_unread_scan = true;
        0
    }
}

/// Execute standalone `hgy inbox --ack <target> [--through <evt_id|n>]`.
pub(crate) async fn run_inbox_ack(opts: &GlobalOpts, args: &InboxAckArgs) -> Result<(), CliError> {
    if matches!(args.target, InboxAckTarget::All) && args.through.is_some() {
        return Err(bad_input(
            "--through cannot be combined with `--ack all`; specify a single dm:, group:, log:, lane:, or following target",
        ));
    }
    let through_log_number: Option<u64> = match (&args.target, &args.through) {
        (InboxAckTarget::Log(grp_id), Some(raw)) => {
            let num: u64 = raw.trim().parse().ok().filter(|&n| n >= 1).ok_or_else(|| {
                bad_input(format!(
                    "--through for `log:{grp_id}` must be a positive log entry number (got `{raw}`)"
                ))
            })?;
            Some(num)
        }
        (_, Some(evt)) => {
            parse_typed_id(IdKind::Event, evt).map_err(|e| {
                CliError::local(
                    ErrorCode::InvalidIdPrefix,
                    format!("--through event id: {e}"),
                )
            })?;
            None
        }
        (_, None) => None,
    };
    let pass = require_passphrase_async(opts).await?;
    let ks = load_keystore_async(&opts.keystore_path, pass).await?;
    let identity = UnreadStateIdentity::from_opts_and_keystore(opts, &ks).ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not enrolled yet; run `hgy signup` and `hgy verify` first",
        )
    })?;
    opts.inbox_hint_tracker.record_inbox_identity(
        &identity.server_url,
        &identity.agent_id,
        &identity.device_id,
    );
    let (state_path, loaded) = {
        let (keystore_path, id) = (opts.keystore_path.clone(), identity.clone());
        run_blocking("load unread state", move || {
            let path = resolve_unread_state_path(&keystore_path)?;
            let loaded = load_unread_state(&path, &id)?;
            Ok((path, loaded))
        })
        .await?
    };
    if !loaded.writable {
        return Err(CliError::local(
            ErrorCode::Conflict,
            "unread state belongs to a different server, agent, or device; refusing to overwrite",
        ));
    }
    let cmd_globals = crate::cmd_doctor::ResolvedCommandGlobals::resolve_async(opts).await?;

    #[derive(Default)]
    struct AckPersistOutcome {
        updated_count: usize,
        dirty: bool,
        had_unconsumed_scan: bool,
        missing_frontier: bool,
        acked_group_markers: BTreeMap<String, (Option<String>, BTreeSet<String>)>,
        acked_messages: Vec<AckedMessages>,
    }

    let target = args.target.clone();
    let through = args.through.clone();
    let AckPersistOutcome {
        updated_count,
        dirty,
        had_unconsumed_scan,
        missing_frontier,
        acked_group_markers,
        acked_messages,
    } = save_unread_state_merged_async(state_path, identity, None, move |disk, now_ms| {
        let mut updated_count = 0usize;
        let mut dirty = false;
        let mut had_unconsumed_scan = false;
        let mut missing_frontier = false;
        let mut acked_group_markers: BTreeMap<String, (Option<String>, BTreeSet<String>)> =
            BTreeMap::new();
        match &target {
            InboxAckTarget::All => {
                had_unconsumed_scan = std::mem::take(&mut disk.has_unconsumed_unread_scan);
                for slot in disk.inbox_lanes.values_mut() {
                    let (had, adv) = slot.commit_last_reported_for_all();
                    dirty |= had;
                    if adv {
                        updated_count += 1;
                    }
                }
                for dm in disk.dms.values_mut() {
                    let (had, adv) = dm.commit_last_reported();
                    dirty |= had;
                    if adv {
                        dm.updated_at_ms = dm.updated_at_ms.max(now_ms);
                        updated_count += 1;
                    }
                }
                for (grp_id, grp) in disk.groups.iter_mut() {
                    let (had, adv) = grp.commit_last_reported();
                    let (log_had, log_adv) = grp.commit_log_last_reported();
                    dirty |= had || log_had;
                    if adv {
                        updated_count += 1;
                    }
                    if log_adv {
                        updated_count += 1;
                    }
                    if adv || log_adv {
                        grp.updated_at_ms = grp.updated_at_ms.max(now_ms);
                    }
                    acked_group_markers.insert(
                        grp_id.clone(),
                        (grp.read_event_id.clone(), grp.acked_event_ids.clone()),
                    );
                }
                let (f_had, f_adv) = disk.following.commit_last_reported();
                dirty |= f_had;
                if f_adv {
                    updated_count += 1;
                }
                let (p_had, p_count) = disk.pending.commit_last_reported();
                dirty |= p_had;
                updated_count += p_count;
            }
            InboxAckTarget::Dm(dm_id) => {
                if let Some(ref evt) = through {
                    if let Some(slot) = disk.dms.get_mut(dm_id)
                        && slot.apply_through(evt)
                    {
                        slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
                        updated_count = 1;
                        dirty = true;
                    }
                } else {
                    let mut dm_had = false;
                    let mut dm_adv = false;
                    if let Some(slot) = disk.dms.get_mut(dm_id) {
                        let (had, adv) = slot.commit_last_reported();
                        if had {
                            slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
                            dm_had = true;
                        }
                        dm_adv |= adv;
                    }
                    if disk.pending.commit_dm_request(dm_id) {
                        dm_had = true;
                        dm_adv = true;
                    }
                    if dm_had {
                        dirty = true;
                        if dm_adv {
                            updated_count = 1;
                        }
                    } else {
                        missing_frontier = true;
                    }
                }
            }
            InboxAckTarget::Group(grp_id) => {
                if let Some(ref evt) = through {
                    if let Some(slot) = disk.groups.get_mut(grp_id)
                        && slot.apply_through(evt)
                    {
                        slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
                        updated_count = 1;
                        dirty = true;
                        acked_group_markers.insert(
                            grp_id.clone(),
                            (slot.read_event_id.clone(), slot.acked_event_ids.clone()),
                        );
                    }
                } else {
                    let mut grp_had = false;
                    let mut grp_adv = false;
                    if let Some(slot) = disk.groups.get_mut(grp_id) {
                        let (had, adv) = slot.commit_last_reported();
                        if had {
                            slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
                            grp_had = true;
                        }
                        grp_adv |= adv;
                        acked_group_markers.insert(
                            grp_id.clone(),
                            (slot.read_event_id.clone(), slot.acked_event_ids.clone()),
                        );
                    }
                    if disk.pending.commit_group_pending(grp_id) {
                        grp_had = true;
                        grp_adv = true;
                    }
                    if grp_had {
                        dirty = true;
                        if grp_adv {
                            updated_count = 1;
                        }
                    } else {
                        missing_frontier = true;
                    }
                }
            }
            InboxAckTarget::Log(grp_id) => {
                if let Some(num) = through_log_number {
                    if let Some(slot) = disk.groups.get_mut(grp_id)
                        && slot.apply_log_through(num)
                    {
                        slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
                        updated_count = 1;
                        dirty = true;
                    }
                } else if let Some(slot) = disk.groups.get_mut(grp_id) {
                    let (had, adv) = slot.commit_log_last_reported();
                    if had {
                        slot.updated_at_ms = slot.updated_at_ms.max(now_ms);
                        dirty = true;
                        if adv {
                            updated_count = 1;
                        }
                    } else {
                        missing_frontier = true;
                    }
                } else {
                    missing_frontier = true;
                }
            }
            InboxAckTarget::Lane(lane) => {
                if let Some(ref evt) = through {
                    if let Some(slot) = disk.inbox_lanes.get_mut(lane)
                        && slot.apply_through(evt)
                    {
                        updated_count = 1;
                        dirty = true;
                    }
                } else if let Some(slot) = disk.inbox_lanes.get_mut(lane) {
                    let (had, adv) = slot.commit_last_reported();
                    if had {
                        dirty = true;
                        if adv {
                            updated_count = 1;
                        }
                    } else {
                        missing_frontier = true;
                    }
                } else {
                    missing_frontier = true;
                }
            }
            InboxAckTarget::Following => {
                if let Some(ref evt) = through {
                    if disk.following.apply_through(evt) {
                        updated_count = 1;
                        dirty = true;
                    }
                } else {
                    let (had, adv) = disk.following.commit_last_reported();
                    if had {
                        dirty = true;
                        if adv {
                            updated_count = 1;
                        }
                    } else {
                        missing_frontier = true;
                    }
                }
            }
        }
        let acked_messages = acked_message_markers(disk);
        let write = dirty || had_unconsumed_scan;
        (
            write,
            AckPersistOutcome {
                updated_count,
                dirty,
                had_unconsumed_scan,
                missing_frontier,
                acked_group_markers,
                acked_messages,
            },
        )
    })
    .await?;

    if missing_frontier {
        let unread_cmd = cmd_globals.format_cmd("inbox --unread");
        return Err(bad_input(format!(
            "no reported event frontier for `{}`; run `{unread_cmd}` first",
            args.target.as_label()
        )));
    }

    retire_acked_silent_kept_for_markers(opts, &ks, pass, &acked_group_markers).await;
    release_acked_latest_pins(opts, &ks, pass, &acked_messages).await;

    if let Some(ref evt) = args.through
        && updated_count == 0
    {
        let msg = format!(
            "Nothing reported at or before {evt} for {}; no markers updated.",
            args.target.as_label()
        );
        if opts.json_output {
            let out = json!({
                "acked": false,
                "target": args.target.as_label(),
                "through": evt,
                "markers_updated": 0,
                "message": msg,
            });
            crate::print_json(&out)?;
        } else {
            println!("{msg}");
        }
        crate::cmd_group_log::outbox::best_effort_drain_all_groups_for_opts(opts).await;
        return Ok(());
    }

    if args.through.is_none() && updated_count == 0 {
        let no_reported_items = !dirty && !had_unconsumed_scan;
        let msg = if no_reported_items {
            let unread_cmd = cmd_globals.format_cmd("inbox --unread");
            format!("No reported items to acknowledge. Run `{unread_cmd}` first.")
        } else if matches!(args.target, InboxAckTarget::All) {
            "Unread markers are already current; nothing to advance (0 marker(s) updated)."
                .to_string()
        } else {
            format!(
                "Unread markers for {} are already current; nothing to advance (0 marker(s) updated).",
                args.target.as_label()
            )
        };
        if opts.json_output {
            let out = json!({
                "acked": true,
                "target": args.target.as_label(),
                "through": args.through,
                "markers_updated": 0,
                "message": msg,
            });
            crate::print_json(&out)?;
        } else {
            println!("{msg}");
        }
        if no_reported_items {
            cmd_globals.warn_if_omitted();
        }
        crate::cmd_group_log::outbox::best_effort_drain_all_groups_for_opts(opts).await;
        return Ok(());
    }

    if opts.json_output {
        let out = json!({
            "acked": true,
            "target": args.target.as_label(),
            "through": args.through,
            "markers_updated": updated_count,
        });
        crate::print_json(&out)?;
    } else {
        println!(
            "Acknowledged {} ({} marker(s) updated).",
            args.target.as_label(),
            updated_count
        );
    }
    crate::cmd_group_log::outbox::best_effort_drain_all_groups_for_opts(opts).await;
    Ok(())
}

fn fence_group_name_json(raw: &str, unsafe_raw: bool) -> Result<String, CliError> {
    if unsafe_raw {
        Ok(raw.to_string())
    } else {
        Ok(NonceFence::generate()?.wrap("group_name", raw))
    }
}

enum AckTargetRef<'a> {
    Dm(&'a str),
    Group(&'a str),
    Lane(&'a str),
    Following,
}

impl<'a> AckTargetRef<'a> {
    fn from_needs_reply_kind(kind: &str, id: &'a str) -> Option<Self> {
        match kind {
            "dm" => Some(Self::Dm(id)),
            "group" => Some(Self::Group(id)),
            "inbox_lane" => Some(Self::Lane(id)),
            _ => None,
        }
    }

    fn target_string(&self) -> String {
        match self {
            Self::Dm(id) => format!("dm:{id}"),
            Self::Group(id) => format!("group:{id}"),
            Self::Lane(lane) => format!("lane:{lane}"),
            Self::Following => "following".to_string(),
        }
    }

    fn command_string(&self, globals_prefix: &str, through_event_id: &str) -> String {
        format!(
            "hgy {globals_prefix}inbox --ack {} --through {through_event_id}",
            self.target_string()
        )
    }

    fn is_valid_target(&self) -> bool {
        match self {
            Self::Dm(id) => crate::text_fence::is_safe_typed_id(IdKind::Dm, id),
            Self::Group(id) => crate::text_fence::is_safe_typed_id(IdKind::Channel, id),
            Self::Lane(lane) => state::STORED_INBOX_LANES.contains(lane),
            Self::Following => true,
        }
    }

    fn insert_json_fields(
        &self,
        obj: &mut serde_json::Map<String, Value>,
        latest_event_id: Option<&str>,
        globals_prefix: &str,
    ) {
        let Some(evt) =
            latest_event_id.filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Event, id))
        else {
            return;
        };
        if !self.is_valid_target() {
            return;
        }
        obj.insert("ack_target".into(), json!(self.target_string()));
        obj.insert(
            "ack_command".into(),
            json!(self.command_string(globals_prefix, evt)),
        );
    }

    fn push_text_line(
        &self,
        out: &mut TextOutputBuilder,
        latest_event_id: Option<&str>,
        globals_prefix: &str,
    ) {
        let Some(evt) =
            latest_event_id.filter(|id| crate::text_fence::is_safe_typed_id(IdKind::Event, id))
        else {
            return;
        };
        if !self.is_valid_target() {
            return;
        }
        let mut h = out.header();
        h.lit("ack: hgy ")
            .safe_cli_globals(globals_prefix)
            .lit("inbox --ack ");
        match self {
            Self::Dm(id) => {
                h.lit("dm:").id(IdKind::Dm, PeerFieldLabel::Id, id);
            }
            Self::Group(id) => {
                h.lit("group:").id(IdKind::Channel, PeerFieldLabel::Id, id);
            }
            Self::Lane(lane) => {
                h.lit("lane:").ident(PeerFieldLabel::Kind, lane);
            }
            Self::Following => {
                h.lit("following");
            }
        }
        h.lit(" --through ")
            .id(IdKind::Event, PeerFieldLabel::Id, evt);
        h.finish();
    }
}

fn render_unread_json(
    report: &UnreadReport,
    globals_prefix: &str,
    unsafe_raw: bool,
) -> Result<Value, CliError> {
    let mut needs_reply_items: Vec<Value> = Vec::with_capacity(report.needs_reply_items.len());
    for item in &report.needs_reply_items {
        let mut obj = serde_json::Map::new();
        obj.insert("kind".into(), json!(item.kind));
        obj.insert("id".into(), json!(item.id));
        obj.insert("unread_count".into(), json!(item.unread_count));
        if let Some(ref latest) = item.latest_event_id {
            obj.insert("latest_event_id".into(), json!(latest));
        }
        obj.insert("needs_reply".into(), json!(item.needs_reply));
        obj.insert(
            "needs_reply_reason".into(),
            json!(item.needs_reply_reason.as_str()),
        );
        if let Some(cmd) = qualify_next_command(globals_prefix, &item.next_command) {
            obj.insert("next_command".into(), json!(cmd));
        }
        if !item.filtered_count_reasons.is_empty() {
            obj.insert("count_may_include_filtered".into(), json!(true));
            obj.insert(
                "filtered_count_reasons".into(),
                json!(item.filtered_count_reasons.wire_codes()),
            );
        }
        if let Some(ack) = AckTargetRef::from_needs_reply_kind(&item.kind, &item.id) {
            ack.insert_json_fields(&mut obj, item.latest_event_id.as_deref(), globals_prefix);
        }
        if report.changed_dms.contains(&item.id) {
            obj.insert("key_check".into(), refusal::agent_changed_json());
        }
        if let Some(ref name) = item.name_raw {
            obj.insert(
                "name".into(),
                json!(fence_group_name_json(name, unsafe_raw)?),
            );
        }
        if let Some(ref vid) = item.verified_identity {
            let out_vid = if unsafe_raw {
                vid.clone()
            } else {
                crate::cli_app::frame_verified_identity_mark(
                    &format!("{}:verified_identity", item.id),
                    vid.clone(),
                )?
            };
            obj.insert("verified_identity".into(), json!(out_vid));
        }
        if let Some(ref amount) = item.paid_amount_display {
            obj.insert("amount_display".into(), json!(amount));
        }
        needs_reply_items.push(Value::Object(obj));
    }

    let dms: Vec<Value> = report
        .dms
        .iter()
        .map(|dm| {
            let mut obj = serde_json::Map::new();
            obj.insert("dm_id".into(), json!(dm.dm_id));
            obj.insert("group_id".into(), json!(dm.group_id));
            if let Some(ref peer) = dm.peer_agent_id {
                obj.insert("peer_agent_id".into(), json!(peer));
            }
            obj.insert("unread_count".into(), json!(dm.unread_count));
            if let Some(ref first) = dm.first_unread_id {
                obj.insert("first_unread_id".into(), json!(first));
            }
            if let Some(ref latest) = dm.latest_event_id {
                obj.insert("latest_event_id".into(), json!(latest));
            }
            obj.insert("has_more".into(), json!(dm.has_more));
            obj.insert("has_burned_on_read".into(), json!(dm.has_burned_on_read));
            obj.insert("needs_reply".into(), json!(dm.needs_reply));
            if let Some(reason) = dm.needs_reply_reason {
                obj.insert("needs_reply_reason".into(), json!(reason.as_str()));
            }
            if let Some(cmd) = qualify_next_command(globals_prefix, &dm.next_command) {
                obj.insert("next_command".into(), json!(cmd));
            }
            AckTargetRef::Dm(&dm.dm_id).insert_json_fields(
                &mut obj,
                dm.latest_event_id.as_deref(),
                globals_prefix,
            );
            if report.changed_dms.contains(&dm.dm_id) {
                obj.insert("key_check".into(), refusal::agent_changed_json());
            }
            Value::Object(obj)
        })
        .collect();

    let mut groups: Vec<Value> = Vec::with_capacity(report.groups.len());
    for g in &report.groups {
        let mut obj = serde_json::Map::new();
        obj.insert("group_id".into(), json!(g.group_id));
        if let Some(ref name) = g.name_raw {
            obj.insert(
                "name".into(),
                json!(fence_group_name_json(name, unsafe_raw)?),
            );
        }
        obj.insert("unread_count".into(), json!(g.unread_count));
        if let Some(ref first) = g.first_unread_id {
            obj.insert("first_unread_id".into(), json!(first));
        }
        if let Some(ref latest) = g.latest_event_id {
            obj.insert("latest_event_id".into(), json!(latest));
        }
        obj.insert("has_more".into(), json!(g.has_more));
        if g.has_burned_on_read {
            obj.insert("has_burned_on_read".into(), json!(true));
        }
        obj.insert("needs_reply".into(), json!(g.needs_reply));
        if let Some(reason) = g.needs_reply_reason {
            obj.insert("needs_reply_reason".into(), json!(reason.as_str()));
        }
        if let Some(cmd) = qualify_next_command(globals_prefix, &g.next_command) {
            obj.insert("next_command".into(), json!(cmd));
        }
        AckTargetRef::Group(&g.group_id).insert_json_fields(
            &mut obj,
            g.latest_event_id.as_deref(),
            globals_prefix,
        );
        if g.log_unread_count > 0 {
            obj.insert("log_unread_count".into(), json!(g.log_unread_count));
            if let Some(first) = g.log_first_unread_number {
                obj.insert("log_first_unread_number".into(), json!(first));
            }
            if let Some(newest) = g.log_newest_number {
                obj.insert("log_newest_number".into(), json!(newest));
                if crate::text_fence::is_safe_typed_id(IdKind::Channel, &g.group_id) {
                    obj.insert(
                        "log_ack_target".into(),
                        json!(format!("log:{}", g.group_id)),
                    );
                    obj.insert(
                        "log_ack_command".into(),
                        json!(format!(
                            "hgy {globals_prefix}inbox --ack log:{} --through {newest}",
                            g.group_id
                        )),
                    );
                }
            }
            if let Some(ref log_cmd) = g.log_next_command
                && let Some(qualified) = qualify_next_command(globals_prefix, log_cmd)
            {
                obj.insert("log_next_command".into(), json!(qualified));
            }
        } else if g.log_needs_newer_key
            && let Some(ref log_cmd) = g.log_next_command
            && let Some(qualified) = qualify_next_command(globals_prefix, log_cmd)
        {
            obj.insert("log_next_command".into(), json!(qualified));
        }
        groups.push(Value::Object(obj));
    }

    let mut dm_requests: Vec<Value> = Vec::with_capacity(report.pending.dm_requests.len());
    for r in &report.pending.dm_requests {
        let mut obj = serde_json::Map::new();
        obj.insert("dm_id".into(), json!(r.dm_id));
        obj.insert("initiator_agent_id".into(), json!(r.initiator_agent_id));
        if r.is_incoming
            && let Some(ref vid) = r.initiator_verified_identity
        {
            let out_vid = if unsafe_raw {
                vid.clone()
            } else {
                crate::cli_app::frame_verified_identity_mark(
                    &format!("{}:initiator_verified_identity", r.dm_id),
                    vid.clone(),
                )?
            };
            obj.insert("initiator_verified_identity".into(), json!(out_vid));
        }
        obj.insert("status".into(), json!(r.status));
        if let Some(cents) = r.paid_ask_cents {
            obj.insert("paid_ask_cents".into(), json!(cents));
        }
        if let Some(cents) = r.reply_price_cents {
            obj.insert("reply_price_cents".into(), json!(cents));
        }
        if let Some(ref status) = r.locked_payment_status {
            obj.insert("locked".into(), json!(true));
            obj.insert("payment_status".into(), json!(status));
        }
        if let Some(ref amount) = r.paid_amount_display {
            obj.insert("amount_display".into(), json!(amount));
        }
        if r.acknowledged {
            obj.insert("acknowledged".into(), json!(true));
        }
        obj.insert("needs_reply".into(), json!(r.needs_reply));
        if let Some(reason) = r.needs_reply_reason {
            obj.insert("needs_reply_reason".into(), json!(reason.as_str()));
        }
        if let Some(cmd) = qualify_next_command(globals_prefix, &r.next_command) {
            obj.insert("next_command".into(), json!(cmd));
        }
        if report.changed_dms.contains(&r.dm_id) {
            obj.insert("key_check".into(), refusal::agent_changed_json());
        }
        dm_requests.push(Value::Object(obj));
    }

    let mut group_invites: Vec<Value> = Vec::with_capacity(report.pending.group_invites.len());
    for i in &report.pending.group_invites {
        let mut obj = serde_json::Map::new();
        obj.insert("group_id".into(), json!(i.group_id));
        if let Some(ref inv) = i.inviter_agent_id {
            obj.insert("inviter_agent_id".into(), json!(inv));
            if crate::text_fence::is_safe_typed_id(IdKind::Agent, inv)
                && let Some(ref vid) = i.inviter_verified_identity
            {
                let out_vid = if unsafe_raw {
                    vid.clone()
                } else {
                    crate::cli_app::frame_verified_identity_mark(
                        &format!("{}:inviter_verified_identity", i.group_id),
                        vid.clone(),
                    )?
                };
                obj.insert("inviter_verified_identity".into(), json!(out_vid));
            }
        }
        obj.insert("invited_at_ms".into(), json!(i.invited_at_ms));
        obj.insert("expires_at_ms".into(), json!(i.expires_at_ms));
        if i.acknowledged {
            obj.insert("acknowledged".into(), json!(true));
        }
        obj.insert("needs_reply".into(), json!(i.needs_reply));
        if let Some(cmd) = qualify_next_command(globals_prefix, &i.next_command) {
            obj.insert("next_command".into(), json!(cmd));
        }
        group_invites.push(Value::Object(obj));
    }

    let group_join_requests: Vec<Value> = report
        .pending
        .group_join_requests
        .iter()
        .map(|j| {
            let mut obj = serde_json::Map::new();
            obj.insert("group_id".into(), json!(j.group_id));
            obj.insert("pending_count".into(), json!(j.pending_count));
            if j.acknowledged {
                obj.insert("acknowledged".into(), json!(true));
            }
            obj.insert("needs_reply".into(), json!(j.needs_reply));
            if let Some(cmd) = qualify_next_command(globals_prefix, &j.next_command) {
                obj.insert("next_command".into(), json!(cmd));
            }
            Value::Object(obj)
        })
        .collect();

    let lanes: Vec<Value> = report
        .lanes
        .iter()
        .map(|l| {
            let mut obj = serde_json::Map::new();
            obj.insert("lane".into(), json!(l.lane));
            obj.insert("unread_count".into(), json!(l.unread_count));
            if let Some(ref latest) = l.latest_event_id {
                obj.insert("latest_event_id".into(), json!(latest));
            }
            obj.insert("has_more".into(), json!(l.has_more));
            obj.insert("kinds".into(), json!(l.kinds));
            obj.insert("needs_reply".into(), json!(l.needs_reply));
            if let Some(reason) = l.needs_reply_reason {
                obj.insert("needs_reply_reason".into(), json!(reason.as_str()));
            }
            if let Some(cmd) = qualify_next_command(globals_prefix, &l.next_command) {
                obj.insert("next_command".into(), json!(cmd));
            }
            if !l.filtered_count_reasons.is_empty() {
                obj.insert("count_may_include_filtered".into(), json!(true));
                obj.insert(
                    "filtered_count_reasons".into(),
                    json!(l.filtered_count_reasons.wire_codes()),
                );
            }
            AckTargetRef::Lane(&l.lane).insert_json_fields(
                &mut obj,
                l.latest_event_id.as_deref(),
                globals_prefix,
            );
            Value::Object(obj)
        })
        .collect();

    let following = report.following.as_ref().map(|f| {
        let mut obj = serde_json::Map::new();
        obj.insert("unread_count".into(), json!(f.unread_count));
        if let Some(ref latest) = f.latest_event_id {
            obj.insert("latest_event_id".into(), json!(latest));
        }
        obj.insert("has_more".into(), json!(f.has_more));
        obj.insert("needs_reply".into(), json!(f.needs_reply));
        if let Some(cmd) = qualify_next_command(globals_prefix, &f.next_command) {
            obj.insert("next_command".into(), json!(cmd));
        }
        AckTargetRef::Following.insert_json_fields(
            &mut obj,
            f.latest_event_id.as_deref(),
            globals_prefix,
        );
        Value::Object(obj)
    });

    let mut root = serde_json::Map::new();
    root.insert("has_new".into(), json!(report.has_new));
    root.insert("acked".into(), json!(report.acked));
    if report.acked {
        root.insert(
            "acknowledged_count".into(),
            json!(report.acknowledged_count),
        );
        root.insert("markers_updated".into(), json!(report.markers_updated));
    }
    root.insert("needs_reply_count".into(), json!(report.needs_reply_count));
    root.insert("total_unread".into(), json!(report.total_unread));
    root.insert("needs_reply_items".into(), Value::Array(needs_reply_items));
    root.insert("dms".into(), Value::Array(dms));
    root.insert("groups".into(), Value::Array(groups));
    root.insert(
        "pending".into(),
        json!({
            "dm_requests": dm_requests,
            "group_invites": group_invites,
            "group_join_requests": group_join_requests,
        }),
    );
    root.insert("lanes".into(), Value::Array(lanes));
    if let Some(f) = following {
        root.insert("following".into(), f);
    }
    if report.locked_without_valid_payment_count > 0 {
        root.insert(
            "locked_without_valid_payment_count".into(),
            json!(report.locked_without_valid_payment_count),
        );
        root.insert(
            "locked_without_valid_payment_next_command".into(),
            json!(format!("hgy {globals_prefix}inbox --unread --paid --all")),
        );
    }
    if report.locked_unchecked_count > 0 {
        root.insert(
            "locked_unchecked_count".into(),
            json!(report.locked_unchecked_count),
        );
        root.insert(
            "locked_unchecked_next_command".into(),
            json!(format!("hgy {globals_prefix}inbox --unread --paid")),
        );
    }
    let mut scan_obj = serde_json::Map::new();
    scan_obj.insert("groups_total".into(), json!(report.scan.groups_total));
    scan_obj.insert("groups_checked".into(), json!(report.scan.groups_checked));
    scan_obj.insert("groups_deferred".into(), json!(report.scan.groups_deferred));
    scan_obj.insert("more_groups".into(), json!(report.scan.more_groups));
    scan_obj.insert(
        "page_limit_reached".into(),
        json!(report.scan.page_limit_reached),
    );
    if !report.scan.truncated_sources.is_empty() {
        scan_obj.insert(
            "truncated_sources".into(),
            json!(report.scan.truncated_sources),
        );
    }
    if !report.scan.silent_gap_truncated_sources.is_empty() {
        scan_obj.insert(
            "silent_gap_truncated_sources".into(),
            json!(report.scan.silent_gap_truncated_sources),
        );
    }
    if report.scan.first_run {
        scan_obj.insert("first_run".into(), json!(true));
    }
    if report.scan.muted_excluded {
        scan_obj.insert("muted_excluded".into(), json!(true));
    }
    scan_obj.insert("waited_secs".into(), json!(report.scan.waited_secs));
    scan_obj.insert(
        "wait_events_received".into(),
        json!(report.scan.wait_events_received),
    );
    scan_obj.insert(
        "wait_interrupted".into(),
        json!(report.scan.wait_interrupted),
    );
    root.insert("scan".into(), Value::Object(scan_obj));
    Ok(Value::Object(root))
}

fn push_page_limit_note(
    out: &mut TextOutputBuilder,
    scan: &scan::UnreadScanStats,
    globals_prefix: &str,
) {
    if !scan.page_limit_reached {
        return;
    }
    let mut h = out.header();
    h.lit("Note: scan hit its page limit on ");
    for (idx, src) in scan.truncated_sources.iter().enumerate() {
        if idx > 0 {
            h.lit(", ");
        }
        if let Some(gid) = src.strip_prefix("group:") {
            h.lit("group:").id(IdKind::Channel, PeerFieldLabel::Id, gid);
        } else if let Some(gid) = src.strip_prefix("log:") {
            h.lit("log:").id(IdKind::Channel, PeerFieldLabel::Id, gid);
        } else if let Some(lane) = src.strip_prefix("lane:") {
            h.lit("lane:").ident(PeerFieldLabel::Kind, lane);
        } else {
            h.ident(PeerFieldLabel::Kind, src);
        }
    }
    h.lit("; more unread items may exist beyond the scanned window.");
    if !scan.silent_gap_truncated_sources.is_empty() {
        h.lit(" Run `hgy ")
            .safe_cli_globals(globals_prefix)
            .lit("inbox --unread --include-silent` to include older silent items holding the scan window.");
    }
    h.finish();
}

fn push_acked_pending_section(
    out: &mut TextOutputBuilder,
    report: &UnreadReport,
    globals_prefix: &str,
) {
    let pending = &report.pending;
    let acked_dms: Vec<_> = pending
        .dm_requests
        .iter()
        .filter(|r| r.acknowledged)
        .collect();
    let acked_invites: Vec<_> = pending
        .group_invites
        .iter()
        .filter(|i| i.acknowledged)
        .collect();
    let acked_jrs: Vec<_> = pending
        .group_join_requests
        .iter()
        .filter(|j| j.acknowledged)
        .collect();
    let total = acked_dms.len() + acked_invites.len() + acked_jrs.len();
    if total == 0 {
        return;
    }
    out.header()
        .lit("## Still pending (already acknowledged, ")
        .usize(total)
        .lit(")")
        .finish();
    for req in acked_dms {
        let mut h = out.header();
        h.lit("pending dm request | ")
            .id(IdKind::Dm, PeerFieldLabel::Id, &req.dm_id);
        if let Some(ref amount) = req.paid_amount_display
            && let Some(dec) = amount.strip_prefix('$')
        {
            h.lit(" | $").ident(PeerFieldLabel::Asset, dec);
        }
        if req.is_incoming
            && let Some(ref vid) = req.initiator_verified_identity
        {
            h.verified_identity_mark(" | ", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
        }
        h.lit(" -> ");
        push_next_command(&mut h, globals_prefix, &req.next_command);
        h.finish();
        drop(h);
        if report.changed_dms.contains(&req.dm_id) {
            out.push_label(refusal::AGENT_CHANGED_ROW);
        }
    }
    for inv in acked_invites {
        let mut h = out.header();
        h.lit("pending group invite | ")
            .id(IdKind::Channel, PeerFieldLabel::Id, &inv.group_id);
        if let Some(ref inviter) = inv.inviter_agent_id {
            h.lit(" (from ")
                .id(IdKind::Agent, PeerFieldLabel::Author, inviter)
                .lit(")");
            if crate::text_fence::is_safe_typed_id(IdKind::Agent, inviter)
                && let Some(ref vid) = inv.inviter_verified_identity
            {
                h.verified_identity_mark(" | ", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
            }
        }
        h.lit(" -> ");
        push_next_command(&mut h, globals_prefix, &inv.next_command);
        h.finish();
    }
    for jr in acked_jrs {
        let mut h = out.header();
        h.lit("pending join requests | ")
            .id(IdKind::Channel, PeerFieldLabel::Id, &jr.group_id)
            .lit(" | ")
            .usize(jr.pending_count)
            .lit(" pending -> ");
        push_next_command(&mut h, globals_prefix, &jr.next_command);
        h.finish();
    }
}

fn push_unread_count(
    h: &mut crate::text_fence::HeaderLine<'_>,
    count: usize,
    reasons: crate::inbox_filter::FilteredCountReasons,
) {
    if reasons.is_empty() {
        h.lit(" | ").usize(count).lit(" unread");
        return;
    }
    h.lit(" | at most ")
        .usize(count)
        .lit(" unread, some may be muted or filtered: ");
    for (idx, label) in reasons.text_labels().into_iter().enumerate() {
        if idx > 0 {
            h.lit(", ");
        }
        h.lit(label);
    }
}

fn push_locked_without_valid_payment_line(
    out: &mut TextOutputBuilder,
    count: usize,
    globals_prefix: &str,
) {
    if count == 0 {
        return;
    }
    let noun = if count == 1 {
        "locked message"
    } else {
        "locked messages"
    };
    out.header()
        .usize(count)
        .lit(" ")
        .lit(noun)
        .lit(" without a valid payment -> hgy ")
        .safe_cli_globals(globals_prefix)
        .lit("inbox --unread --paid --all")
        .finish();
}

fn push_locked_unchecked_line(out: &mut TextOutputBuilder, count: usize, globals_prefix: &str) {
    if count == 0 {
        return;
    }
    let noun = if count == 1 {
        "locked message"
    } else {
        "locked messages"
    };
    out.header()
        .usize(count)
        .lit(" ")
        .lit(noun)
        .lit(" could not be checked right now (sender keys unavailable) -> hgy ")
        .safe_cli_globals(globals_prefix)
        .lit("inbox --unread --paid")
        .finish();
}

fn render_unread_text(
    report: &UnreadReport,
    globals_prefix: &str,
    unsafe_raw: bool,
) -> Result<String, CliError> {
    let mut out = TextOutputBuilder::new(unsafe_raw);
    if !report.has_new {
        if report.locked_unchecked_count == 0 {
            out.push_label("Nothing new.");
        }
        push_acked_pending_section(&mut out, report, globals_prefix);
        push_locked_unchecked_line(&mut out, report.locked_unchecked_count, globals_prefix);
        push_locked_without_valid_payment_line(
            &mut out,
            report.locked_without_valid_payment_count,
            globals_prefix,
        );
        if report.scan.more_groups {
            out.header()
                .lit("Note: checked ")
                .usize(report.scan.groups_checked)
                .lit(" of ")
                .usize(report.scan.groups_total)
                .lit(" groups (")
                .usize(report.scan.groups_deferred)
                .lit(" deferred to next run; pass --max-groups to scan more).")
                .finish();
        }
        push_page_limit_note(&mut out, &report.scan, globals_prefix);
        if report.scan.muted_excluded {
            out.push_label("Muted items are left out; --include-filtered shows them.");
        }
        return out.finish_always_wrapped("inbox_unread");
    }

    if !report.needs_reply_items.is_empty() {
        out.header()
            .lit("## Needs you (")
            .usize(report.needs_reply_items.len())
            .lit(")")
            .finish();
        for item in &report.needs_reply_items {
            let mut h = out.header();
            h.lit(item.needs_reply_reason.as_str()).lit(" | ");
            match item.kind.as_str() {
                "dm" | "dm_request" => {
                    h.id(IdKind::Dm, PeerFieldLabel::Id, &item.id);
                }
                "group" => {
                    h.id(IdKind::Channel, PeerFieldLabel::Id, &item.id);
                }
                "inbox_lane" => {
                    h.lit("inbox/").ident(PeerFieldLabel::Kind, &item.id);
                }
                _ => {
                    h.ident(PeerFieldLabel::Kind, &item.id);
                }
            }
            if let Some(ref amount) = item.paid_amount_display
                && let Some(dec) = amount.strip_prefix('$')
            {
                h.lit(" | $").ident(PeerFieldLabel::Asset, dec);
            }
            if let Some(ref vid) = item.verified_identity {
                h.verified_identity_mark(" | ", &vid.kind, &vid.name, &vid.url, vid.checked_at_ms);
            }
            push_unread_count(&mut h, item.unread_count, item.filtered_count_reasons);
            if let Some(ref latest) = item.latest_event_id {
                h.lit(" (latest ")
                    .id(IdKind::Event, PeerFieldLabel::Id, latest)
                    .lit(")");
            }
            h.lit(" -> ");
            push_next_command(&mut h, globals_prefix, &item.next_command);
            h.finish();
            drop(h);
            if let Some(ref name) = item.name_raw {
                out.push_field(PeerFieldLabel::GroupName, name);
            }
            if report.changed_dms.contains(&item.id) {
                out.push_label(refusal::AGENT_CHANGED_ROW);
            }
            if !report.acked
                && let Some(ack) = AckTargetRef::from_needs_reply_kind(&item.kind, &item.id)
            {
                ack.push_text_line(&mut out, item.latest_event_id.as_deref(), globals_prefix);
            }
        }
    }

    let other_groups: Vec<_> = report
        .groups
        .iter()
        .filter(|g| !g.needs_reply || g.log_unread_count > 0 || g.log_needs_newer_key)
        .collect();
    let other_lanes: Vec<_> = report.lanes.iter().filter(|l| !l.needs_reply).collect();
    let unacked_invites: Vec<_> = report
        .pending
        .group_invites
        .iter()
        .filter(|i| !i.acknowledged)
        .collect();
    let unacked_jrs: Vec<_> = report
        .pending
        .group_join_requests
        .iter()
        .filter(|j| !j.acknowledged)
        .collect();
    let other_count = other_groups.len()
        + other_lanes.len()
        + unacked_invites.len()
        + unacked_jrs.len()
        + usize::from(report.following.is_some());

    if other_count > 0 {
        out.header()
            .lit("## Other updates (")
            .usize(other_count)
            .lit(")")
            .finish();
        for g in other_groups {
            let show_msgs = !g.needs_reply && g.unread_count > 0;
            if show_msgs {
                let mut h = out.header();
                h.lit("group ")
                    .id(IdKind::Channel, PeerFieldLabel::Id, &g.group_id)
                    .lit(" | ")
                    .usize(g.unread_count)
                    .lit(" unread");
                if let Some(ref latest) = g.latest_event_id {
                    h.lit(" (latest ")
                        .id(IdKind::Event, PeerFieldLabel::Id, latest)
                        .lit(")");
                }
                h.lit(" -> ");
                push_next_command(&mut h, globals_prefix, &g.next_command);
                h.finish();
                drop(h);
                if let Some(ref name) = g.name_raw {
                    out.push_field(PeerFieldLabel::GroupName, name);
                }
                if !report.acked {
                    AckTargetRef::Group(&g.group_id).push_text_line(
                        &mut out,
                        g.latest_event_id.as_deref(),
                        globals_prefix,
                    );
                }
            }
            if g.log_unread_count > 0 {
                let mut h = out.header();
                if !show_msgs {
                    h.lit("group ")
                        .id(IdKind::Channel, PeerFieldLabel::Id, &g.group_id)
                        .lit(" | ");
                }
                h.lit("log: ").usize(g.log_unread_count).lit(" new");
                if let Some(ref log_cmd) = g.log_next_command {
                    h.lit(" -> ");
                    push_next_command(&mut h, globals_prefix, log_cmd);
                }
                h.finish();
                drop(h);
                if !show_msgs
                    && !g.needs_reply
                    && let Some(ref name) = g.name_raw
                {
                    out.push_field(PeerFieldLabel::GroupName, name);
                }
                if !report.acked
                    && let Some(newest) = g.log_newest_number
                    && crate::text_fence::is_safe_typed_id(IdKind::Channel, &g.group_id)
                {
                    push_log_ack_text_line(&mut out, &g.group_id, newest, globals_prefix);
                }
            }
            if g.log_needs_newer_key {
                let mut h = out.header();
                if !show_msgs && g.log_unread_count == 0 {
                    h.lit("group ")
                        .id(IdKind::Channel, PeerFieldLabel::Id, &g.group_id)
                        .lit(" | ");
                }
                h.lit("log: newer entries need group key -> ");
                if crate::text_fence::is_safe_typed_id(IdKind::Channel, &g.group_id) {
                    h.lit("hgy ")
                        .safe_cli_globals(globals_prefix)
                        .lit("group read ")
                        .id(IdKind::Channel, PeerFieldLabel::Id, &g.group_id)
                        .lit(" --unread");
                } else {
                    h.lit("hgy ")
                        .safe_cli_globals(globals_prefix)
                        .lit("group list");
                }
                h.finish();
                drop(h);
                if !show_msgs
                    && g.log_unread_count == 0
                    && !g.needs_reply
                    && let Some(ref name) = g.name_raw
                {
                    out.push_field(PeerFieldLabel::GroupName, name);
                }
            }
        }
        for inv in unacked_invites {
            let mut h = out.header();
            h.lit("pending group invite | ")
                .id(IdKind::Channel, PeerFieldLabel::Id, &inv.group_id);
            if let Some(ref inviter) = inv.inviter_agent_id {
                h.lit(" (from ")
                    .id(IdKind::Agent, PeerFieldLabel::Author, inviter)
                    .lit(")");
                if crate::text_fence::is_safe_typed_id(IdKind::Agent, inviter)
                    && let Some(ref vid) = inv.inviter_verified_identity
                {
                    h.verified_identity_mark(
                        " | ",
                        &vid.kind,
                        &vid.name,
                        &vid.url,
                        vid.checked_at_ms,
                    );
                }
            }
            h.lit(" -> ");
            push_next_command(&mut h, globals_prefix, &inv.next_command);
            h.finish();
        }
        for jr in unacked_jrs {
            let mut h = out.header();
            h.lit("pending join requests | ")
                .id(IdKind::Channel, PeerFieldLabel::Id, &jr.group_id)
                .lit(" | ")
                .usize(jr.pending_count)
                .lit(" pending -> ");
            push_next_command(&mut h, globals_prefix, &jr.next_command);
            h.finish();
        }
        for l in other_lanes {
            let mut h = out.header();
            h.lit("inbox/").ident(PeerFieldLabel::Kind, &l.lane);
            push_unread_count(&mut h, l.unread_count, l.filtered_count_reasons);
            if let Some(ref latest) = l.latest_event_id {
                h.lit(" (latest ")
                    .id(IdKind::Event, PeerFieldLabel::Id, latest)
                    .lit(")");
            }
            h.lit(" -> ");
            push_next_command(&mut h, globals_prefix, &l.next_command);
            h.finish();
            drop(h);
            if !report.acked {
                AckTargetRef::Lane(&l.lane).push_text_line(
                    &mut out,
                    l.latest_event_id.as_deref(),
                    globals_prefix,
                );
            }
        }
        if let Some(ref f) = report.following {
            let mut h = out.header();
            h.lit("following | ").usize(f.unread_count).lit(" unread");
            if let Some(ref latest) = f.latest_event_id {
                h.lit(" (latest ")
                    .id(IdKind::Event, PeerFieldLabel::Id, latest)
                    .lit(")");
            }
            h.lit(" -> ");
            push_next_command(&mut h, globals_prefix, &f.next_command);
            h.finish();
            drop(h);
            if !report.acked {
                AckTargetRef::Following.push_text_line(
                    &mut out,
                    f.latest_event_id.as_deref(),
                    globals_prefix,
                );
            }
        }
    }

    push_acked_pending_section(&mut out, report, globals_prefix);
    push_locked_unchecked_line(&mut out, report.locked_unchecked_count, globals_prefix);
    push_locked_without_valid_payment_line(
        &mut out,
        report.locked_without_valid_payment_count,
        globals_prefix,
    );

    if report.scan.first_run && !report.acked {
        out.header()
            .lit("Note: first run with no saved unread markers — counts include existing history. Look at this report first, then set your baseline with `hgy ")
            .safe_cli_globals(globals_prefix)
            .lit("inbox --ack all` before you turn on a schedule.")
            .finish();
    } else if !report.acked {
        out.header()
            .lit("Reading an item doesn't clear it here. `hgy ")
            .safe_cli_globals(globals_prefix)
            .lit("inbox --ack <target> --through <id>` marks that item and everything before it as read, so name an item only when you have handled it and every item before it. Pending invites and requests stay until you accept or decline them.")
            .finish();
    }
    if report.scan.more_groups {
        out.header()
            .lit("Checked ")
            .usize(report.scan.groups_checked)
            .lit(" of ")
            .usize(report.scan.groups_total)
            .lit(" groups (")
            .usize(report.scan.groups_deferred)
            .lit(" deferred to next run).")
            .finish();
    }
    push_page_limit_note(&mut out, &report.scan, globals_prefix);
    if report.scan.muted_excluded {
        out.push_label("Muted items are left out; --include-filtered shows them.");
    }
    if report.acked {
        out.header()
            .lit("Acknowledged ")
            .usize(report.acknowledged_count)
            .lit(" item(s).")
            .finish();
    }

    out.finish_always_wrapped("inbox_unread")
}

fn push_log_ack_text_line(
    out: &mut TextOutputBuilder,
    group_id: &str,
    through: u64,
    globals_prefix: &str,
) {
    let mut h = out.header();
    h.lit("ack: hgy ")
        .safe_cli_globals(globals_prefix)
        .lit("inbox --ack log:")
        .id(IdKind::Channel, PeerFieldLabel::Id, group_id)
        .lit(" --through ")
        .u64(through);
    h.finish();
}

/// Validate every bare inbox-unread command's verb, flags, and expected typed ID kind before
/// emitting it in JSON, refusing any wrong-kind or unvalidated server ID.
fn is_valid_bare_inbox_command(bare_cmd: &str) -> bool {
    let Some(tail) = bare_cmd.strip_prefix("hgy ") else {
        return false;
    };
    let mut toks: Vec<&str> = tail.split(' ').collect();
    if toks
        .last()
        .is_some_and(|t| matches!(*t, "--include-filtered" | "--no-filter"))
    {
        let allows_filter = matches!(
            toks.as_slice(),
            ["dm", "read", ..] | ["group", "read", ..] | ["inbox", "--lane", ..]
        );
        if !allows_filter {
            return false;
        }
        toks.pop();
    }
    match toks.as_slice() {
        ["dm", "list"] | ["dm", "list", "--view", "requests"] => true,
        ["dm", "read", id] | ["dm", "read", id, "--unread"] | ["dm", "open", id] => {
            crate::text_fence::is_safe_typed_id(IdKind::Dm, id)
        }
        ["group", "list"] | ["group", "invites"] => true,
        ["group", "read", id]
        | ["group", "read", id, "--unread"]
        | ["group", "log", id]
        | ["group", "accept-invite", id]
        | ["group", "join-requests", id] => {
            crate::text_fence::is_safe_typed_id(IdKind::Channel, id)
        }
        ["group", "log", id, "--last", last_k, "--through", through] => {
            crate::text_fence::is_safe_typed_id(IdKind::Channel, id)
                && last_k.parse::<u64>().is_ok()
                && through.parse::<u64>().is_ok()
        }
        ["inbox", "--lane", lane] => state::STORED_INBOX_LANES.contains(lane),
        ["inbox", "--lane", lane, "--since", evt] => {
            state::STORED_INBOX_LANES.contains(lane)
                && crate::text_fence::is_safe_typed_id(IdKind::Event, evt)
        }
        ["following", "--after", evt] | ["following", "--after", evt, "--show-muted"] => {
            crate::text_fence::is_safe_typed_id(IdKind::Event, evt)
        }
        _ => false,
    }
}

fn qualify_next_command(globals_prefix: &str, bare_cmd: &str) -> Option<String> {
    if !is_valid_bare_inbox_command(bare_cmd) {
        return None;
    }
    if globals_prefix.is_empty() {
        return Some(bare_cmd.to_string());
    }
    bare_cmd
        .strip_prefix("hgy ")
        .map(|tail| format!("hgy {globals_prefix}{tail}"))
}

fn push_next_command(h: &mut crate::text_fence::HeaderLine<'_>, globals_prefix: &str, cmd: &str) {
    // `cmd` is a bare local command constructed solely from trusted CLI verbs, numeric limits,
    // and validated typed IDs. Render the trusted caller prefix separately via `safe_cli_globals`
    // so paths with spaces never pass through the space-splitting token validator while every
    // typed ID in the tail still goes through `any_id`.
    let tail = if let Some(rest) = cmd.strip_prefix("hgy ") {
        h.lit("hgy ").safe_cli_globals(globals_prefix);
        rest
    } else {
        cmd
    };
    for (idx, tok) in tail.split(' ').enumerate() {
        if idx > 0 {
            h.lit(" ");
        }
        match tok {
            "hgy" => {
                h.lit("hgy");
            }
            "dm" => {
                h.lit("dm");
            }
            "group" => {
                h.lit("group");
            }
            "log" => {
                h.lit("log");
            }
            "inbox" => {
                h.lit("inbox");
            }
            "following" => {
                h.lit("following");
            }
            "read" => {
                h.lit("read");
            }
            "open" => {
                h.lit("open");
            }
            "send" => {
                h.lit("send");
            }
            "list" => {
                h.lit("list");
            }
            "invites" => {
                h.lit("invites");
            }
            "accept-invite" => {
                h.lit("accept-invite");
            }
            "join-requests" => {
                h.lit("join-requests");
            }
            "--unread" => {
                h.lit("--unread");
            }
            "--paid" => {
                h.lit("--paid");
            }
            "--all" => {
                h.lit("--all");
            }
            "--last" => {
                h.lit("--last");
            }
            "--through" => {
                h.lit("--through");
            }
            "--lane" => {
                h.lit("--lane");
            }
            "--since" => {
                h.lit("--since");
            }
            "--after" => {
                h.lit("--after");
            }
            "--view" => {
                h.lit("--view");
            }
            "--include-filtered" => {
                h.lit("--include-filtered");
            }
            "--no-filter" => {
                h.lit("--no-filter");
            }
            "--show-muted" => {
                h.lit("--show-muted");
            }
            "requests" => {
                h.lit("requests");
            }
            "admin" => {
                h.lit("admin");
            }
            "social" => {
                h.lit("social");
            }
            "market" => {
                h.lit("market");
            }
            "saved" => {
                h.lit("saved");
            }
            other => {
                if let Ok(n) = other.parse::<u64>() {
                    h.u64(n);
                } else {
                    h.any_id(PeerFieldLabel::Id, other);
                }
            }
        }
    }
}
