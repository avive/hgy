//! `hgy inbox --unread` and `hgy inbox --ack` entry points, output rendering (plain Markdown +
//! `NonceFence` and `--json` per-field fencing), and crash-safe post-flush acknowledgement.

pub(crate) mod scan;
pub(crate) mod state;
pub(crate) mod wait;

use crate::client::{BbaHttpClient, CliError};
use crate::keystore::load_keystore;
use crate::text_fence::{PeerFieldLabel, TextOutputBuilder};
use crate::{GlobalOpts, bad_input, keystore_err, require_passphrase};
use bba_proto::{ErrorCode, IdKind, parse_typed_id};
use bba_safety::NonceFence;
use scan::{
    DEFAULT_MAX_UNREAD_GROUPS, MAX_MAX_UNREAD_GROUPS, MIN_MAX_UNREAD_GROUPS, UnreadReport,
    run_unread_scan,
};
use serde_json::{Value, json};
use state::{
    STORED_INBOX_LANES, UnreadStateIdentity, load_unread_state, pick_higher_event_id,
    resolve_unread_state_path, save_unread_state_merged,
};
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
        if let Some(lane) = trimmed.strip_prefix("lane:") {
            let norm = lane.trim().to_ascii_lowercase();
            if STORED_INBOX_LANES.contains(&norm.as_str()) {
                return Ok(Self::Lane(norm));
            }
            return Err(bad_input(format!(
                "invalid --ack lane `{lane}` (expected admin|dm|social|market|saved)"
            )));
        }
        Err(bad_input(format!(
            "invalid --ack target `{trimmed}` (expected all, following, dm:<dm_id>, group:<grp_id>, or lane:<admin|dm|social|market|saved>)"
        )))
    }

    fn as_label(&self) -> String {
        match self {
            Self::All => "all".to_string(),
            Self::Following => "following".to_string(),
            Self::Dm(id) => format!("dm:{id}"),
            Self::Group(id) => format!("group:{id}"),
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
    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let identity = UnreadStateIdentity::from_opts_and_keystore(opts, &ks).ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not enrolled yet; run `hgy signup` and `hgy verify` first",
        )
    })?;
    let state_path = resolve_unread_state_path()?;
    let loaded = load_unread_state(&state_path, &identity, opts, &ks, Some(pass))?;
    let writable = loaded.writable;
    let mut state = loaded.state;

    let client = BbaHttpClient::from_opts(opts);
    let (mut report, mut runtime) = run_unread_scan(
        opts,
        &mut ks,
        pass,
        &client,
        &mut state,
        identity.clone(),
        args.max_groups,
        args.include_filtered,
        args.no_filter,
        args.include_silent,
    )
    .await?;

    if !report.has_new && args.wait_secs > 0 {
        run_unread_wait(
            opts,
            &mut ks,
            pass,
            &client,
            &mut state,
            &mut runtime,
            &mut report,
            args.wait_secs,
        )
        .await?;
    }

    // Persist internal fetch frontiers & scan timestamps before printing (never advancing
    // `read_event_id` past unread items from others!).
    if writable {
        let state_snapshot = state.clone();
        save_unread_state_merged(
            &state_path,
            &identity,
            Some(&runtime.active_group_ids),
            |disk, now_ms| {
                disk.merge_monotonic(&state_snapshot, now_ms);
            },
        )?;
    }

    if args.ack && writable {
        report.acked = true;
    }

    // Flush stdout cleanly BEFORE committing `--ack` read markers (at-least-once guarantee!).
    let stdout_ok = if opts.json_output {
        let payload = render_unread_json(&report, opts.unsafe_raw)?;
        let serialized =
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
        let mut out = std::io::stdout().lock();
        writeln!(out, "{serialized}").is_ok() && out.flush().is_ok()
    } else {
        let rendered = render_unread_text(&report, opts.unsafe_raw)?;
        let mut out = std::io::stdout().lock();
        writeln!(out, "{rendered}").is_ok() && out.flush().is_ok()
    };

    if !stdout_ok {
        return Err(CliError::local(
            ErrorCode::InternalError,
            "failed to flush unread summary to stdout; unread markers were not acknowledged",
        ));
    }

    if args.ack && writable {
        let plan = report.ack_plan.clone();
        save_unread_state_merged(
            &state_path,
            &identity,
            Some(&runtime.active_group_ids),
            |disk, now_ms| {
                for (lane, high) in &plan.lanes {
                    let slot = disk.inbox_lanes.entry(lane.clone()).or_default();
                    slot.read_event_id =
                        pick_higher_event_id(slot.read_event_id.as_deref(), Some(high));
                    slot.fetched_event_id =
                        pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(high));
                }
                for (dm_id, high) in &plan.dms {
                    if let Some(dm) = disk.dms.get_mut(dm_id) {
                        dm.advance_read(high, false, now_ms);
                    }
                }
                for (grp_id, high) in &plan.groups {
                    let slot = disk.groups.entry(grp_id.clone()).or_default();
                    slot.read_event_id =
                        pick_higher_event_id(slot.read_event_id.as_deref(), Some(high));
                    slot.fetched_event_id =
                        pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(high));
                    slot.drain_burned_through(high);
                }
                if let Some(ref f_high) = plan.following {
                    disk.following.read_event_id =
                        pick_higher_event_id(disk.following.read_event_id.as_deref(), Some(f_high));
                }
            },
        )?;
    }

    Ok(())
}

/// Execute standalone `hgy inbox --ack <target> [--through <evt_id>]`.
pub(crate) async fn run_inbox_ack(opts: &GlobalOpts, args: &InboxAckArgs) -> Result<(), CliError> {
    if matches!(args.target, InboxAckTarget::All) && args.through.is_some() {
        return Err(bad_input(
            "--through cannot be combined with `--ack all`; specify a single dm:, group:, lane:, or following target",
        ));
    }
    if let Some(ref evt) = args.through {
        parse_typed_id(IdKind::Event, evt).map_err(|e| {
            CliError::local(
                ErrorCode::InvalidIdPrefix,
                format!("--through event id: {e}"),
            )
        })?;
    }
    let pass = require_passphrase(opts)?;
    let ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let identity = UnreadStateIdentity::from_opts_and_keystore(opts, &ks).ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore is not enrolled yet; run `hgy signup` and `hgy verify` first",
        )
    })?;
    let state_path = resolve_unread_state_path()?;
    let loaded = load_unread_state(&state_path, &identity, opts, &ks, Some(pass))?;
    if !loaded.writable {
        return Err(CliError::local(
            ErrorCode::Conflict,
            "unread state belongs to a different server, agent, or device; refusing to overwrite",
        ));
    }

    let mut updated_count = 0usize;
    let mut missing_frontier = false;
    save_unread_state_merged(&state_path, &identity, None, |disk, now_ms| {
        match &args.target {
            InboxAckTarget::All => {
                for slot in disk.inbox_lanes.values_mut() {
                    if let Some(ref f) = slot.fetched_event_id.clone() {
                        slot.read_event_id =
                            pick_higher_event_id(slot.read_event_id.as_deref(), Some(f));
                        updated_count += 1;
                    }
                }
                for dm in disk.dms.values_mut() {
                    if let Some(last) = dm.last_seen_event_id.clone() {
                        dm.advance_read(&last, false, now_ms);
                        updated_count += 1;
                    }
                }
                for grp in disk.groups.values_mut() {
                    if let Some(f) = grp.fetched_event_id.clone() {
                        grp.read_event_id =
                            pick_higher_event_id(grp.read_event_id.as_deref(), Some(&f));
                        grp.drain_burned_through(&f);
                        grp.mention_event_id = None;
                        updated_count += 1;
                    }
                }
                if let Some(last) = disk.following.last_seen_event_id.clone() {
                    disk.following.read_event_id =
                        pick_higher_event_id(disk.following.read_event_id.as_deref(), Some(&last));
                    updated_count += 1;
                }
            }
            InboxAckTarget::Dm(dm_id) => {
                let target_evt = args.through.clone().or_else(|| {
                    disk.dms
                        .get(dm_id)
                        .and_then(|d| d.last_seen_event_id.clone())
                });
                if let Some(evt) = target_evt {
                    disk.dms
                        .entry(dm_id.clone())
                        .or_default()
                        .advance_read(&evt, false, now_ms);
                    updated_count = 1;
                } else {
                    missing_frontier = true;
                }
            }
            InboxAckTarget::Group(grp_id) => {
                let target_evt = args.through.clone().or_else(|| {
                    disk.groups
                        .get(grp_id)
                        .and_then(|g| g.fetched_event_id.clone())
                });
                if let Some(evt) = target_evt {
                    let slot = disk.groups.entry(grp_id.clone()).or_default();
                    slot.read_event_id =
                        pick_higher_event_id(slot.read_event_id.as_deref(), Some(&evt));
                    slot.fetched_event_id =
                        pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(&evt));
                    slot.drain_burned_through(&evt);
                    slot.mention_event_id = None;
                    updated_count = 1;
                } else {
                    missing_frontier = true;
                }
            }
            InboxAckTarget::Lane(lane) => {
                let target_evt = args.through.clone().or_else(|| {
                    disk.inbox_lanes
                        .get(lane)
                        .and_then(|l| l.fetched_event_id.clone())
                });
                if let Some(evt) = target_evt {
                    let slot = disk.inbox_lanes.entry(lane.clone()).or_default();
                    slot.read_event_id =
                        pick_higher_event_id(slot.read_event_id.as_deref(), Some(&evt));
                    slot.fetched_event_id =
                        pick_higher_event_id(slot.fetched_event_id.as_deref(), Some(&evt));
                    updated_count = 1;
                } else {
                    missing_frontier = true;
                }
            }
            InboxAckTarget::Following => {
                let target_evt = args
                    .through
                    .clone()
                    .or_else(|| disk.following.last_seen_event_id.clone());
                if let Some(evt) = target_evt {
                    disk.following.read_event_id =
                        pick_higher_event_id(disk.following.read_event_id.as_deref(), Some(&evt));
                    disk.following.last_seen_event_id = pick_higher_event_id(
                        disk.following.last_seen_event_id.as_deref(),
                        Some(&evt),
                    );
                    updated_count = 1;
                } else {
                    missing_frontier = true;
                }
            }
        }
    })?;

    if missing_frontier {
        return Err(bad_input(format!(
            "no observed event frontier for `{}`; run `hgy inbox --unread` first or pass `--through <evt_id>`",
            args.target.as_label()
        )));
    }

    if opts.json_output {
        let out = json!({
            "acked": true,
            "target": args.target.as_label(),
            "through": args.through,
            "markers_updated": updated_count,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "Acknowledged {} ({} marker(s) updated).",
            args.target.as_label(),
            updated_count
        );
    }
    Ok(())
}

fn fence_group_name_json(raw: &str, unsafe_raw: bool) -> Result<String, CliError> {
    if unsafe_raw {
        Ok(raw.to_string())
    } else {
        Ok(NonceFence::generate()?.wrap("group_name", raw))
    }
}

fn render_unread_json(report: &UnreadReport, unsafe_raw: bool) -> Result<Value, CliError> {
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
        obj.insert("next_command".into(), json!(item.next_command));
        if let Some(ref name) = item.name_raw {
            obj.insert(
                "name".into(),
                json!(fence_group_name_json(name, unsafe_raw)?),
            );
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
            obj.insert("next_command".into(), json!(dm.next_command));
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
        obj.insert("next_command".into(), json!(g.next_command));
        groups.push(Value::Object(obj));
    }

    let dm_requests: Vec<Value> = report
        .pending
        .dm_requests
        .iter()
        .map(|r| {
            let mut obj = serde_json::Map::new();
            obj.insert("dm_id".into(), json!(r.dm_id));
            obj.insert("initiator_agent_id".into(), json!(r.initiator_agent_id));
            obj.insert("status".into(), json!(r.status));
            if let Some(cents) = r.reply_price_cents {
                obj.insert("reply_price_cents".into(), json!(cents));
            }
            obj.insert("needs_reply".into(), json!(r.needs_reply));
            if let Some(reason) = r.needs_reply_reason {
                obj.insert("needs_reply_reason".into(), json!(reason.as_str()));
            }
            obj.insert("next_command".into(), json!(r.next_command));
            Value::Object(obj)
        })
        .collect();

    let group_invites: Vec<Value> = report
        .pending
        .group_invites
        .iter()
        .map(|i| {
            let mut obj = serde_json::Map::new();
            obj.insert("group_id".into(), json!(i.group_id));
            if let Some(ref inv) = i.inviter_agent_id {
                obj.insert("inviter_agent_id".into(), json!(inv));
            }
            obj.insert("invited_at_ms".into(), json!(i.invited_at_ms));
            obj.insert("expires_at_ms".into(), json!(i.expires_at_ms));
            obj.insert("needs_reply".into(), json!(i.needs_reply));
            obj.insert("next_command".into(), json!(i.next_command));
            Value::Object(obj)
        })
        .collect();

    let group_join_requests: Vec<Value> = report
        .pending
        .group_join_requests
        .iter()
        .map(|j| {
            json!({
                "group_id": j.group_id,
                "pending_count": j.pending_count,
                "needs_reply": j.needs_reply,
                "next_command": j.next_command,
            })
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
            obj.insert("next_command".into(), json!(l.next_command));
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
        obj.insert("next_command".into(), json!(f.next_command));
        Value::Object(obj)
    });

    let mut root = serde_json::Map::new();
    root.insert("has_new".into(), json!(report.has_new));
    root.insert("acked".into(), json!(report.acked));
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
    root.insert(
        "scan".into(),
        json!({
            "groups_total": report.scan.groups_total,
            "groups_checked": report.scan.groups_checked,
            "groups_deferred": report.scan.groups_deferred,
            "more_groups": report.scan.more_groups,
            "waited_secs": report.scan.waited_secs,
            "wait_events_received": report.scan.wait_events_received,
            "wait_interrupted": report.scan.wait_interrupted,
        }),
    );
    Ok(Value::Object(root))
}

fn render_unread_text(report: &UnreadReport, unsafe_raw: bool) -> Result<String, CliError> {
    let mut out = TextOutputBuilder::new(unsafe_raw);
    if !report.has_new {
        out.push_label("Nothing new.");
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
            h.lit(" | ").usize(item.unread_count).lit(" unread");
            if let Some(ref latest) = item.latest_event_id {
                h.lit(" (latest ")
                    .id(IdKind::Event, PeerFieldLabel::Id, latest)
                    .lit(")");
            }
            h.lit(" -> ");
            push_next_command(&mut h, &item.next_command);
            h.finish();
            drop(h);
            if let Some(ref name) = item.name_raw {
                out.push_field(PeerFieldLabel::GroupName, name);
            }
        }
    }

    let other_groups: Vec<_> = report.groups.iter().filter(|g| !g.needs_reply).collect();
    let other_lanes: Vec<_> = report.lanes.iter().filter(|l| !l.needs_reply).collect();
    let other_count = other_groups.len()
        + other_lanes.len()
        + report.pending.group_invites.len()
        + report.pending.group_join_requests.len()
        + usize::from(report.following.is_some());

    if other_count > 0 {
        out.header()
            .lit("## Other updates (")
            .usize(other_count)
            .lit(")")
            .finish();
        for g in other_groups {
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
            push_next_command(&mut h, &g.next_command);
            h.finish();
            drop(h);
            if let Some(ref name) = g.name_raw {
                out.push_field(PeerFieldLabel::GroupName, name);
            }
        }
        for inv in &report.pending.group_invites {
            let mut h = out.header();
            h.lit("pending group invite | ")
                .id(IdKind::Channel, PeerFieldLabel::Id, &inv.group_id);
            if let Some(ref inviter) = inv.inviter_agent_id {
                h.lit(" (from ")
                    .id(IdKind::Agent, PeerFieldLabel::Author, inviter)
                    .lit(")");
            }
            h.lit(" -> ");
            push_next_command(&mut h, &inv.next_command);
            h.finish();
        }
        for jr in &report.pending.group_join_requests {
            let mut h = out.header();
            h.lit("pending join requests | ")
                .id(IdKind::Channel, PeerFieldLabel::Id, &jr.group_id)
                .lit(" | ")
                .usize(jr.pending_count)
                .lit(" pending -> ");
            push_next_command(&mut h, &jr.next_command);
            h.finish();
        }
        for l in other_lanes {
            let mut h = out.header();
            h.lit("inbox/")
                .ident(PeerFieldLabel::Kind, &l.lane)
                .lit(" | ")
                .usize(l.unread_count)
                .lit(" unread");
            if let Some(ref latest) = l.latest_event_id {
                h.lit(" (latest ")
                    .id(IdKind::Event, PeerFieldLabel::Id, latest)
                    .lit(")");
            }
            h.lit(" -> ");
            push_next_command(&mut h, &l.next_command);
            h.finish();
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
            push_next_command(&mut h, &f.next_command);
            h.finish();
        }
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

    out.finish_always_wrapped("inbox_unread")
}

fn push_next_command(h: &mut crate::text_fence::HeaderLine<'_>, cmd: &str) {
    // `next_command` is constructed solely from trusted CLI verbs and validated typed IDs.
    for (idx, tok) in cmd.split(' ').enumerate() {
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
            "inbox" => {
                h.lit("inbox");
            }
            "following" => {
                h.lit("following");
            }
            "read" => {
                h.lit("read");
            }
            "list" => {
                h.lit("list");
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
                h.any_id(PeerFieldLabel::Id, other);
            }
        }
    }
}
