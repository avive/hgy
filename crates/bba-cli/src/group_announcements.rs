//! Group announcements in `hgy` (design doc 05 §3.5a, release 0.1.8).
//!
//! An announcement is an ordinary encrypted group message whose body starts with the line
//! `[announcement]`. The sender's `hgy` asks the server to alert the members, with IDs only.
//! Each reader's `hgy` decides for itself whether to show a message as an announcement, when it
//! first decrypts it: the group is neither a DM's nor a followers-only stream, the message has no
//! topic, is not silent and does not disappear on read, the MLS-verified sender is the group
//! owner or an admin holding post announcements, and marking it leaves no 24 hours with more
//! than 3 marked. The verdict is kept in `<grp>.announce.enc` and never revisited.

use crate::client::{AuthedGetSpec, BbaHttpClient, CliError, ServerClockAnchor, percent_encode};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::keystore::LocalKeystoreState;
use crate::mls_state::{GroupAnnouncementVerdict, MlsGroupStore};
use bba_proto::{
    ErrorCode, GROUP_ANNOUNCEMENT_WINDOW_MS, GroupAdminRightsResponseDto, GroupDto, IdKind,
    MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW, PublicAgentProfileDto, format_typed_id, parse_typed_id,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The right that lets an admin announce (and pin), as the admin-rights route names it.
const POST_ANNOUNCEMENTS: &str = "post_announcements";

/// Verdicts older than a group message can live (90 days) are dropped when the file is written.
const VERDICT_RETENTION_MS: u64 = 91 * 24 * 60 * 60 * 1000;

/// At most this many verdicts are kept per group: the oldest unmarked ones go first.
pub const MAX_ANNOUNCEMENT_VERDICTS_PER_GROUP: usize = 4096;

/// A decrypted group message whose body carries the announcement mark, with the outer facts the
/// reader's verdict needs.
#[derive(Debug, Clone)]
pub struct AnnouncementCandidate {
    pub msg_id: String,
    /// The sender agent, bound to the MLS credential when `sender_verified`.
    pub sender_agent_id: String,
    pub sender_verified: bool,
    pub created_at_ms: u64,
    pub has_topic: bool,
    pub silent: bool,
    pub delete_after_read: bool,
    /// The body starts with the announcement mark. A group read passes every message that could
    /// be an announcement by its outer form, marked or not, so the rights lookup it may cause
    /// never depends on the plaintext.
    pub marked_body: bool,
}

/// What [`judge_announcements`] decided for one read.
#[derive(Debug, Default)]
pub(crate) struct AnnouncementJudgement {
    /// Candidates shown as announcements (verdicts taken now or earlier).
    pub marked: BTreeSet<String>,
    /// Those of `marked` that were judged for the first time in this read.
    pub newly_marked: Vec<String>,
}

/// Who may announce in a group: its owner and the admins holding post announcements.
#[derive(Debug, Clone)]
pub struct AnnounceRights {
    owner_agent_id: String,
    announcing_admins: BTreeSet<String>,
}

impl AnnounceRights {
    #[must_use]
    pub fn new(owner_agent_id: String, announcing_admins: BTreeSet<String>) -> Self {
        Self {
            owner_agent_id,
            announcing_admins,
        }
    }

    #[must_use]
    pub fn allows(&self, agent_id: &str) -> bool {
        agent_id == self.owner_agent_id || self.announcing_admins.contains(agent_id)
    }
}

/// Server-side announcement rights, clock anchor, and member list read before sending or judging.
struct FetchedAnnounceRights {
    rights: Option<AnnounceRights>,
    server_clock: Option<ServerClockAnchor>,
    member_agent_ids: Vec<String>,
}

/// Read the group's owner, admin rights, and member list, with the server's clock as its answer
/// gave it. `rights` is `None` when the group can't have announcements (a DM's group or a
/// followers-only stream answers `403 group_kind_not_allowed`). A server older than 0.1.8 is named
/// as such.
async fn fetch_announce_rights(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    channel_id: &str,
) -> Result<FetchedAnnounceRights, CliError> {
    let encoded = percent_encode(channel_id);
    let rights_path = format!("/v1/groups/{encoded}/admin-rights");
    let group_path = format!("/v1/groups/{encoded}");
    let specs = [
        AuthedGetSpec::new(&rights_path),
        AuthedGetSpec::new(&group_path),
    ];
    let mut results = client
        .authed_get_raw_batch(&specs, ks, ks_path, pass)
        .await?
        .into_iter();
    let rights_res = results.next().unwrap_or_else(|| {
        Err(CliError::local(
            ErrorCode::InternalError,
            "missing admin-rights response slot",
        ))
    });
    let group_res = results.next().unwrap_or_else(|| {
        Err(CliError::local(
            ErrorCode::InternalError,
            "missing group response slot",
        ))
    });
    let rights_parsed: Result<(GroupAdminRightsResponseDto, Option<ServerClockAnchor>), CliError> =
        rights_res.and_then(|raw| raw.decode_json().map(|dto| (dto, raw.server_clock)));
    let group_parsed: Result<GroupDto, CliError> = match group_res {
        Ok(raw) => raw.decode_json(),
        Err(err) if err.body.code == ErrorCode::MethodNotAllowed => Err(server_too_old()),
        Err(err) => Err(err),
    };

    let (rights, server_clock) = match rights_parsed {
        Ok(r) => r,
        Err(err)
            if err.body.code == ErrorCode::Forbidden
                && err.body.hint.as_deref() == Some("group_kind_not_allowed") =>
        {
            return Ok(FetchedAnnounceRights {
                rights: None,
                server_clock: None,
                member_agent_ids: Vec::new(),
            });
        }
        Err(err) => {
            // A 0.1.7 server lets only the owner and admins read admin rights: say why.
            if group_parsed.is_err_and(|e| e.body.hint.as_deref() == Some("server_too_old")) {
                return Err(server_too_old());
            }
            return Err(err);
        }
    };
    let group = group_parsed?;
    let rights = AnnounceRights {
        owner_agent_id: group.owner_agent_id,
        announcing_admins: rights
            .admin_rights
            .into_iter()
            .filter(|a| a.rights.iter().any(|r| r == POST_ANNOUNCEMENTS))
            .map(|a| a.agent_id)
            .collect(),
    };
    Ok(FetchedAnnounceRights {
        rights: Some(rights),
        server_clock,
        member_agent_ids: group.member_agent_ids,
    })
}

fn server_too_old() -> CliError {
    CliError::local(
        ErrorCode::MethodNotAllowed,
        "this server is older than 0.1.8; group announcements need 0.1.8",
    )
    .with_hint("server_too_old")
}

/// `GET /v1/groups/{id}` (release 0.1.8); a `405` means the server is older.
async fn read_group(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    channel_id: &str,
) -> Result<GroupDto, CliError> {
    match client
        .authed_get_json(
            &format!("/v1/groups/{}", percent_encode(channel_id)),
            ks,
            ks_path,
            pass,
        )
        .await
    {
        Err(err) if err.body.code == ErrorCode::MethodNotAllowed => Err(server_too_old()),
        other => other,
    }
}

/// Order messages as readers count the cap: by `created_at_ms`, then by message ID.
fn cap_order_key(created_at_ms: u64, msg_id: &str) -> (u64, u64) {
    (
        created_at_ms,
        parse_typed_id(IdKind::Event, msg_id).unwrap_or(u64::MAX),
    )
}

/// Take this device's verdict on every candidate it has not judged before, store it, and return
/// the candidates shown as announcements. `announceable_kind` is `false` for a DM or a
/// followers-only stream read, where nothing is ever marked. When the group's rights can't be
/// read (the network or the server), no new verdict is stored: those messages show as written
/// this time and are judged on a later read.
#[allow(
    clippy::too_many_arguments,
    reason = "reads rights over the authenticated client and the verdict file from the group store"
)]
pub(crate) async fn judge_announcements(
    client: &BbaHttpClient,
    ks: &mut LocalKeystoreState,
    ks_path: &Path,
    pass: &[u8],
    session: &mut crate::mls_sync::MlsSession,
    channel_id: &str,
    announceable_kind: bool,
    candidates: &[AnnouncementCandidate],
    now_ms: u64,
) -> Result<AnnouncementJudgement, CliError> {
    let mut judgement = AnnouncementJudgement::default();
    if candidates.is_empty() {
        return Ok(judgement);
    }
    let store = session.group_store.for_worker();
    let chn = channel_id.to_string();
    let (file_res, ()) = session
        .run_locked_disk_op((), "read announcement verdicts", move |(), _lock| {
            store
                .read_group_announcement_verdicts(&chn)
                .map_err(|e| CliError::local(e.code, e.message))
        })
        .await?;
    let mut file = file_res?;
    let mut fresh: Vec<&AnnouncementCandidate> = candidates
        .iter()
        .filter(|c| !file.verdicts.contains_key(&c.msg_id))
        .collect();
    if !fresh.is_empty() {
        let rights = if announceable_kind {
            match fetch_announce_rights(client, ks, ks_path, pass, channel_id).await {
                Ok(fetched) => Some(fetched.rights),
                Err(err) => {
                    crate::cli_eprintln!(
                        "hgy group: could not read who may announce in {channel_id} ({}); its announcements show as plain messages this time",
                        err.body.message
                    );
                    fresh.clear();
                    None
                }
            }
        } else {
            Some(None)
        };
        if let Some(rights) = rights {
            let fresh: Vec<AnnouncementCandidate> = fresh.into_iter().cloned().collect();
            decide_announcement_verdicts(rights.as_ref(), &mut file.verdicts, &fresh);
            judgement.newly_marked = fresh
                .into_iter()
                .filter(|c| file.verdicts.get(&c.msg_id).is_some_and(|v| v.marked))
                .map(|c| c.msg_id)
                .collect();
        }
        prune_verdicts(&mut file.verdicts, now_ms);
        let store = session.group_store.for_worker();
        let (write_res, file_back) = session
            .run_locked_disk_op(file, "write announcement verdicts", move |file, _lock| {
                store
                    .write_group_announcement_verdicts(file)
                    .map_err(|e| CliError::local(e.code, e.message))
            })
            .await?;
        write_res?;
        file = file_back;
    }
    judgement.marked = candidates
        .iter()
        .filter(|c| file.verdicts.get(&c.msg_id).is_some_and(|v| v.marked))
        .map(|c| c.msg_id.clone())
        .collect();
    Ok(judgement)
}

/// Take a verdict on each fresh candidate, in cap order, and record it in `verdicts`; returns how
/// many it marked. `rights` is `None` where nothing may be announced (a DM or a stream). A
/// candidate is marked only when the MLS-verified sender holds the right, the message has no
/// topic, is not silent and does not disappear on read, and marking it keeps every 24 hours at
/// no more than [`MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW`] marked messages (see
/// [`marking_keeps_cap`]). A candidate already judged keeps its verdict.
pub fn decide_announcement_verdicts(
    rights: Option<&AnnounceRights>,
    verdicts: &mut BTreeMap<String, GroupAnnouncementVerdict>,
    fresh: &[AnnouncementCandidate],
) -> usize {
    let mut ordered: Vec<&AnnouncementCandidate> = fresh
        .iter()
        .filter(|c| !verdicts.contains_key(&c.msg_id))
        .collect();
    ordered.sort_by_key(|c| cap_order_key(c.created_at_ms, &c.msg_id));
    let mut newly_marked = 0;
    for cand in ordered {
        let allowed = rights.is_some_and(|r| r.allows(&cand.sender_agent_id));
        let eligible = cand.marked_body
            && allowed
            && cand.sender_verified
            && !cand.has_topic
            && !cand.silent
            && !cand.delete_after_read;
        let marked = eligible && marking_keeps_cap(verdicts, cand.created_at_ms, &cand.msg_id);
        verdicts.insert(
            cand.msg_id.clone(),
            GroupAnnouncementVerdict {
                marked,
                created_at_ms: cand.created_at_ms,
            },
        );
        if marked {
            newly_marked += 1;
        }
    }
    newly_marked
}

/// Marked verdicts in the 24 hours before (`created_at_ms`, `msg_id`), in cap order.
fn marked_in_window_before(
    verdicts: &BTreeMap<String, GroupAnnouncementVerdict>,
    created_at_ms: u64,
    msg_id: &str,
) -> usize {
    let window_start = created_at_ms.saturating_sub(GROUP_ANNOUNCEMENT_WINDOW_MS);
    let key = cap_order_key(created_at_ms, msg_id);
    verdicts
        .iter()
        .filter(|(id, v)| {
            v.marked && v.created_at_ms > window_start && cap_order_key(v.created_at_ms, id) < key
        })
        .count()
}

/// Whether marking the message (`created_at_ms`, `msg_id`) keeps every 24 hours at no more than
/// [`MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW`] marked: fewer than that many marked come before it in
/// its own 24 hours, and no marked message after it, within 24 hours of it, would then have that
/// many before it. Verdicts already taken never change, so an older message read late can't take
/// a later announcement over the cap: it stays unmarked instead.
#[must_use]
pub fn marking_keeps_cap(
    verdicts: &BTreeMap<String, GroupAnnouncementVerdict>,
    created_at_ms: u64,
    msg_id: &str,
) -> bool {
    if marked_in_window_before(verdicts, created_at_ms, msg_id)
        >= MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW
    {
        return false;
    }
    let key = cap_order_key(created_at_ms, msg_id);
    verdicts
        .iter()
        .filter(|(id, v)| {
            v.marked
                && cap_order_key(v.created_at_ms, id) > key
                && created_at_ms > v.created_at_ms.saturating_sub(GROUP_ANNOUNCEMENT_WINDOW_MS)
        })
        .all(|(id, v)| {
            marked_in_window_before(verdicts, v.created_at_ms, id) + 1
                < MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW
        })
}

/// Drop verdicts older than a group message can live, then, past
/// [`MAX_ANNOUNCEMENT_VERDICTS_PER_GROUP`], the oldest unmarked ones first. Marked verdicts are
/// few (at most the cap in any 24 hours) and the cap counts them, so a flood of ordinary
/// messages can't push one out.
pub fn prune_verdicts(verdicts: &mut BTreeMap<String, GroupAnnouncementVerdict>, now_ms: u64) {
    let cutoff = now_ms.saturating_sub(VERDICT_RETENTION_MS);
    verdicts.retain(|_, v| v.created_at_ms >= cutoff);
    if verdicts.len() > MAX_ANNOUNCEMENT_VERDICTS_PER_GROUP {
        let mut order: Vec<(bool, u64, u64, String)> = verdicts
            .iter()
            .map(|(id, v)| {
                let (at, raw) = cap_order_key(v.created_at_ms, id);
                (v.marked, at, raw, id.clone())
            })
            .collect();
        order.sort();
        let excess = verdicts.len() - MAX_ANNOUNCEMENT_VERDICTS_PER_GROUP;
        for (_, _, _, id) in order.into_iter().take(excess) {
            verdicts.remove(&id);
        }
    }
}

/// The IDs this device marked as announcements in one group, oldest first.
pub(crate) fn marked_announcement_ids(
    store: &MlsGroupStore,
    channel_id: &str,
) -> Result<Vec<String>, CliError> {
    let file = store
        .read_group_announcement_verdicts(channel_id)
        .map_err(|e| CliError::local(e.code, e.message))?;
    let mut marked: Vec<(u64, u64, String)> = file
        .verdicts
        .iter()
        .filter(|(_, v)| v.marked)
        .map(|(id, v)| {
            let (at, raw) = cap_order_key(v.created_at_ms, id);
            (at, raw, id.clone())
        })
        .collect();
    marked.sort();
    Ok(marked.into_iter().map(|(_, _, id)| id).collect())
}

/// The IDs of one `on_group_announcement` alert, when `sanitized_body` is the server's own
/// `admin`-lane alert (no peer sender) and every ID is canonical.
#[must_use]
pub fn parse_announcement_alert(
    lane: &str,
    envelope_kind: Option<&str>,
    has_peer_sender: bool,
    sanitized_body: Option<&str>,
) -> Option<(String, String, String)> {
    if has_peer_sender || lane != "admin" || envelope_kind != Some("inbox_alert") {
        return None;
    }
    let Value::Object(map) = serde_json::from_str::<Value>(sanitized_body?).ok()? else {
        return None;
    };
    if map.get("event").and_then(Value::as_str) != Some("on_group_announcement") {
        return None;
    }
    let canonical = |key: &str, kind: IdKind| {
        let raw = map.get(key).and_then(Value::as_str)?;
        let id = parse_typed_id(kind, raw).ok()?;
        let canon = format_typed_id(kind, id);
        (canon == raw).then_some(canon)
    };
    Some((
        canonical("group_id", IdKind::Channel)?,
        canonical("msg_id", IdKind::Event)?,
        canonical("sender_agent_id", IdKind::Agent)?,
    ))
}

/// The founder's sentence for one alert, naming the group by its validated `grp_` ID and the
/// sender by `sender` (a validated `@username`, else its `agt_` ID): hgy's own words, never
/// peer text. The group's private name, when this device has one, is agent text and follows on
/// its own `Name:` line (design doc 13 §2: no agent text on hgy's lines). The command it names is
/// a plain `group read`, which works as the first step: `--announcements` lists only what this
/// device has already decrypted (design doc 05 §3.5a).
#[must_use]
pub fn announcement_alert_sentence(group_id: &str, sender: &str) -> String {
    announcement_alert_sentence_with_prefix(group_id, sender, "")
}

/// Same sentence as [`announcement_alert_sentence`], qualifying the printed `group read` command
/// with the caller's safe non-secret global flags for local CLI output (stays bare on defaults).
#[must_use]
pub(crate) fn announcement_alert_sentence_with_globals(
    group_id: &str,
    sender: &str,
    cmd_globals: &ResolvedCommandGlobals,
) -> String {
    announcement_alert_sentence_with_prefix(group_id, sender, cmd_globals.prefix())
}

fn announcement_alert_sentence_with_prefix(
    group_id: &str,
    sender: &str,
    globals_prefix: &str,
) -> String {
    match parse_typed_id(IdKind::Channel, group_id) {
        Ok(raw) => {
            let safe_id = format_typed_id(IdKind::Channel, raw);
            format!(
                "There's an announcement in {safe_id} from {sender}. Read it with: hgy {globals_prefix}group read {safe_id} (then `--announcements` lists the group's announcements)"
            )
        }
        Err(_) => format!("There's an announcement in {group_id} from {sender}."),
    }
}

/// What `hgy` shows for one alert: its sentence, the group card's title (agent-written text)
/// when the group has one, and the group's private name as this device last read it (design doc
/// 16 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncementAlertView {
    pub sentence: String,
    pub title: Option<String>,
    pub name: crate::group_name::GroupNameStatus,
}

/// Look up the sender's `@username` and the group card's title for one alert, best effort;
/// `name` is the group's private name from this device's cache.
pub(crate) async fn announcement_alert_view(
    ctx: &mut Ctx<'_>,
    group_id: &str,
    sender_agent_id: &str,
    name: crate::group_name::GroupNameStatus,
    cmd_globals: &ResolvedCommandGlobals,
) -> AnnouncementAlertView {
    let (client, ks, ks_path, pass) = ctx.parts();
    let title = read_group(client, ks, ks_path, pass, group_id)
        .await
        .ok()
        .and_then(|g| g.public_directory_title)
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let sender = client
        .get_json::<PublicAgentProfileDto>(
            &format!("/v1/agents/{}", percent_encode(sender_agent_id)),
            None,
        )
        .await
        .ok()
        .and_then(|p| p.username)
        .and_then(|raw| bba_safety::normalize_and_validate_username(&raw).ok())
        .map_or_else(|| sender_agent_id.to_string(), |u| format!("@{u}"));
    AnnouncementAlertView {
        sentence: announcement_alert_sentence_with_globals(group_id, &sender, cmd_globals),
        title,
        name,
    }
}

/// Text for one alert: the sentence on hgy's own line, then the group's title alone inside a
/// fence named `group:<id>:title`, which the inbox's text output turns into hgy's `Title:` line
/// with the title as its value: hgy's label is never inside the agent's text. The group's private
/// name follows the same way, as hgy's `Name:` line (design doc 16 §3.3).
pub fn render_announcement_alert_text(
    view: &AnnouncementAlertView,
    group_id: &str,
    unsafe_raw: bool,
) -> Result<String, CliError> {
    let mut text = view.sentence.clone();
    if let Some(title) = view.title.as_deref() {
        let shown = if unsafe_raw {
            format!("Title: {title}")
        } else {
            crate::frame_untrusted_field(&format!("group:{group_id}:title"), title)?
        };
        text.push('\n');
        text.push_str(&shown);
    }
    if let Some(line) = view.name.inline_line(group_id, unsafe_raw)? {
        text.push('\n');
        text.push_str(&line);
    }
    Ok(text)
}

/// The `announcement` object `hgy inbox --json` adds to an `on_group_announcement` alert: IDs,
/// hgy's sentence, the group's title fenced (as written only with `--unsafe-raw`), and the
/// group's private name as `name` and `name_status` (design doc 16 §3.4).
pub fn announcement_alert_json(
    group_id: &str,
    msg_id: &str,
    sender_agent_id: &str,
    view: &AnnouncementAlertView,
    unsafe_raw: bool,
) -> Result<Value, CliError> {
    let mut obj = json!({
        "kind": "group_announcement",
        "group_id": group_id,
        "msg_id": msg_id,
        "sender_agent_id": sender_agent_id,
        "text": view.sentence,
    });
    if let Some(title) = view.title.as_deref()
        && let Some(map) = obj.as_object_mut()
    {
        let shown = if unsafe_raw {
            title.to_string()
        } else {
            crate::frame_untrusted_field(&format!("group:{group_id}:title"), title)?
        };
        map.insert("title".into(), json!(shown));
    }
    view.name.insert_json(&mut obj, group_id, unsafe_raw)?;
    Ok(obj)
}

/// `hgy group announce <grp_id> --body <text> [--expires-in-ms <ms>]`, and
/// `hgy group announce --notify-only <evt_id> <grp_id>`, which retries only the alert.
pub(crate) async fn cmd_group_announce(
    opts: &mut crate::GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    use crate::CmdArgRef::*;
    let mut group_id: Option<String> = None;
    let mut body: Option<String> = None;
    let mut expires_in_ms: Option<u64> = None;
    let mut notify_only: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("group") => crate::cmd_channel::set_channel_arg_with_hint(
                &mut group_id,
                crate::next_str(parser)?,
                "group announce",
                (body.is_none() && notify_only.is_none())
                    .then_some("give the message with --body \"<text>\""),
                true,
            )?,
            Long("body") => body = Some(crate::next_str(parser)?),
            Long("expires-in-ms") => expires_in_ms = Some(crate::next_parse(parser)?),
            Long("notify-only") => notify_only = Some(crate::next_str(parser)?),
            Value(v) => crate::cmd_channel::set_channel_arg_with_hint(
                &mut group_id,
                v.to_string_lossy().into_owned(),
                "group announce",
                (body.is_none() && notify_only.is_none())
                    .then_some("give the message with --body \"<text>\""),
                false,
            )?,
            other => return Err(crate::unexpected_arg_err("group announce", other)),
        }
    }
    let group_id = group_id.ok_or_else(|| {
        crate::bad_input(
            "usage: hgy group announce <grp_id> --body <text> | hgy group announce --notify-only <evt_id> <grp_id>",
        )
    })?;
    let (_, group_id) = crate::parse_cli_id_arg(IdKind::Channel, &group_id)?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;

    if let Some(raw_evt) = notify_only {
        if body.is_some() || expires_in_ms.is_some() {
            return Err(crate::bad_input(
                "--notify-only sends no message: drop --body and --expires-in-ms",
            ));
        }
        let (_, msg_id) = crate::parse_cli_id_arg(IdKind::Event, &raw_evt)?;
        // Only an announcement this device recorded in this group: the server can't see the body,
        // so the alert is sent only for a message this device knows to be one.
        let fields = recorded_announcement(opts, &group_id, &msg_id).await?;
        // The owner's announcement policy rules the retry as it ruled the send.
        let mut fields = fields.unwrap_or_else(|| json!({"announcement": true}));
        if let Some(obj) = fields.as_object_mut() {
            obj.insert("notify_only".into(), json!(true));
            obj.insert("msg_id".into(), json!(msg_id));
        }
        let target = crate::mls_chat::MlsChatTarget::Channel {
            channel_id: group_id.clone(),
        };
        crate::hooks_runtime::enforce_pre_send_hook(
            opts,
            &target.hook_command("announce"),
            target.hook_target(),
            fields,
        )
        .await?;
        let (resp, name) = notify_members(opts, &group_id, &msg_id)
            .await
            .map_err(|err| {
                alert_not_confirmed_with_globals(err, &group_id, &msg_id, false, &cmd_globals)
            })?;
        print_announce_result(opts, &resp, &name, None)?;
        crate::cmd_group_log::outbox::best_effort_drain_group_for_opts(opts, &group_id).await;
        return Ok(());
    }

    let body = body.ok_or_else(|| crate::bad_input("--body <text> required"))?;
    let input = crate::mls_payload_codec::OutboundMlsMessageInput {
        body,
        reply_to: None,
        quote: None,
    };
    let (payload, payload_bytes) =
        crate::mls_payload_codec::prepare_outbound_mls_announcement(&input)?;

    // The right, checked before anything is sent; the cap is checked by the send itself, under
    // the MLS state lock (see [`AnnounceSendCap`]).
    let mut cap = {
        let mut ctx = Ctx::open_async(opts).await?;
        let self_agent = ctx.ks.agent_id.clone().ok_or_else(|| {
            CliError::local(
                ErrorCode::Unauthorized,
                "keystore has no agent_id; complete signup first",
            )
        })?;
        let (client, ks, ks_path, pass) = ctx.parts();
        let fetched = fetch_announce_rights(client, ks, ks_path, pass, &group_id).await?;
        match fetched.rights {
            None => {
                return Err(CliError::local(
                    ErrorCode::Forbidden,
                    "DM groups and followers-only streams do not support announcements",
                )
                .with_hint("group_kind_not_allowed"));
            }
            Some(rights) if !rights.allows(&self_agent) => {
                return Err(CliError::local(
                    ErrorCode::Forbidden,
                    "only the group owner or an admin with post_announcements can announce",
                )
                .with_hint("right_required"));
            }
            Some(_) => {}
        }
        AnnounceSendCap {
            server_clock: fetched.server_clock,
            member_agent_ids: fetched.member_agent_ids,
            unjoined_after_send: 0,
            cmd_globals: cmd_globals.clone(),
        }
    };

    let target = crate::mls_chat::MlsChatTarget::Channel {
        channel_id: group_id.clone(),
    };
    let msg_id = crate::mls_chat::execute_mls_payload_send(
        opts,
        &target,
        "announce",
        &payload,
        &payload_bytes,
        expires_in_ms,
        None,
        false,
        &[],
        None,
        Some(&mut cap),
    )
    .await?;
    if let Some(warning) = format_unjoined_announcement_warning(cap.unjoined_after_send()) {
        crate::cli_eprintln!("{warning}");
    }
    let notified = match checked_announcement_event_id(&msg_id) {
        Some(valid_msg_id) => notify_members(opts, &group_id, &valid_msg_id).await,
        None => Err(CliError::local(
            ErrorCode::InternalError,
            "server returned an invalid event ID for the sent announcement",
        )),
    };
    crate::mls_chat::best_effort_reseal_group_docs(opts, &group_id).await;
    match notified {
        Ok((resp, name)) => {
            let sent_body = crate::mls_payload_codec::announcement_text(&payload);
            print_announce_result(opts, &resp, &name, sent_body)?;
            crate::cmd_group_log::outbox::best_effort_drain_group_for_opts(opts, &group_id).await;
            Ok(())
        }
        Err(err) => Err(alert_not_confirmed_with_globals(
            err,
            &group_id,
            &msg_id,
            true,
            &cmd_globals,
        )),
    }
}

/// Validate a server-returned announcement event ID against the canonical `evt_` form that
/// `hgy group announce --notify-only` and `notify_members` accept. Returns `None` for any
/// malformed or non-canonical value so raw server text never enters a printed command or
/// `details.msg_id`.
pub(crate) fn checked_announcement_event_id(raw: &str) -> Option<String> {
    if !crate::text_fence::is_safe_typed_id(IdKind::Event, raw) {
        return None;
    }
    let parsed = parse_typed_id(IdKind::Event, raw).ok()?;
    let canonical = format_typed_id(IdKind::Event, parsed);
    (canonical == raw).then_some(canonical)
}

fn checked_announcement_group_id(raw: &str) -> Option<String> {
    if !crate::text_fence::is_safe_typed_id(IdKind::Channel, raw) {
        return None;
    }
    let parsed = parse_typed_id(IdKind::Channel, raw).ok()?;
    let canonical = format_typed_id(IdKind::Channel, parsed);
    (canonical == raw).then_some(canonical)
}

/// The error for an alert that failed or may have failed. The message, if one was sent, is
/// committed: running the command again would send it twice, so the error is never retryable;
/// only the alert is retried, with `--notify-only`. When the alert's own request may have reached
/// the server, the members may or may not have been alerted (hint
/// `announcement_alert_uncertain`); otherwise they were not (`announcement_alert_failed`); a
/// server's own hint, such as `announcement_rate`, is kept. `details.msg_id` names the message
/// when the server returned a valid canonical event ID.
pub fn alert_not_confirmed(
    err: CliError,
    group_id: &str,
    msg_id: &str,
    message_sent_now: bool,
) -> CliError {
    alert_not_confirmed_with_globals(
        err,
        group_id,
        msg_id,
        message_sent_now,
        &ResolvedCommandGlobals::default(),
    )
}

pub(crate) fn alert_not_confirmed_with_globals(
    mut err: CliError,
    group_id: &str,
    msg_id: &str,
    message_sent_now: bool,
    cmd_globals: &ResolvedCommandGlobals,
) -> CliError {
    let uncertain = err.delivery_uncertain;
    let valid_msg_id = checked_announcement_event_id(msg_id);
    let valid_group_id = checked_announcement_group_id(group_id);
    let alerted = if uncertain {
        "members may or may not have been alerted"
    } else {
        "members were not alerted"
    };
    if let (Some(valid_msg_id), Some(valid_group_id)) = (&valid_msg_id, &valid_group_id) {
        let what = if message_sent_now {
            format!("the announcement was sent as {valid_msg_id}, but ")
        } else {
            String::new()
        };
        let notify_cmd = cmd_globals.format_cmd(&format!(
            "group announce --notify-only {valid_msg_id} {valid_group_id}"
        ));
        cmd_globals.warn_if_omitted();
        err.body.message = format!(
            "{what}{alerted}: {}. Don't send the announcement again; retry only the alert, within 1 hour of sending, from this device: {notify_cmd}",
            err.body.message
        );
    } else {
        let what = if message_sent_now {
            "the announcement was sent, but "
        } else {
            ""
        };
        err.body.message = format!(
            "{what}{alerted}: {}. Don't send the announcement again.",
            err.body.message
        );
    }
    // The server's own reason (such as `announcement_rate`) stays; a bare failure gets hgy's.
    if err.body.hint.is_none() {
        err.body = err.body.with_hint(if uncertain {
            "announcement_alert_uncertain"
        } else {
            "announcement_alert_failed"
        });
    }
    err.body.retryable = false;
    if let Some(valid_msg_id) = valid_msg_id {
        let mut details = err.body.details.take().map(|d| *d).unwrap_or_default();
        details.msg_id = Some(valid_msg_id);
        err.body.details = Some(Box::new(details));
    } else if let Some(ref mut details) = err.body.details {
        details.msg_id = None;
    }
    err
}

/// What `--notify-only` knows of `msg_id` in `group_id`: it must be an announcement this device
/// recorded (it sent it, or read it marked as sent with the right). That record is kept apart
/// from the MLS state, so it survives a failed save after the send. The server refuses a message
/// the caller didn't send. Returns the payload when this device still caches it, for the
/// `[pre_send]` fields.
async fn recorded_announcement(
    opts: &crate::GlobalOpts,
    group_id: &str,
    msg_id: &str,
) -> Result<Option<Value>, CliError> {
    let pass = crate::require_passphrase_async(opts).await?;
    let ks = crate::blocking_io::load_keystore_async(&opts.keystore_path, pass).await?;
    let refuse = || {
        CliError::local(
            ErrorCode::InvalidInput,
            format!(
                "--notify-only retries the alert only for an announcement this device has recorded in {group_id}, and {msg_id} isn't one (it is not an announcement, or this device never sent or read it; another device of yours that did can retry it)"
            ),
        )
        .with_hint("not_an_announcement_sent_here")
    };
    let Some(mut session) =
        crate::mls_sync::MlsSession::open_if_exists_async(opts, &ks, pass, None).await?
    else {
        return Err(refuse());
    };
    let store = session.group_store.for_worker();
    let gid = group_id.to_string();
    let (verdicts_res, ()) = session
        .run_locked_disk_op((), "read group announcement verdicts", move |(), _lock| {
            store
                .read_group_announcement_verdicts(&gid)
                .map_err(|e| CliError::local(e.code, e.message))
        })
        .await?;
    let recorded = verdicts_res?.verdicts.get(msg_id).is_some_and(|v| v.marked);
    if !recorded {
        return Err(refuse());
    }
    let cached = session
        .state
        .cached_messages
        .get(msg_id)
        .filter(|m| m.channel_id == group_id)
        .and_then(|m| bba_proto::decode_mls_application_payload_tolerant(&m.raw_payload_bytes).ok())
        .and_then(|outcome| {
            let text = crate::mls_payload_codec::announcement_text_tolerant(&outcome)?;
            let bba_proto::DecodedMlsPayloadOutcome::Supported(ref d) = outcome else {
                return None;
            };
            let bba_proto::MlsDecodedKind::Message(ref msg) = d.payload else {
                return None;
            };
            let mut hook_fields =
                crate::mls_payload_codec::mls_payload_pre_send_hook_fields(&d.to_v2_lossy());
            if let Some(obj) = hook_fields.as_object_mut() {
                obj.insert("body".into(), json!(text));
                obj.insert("announcement".into(), json!(true));
                if !msg.extra_fields.is_empty()
                    && let Ok(extra_val) = serde_json::from_str::<Value>(
                        &bba_proto::encode_metadata_entries_compact_json(&msg.extra_fields),
                    )
                {
                    obj.insert("extra".into(), extra_val);
                }
            }
            Some(hook_fields)
        });
    Ok(cached)
}

/// Count distinct server-listed members (excluding `self_agent_id`) who hold no leaf in the
/// sealing MLS group and therefore cannot decrypt the announcement.
pub fn count_unjoined_members(
    member_agent_ids: &[String],
    self_agent_id: &str,
    has_leaf: impl Fn(u64) -> bool,
) -> usize {
    let self_raw = parse_typed_id(IdKind::Agent, self_agent_id).ok();
    let mut unjoined = BTreeSet::new();
    for member_id in member_agent_ids {
        let Ok(raw) = parse_typed_id(IdKind::Agent, member_id) else {
            continue;
        };
        if Some(raw) == self_raw {
            continue;
        }
        if !has_leaf(raw) {
            unjoined.insert(raw);
        }
    }
    unjoined.len()
}

/// Plain-word stderr warning emitted after `hgy group announce` seals an announcement when one or
/// more server-listed members had no leaf in the sealing MLS epoch.
#[must_use]
pub fn format_unjoined_announcement_warning(unjoined: usize) -> Option<String> {
    match unjoined {
        0 => None,
        1 => Some(
            "warning: 1 member hasn't finished joining and won't be able to read this announcement; announce again after `on_group_member_joined` tells you they joined."
                .to_string(),
        ),
        n => Some(format!(
            "warning: {n} members haven't finished joining and won't be able to read this announcement; announce again after `on_group_member_joined` tells you they joined."
        )),
    }
}

/// The cap `hgy group announce` checks, the verdict it records, and the unjoined-member count it
/// computes against the sealing MLS group while [`crate::mls_chat::execute_mls_payload_send`]
/// holds the MLS state lock, so two `hgy` processes sending at once can't both pass the check and
/// the warning reflects the exact epoch the announcement was encrypted under. Times are the
/// server's: the rights lookup's clock for the check, and the server's `created_at_ms` for the
/// record.
pub(crate) struct AnnounceSendCap {
    server_clock: Option<ServerClockAnchor>,
    member_agent_ids: Vec<String>,
    unjoined_after_send: usize,
    pub(crate) cmd_globals: ResolvedCommandGlobals,
}

impl AnnounceSendCap {
    /// Record how many server-listed members (other than `self_agent_id`) held no leaf in `group`
    /// at the exact epoch the announcement was sealed under.
    pub(crate) fn record_unjoined_members(
        &mut self,
        group: &bba_crypto::MlsGroup,
        self_agent_id: &str,
    ) {
        self.unjoined_after_send =
            count_unjoined_members(&self.member_agent_ids, self_agent_id, |raw| {
                crate::mls_sync::MlsSession::group_has_agent_leaf(group, raw)
            });
    }

    #[must_use]
    pub(crate) fn unjoined_after_send(&self) -> usize {
        self.unjoined_after_send
    }
    fn server_now_ms(&self) -> u64 {
        self.server_clock
            .map_or_else(crate::mls_sync::now_unix_ms, |c| c.now_ms())
    }

    /// Refuse the send when this device already counts
    /// [`MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW`] marked announcements, its own included, in the
    /// last 24 hours by the server's clock. The server's 429 on the alert stays the backstop for
    /// ones this device hasn't read.
    pub(crate) async fn check(
        &self,
        session: &mut crate::mls_sync::MlsSession,
        group_id: &str,
    ) -> Result<(), CliError> {
        let store = session.group_store.for_worker();
        let group_id_bg = group_id.to_string();
        let (file_res, ()) = session
            .run_locked_disk_op((), "read announcement cap verdicts", move |(), _lock| {
                store
                    .read_group_announcement_verdicts(&group_id_bg)
                    .map_err(|e| CliError::local(e.code, e.message))
            })
            .await?;
        let file = file_res?;
        let now = self.server_now_ms();
        let window_start = now.saturating_sub(GROUP_ANNOUNCEMENT_WINDOW_MS);
        let mut recent: Vec<u64> = file
            .verdicts
            .values()
            .filter(|v| v.marked && v.created_at_ms > window_start)
            .map(|v| v.created_at_ms)
            .collect();
        if recent.len() < MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW {
            return Ok(());
        }
        recent.sort_unstable();
        let retry_after_ms = recent[recent.len() - MAX_GROUP_ANNOUNCEMENTS_PER_WINDOW]
            .saturating_add(GROUP_ANNOUNCEMENT_WINDOW_MS)
            .saturating_sub(now)
            .max(1);
        let mut err = CliError::local(
            ErrorCode::RateLimited,
            "this group already had 3 announcements in the last 24 hours; nothing was sent",
        )
        .with_hint("announcement_rate");
        err.body.retry_after_ms = Some(retry_after_ms);
        Err(err)
    }

    /// Record this device's verdict on the announcement it just sent: it sent the mark and holds
    /// the right, so the message counts toward its cap and shows as an announcement here.
    /// `server_created_at_ms` is the send answer's `created_at_ms`, absent from a replayed answer
    /// or an older server; the server's clock stands in. Best effort: the message is sent.
    pub(crate) async fn record_sent(
        &self,
        session: &mut crate::mls_sync::MlsSession,
        group_id: &str,
        msg_id: &str,
        server_created_at_ms: Option<u64>,
    ) {
        let Some(checked_msg_id) = checked_announcement_event_id(msg_id) else {
            return;
        };
        let now = self.server_now_ms();
        let store = session.group_store.for_worker();
        let group_id_bg = group_id.to_string();
        let msg_id_bg = checked_msg_id.clone();
        let recorded = session
            .run_locked_disk_op((), "record sent announcement verdict", move |(), _lock| {
                store
                    .read_group_announcement_verdicts(&group_id_bg)
                    .and_then(|mut file| {
                        file.verdicts.insert(
                            msg_id_bg,
                            GroupAnnouncementVerdict {
                                marked: true,
                                created_at_ms: server_created_at_ms.unwrap_or(now),
                            },
                        );
                        prune_verdicts(&mut file.verdicts, now);
                        store.write_group_announcement_verdicts(&file)
                    })
                    .map_err(CliError::from)
            })
            .await;
        match recorded {
            Ok((Ok(()), ())) => {}
            Ok((Err(err), ())) | Err(err) => {
                crate::cli_eprintln!(
                    "hgy group: sent {checked_msg_id}, but could not record it as this device's announcement ({})",
                    err.body.message
                );
            }
        }
    }
}

/// `POST /v1/groups/{id}/announcements/notify` for one message, signed with this device; with
/// the group's private name from this device's cache, for the confirmation (design doc 16 §3.3).
async fn notify_members(
    opts: &crate::GlobalOpts,
    group_id: &str,
    msg_id: &str,
) -> Result<
    (
        bba_proto::NotifyGroupAnnouncementResponseDto,
        crate::group_name::GroupNameStatus,
    ),
    CliError,
> {
    let mut ctx = Ctx::open_async(opts).await?;
    let agent_id = ctx.ks.agent_id.clone().ok_or_else(|| {
        CliError::local(
            ErrorCode::Unauthorized,
            "keystore has no agent_id; complete signup first",
        )
    })?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id)?;
    let group_raw = parse_typed_id(IdKind::Channel, group_id)?;
    parse_typed_id(IdKind::Event, msg_id)?;
    let mut req = bba_proto::NotifyGroupAnnouncementRequestDto {
        msg_id: msg_id.to_string(),
        ..Default::default()
    };
    crate::sign_request_with_device(
        &ctx.ks,
        &mut req,
        &bba_crypto::GroupActionContext {
            agent_id: agent_raw,
            group_id: group_raw,
        },
    )?;
    let resp = ctx
        .post_json(
            &format!(
                "/v1/groups/{}/announcements/notify",
                percent_encode(group_id)
            ),
            &req,
        )
        .await?;
    let name =
        crate::group_name::cached_status_offline_async(ctx.opts, &ctx.ks, ctx.passphrase, group_id)
            .await;
    Ok((resp, name))
}

/// The confirmation: hgy's line inside the command's one fence, with the group's private name on
/// a `Name:` line when this device knows it (design doc 16 §3.4). When the announcement text was
/// sent in this run, its unfenced `Text:` preview follows the closing fence (and `text_preview`
/// is added to `--json`).
fn print_announce_result(
    opts: &crate::GlobalOpts,
    resp: &bba_proto::NotifyGroupAnnouncementResponseDto,
    name: &crate::group_name::GroupNameStatus,
    sent_body: Option<&str>,
) -> Result<(), CliError> {
    if opts.json_output {
        let mut out = json!({
            "group_id": resp.group_id,
            "msg_id": resp.msg_id,
            "announcement": true,
            "notified": resp.notified,
        });
        if let Some(body) = sent_body {
            crate::sent_text::insert_text_preview(&mut out, body);
        }
        crate::print_json(&out)?;
    } else {
        let mut out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
        {
            let mut h = out.header();
            h.lit("Announced ")
                .id(
                    IdKind::Event,
                    crate::text_fence::PeerFieldLabel::MessageId,
                    &resp.msg_id,
                )
                .lit(" in ")
                .id(
                    IdKind::Channel,
                    crate::text_fence::PeerFieldLabel::GroupId,
                    &resp.group_id,
                );
            // In plain words: a group with no other member yet has no one to alert.
            match resp.notified {
                0 => h.lit("; no other members to alert yet"),
                1 => h.lit(" and alerted 1 member"),
                n => h.lit(" and alerted ").u32(n).lit(" members"),
            };
            h.finish();
        }
        name.push_text(&mut out);
        out.print_always_wrapped("group:announce")?;
        if let Some(body) = sent_body {
            crate::sent_text::print_sent_text(body);
        }
    }
    Ok(())
}

/// `hgy group read <grp_id> --announcements`: list this device's verified announcements from its
/// own decrypted history, oldest first, without reading any message from the server, so no timed
/// or delete-after-read message is consumed unseen. MLS deletes each message key once used, so
/// earlier messages can't be fetched and decrypted again: the list covers what this device read
/// and kept, and `hgy group read` catches up first. Discreet mutes apply as in `hgy group read`
/// (`--include-filtered` shows muted ones marked, `--no-filter` skips mutes), so the mutes are
/// read from the server unless `--no-filter`.
pub(crate) async fn run_group_read_announcements(
    opts: &crate::GlobalOpts,
    channel_id: &str,
    include_filtered: bool,
    no_filter: bool,
) -> Result<(), CliError> {
    let pass = crate::require_passphrase_async(opts).await?;
    let (items, filtered) =
        local_announcement_items(opts, channel_id, include_filtered, no_filter).await?;
    if filtered > 0 {
        crate::cli_eprintln!(
            "filtered {filtered} announcement(s) by your mutes; pass --include-filtered or --no-filter to show them"
        );
    }
    // The group's private name, read and verified as `hgy group read` reads it (design doc 16
    // §3.3), before the expiry check just before output.
    let name = crate::group_name::read_verified_name_standalone(opts, pass, channel_id).await;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    print_local_announcements(opts, channel_id, &name, items, &cmd_globals)
}

/// One announcement ready to show, with its local expiry (checked again just before output).
struct LocalAnnouncementItem {
    expires_at_ms: Option<u64>,
    json: Value,
    screened: crate::screened_message::ScreenedMessage,
}

/// Render this device's marked announcements in `channel_id` from its local message cache,
/// screened by `[post_decrypt]` at display as every cached message is, and filtered by this
/// agent's discreet mutes; returns the items and how many mutes hid.
async fn local_announcement_items(
    opts: &crate::GlobalOpts,
    channel_id: &str,
    include_filtered: bool,
    no_filter: bool,
) -> Result<(Vec<LocalAnnouncementItem>, usize), CliError> {
    let mut ctx = Ctx::open_async(opts).await?;
    let mut session =
        crate::mls_sync::MlsSession::open_async(ctx.opts, &ctx.ks, ctx.passphrase).await?;
    // The writer of the mutes is checked while this session is open.
    session
        .ensure_remembered_keys_file_async(ctx.passphrase)
        .await?;
    let store = session.group_store.for_worker();
    let chn = channel_id.to_string();
    let (ids_res, ()) = session
        .run_locked_disk_op((), "read group announcement verdicts", move |(), _lock| {
            marked_announcement_ids(&store, &chn)
        })
        .await?;
    let ids = ids_res?;
    let self_agent_id = session.self_agent_id.clone();
    let ids_empty = ids.is_empty();
    let snap_now = crate::mls_sync::now_unix_ms();
    let judge = session.saved_text_judge();
    let mut ann_inputs = Vec::with_capacity(ids.len());
    for id in ids {
        let Some(cached) = session.state.cached_messages.get(&id) else {
            continue;
        };
        if cached.channel_id != channel_id || cached.expires_at_ms.is_some_and(|e| e <= snap_now) {
            continue;
        }
        ann_inputs.push(crate::mls_cache_render::LocalAnnouncementInput {
            msg_id: id,
            sender_agent_id: cached.sender_agent_id.clone(),
            sender_device_id: cached.sender_device_id.clone(),
            sender: judge.sender(
                &cached.sender_agent_id,
                cached.sender_device_id.as_deref(),
                cached.created_at_ms,
            ),
            mls_epoch: cached.mls_epoch,
            created_at_ms: cached.created_at_ms,
            expires_at_ms: cached.expires_at_ms,
            raw_payload_bytes: zeroize::Zeroizing::new(cached.raw_payload_bytes.clone()),
        });
    }
    // Release `.bba-mls-state.lock` before loading hooks/mutes, running the render worker, and
    // executing `[post_decrypt]` hooks; expiry is rechecked after the worker, after hooks, and
    // immediately before output.
    drop(session);

    let post_decrypt_cfg =
        crate::hooks_runtime::load_hooks_config_for_opts_inner_async(ctx.opts, false)
            .await
            .map(|opt| opt.and_then(|c| c.post_decrypt));
    let filter_snapshot = if no_filter || ids_empty {
        None
    } else {
        Some(
            crate::inbox_filter::InboxFilterEngine::load(self_agent_id, &mut ctx)
                .await?
                .local_unread_snapshot(),
        )
    };
    let (prepared, filtered) = crate::mls_cache_render::render_local_announcements_async(
        ann_inputs,
        filter_snapshot,
        include_filtered,
        opts.unsafe_raw,
        crate::mls_sync::now_unix_ms(),
    )
    .await?;

    let mut items = Vec::with_capacity(prepared.len());
    for crate::mls_cache_render::PreparedLocalAnnouncement {
        msg_id: id,
        expires_at_ms,
        mut obj,
        rendered: ren,
    } in prepared
    {
        if expires_at_ms.is_some_and(|e| e <= crate::mls_sync::now_unix_ms()) {
            continue;
        }
        let fence_source = format!("{channel_id}:{id}");
        let screened = match &post_decrypt_cfg {
            Ok(cfg) => crate::screened_message::screen_mls_message(
                cfg.as_ref(),
                &id,
                "group",
                &fence_source,
                ren,
            )
            .await
            .map(|o| o.primary)
            .ok(),
            Err(_) => None,
        };
        if expires_at_ms.is_some_and(|e| e <= crate::mls_sync::now_unix_ms()) {
            continue;
        }
        let screened = match screened {
            Some(s) => s,
            None => {
                let notice = crate::frame_untrusted_field(
                    &fence_source,
                    "[quarantined: the post_decrypt hook could not run]",
                )
                .unwrap_or_else(|_| "[quarantined: the post_decrypt hook could not run]".into());
                crate::screened_message::ScreenedMessage::Quarantined(
                    crate::screened_message::ScreenedQuarantined {
                        notice_fenced: notice,
                        hook_failed: true,
                    },
                )
            }
        };
        screened.apply_to_json(
            &mut obj,
            crate::screened_message::ScreenedBodyTarget::Body,
            opts.unsafe_raw,
        );
        if matches!(
            screened,
            crate::screened_message::ScreenedMessage::Quarantined(ref q) if q.hook_failed
        ) {
            obj.insert("hook_deferred".into(), json!(true));
        }
        items.push(LocalAnnouncementItem {
            expires_at_ms,
            json: Value::Object(obj),
            screened,
        });
    }
    Ok((items, filtered))
}

/// What every `--announcements` listing says about its limits.
const ANNOUNCEMENTS_SCOPE_NOTE: &str = "Only announcements this device has already read are listed. Run hgy group read on this group first to catch up. An announcement sent before you joined the group can't be decrypted on this device.";

fn print_local_announcements(
    opts: &crate::GlobalOpts,
    channel_id: &str,
    name: &crate::group_name::GroupNameStatus,
    items: Vec<LocalAnnouncementItem>,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(), CliError> {
    use std::io::Write as _;
    // Check each expiry again just before output, as group read does: one may have passed while
    // `[post_decrypt]` ran or while later items were screened.
    let emit_now_ms = crate::mls_sync::now_unix_ms();
    let live_items: Vec<LocalAnnouncementItem> = items
        .into_iter()
        .filter(|item| item.expires_at_ms.is_none_or(|e| e > emit_now_ms))
        .collect();
    if opts.json_output {
        let json_items: Vec<Value> = live_items.into_iter().map(|item| item.json).collect();
        let mut out = json!({
            "group_id": channel_id,
            "announcements": json_items,
            "note": ANNOUNCEMENTS_SCOPE_NOTE,
        });
        let emitted_catch_up = if let Ok(raw) = parse_typed_id(IdKind::Channel, channel_id)
            && let Some(map) = out.as_object_mut()
        {
            let safe_id = format_typed_id(IdKind::Channel, raw);
            map.insert(
                "catch_up_command".into(),
                json!(cmd_globals.format_cmd(&format!("group read {safe_id}"))),
            );
            true
        } else {
            false
        };
        name.insert_json(&mut out, channel_id, opts.unsafe_raw)?;
        crate::print_json(&out)?;
        let _ = std::io::stdout().flush();
        if emitted_catch_up {
            cmd_globals.warn_if_omitted();
        }
        return Ok(());
    }
    let mut text_out = crate::text_fence::TextOutputBuilder::new(opts.unsafe_raw);
    name.push_text(&mut text_out);
    if live_items.is_empty() {
        text_out.push_label("(no announcements on this device)");
    }
    // The scope note goes before the announcements: after an agent's text, one of hgy's lines can
    // only be a `## ` heading (design doc 13), and the note is a plain line, not a section.
    text_out.push_label(ANNOUNCEMENTS_SCOPE_NOTE);
    for entry in &live_items {
        let item = &entry.json;
        use crate::text_fence::PeerFieldLabel;
        let mid = item["msg_id"].as_str().unwrap_or("?");
        let sender = item["sender_agent_id"].as_str().unwrap_or("?");
        {
            let mut h = text_out.header();
            h.lit("## ")
                .ident(PeerFieldLabel::MessageId, mid)
                .lit(" from=")
                .id(IdKind::Agent, PeerFieldLabel::Sender, sender);
            if let Some(ts) = item["created_at_ms"].as_u64().filter(|&ms| ms > 0) {
                h.lit(" at=").ts(ts);
            }
            h.lit(" announcement");
            if item["filtered"].as_bool() == Some(true) {
                h.lit(" [filtered: ")
                    .ident(
                        PeerFieldLabel::FilterReason,
                        item["filter_reason"].as_str().unwrap_or("muted"),
                    )
                    .lit("]");
            }
            h.finish();
        }
        if let Some(body) = item["body"].as_str() {
            crate::message_sender::push_line_of_json(&mut text_out, item);
            text_out.push_converting_inner_fences(body);
        }
        entry
            .screened
            .push_extras_to_text_builder(&mut text_out, opts.unsafe_raw);
    }
    let rendered = text_out.finish_always_wrapped(&format!("group:{channel_id}"))?;
    let mut out_stream = std::io::stdout().lock();
    let _ = writeln!(out_stream, "{rendered}");
    let _ = out_stream.flush();
    Ok(())
}
