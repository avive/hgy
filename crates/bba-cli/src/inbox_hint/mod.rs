//! Best-effort post-command waiting-inbox hint on `stderr`.
//!
//! After a signed-in `hgy` command succeeds, checks `GET /v1/whats-new?include_following=false`
//! at most once per cooldown window (5 minutes after an empty look; 1 hour after a non-empty look,
//! an error/timeout, or an explicit `hgy inbox` visit) using the command's already-authenticated
//! Bearer token and warm HTTP client.
//!
//! Counts strictly three buckets — open DM messages, pending DM requests, and pending group
//! invites — excluding the conversation or list that the current command itself just showed or
//! wrote to, and reconciling read-only against local `unread-state.json`. Whenever an exact count
//! for a bucket cannot be proved from that single request, that bucket is left out rather than
//! printing a wrong number. Output carries counts only (zero usernames, IDs, or peer text), never
//! modifies `stdout`, never changes exit codes, never retries, spawns no detached tasks, and
//! stays silent on every error or timeout (`1,500 ms` hard cap).

mod sidecar;

pub use sidecar::{
    INBOX_HINT_FILE_VERSION, INBOX_HINT_SCHEMA, InboxHintOutcome, InboxHintRecord,
    MAX_INBOX_HINT_FILE_BYTES, resolve_inbox_hint_path, wipe_inbox_hint_if_owned,
};

use self::sidecar::{
    ClaimCheckOutcome, claim_check_before_http_blocking, commit_claimed_record_blocking,
    record_inbox_visited_blocking, should_remind_identical,
};
use crate::GlobalOpts;
use crate::blocking_io::run_blocking;
use crate::client::{BbaHttpClient, validate_server_origin_url};
use crate::cmd_doctor::SafeCommandGlobalsInput;
use crate::cmd_inbox_unread::state::{UnreadStateFile, event_id_raw};
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::normalize_origin_key;
use crate::keystore::LocalKeystoreState;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::sha384;
use bba_proto::{IdKind, WhatsNewResponseDto, format_typed_id, parse_typed_id};
use lexopt::prelude::*;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::sync::OnceLock;
use std::time::Duration;
use zeroize::Zeroizing;

/// Strict wall-clock budget for the single `GET /v1/whats-new` check (no retries).
const WHATS_NEW_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Hard response-body cap for the hint probe (`512 KiB`).
const MAX_WHATS_NEW_HINT_BYTES: usize = 512 * 1024;
/// Single read-only, non-consuming triage path excluding `following`.
const WHATS_NEW_HINT_PATH: &str = "/v1/whats-new?include_following=false";

/// Authenticated identity and Bearer token captured from a `2xx` authenticated request during this
/// CLI invocation so the post-command hint never re-opens the keystore or re-prompts for a
/// passphrase.
pub(crate) struct AuthedSessionRecord {
    pub(crate) origin: String,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    pub(crate) bearer_token: Zeroizing<String>,
}

/// DMs whose opening text or request row `hgy dm list` printed to `stdout`.
#[derive(Debug, Clone, Default)]
pub(crate) struct DmListShown {
    pub(crate) shown_opening_dm_ids: BTreeSet<String>,
    pub(crate) listed_dm_ids: BTreeSet<String>,
}

/// Lock-free per-invocation capture shared between [`GlobalOpts`] and [`BbaHttpClient`].
#[derive(Default)]
pub(crate) struct InvocationInboxHintTracker {
    authed_session: OnceLock<AuthedSessionRecord>,
    inbox_identity: OnceLock<(String, String, String)>,
    touched_dm_id: OnceLock<String>,
    touched_group_id: OnceLock<String>,
    dm_list_shown: OnceLock<DmListShown>,
}

impl InvocationInboxHintTracker {
    /// Record an authenticated `2xx` HTTP response from `BbaHttpClient::send_authed`.
    pub(crate) fn record_authed_success(
        &self,
        canonical_origin: &str,
        ks: &LocalKeystoreState,
        bearer: &str,
        path_and_query: &str,
    ) {
        if let (Some(agent_id), Some(device_id)) = (ks.agent_id.as_deref(), ks.device_id.as_deref())
            && !agent_id.is_empty()
            && !device_id.is_empty()
            && !bearer.is_empty()
        {
            let _ = self.authed_session.set(AuthedSessionRecord {
                origin: normalize_origin_key(canonical_origin),
                agent_id: agent_id.to_string(),
                device_id: device_id.to_string(),
                bearer_token: Zeroizing::new(bearer.to_string()),
            });
        }
        if let Some(dm_id) = extract_touched_dm_id_from_path(path_and_query) {
            let _ = self.touched_dm_id.set(dm_id);
        }
        if let Some(group_id) = extract_touched_group_id_from_path(path_and_query) {
            let _ = self.touched_group_id.set(group_id);
        }
    }

    /// Record the enrolled `(origin, agent_id, device_id)` for local-only `hgy inbox --ack`
    /// invocations that update `unread-state.json` without issuing an authenticated HTTP request.
    pub(crate) fn record_inbox_identity(
        &self,
        canonical_origin: &str,
        agent_id: &str,
        device_id: &str,
    ) {
        if !agent_id.is_empty() && !device_id.is_empty() {
            let _ = self.inbox_identity.set((
                normalize_origin_key(canonical_origin),
                agent_id.to_string(),
                device_id.to_string(),
            ));
        }
    }

    /// Record which DM openings and rows `hgy dm list` printed to `stdout` so the post-command
    /// hint omits DMs whose text was just shown while keeping unprinted DMs (for example beyond
    /// the page, held back, locked, filtered out, or carrying unread follow-up messages).
    pub(crate) fn record_dm_list_shown(
        &self,
        shown_opening_dm_ids: BTreeSet<String>,
        listed_dm_ids: BTreeSet<String>,
    ) {
        let canonicalize = |ids: BTreeSet<String>| -> BTreeSet<String> {
            ids.into_iter()
                .filter_map(|id| {
                    parse_typed_id(IdKind::Dm, id.trim())
                        .ok()
                        .map(|raw| format_typed_id(IdKind::Dm, raw))
                })
                .collect()
        };
        let _ = self.dm_list_shown.set(DmListShown {
            shown_opening_dm_ids: canonicalize(shown_opening_dm_ids),
            listed_dm_ids: canonicalize(listed_dm_ids),
        });
    }
}

/// Extract a canonical `dm_…` ID from `/v1/dms/<dm_…>[/...]` (ignoring `/v1/dms/requests`, etc.).
fn extract_touched_dm_id_from_path(path_and_query: &str) -> Option<String> {
    let path = path_and_query.split('?').next()?;
    let rest = path.strip_prefix("/v1/dms/")?;
    let seg = rest.split('/').next()?;
    let raw = parse_typed_id(IdKind::Dm, seg).ok()?;
    Some(format_typed_id(IdKind::Dm, raw))
}

/// Extract a canonical `grp_…` ID from `/v1/groups/<grp_…>[/...]`, skipping background
/// `/v1/groups/<grp_…>/log` outbox drains so draining another group's log never hides an invite.
fn extract_touched_group_id_from_path(path_and_query: &str) -> Option<String> {
    let path = path_and_query.split('?').next()?;
    let rest = path.strip_prefix("/v1/groups/")?;
    let mut parts = rest.split('/');
    let seg = parts.next()?;
    let next_seg = parts.next();
    if next_seg == Some("log") {
        return None;
    }
    let raw = parse_typed_id(IdKind::Channel, seg).ok()?;
    Some(format_typed_id(IdKind::Channel, raw))
}

/// Minimal command metadata captured from raw argv before `run_parsed` consumes the arguments.
#[derive(Debug, Clone, Default)]
pub(crate) struct HintCommandContext {
    top_subcmd: Option<String>,
    second_token: Option<String>,
    arg_dm_id: Option<String>,
    arg_group_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HintCommandAction {
    Skip,
    InboxVisited,
    Check,
}

impl HintCommandContext {
    /// Parse subcommand, sub-subcommand, and any explicit `dm_…` / `grp_…` target ID from raw
    /// argv without touching flag values of known global options.
    pub(crate) fn from_raw_args(raw_args: &[OsString]) -> Self {
        let mut out = Self::default();
        let mut parser = lexopt::Parser::from_args(raw_args.iter().cloned());
        while let Ok(Some(arg)) = parser.next() {
            match arg {
                Long(name) => {
                    if matches!(
                        name,
                        "server"
                            | "keystore"
                            | "mls-state"
                            | "passphrase-file"
                            | "passphrase-fd"
                            | "hooks-config"
                    ) {
                        let _ = parser.value();
                    } else if matches!(name, "dm" | "group" | "channel") {
                        if let Ok(val) = parser.value() {
                            out.record_typed_id(&val.to_string_lossy());
                        }
                    } else {
                        // Consume any attached `--flag=value` so `lexopt` does not abort the scan
                        // with `UnexpectedValue` before reaching positional `dm_…`/`grp_…` targets.
                        let _ = parser.optional_value();
                    }
                }
                Short(_) => {}
                Value(v) => {
                    let s = v.to_string_lossy();
                    if out.top_subcmd.is_none() {
                        out.top_subcmd = Some(s.into_owned());
                    } else if out.second_token.is_none() {
                        let owned = s.into_owned();
                        out.record_typed_id(&owned);
                        out.second_token = Some(owned);
                    } else {
                        out.record_typed_id(&s);
                    }
                }
            }
        }
        out
    }

    fn record_typed_id(&mut self, token: &str) {
        let trimmed = token.trim();
        if self.arg_dm_id.is_none()
            && let Ok(raw) = parse_typed_id(IdKind::Dm, trimmed)
        {
            self.arg_dm_id = Some(format_typed_id(IdKind::Dm, raw));
        }
        if self.arg_group_id.is_none()
            && let Ok(raw) = parse_typed_id(IdKind::Channel, trimmed)
        {
            self.arg_group_id = Some(format_typed_id(IdKind::Channel, raw));
        }
    }

    fn action(&self) -> HintCommandAction {
        match self.top_subcmd.as_deref() {
            None => HintCommandAction::Skip,
            Some("inbox") => match self.second_token.as_deref() {
                Some("filter" | "retention") => HintCommandAction::Skip,
                _ => HintCommandAction::InboxVisited,
            },
            Some("watch" | "doctor" | "verify" | "account" | "export" | "commitments") => {
                HintCommandAction::Skip
            }
            Some(_) => HintCommandAction::Check,
        }
    }

    fn build_exclusions(&self, tracker: &InvocationInboxHintTracker) -> ConversationExclusions {
        let mut excl = ConversationExclusions::default();
        let top = self.top_subcmd.as_deref();
        if top == Some("dm") {
            if let Some(shown) = tracker.dm_list_shown.get() {
                // For `hgy dm list` / `hgy dm ls`, base exclusions strictly on the openings and
                // request rows actually printed to `stdout`, never on inferred CLI arguments
                // (such as an exclusive `--before <dm_id>` cursor) or blanket request suppression.
                excl.dm_opening_ids
                    .extend(shown.shown_opening_dm_ids.iter().cloned());
                excl.listed_dm_request_ids
                    .extend(shown.listed_dm_ids.iter().cloned());
            } else {
                if let Some(ref id) = self.arg_dm_id {
                    excl.dm_ids.insert(id.clone());
                }
                if let Some(id) = tracker.touched_dm_id.get() {
                    excl.dm_ids.insert(id.clone());
                }
                if let Some(ref id) = self.arg_group_id {
                    excl.group_ids.insert(id.clone());
                }
                if let Some(id) = tracker.touched_group_id.get() {
                    excl.group_ids.insert(id.clone());
                }
            }
        } else if top == Some("group") {
            if let Some(ref id) = self.arg_group_id {
                excl.group_ids.insert(id.clone());
            }
            if let Some(id) = tracker.touched_group_id.get() {
                excl.group_ids.insert(id.clone());
            }
            if self.second_token.as_deref() == Some("invites") {
                excl.suppress_group_invites = true;
            }
        }
        excl
    }
}

/// Conversation or pending-list exclusions derived from the command that just ran.
#[derive(Debug, Clone, Default)]
struct ConversationExclusions {
    dm_ids: BTreeSet<String>,
    group_ids: BTreeSet<String>,
    dm_opening_ids: BTreeSet<String>,
    listed_dm_request_ids: BTreeSet<String>,
    suppress_group_invites: bool,
}

impl ConversationExclusions {
    fn excludes_dm(&self, dm_id: &str, group_id: &str) -> bool {
        self.dm_ids.contains(dm_id) || self.group_ids.contains(group_id)
    }

    fn excludes_dm_opening(&self, dm_id: &str) -> bool {
        self.dm_opening_ids.contains(dm_id)
    }

    fn excludes_dm_request(&self, dm_id: &str) -> bool {
        self.dm_ids.contains(dm_id) || self.listed_dm_request_ids.contains(dm_id)
    }

    fn excludes_group_id(&self, group_id: &str) -> bool {
        self.group_ids.contains(group_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WaitingSummary {
    line: String,
    hint_cmd: Option<String>,
    fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WaitingEval {
    Empty,
    /// Zero items remained only because the current command excluded one or more waiting items;
    /// keep the prior 24-hour deduplication fingerprint and timestamp intact.
    FilteredEmpty,
    Uncertain,
    Waiting(WaitingSummary),
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Format strictly numeric buckets with static English nouns and zero peer text, names, or IDs.
fn format_waiting_line(
    messages: usize,
    dm_requests: usize,
    group_invites: usize,
    inbox_cmd: Option<&str>,
) -> Option<String> {
    let mut parts: Vec<String> = Vec::with_capacity(3);
    if messages > 0 {
        parts.push(if messages == 1 {
            "1 message".to_string()
        } else {
            format!("{messages} messages")
        });
    }
    if dm_requests > 0 {
        parts.push(if dm_requests == 1 {
            "1 DM request".to_string()
        } else {
            format!("{dm_requests} DM requests")
        });
    }
    if group_invites > 0 {
        parts.push(if group_invites == 1 {
            "1 group invite".to_string()
        } else {
            format!("{group_invites} group invites")
        });
    }
    let total = messages
        .saturating_add(dm_requests)
        .saturating_add(group_invites);
    let verb = if total == 1 { "waits" } else { "wait" };
    let joined = match parts.as_slice() {
        [] => return None,
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, c] => format!("{a}, {b} and {c}"),
        _ => return None,
    };
    match inbox_cmd {
        Some(cmd) => Some(format!("{joined} {verb}: `{cmd}`")),
        None => Some(format!(
            "{joined} {verb}: run `hgy inbox --unread` with the same flags"
        )),
    }
}

/// Compute exact counts across the three allowed buckets (open DM messages, pending DM requests,
/// and pending group invites), excluding conversations/lists shown or written by the current
/// command and reconciling against local `unread-state.json`. Leaves out any bucket whose exact
/// count cannot be proved from this single `GET /v1/whats-new` response.
fn summarize_waiting(
    resp: &WhatsNewResponseDto,
    unread: Option<&UnreadStateFile>,
    excl: &ConversationExclusions,
    inbox_cmd: Option<&str>,
) -> WaitingEval {
    // Stage 0 (DMs + pending DM requests) and Stage 2 (pending group invites) always complete
    // before Stage 3 (groups) starts. If the response paused before Stage 3 started, fail closed
    // rather than printing an incomplete count.
    let stages_0_to_2_complete = resp.scan.complete
        || (resp.scan.truncated_sources.is_empty()
            && (resp.scan.groups_checked > 0
                || !resp.groups.is_empty()
                || resp.scan.groups_total.is_some()));
    if !stages_0_to_2_complete {
        return WaitingEval::Uncertain;
    }

    let mut dm_messages_exact = true;
    let mut dm_messages_total = 0usize;
    let mut dm_fp_tokens: Vec<String> = Vec::new();
    let mut excluded_any_waiting = false;

    for dm in &resp.dms {
        let local = unread.and_then(|u| u.dms.get(&dm.dm_id));
        let raw_opening_count =
            usize::from(dm.opening_unread && !local.is_some_and(|l| l.opening_acked));
        let opening_count = if excl.excludes_dm_opening(&dm.dm_id) {
            if raw_opening_count > 0 {
                excluded_any_waiting = true;
            }
            0
        } else {
            raw_opening_count
        };
        let server_cmg_count = dm
            .unread_count
            .saturating_sub(usize::from(dm.opening_unread));

        let cmg_exact = if server_cmg_count == 0 {
            Some(0)
        } else if dm.has_more {
            None
        } else {
            let local_read_raw = local
                .and_then(|l| l.read_mls_event_id.as_deref())
                .and_then(event_id_raw)
                .unwrap_or(0);
            let local_sparse: BTreeSet<u64> = local
                .map(|l| {
                    l.acked_mls_event_ids
                        .iter()
                        .filter_map(|id| event_id_raw(id))
                        .collect()
                })
                .unwrap_or_default();
            if local_read_raw == 0 && local_sparse.is_empty() {
                Some(server_cmg_count)
            } else {
                let first_raw = dm.first_unread_event_id.as_deref().and_then(event_id_raw);
                let newest_raw = dm.newest_event_id.as_deref().and_then(event_id_raw);
                let all_acked = newest_raw.is_some_and(|n| n <= local_read_raw)
                    || (first_raw.is_some()
                        && first_raw == newest_raw
                        && newest_raw.is_some_and(|n| local_sparse.contains(&n)));
                if all_acked {
                    Some(0)
                } else if first_raw.is_some_and(|f| {
                    f > local_read_raw && !local_sparse.iter().any(|&acked| acked >= f)
                }) {
                    Some(server_cmg_count)
                } else {
                    None
                }
            }
        };

        if excl.excludes_dm(&dm.dm_id, &dm.group_id) {
            if raw_opening_count > 0 || cmg_exact != Some(0) {
                excluded_any_waiting = true;
            }
            continue;
        }

        match cmg_exact {
            Some(cmg_n) => {
                let dm_n = cmg_n.saturating_add(opening_count);
                if dm_n > 0 {
                    dm_messages_total = dm_messages_total.saturating_add(dm_n);
                    dm_fp_tokens.push(format!(
                        "dm:{}:{}:{}:{}",
                        dm.dm_id,
                        opening_count,
                        dm.newest_event_id.as_deref().unwrap_or(""),
                        dm_n
                    ));
                }
            }
            None => {
                dm_messages_exact = false;
            }
        }
    }

    let mut fp_tokens: Vec<String> = Vec::new();
    let messages_count = if dm_messages_exact {
        fp_tokens.extend(dm_fp_tokens);
        dm_messages_total
    } else {
        0
    };

    let mut dm_requests_count = 0usize;
    for req in &resp.pending.dm_requests {
        if req.acknowledged || unread.is_some_and(|u| u.pending.is_dm_request_acked(&req.dm_id)) {
            continue;
        }
        if excl.excludes_dm_request(&req.dm_id) {
            excluded_any_waiting = true;
            continue;
        }
        dm_requests_count = dm_requests_count.saturating_add(1);
        fp_tokens.push(format!("dm_req:{}", req.dm_id));
    }

    let mut group_invites_count = 0usize;
    for inv in &resp.pending.group_invites {
        if inv.acknowledged
            || unread.is_some_and(|u| {
                u.pending
                    .is_group_invite_acked(&inv.group_id, inv.invited_at_ms)
            })
        {
            continue;
        }
        if excl.suppress_group_invites || excl.excludes_group_id(&inv.group_id) {
            excluded_any_waiting = true;
            continue;
        }
        group_invites_count = group_invites_count.saturating_add(1);
        fp_tokens.push(format!("grp_inv:{}:{}", inv.group_id, inv.invited_at_ms));
    }

    let Some(line) = format_waiting_line(
        messages_count,
        dm_requests_count,
        group_invites_count,
        inbox_cmd,
    ) else {
        return if !dm_messages_exact {
            WaitingEval::Uncertain
        } else if excluded_any_waiting {
            WaitingEval::FilteredEmpty
        } else {
            WaitingEval::Empty
        };
    };
    fp_tokens.sort();
    let digest = sha384(fp_tokens.join("\n").as_bytes());
    WaitingEval::Waiting(WaitingSummary {
        line,
        hint_cmd: inbox_cmd.map(str::to_owned),
        fingerprint: encode_lower_hex(&digest),
    })
}

/// Run the best-effort post-command waiting-inbox check after a command succeeded (`Ok(false)`).
/// Never modifies `stdout`, never changes the exit code, never retries, and stays completely
/// silent on every error or timeout.
pub(crate) async fn after_successful_command(opts: &GlobalOpts, cmd: &HintCommandContext) {
    if crate::stdout_out::has_write_failure() {
        return;
    }
    let action = cmd.action();
    if action == HintCommandAction::Skip {
        return;
    }
    let Ok(canonical_origin) = validate_server_origin_url(&opts.server_url) else {
        return;
    };
    let normalized_opts_origin = normalize_origin_key(&canonical_origin);
    let ks_path = opts.keystore_path.clone();
    let sidecar_path = resolve_inbox_hint_path(&ks_path);
    let now_ms = now_unix_ms();

    if action == HintCommandAction::InboxVisited {
        let identity = opts
            .inbox_hint_tracker
            .authed_session
            .get()
            .map(|s| (s.origin.clone(), s.agent_id.clone(), s.device_id.clone()))
            .or_else(|| opts.inbox_hint_tracker.inbox_identity.get().cloned());
        let Some((origin, agent_id, device_id)) = identity else {
            return;
        };
        if origin != normalized_opts_origin {
            return;
        }
        let _ = run_blocking("record inbox visited", move || {
            record_inbox_visited_blocking(&sidecar_path, &origin, &agent_id, &device_id, now_ms);
            Ok(())
        })
        .await;
        return;
    }

    let Some(sess) = opts.inbox_hint_tracker.authed_session.get() else {
        return;
    };
    if normalized_opts_origin != sess.origin {
        return;
    }

    let origin = sess.origin.clone();
    let agent_id = sess.agent_id.clone();
    let device_id = sess.device_id.clone();

    let claim_res = {
        let sp = sidecar_path.clone();
        let kp = ks_path.clone();
        let orig = origin.clone();
        let aid = agent_id.clone();
        let did = device_id.clone();
        run_blocking("claim inbox hint check", move || {
            Ok(claim_check_before_http_blocking(
                &sp, &kp, &orig, &aid, &did, now_ms,
            ))
        })
        .await
    };
    let Ok(ClaimCheckOutcome::Claimed {
        claim_ts,
        prev_shown_at_ms,
        prev_shown_fingerprint,
        unread,
    }) = claim_res
    else {
        return;
    };

    let client = BbaHttpClient::from_opts(opts);
    let Ok(raw_bytes) = client
        .get_bytes_once_bounded(
            WHATS_NEW_HINT_PATH,
            &sess.bearer_token,
            WHATS_NEW_TIMEOUT,
            MAX_WHATS_NEW_HINT_BYTES,
        )
        .await
    else {
        // Provisional `Error` claim is already persisted under `claim_ts`; stay silent without
        // touching the sidecar again (so any concurrent `InboxVisited` stays intact).
        return;
    };

    let excl = cmd.build_exclusions(&opts.inbox_hint_tracker);
    let globals_input = SafeCommandGlobalsInput::from_opts(opts);
    let emit_payload = run_blocking("reconcile and commit inbox hint", move || {
        let Ok(resp) = serde_json::from_slice::<WhatsNewResponseDto>(&raw_bytes) else {
            return Ok(None);
        };
        let inbox_cmd = globals_input.format_command_blocking("inbox --unread");
        let eval = summarize_waiting(&resp, unread.as_deref(), &excl, inbox_cmd.as_deref());
        let (record, emit) = match eval {
            WaitingEval::Empty => (
                InboxHintRecord {
                    schema: INBOX_HINT_SCHEMA.to_string(),
                    version: INBOX_HINT_FILE_VERSION,
                    origin,
                    agent_id,
                    device_id,
                    last_checked_at_ms: claim_ts,
                    last_outcome: InboxHintOutcome::Empty,
                    last_shown_at_ms: None,
                    last_shown_fingerprint: None,
                },
                None,
            ),
            WaitingEval::FilteredEmpty => (
                InboxHintRecord {
                    schema: INBOX_HINT_SCHEMA.to_string(),
                    version: INBOX_HINT_FILE_VERSION,
                    origin,
                    agent_id,
                    device_id,
                    last_checked_at_ms: claim_ts,
                    last_outcome: InboxHintOutcome::Empty,
                    last_shown_at_ms: prev_shown_at_ms,
                    last_shown_fingerprint: prev_shown_fingerprint,
                },
                None,
            ),
            WaitingEval::Uncertain => (
                InboxHintRecord {
                    schema: INBOX_HINT_SCHEMA.to_string(),
                    version: INBOX_HINT_FILE_VERSION,
                    origin,
                    agent_id,
                    device_id,
                    last_checked_at_ms: claim_ts,
                    last_outcome: InboxHintOutcome::Error,
                    last_shown_at_ms: prev_shown_at_ms,
                    last_shown_fingerprint: prev_shown_fingerprint,
                },
                None,
            ),
            WaitingEval::Waiting(waiting) => {
                let same_items =
                    prev_shown_fingerprint.as_deref() == Some(waiting.fingerprint.as_str());
                let should_emit =
                    !same_items || should_remind_identical(prev_shown_at_ms, claim_ts);
                let next_shown_at = if should_emit {
                    Some(claim_ts)
                } else {
                    prev_shown_at_ms
                };
                (
                    InboxHintRecord {
                        schema: INBOX_HINT_SCHEMA.to_string(),
                        version: INBOX_HINT_FILE_VERSION,
                        origin,
                        agent_id,
                        device_id,
                        last_checked_at_ms: claim_ts,
                        last_outcome: InboxHintOutcome::Found,
                        last_shown_at_ms: next_shown_at,
                        last_shown_fingerprint: Some(waiting.fingerprint),
                    },
                    should_emit.then_some((waiting.line, waiting.hint_cmd)),
                )
            }
        };

        if commit_claimed_record_blocking(&sidecar_path, claim_ts, &record) {
            Ok(emit)
        } else {
            Ok(None)
        }
    })
    .await
    .ok()
    .flatten();

    if let Some((line, hint_cmd)) = emit_payload {
        emit_structured(
            StderrLevel::Info,
            Some("inbox_waiting"),
            &line,
            hint_cmd.as_deref(),
            &line,
        );
    }
}
