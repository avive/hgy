//! Best-effort post-command waiting-inbox hint on `stderr`.
//!
//! After a signed-in `hgy` command succeeds, checks
//! `GET /v1/whats-new?include_following=false&continue_past_long_dms=true` at most once per
//! cooldown window (5 minutes after an empty look; 1 hour after a non-empty look, a muted-only
//! look, an error/timeout, or an explicit `hgy inbox` visit) using the command's already-
//! authenticated Bearer token and warm HTTP client.
//!
//! Counts strictly three buckets — open DM messages, pending DM requests, and pending group
//! invites — excluding the conversation or list that the current command itself just showed or
//! wrote to, reconciling read-only against local `unread-state.json`, and (only when at least one
//! candidate DM or DM request waits) filtering out DMs and senders muted on this device via
//! encrypted `/v1/state/mutes` and `/v1/state/dm_prefs` inside the same `1,500 ms` total
//! wall-clock budget (falling back to the unmuted line if mutes were written on another device or
//! cannot be read, without fetching `/v1/agents/{self}/keys` or touching `remembered-keys.enc`).
//! When an exact message count for a waiting DM cannot be proved (after local replies/`--ack` or
//! on a long DM past the server's per-stream cap), the line names waiting conversations instead of
//! dropping other DMs. Output carries counts only (zero usernames, IDs, or peer text), never
//! modifies `stdout`, never changes exit codes, never retries, spawns no detached tasks, and stays
//! silent on `/v1/whats-new` errors or timeouts (falling back to the unmuted line if only mutes
//! cannot be read).

mod mutes;
mod sidecar;

pub use sidecar::{
    INBOX_HINT_FILE_VERSION, INBOX_HINT_SCHEMA, InboxHintOutcome, InboxHintRecord,
    MAX_INBOX_HINT_FILE_BYTES, resolve_inbox_hint_path, wipe_inbox_hint_if_owned,
};

use self::mutes::{HintMutesFilter, load_hint_mutes_bounded};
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
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Strict total wall-clock budget for the post-command hint (`GET /v1/whats-new` plus optional
/// `/v1/state/mutes` and `/v1/state/dm_prefs` reads; zero retries).
const WHATS_NEW_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Hard response-body cap for each hint probe response (`512 KiB`).
pub(super) const MAX_WHATS_NEW_HINT_BYTES: usize = 512 * 1024;
/// Single read-only, non-consuming triage path excluding `following` and continuing past long DMs.
const WHATS_NEW_HINT_PATH: &str =
    "/v1/whats-new?include_following=false&continue_past_long_dms=true";

/// Authenticated identity, Bearer token, and read-only slot-open keys captured from a `2xx`
/// authenticated request during this CLI invocation so the post-command hint never re-opens the
/// keystore, never retains `signing_seed`, and never re-prompts for a passphrase.
pub(crate) struct AuthedSessionRecord {
    pub(crate) origin: String,
    pub(crate) agent_id: String,
    pub(crate) device_id: String,
    pub(crate) bearer_token: Zeroizing<String>,
    pub(crate) hpke_private_key: Zeroizing<Vec<u8>>,
    pub(crate) own_signing_pubkey: Option<Vec<u8>>,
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
                hpke_private_key: Zeroizing::new(ks.device.hpke_private_key.clone()),
                own_signing_pubkey: ks.cached_device_signing_pubkey().map(ToOwned::to_owned),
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
    /// One or more candidate DMs or DM requests waited, and encrypted mutes filtered out all of
    /// them (with zero waiting group invites): stay silent and record a 1-hour `Found` cooldown
    /// so `/v1/state/mutes` and `/v1/state/dm_prefs` are read at most once an hour.
    MutedEmpty,
    Uncertain,
    Waiting(WaitingSummary),
}

struct SummarizedWaiting {
    eval: WaitingEval,
    /// `true` when Stage 0..2 completed and at least one non-excluded open DM or pending DM
    /// request is waiting, warranting a bounded read of `/v1/state/mutes` and `/v1/state/dm_prefs`.
    has_dm_or_request_candidates: bool,
}

enum DmCmgWait {
    None,
    Exact(usize),
    Inexact { newest_id: String },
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

fn format_cmd_suffix(inbox_cmd: Option<&str>) -> String {
    match inbox_cmd {
        Some(cmd) => format!("`{cmd}`"),
        None => "run `hgy inbox --unread` with the same flags".to_string(),
    }
}

/// Format strictly numeric buckets with static English nouns and zero peer text, names, or IDs.
/// When `inexact_dms > 0`, reports waiting conversations (`New messages wait in N DMs`) rather
/// than a potentially wrong message count or dropping other DMs.
fn format_waiting_line(
    exact_messages: usize,
    exact_dms: usize,
    inexact_dms: usize,
    dm_requests: usize,
    group_invites: usize,
    inbox_cmd: Option<&str>,
) -> Option<String> {
    let suffix = format_cmd_suffix(inbox_cmd);
    if inexact_dms > 0 {
        let total_dms = exact_dms.saturating_add(inexact_dms);
        let dm_word = if total_dms == 1 {
            "1 DM".to_string()
        } else {
            format!("{total_dms} DMs")
        };
        if dm_requests == 0 && group_invites == 0 {
            return Some(format!("New messages wait in {dm_word}: {suffix}"));
        }
        let mut parts: Vec<String> = Vec::with_capacity(3);
        parts.push(format!("New messages in {dm_word}"));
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
        let joined = match parts.as_slice() {
            [a, b] => format!("{a} and {b}"),
            [a, b, c] => format!("{a}, {b} and {c}"),
            _ => return None,
        };
        return Some(format!("{joined} wait: {suffix}"));
    }

    let mut parts: Vec<String> = Vec::with_capacity(3);
    if exact_messages > 0 {
        parts.push(if exact_messages == 1 {
            "1 message".to_string()
        } else {
            format!("{exact_messages} messages")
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
    let total = exact_messages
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
    Some(format!("{joined} {verb}: {suffix}"))
}

/// Evaluate the three allowed buckets (open DM messages, pending DM requests, and pending group
/// invites), excluding conversations/lists shown or written by the current command, reconciling
/// against local `unread-state.json`, and optionally filtering muted DMs / muted senders.
fn summarize_waiting(
    resp: &WhatsNewResponseDto,
    unread: Option<&UnreadStateFile>,
    excl: &ConversationExclusions,
    mutes: Option<&HintMutesFilter>,
    now_ms: u64,
    inbox_cmd: Option<&str>,
) -> SummarizedWaiting {
    // Stage 0 (DMs + pending DM requests) and Stage 2 (pending group invites) always complete
    // before Stage 3 (groups) starts. If the response paused before Stage 3 started, fail closed
    // rather than printing an incomplete count.
    let stages_0_to_2_complete = resp.scan.complete
        || (resp.scan.truncated_sources.is_empty()
            && (resp.scan.groups_checked > 0
                || !resp.groups.is_empty()
                || resp.scan.groups_total.is_some()));
    if !stages_0_to_2_complete {
        return SummarizedWaiting {
            eval: WaitingEval::Uncertain,
            has_dm_or_request_candidates: false,
        };
    }

    let mut exact_messages_total = 0usize;
    let mut exact_dm_count = 0usize;
    let mut inexact_dm_count = 0usize;
    let mut fp_tokens: Vec<String> = Vec::new();
    let mut excluded_any_waiting = false;
    let mut muted_any_waiting = false;
    let mut has_dm_or_request_candidates = false;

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
        let first_raw = dm.first_unread_event_id.as_deref().and_then(event_id_raw);
        let newest_raw = dm.newest_event_id.as_deref().and_then(event_id_raw);
        let latest_raw = dm.latest_unread_event_id.as_deref().and_then(event_id_raw);

        let cmg_wait = if dm.has_more {
            if let Some(lat) = latest_raw {
                if lat <= local_read_raw {
                    DmCmgWait::None
                } else if local_sparse.contains(&lat) {
                    if newest_raw.is_some_and(|n| n > local_read_raw && !local_sparse.contains(&n))
                    {
                        DmCmgWait::Inexact {
                            newest_id: dm.newest_event_id.clone().unwrap_or_default(),
                        }
                    } else {
                        DmCmgWait::None
                    }
                } else {
                    DmCmgWait::Inexact {
                        newest_id: dm.latest_unread_event_id.clone().unwrap_or_default(),
                    }
                }
            } else {
                // Older server (no `latest_unread_event_id`) or reverse scan hit its tail cap:
                // treat the truncated DM as waiting without an exact message count.
                DmCmgWait::Inexact {
                    newest_id: dm.newest_event_id.clone().unwrap_or_default(),
                }
            }
        } else if server_cmg_count == 0 {
            DmCmgWait::None
        } else if local_read_raw == 0 && local_sparse.is_empty() {
            DmCmgWait::Exact(server_cmg_count)
        } else {
            let all_acked = newest_raw.is_some_and(|n| n <= local_read_raw)
                || (first_raw.is_some()
                    && first_raw == newest_raw
                    && newest_raw.is_some_and(|n| local_sparse.contains(&n)));
            if all_acked {
                DmCmgWait::None
            } else if first_raw.is_some_and(|f| {
                f > local_read_raw && !local_sparse.iter().any(|&acked| acked >= f)
            }) {
                DmCmgWait::Exact(server_cmg_count)
            } else if newest_raw.is_some_and(|n| n > local_read_raw && !local_sparse.contains(&n))
                || first_raw.is_some_and(|f| f > local_read_raw && !local_sparse.contains(&f))
            {
                // Server's unread window overlaps local markers (e.g. after an own reply or local
                // `--ack`), and at least one peer message sits unacked above local markers: count
                // this DM as waiting without claiming an exact message count.
                DmCmgWait::Inexact {
                    newest_id: dm.newest_event_id.clone().unwrap_or_default(),
                }
            } else {
                DmCmgWait::None
            }
        };

        let raw_dm_waiting = raw_opening_count > 0 || !matches!(cmg_wait, DmCmgWait::None);
        if excl.excludes_dm(&dm.dm_id, &dm.group_id) {
            if raw_dm_waiting {
                excluded_any_waiting = true;
            }
            continue;
        }
        let dm_waiting = opening_count > 0 || !matches!(cmg_wait, DmCmgWait::None);
        if !dm_waiting {
            continue;
        }
        if mutes.is_some_and(|f| f.is_dm_muted(&dm.dm_id, &dm.peer_agent_id, now_ms)) {
            muted_any_waiting = true;
            continue;
        }

        has_dm_or_request_candidates = true;
        match cmg_wait {
            DmCmgWait::None => {
                exact_dm_count = exact_dm_count.saturating_add(1);
                exact_messages_total = exact_messages_total.saturating_add(opening_count);
                fp_tokens.push(format!(
                    "dm:{}:{}:{}:{}",
                    dm.dm_id,
                    opening_count,
                    dm.newest_event_id.as_deref().unwrap_or(""),
                    opening_count
                ));
            }
            DmCmgWait::Exact(cmg_n) => {
                let dm_n = cmg_n.saturating_add(opening_count);
                exact_dm_count = exact_dm_count.saturating_add(1);
                exact_messages_total = exact_messages_total.saturating_add(dm_n);
                fp_tokens.push(format!(
                    "dm:{}:{}:{}:{}",
                    dm.dm_id,
                    opening_count,
                    dm.newest_event_id.as_deref().unwrap_or(""),
                    dm_n
                ));
            }
            DmCmgWait::Inexact { newest_id } => {
                inexact_dm_count = inexact_dm_count.saturating_add(1);
                fp_tokens.push(format!(
                    "dm_inexact:{}:{}:{}:{}",
                    dm.dm_id, opening_count, newest_id, dm.has_more
                ));
            }
        }
    }

    let mut dm_requests_count = 0usize;
    for req in &resp.pending.dm_requests {
        if req.acknowledged || unread.is_some_and(|u| u.pending.is_dm_request_acked(&req.dm_id)) {
            continue;
        }
        if excl.excludes_dm_request(&req.dm_id) {
            excluded_any_waiting = true;
            continue;
        }
        if mutes.is_some_and(|f| f.is_dm_request_muted(&req.dm_id, &req.initiator_agent_id, now_ms))
        {
            muted_any_waiting = true;
            continue;
        }
        has_dm_or_request_candidates = true;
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
        exact_messages_total,
        exact_dm_count,
        inexact_dm_count,
        dm_requests_count,
        group_invites_count,
        inbox_cmd,
    ) else {
        let eval = if muted_any_waiting {
            WaitingEval::MutedEmpty
        } else if excluded_any_waiting {
            WaitingEval::FilteredEmpty
        } else {
            WaitingEval::Empty
        };
        return SummarizedWaiting {
            eval,
            has_dm_or_request_candidates,
        };
    };
    fp_tokens.sort();
    let digest = sha384(fp_tokens.join("\n").as_bytes());
    SummarizedWaiting {
        eval: WaitingEval::Waiting(WaitingSummary {
            line,
            hint_cmd: inbox_cmd.map(str::to_owned),
            fingerprint: encode_lower_hex(&digest),
        }),
        has_dm_or_request_candidates,
    }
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

    let deadline = Instant::now() + WHATS_NEW_TIMEOUT;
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
    let excl_for_pre = excl.clone();
    let pre = run_blocking("decode whats-new and format inbox hint", move || {
        let Ok(resp) = serde_json::from_slice::<WhatsNewResponseDto>(&raw_bytes) else {
            return Ok(None);
        };
        let inbox_cmd = globals_input.format_command_blocking("inbox --unread");
        let summary = summarize_waiting(
            &resp,
            unread.as_deref(),
            &excl_for_pre,
            None,
            now_ms,
            inbox_cmd.as_deref(),
        );
        Ok(Some((resp, unread, inbox_cmd, summary)))
    })
    .await
    .ok()
    .flatten();
    let Some((resp, unread, inbox_cmd, pre_summary)) = pre else {
        return;
    };

    // Read encrypted mutes and dm_prefs ONLY when at least one non-excluded DM or pending DM
    // request waits, inside the same 1,500 ms total wall-clock budget. Applies only mutes written
    // by this device; if mutes were written on another device or cannot be read, fall back to
    // `pre_summary.eval` (printing as today while keeping the 1-hour `Found` limit).
    let mutes_filter = if pre_summary.has_dm_or_request_candidates {
        load_hint_mutes_bounded(&client, sess, deadline).await
    } else {
        None
    };

    let emit_payload = run_blocking("reconcile and commit inbox hint", move || {
        let eval = match mutes_filter {
            Some(ref filter) => {
                summarize_waiting(
                    &resp,
                    unread.as_deref(),
                    &excl,
                    Some(filter),
                    now_ms,
                    inbox_cmd.as_deref(),
                )
                .eval
            }
            None => pre_summary.eval,
        };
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
            WaitingEval::MutedEmpty => (
                InboxHintRecord {
                    schema: INBOX_HINT_SCHEMA.to_string(),
                    version: INBOX_HINT_FILE_VERSION,
                    origin,
                    agent_id,
                    device_id,
                    last_checked_at_ms: claim_ts,
                    last_outcome: InboxHintOutcome::Found,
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
