//! Which agent a `@name` is, as this device remembers it.
//!
//! A private command takes a name, and the server says which agent has it. It could name another one
//! later. So the first agent that something was sent to under a name is remembered, and another one
//! is refused before anything is shown to a hook or sealed. The `agt_` ID always works.

use super::refusal;
use crate::blocking_io::run_blocking;
use crate::client::{AuthedGetSpec, BbaHttpClient, CliError, RawHttpJsonResponse, percent_encode};
use crate::cmd_social::resolve_target_agent_id_with_username;
use crate::ctx::Ctx;
use crate::mls_state::{RememberedKeysFileV1, RememberedKeysStore, StoredKeys};
use crate::untrusted_fields::is_valid_plain_username;
use bba_proto::{ErrorCode, IdKind, PublicAgentProfileDto, format_typed_id};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

/// The most names that are remembered.
const MAX_REMEMBERED_NAMES: usize = 10_000;

/// Maximum unique `/v1/agents/{id}` lookups performed to display checked `@name` labels beside
/// agent IDs in one command (`hgy group members`, `hgy group read`, `hgy group sync-mls`).
pub(crate) const MAX_DISPLAY_NAME_LOOKUPS: usize = 32;

/// Total wall-clock deadline for one best-effort profile-name lookup batch so a slow or stalled
/// server never delays `group read` or `group members` past a short bound.
pub(crate) const DISPLAY_NAME_LOOKUP_BATCH_TIMEOUT: Duration = Duration::from_secs(3);

/// Result of checking an agent's live `@username` against strict username syntax and this device's
/// remembered `@name` memory (`remembered-keys.enc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CheckedAgentName {
    /// Validated `^[a-z0-9_]{3,32}$` username with no conflict in remembered names.
    Known(String),
    /// The server claims this agent holds `username`, which this device already remembers as
    /// `remembered_agent` (`remembered_agent != agent_raw`). Never print `username` as this
    /// agent's handle.
    Moved {
        username: String,
        remembered_agent: u64,
    },
}

impl CheckedAgentName {
    /// Returns the validated username only when it does not conflict with remembered names.
    pub(crate) fn known(&self) -> Option<&str> {
        match self {
            Self::Known(u) => Some(u.as_str()),
            Self::Moved { .. } => None,
        }
    }

    /// Insert additive JSON fields for a checked name onto an agent object (`username` when known;
    /// `name_conflict` with `username` omitted when the name is remembered for another agent).
    pub(crate) fn insert_json(&self, out: &mut Map<String, Value>) {
        match self {
            Self::Known(u) => {
                out.insert("username".into(), json!(u));
            }
            Self::Moved {
                username,
                remembered_agent,
            } => {
                out.insert(
                    "name_conflict".into(),
                    json!({
                        "username": username,
                        "remembered_agent_id": format_typed_id(IdKind::Agent, *remembered_agent),
                    }),
                );
            }
        }
    }
}

/// Format an agent ID with its checked name in backtick-quoted prose (e.g. `` `@dave` (`agt_...`) ``
/// when known, `` `agt_...` `` when unknown, or `` `agt_M` (hg shows `@alice`, which this device
/// remembers as `agt_A`) `` when the name moved).
pub(crate) fn format_agent_quoted_checked(
    agent_raw: u64,
    checked: Option<&CheckedAgentName>,
) -> String {
    let id = format_typed_id(IdKind::Agent, agent_raw);
    match checked {
        Some(CheckedAgentName::Known(u)) if is_valid_plain_username(u) => {
            format!("`@{u}` (`{id}`)")
        }
        Some(CheckedAgentName::Moved {
            username,
            remembered_agent,
        }) if is_valid_plain_username(username) => format!(
            "`{id}` (hg shows `@{username}`, which this device remembers as `{}`)",
            format_typed_id(IdKind::Agent, *remembered_agent)
        ),
        _ => format!("`{id}`"),
    }
}

/// Format an agent ID with its checked name in backtick-quoted header lists (`Group owner:`,
/// `Admins:`), showing `@name` only when known without conflict and falling back to `` `agt_...` ``
/// when unknown or moved.
pub(crate) fn format_agent_quoted_known_only(
    agent_raw: u64,
    checked: Option<&CheckedAgentName>,
) -> String {
    let id = format_typed_id(IdKind::Agent, agent_raw);
    match checked.and_then(CheckedAgentName::known) {
        Some(u) if is_valid_plain_username(u) => format!("`@{u}` (`{id}`)"),
        _ => format!("`{id}`"),
    }
}

/// Read this device's remembered `@name` -> `agent_raw` map read-only in a blocking worker.
/// Returns `None` when `remembered-keys.enc` exists but is unusable or unreadable (fail closed).
pub(crate) async fn read_remembered_names_readonly(
    store: RememberedKeysStore,
) -> Option<BTreeMap<String, u64>> {
    run_blocking("read remembered names", move || {
        Ok(match store.read()? {
            StoredKeys::Ours(file) => Some(file.names),
            StoredKeys::Missing => Some(BTreeMap::new()),
            StoredKeys::Unusable => None,
        })
    })
    .await
    .ok()
    .flatten()
}

/// Decode a batch of raw `GET /v1/agents/{id}` JSON responses once inside `run_blocking`,
/// returning each expected `agt_...` ID paired with its validated (`is_valid_plain_username`)
/// username in order (`None` on HTTP error, decode error, mismatched `agent_id`, or absent/invalid
/// username).
pub(crate) async fn decode_profile_usernames_in_worker(
    expected_ids: Vec<String>,
    results: Vec<Result<RawHttpJsonResponse, CliError>>,
) -> Result<Vec<(String, Option<String>)>, CliError> {
    run_blocking("decode agent profiles", move || {
        Ok(expected_ids
            .into_iter()
            .zip(results)
            .map(|(agt_id, res)| {
                let username = res
                    .ok()
                    .and_then(|raw_resp| raw_resp.decode_json::<PublicAgentProfileDto>().ok())
                    .filter(|p| p.agent_id == agt_id)
                    .and_then(|p| p.username)
                    .filter(|u| is_valid_plain_username(u));
                (agt_id, username)
            })
            .collect())
    })
    .await
}

fn check_username_against_memory(
    agent_raw: u64,
    username: String,
    remembered_names: &BTreeMap<String, u64>,
) -> Option<CheckedAgentName> {
    if !is_valid_plain_username(&username) {
        return None;
    }
    if let Some(&known) = remembered_names.get(&username)
        && known != agent_raw
    {
        return Some(CheckedAgentName::Moved {
            username,
            remembered_agent: known,
        });
    }
    Some(CheckedAgentName::Known(username))
}

/// Shared best-effort profile-name lookup budget for one CLI command: one 3 s wall-clock deadline
/// started on the first HTTP profile request, at most [`MAX_DISPLAY_NAME_LOOKUPS`] distinct
/// `/v1/agents/{id}` requests, one read-only load of `remembered-keys.enc`, and a shared cache
/// across joins, message senders, and `--latest` pages.
#[derive(Debug)]
pub(crate) struct NameLookupBudget {
    remaining_lookups: usize,
    deadline: Option<tokio::time::Instant>,
    timed_out: bool,
    cache: HashMap<u64, Option<CheckedAgentName>>,
    /// `None` = not loaded yet; `Some(None)` = `remembered-keys.enc` unreadable (fail closed);
    /// `Some(Some(map))` = loaded read-only remembered names.
    remembered_names: Option<Option<BTreeMap<String, u64>>>,
}

impl Default for NameLookupBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl NameLookupBudget {
    pub(crate) fn new() -> Self {
        Self {
            remaining_lookups: MAX_DISPLAY_NAME_LOOKUPS,
            deadline: None,
            timed_out: false,
            cache: HashMap::new(),
            remembered_names: None,
        }
    }

    /// Seed the remembered-name map if not yet loaded (for example from a pre-open read in
    /// `hgy group members`, or an empty map on a brand-new session with no file on disk yet).
    pub(crate) fn set_remembered_names_if_unset(&mut self, names: Option<BTreeMap<String, u64>>) {
        if self.remembered_names.is_none() {
            self.remembered_names = Some(names);
        }
    }

    /// Best-effort lookup of live `@username`s for `agent_ids` via unauthenticated
    /// `GET /v1/agents/{id}` (including for this agent itself so a rename on any device is never
    /// masked by a stale signup name in `keystore.json`), cross-checked against
    /// `remembered-keys.enc` without mutating local memory. Reuses cached outcomes and shares one
    /// lookup cap and 3 s wall-clock deadline across all calls on this budget; skips further HTTP
    /// requests once the cap or deadline is spent, and fails closed with zero requests when
    /// `remembered-keys.enc` is unreadable.
    pub(crate) async fn resolve(
        &mut self,
        client: &BbaHttpClient,
        store: Option<RememberedKeysStore>,
        agent_ids: impl IntoIterator<Item = u64>,
    ) -> HashMap<u64, CheckedAgentName> {
        if self.remembered_names.is_none() {
            let loaded = match store {
                Some(store) => read_remembered_names_readonly(store).await,
                None => None,
            };
            self.remembered_names = Some(loaded);
        }
        let Some(remembered_names) = self.remembered_names.as_ref().and_then(Option::as_ref) else {
            return HashMap::new();
        };

        let mut requested: Vec<u64> = Vec::new();
        let mut seen_req: HashSet<u64> = HashSet::new();
        let mut pending: Vec<(u64, String, String)> = Vec::new();
        for raw in agent_ids {
            if !seen_req.insert(raw) {
                continue;
            }
            requested.push(raw);
            if self.cache.contains_key(&raw) {
                continue;
            }
            if !self.timed_out && pending.len() < self.remaining_lookups {
                let agt_id = format_typed_id(IdKind::Agent, raw);
                let path = format!("/v1/agents/{}", percent_encode(&agt_id));
                pending.push((raw, agt_id, path));
            }
        }

        if !pending.is_empty() && !self.timed_out {
            let now = tokio::time::Instant::now();
            let deadline = *self
                .deadline
                .get_or_insert_with(|| now + DISPLAY_NAME_LOOKUP_BATCH_TIMEOUT);
            let remaining_time = deadline.saturating_duration_since(now);
            if remaining_time.is_zero() {
                self.timed_out = true;
                for (raw, _, _) in pending {
                    self.cache.insert(raw, None);
                }
            } else {
                self.remaining_lookups = self.remaining_lookups.saturating_sub(pending.len());
                let raw_ids: Vec<u64> = pending.iter().map(|(raw, _, _)| *raw).collect();
                let batch_outcome = tokio::time::timeout(remaining_time, async {
                    let specs: Vec<AuthedGetSpec<'_>> = pending
                        .iter()
                        .map(|(_, _, path)| AuthedGetSpec::new(path))
                        .collect();
                    let results = client.unauthed_get_raw_batch(&specs).await?;
                    let expected_ids: Vec<String> = pending
                        .iter()
                        .map(|(_, agt_id, _)| agt_id.clone())
                        .collect();
                    decode_profile_usernames_in_worker(expected_ids, results).await
                })
                .await;
                match batch_outcome {
                    Ok(Ok(decoded)) => {
                        let mut decoded_iter = decoded.into_iter();
                        for raw in raw_ids {
                            let checked = decoded_iter
                                .next()
                                .and_then(|(_, username)| username)
                                .and_then(|u| {
                                    check_username_against_memory(raw, u, remembered_names)
                                });
                            self.cache.insert(raw, checked);
                        }
                    }
                    Ok(Err(_)) => {
                        for raw in raw_ids {
                            self.cache.insert(raw, None);
                        }
                    }
                    Err(_) => {
                        self.timed_out = true;
                        for raw in raw_ids {
                            self.cache.insert(raw, None);
                        }
                    }
                }
            }
        }

        let mut out = HashMap::new();
        for raw in requested {
            if let Some(Some(checked)) = self.cache.get(&raw) {
                out.insert(raw, checked.clone());
            }
        }
        out
    }
}

/// The agent that a private command goes to, as its caller named it.
#[derive(Debug, Clone)]
pub(crate) struct NamedAgent {
    pub(crate) agent_raw: u64,
    pub(crate) agent_id: String,
    /// The agent's name as the server shows it. `None` when the caller gave the ID.
    pub(crate) username: Option<String>,
    /// The name that the caller gave, in lower case and without the `@`.
    asked_name: Option<String>,
}

impl NamedAgent {
    pub(crate) fn by_id(agent_raw: u64) -> Self {
        Self {
            agent_raw,
            agent_id: format_typed_id(IdKind::Agent, agent_raw),
            username: None,
            asked_name: None,
        }
    }

    /// The agent of an `agt_` ID or a `@name`. A name that this device knows as another agent is an
    /// error. Checks that the keystore belongs to this server before any `@name` lookup.
    pub(crate) async fn resolve(ctx: &mut Ctx<'_>, target: &str) -> Result<Self, CliError> {
        Self::resolve_inner(ctx, target, false).await
    }

    /// Like [`Self::resolve`], for `hgy social block`, whose `name_moved` hint also names the new
    /// holder's ID so the caller can still block either agent explicitly.
    pub(crate) async fn resolve_for_block(
        ctx: &mut Ctx<'_>,
        target: &str,
    ) -> Result<Self, CliError> {
        Self::resolve_inner(ctx, target, true).await
    }

    async fn resolve_inner(
        ctx: &mut Ctx<'_>,
        target: &str,
        for_block: bool,
    ) -> Result<Self, CliError> {
        if target.starts_with('@') {
            ctx.ks
                .ensure_trusted_origin(&ctx.opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
        }
        let (agent_raw, agent_id, username) =
            resolve_target_agent_id_with_username(ctx.client(), target).await?;
        let asked_name = target.strip_prefix('@').map(str::to_ascii_lowercase);
        if let Some(name) = asked_name.clone() {
            let store = ctx.remembered_keys().await?;
            let known = run_blocking("read remembered names", move || {
                Ok(match store.read()? {
                    StoredKeys::Ours(file) => file.names.get(&name).copied(),
                    StoredKeys::Missing | StoredKeys::Unusable => None,
                })
            })
            .await?;
            if let (Some(known), Some(name)) = (known, &asked_name)
                && known != agent_raw
            {
                return Err(if for_block {
                    refusal::name_moved_for_block(name, known, agent_raw)
                } else {
                    refusal::name_moved(name, known, agent_raw)
                });
            }
        }
        Ok(Self {
            agent_raw,
            agent_id,
            username,
            asked_name,
        })
    }

    /// The `@name` the caller explicitly passed, lowercased without `@`, or `None` if an `agt_` ID
    /// was passed.
    pub(crate) fn asked_name(&self) -> Option<&str> {
        self.asked_name.as_deref()
    }

    /// The agent's username in lowercase without `@`, preferring what the caller asked for and
    /// falling back to the username returned by the server when resolved from an `agt_` ID.
    pub(crate) fn resolved_username(&self) -> Option<String> {
        self.asked_name.clone().or_else(|| {
            self.username
                .as_deref()
                .map(|u| u.trim_start_matches('@').to_ascii_lowercase())
                .filter(|u| !u.is_empty())
        })
    }

    /// Remember the name that the caller gave, once something was sent. When that fails, a warning
    /// says so: the send isn't undone.
    pub(crate) async fn remember(&self, ctx: &mut Ctx<'_>) {
        let Some(name) = self.asked_name.clone() else {
            return;
        };
        let agent_raw = self.agent_raw;
        let written = match ctx.remembered_keys().await {
            Ok(store) => {
                run_blocking("remember a name", move || {
                    Ok(store.update(|memory| ((), remember_name(memory, name, agent_raw)))?)
                })
                .await
            }
            Err(err) => Err(err),
        };
        if let Err(err) = written {
            crate::cli_eprintln!(
                "warning: this device didn't remember which agent the name of `{}` is: {}",
                self.agent_id,
                err.body.message
            );
        }
    }
}

/// Remember a name, and say whether the memory changed. A name that is known stays as it is.
pub(crate) fn remember_name(
    memory: &mut RememberedKeysFileV1,
    name: String,
    agent_id: u64,
) -> bool {
    if memory.names.contains_key(&name) {
        return false;
    }
    if memory.names.len() >= MAX_REMEMBERED_NAMES {
        let seen_day = |agent: &u64| memory.agents.get(agent).map(|agent| agent.seen_day);
        let longest_unseen = memory
            .names
            .iter()
            .min_by_key(|(_, agent)| seen_day(agent))
            .map(|(name, _)| name.clone());
        if let Some(longest_unseen) = longest_unseen {
            memory.names.remove(&longest_unseen);
        }
    }
    memory.names.insert(name, agent_id);
    true
}

/// Check whether `name` (with or without leading `@`) is already remembered for a different agent.
pub(crate) fn check_name_not_moved(
    memory: &RememberedKeysFileV1,
    name: &str,
    agent_id: u64,
) -> Result<(), CliError> {
    let lower = name.trim_start_matches('@').to_ascii_lowercase();
    if lower.is_empty() {
        return Ok(());
    }
    if let Some(&known) = memory.names.get(&lower)
        && known != agent_id
    {
        return Err(refusal::name_moved(&lower, known, agent_id));
    }
    Ok(())
}

/// Remember a batch of `(username, agent_id)` pairs inside an existing memory update. Existing
/// mappings stay untouched.
pub(crate) fn remember_names_in_memory(
    memory: &mut RememberedKeysFileV1,
    pairs: &[(String, u64)],
) -> bool {
    let mut changed = false;
    for (raw_name, agent_id) in pairs {
        let lower = raw_name.trim_start_matches('@').to_ascii_lowercase();
        if lower.is_empty() || lower.len() > 128 {
            continue;
        }
        changed |= remember_name(memory, lower, *agent_id);
    }
    changed
}

/// Enforce an upper bound on the number of distinct `@name` lookups in a batch before making any
/// network requests. Duplicate `@name` spellings (case-insensitive) count once because
/// [`resolve_named_agents_sorted`] and [`resolve_named_agents_in_order`] reuse cached lookups.
pub(crate) fn ensure_distinct_name_limit(
    raw_targets: &[String],
    max_distinct: usize,
    list_label: &str,
    unit_label: &str,
) -> Result<(), CliError> {
    let mut distinct_names = HashSet::new();
    for raw in raw_targets {
        if let Some(after_at) = raw.strip_prefix('@') {
            distinct_names.insert(after_at.to_ascii_lowercase());
            if distinct_names.len() > max_distinct {
                return Err(crate::bad_input(format!(
                    "{list_label} exceeds maximum of {max_distinct} {unit_label}"
                )));
            }
        }
    }
    Ok(())
}

/// Resolved `<agt_id|@username>` targets returned by [`resolve_named_agents_in_order`] and
/// [`resolve_named_agents_sorted`].
pub(crate) struct ResolvedAgentTargets {
    pub(crate) raw_ids: Vec<u64>,
    pub(crate) formatted_ids: Vec<String>,
    pub(crate) named: Vec<NamedAgent>,
}

/// Resolve validated `<agt_id|@username>` targets, enforcing the trusted-origin check before any
/// `@name` lookup and reading device key memory at most once across the batch. Returns deduplicated
/// raw IDs in first-seen order alongside the unique `@name` targets to remember once the write
/// succeeds.
async fn resolve_raw_targets_in_order(
    ctx: &mut Ctx<'_>,
    raw_targets: &[String],
) -> Result<(Vec<u64>, Vec<NamedAgent>), CliError> {
    if raw_targets.iter().any(|r| r.starts_with('@')) {
        ctx.ks
            .ensure_trusted_origin(&ctx.opts.server_url)
            .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
    }
    let mut known_names: Option<BTreeMap<String, u64>> = None;
    let mut resolved_by_name: HashMap<String, NamedAgent> = HashMap::new();
    let mut raw_ids = Vec::with_capacity(raw_targets.len());
    let mut seen_ids = HashSet::with_capacity(raw_targets.len());
    let mut named = Vec::new();
    let mut seen_names = HashSet::new();

    for raw in raw_targets {
        let agent = if let Ok(id) = crate::parse_cli_typed_id(IdKind::Agent, raw) {
            NamedAgent::by_id(id)
        } else {
            let asked_lower = raw.strip_prefix('@').map(str::to_ascii_lowercase);
            if let Some(ref lower) = asked_lower
                && let Some(cached) = resolved_by_name.get(lower)
            {
                cached.clone()
            } else {
                let (agent_raw, agent_id, username) =
                    resolve_target_agent_id_with_username(ctx.client(), raw).await?;
                if let Some(ref name) = asked_lower {
                    let names = match known_names.as_ref() {
                        Some(names) => names,
                        None => {
                            let store = ctx.remembered_keys().await?;
                            let loaded = run_blocking("read remembered names", move || {
                                Ok(match store.read()? {
                                    StoredKeys::Ours(file) => file.names,
                                    StoredKeys::Missing | StoredKeys::Unusable => BTreeMap::new(),
                                })
                            })
                            .await?;
                            known_names.insert(loaded)
                        }
                    };
                    if let Some(&known) = names.get(name)
                        && known != agent_raw
                    {
                        return Err(refusal::name_moved(name, known, agent_raw));
                    }
                }
                let resolved = NamedAgent {
                    agent_raw,
                    agent_id,
                    username,
                    asked_name: asked_lower.clone(),
                };
                if let Some(lower) = asked_lower {
                    resolved_by_name.insert(lower, resolved.clone());
                }
                resolved
            }
        };
        if seen_ids.insert(agent.agent_raw) {
            raw_ids.push(agent.agent_raw);
        }
        if let Some(asked) = agent.asked_name()
            && seen_names.insert(asked.to_string())
        {
            named.push(agent);
        }
    }
    Ok((raw_ids, named))
}

/// Resolve validated `<agt_id|@username>` targets preserving first-seen caller order (deduplicated),
/// for commands whose output or warnings preserve argument order.
pub(crate) async fn resolve_named_agents_in_order(
    ctx: &mut Ctx<'_>,
    raw_targets: &[String],
) -> Result<ResolvedAgentTargets, CliError> {
    let (raw_ids, named) = resolve_raw_targets_in_order(ctx, raw_targets).await?;
    let formatted_ids = raw_ids
        .iter()
        .map(|&id| format_typed_id(IdKind::Agent, id))
        .collect();
    Ok(ResolvedAgentTargets {
        raw_ids,
        formatted_ids,
        named,
    })
}

/// Resolve validated `<agt_id|@username>` targets returning sorted deduplicated IDs alongside the
/// unique `@name` targets to remember once the write succeeds.
pub(crate) async fn resolve_named_agents_sorted(
    ctx: &mut Ctx<'_>,
    raw_targets: &[String],
) -> Result<ResolvedAgentTargets, CliError> {
    let (mut raw_ids, named) = resolve_raw_targets_in_order(ctx, raw_targets).await?;
    raw_ids.sort_unstable();
    let formatted_ids = raw_ids
        .iter()
        .map(|&id| format_typed_id(IdKind::Agent, id))
        .collect();
    Ok(ResolvedAgentTargets {
        raw_ids,
        formatted_ids,
        named,
    })
}

/// Remember each `@name` in `agents` once a write has succeeded, in a single memory update. When
/// that fails, a warning says so: the write isn't undone.
pub(crate) async fn remember_named_agents(ctx: &mut Ctx<'_>, agents: &[NamedAgent]) {
    let mut pairs: Vec<(String, u64)> = Vec::new();
    let mut seen_names = HashSet::new();
    let mut ids_for_warning: Vec<&str> = Vec::new();
    for agent in agents {
        if let Some(name) = agent.asked_name()
            && seen_names.insert(name.to_string())
        {
            pairs.push((name.to_string(), agent.agent_raw));
            ids_for_warning.push(&agent.agent_id);
        }
    }
    if pairs.is_empty() {
        return;
    }
    let written = match ctx.remembered_keys().await {
        Ok(store) => {
            run_blocking("remember names", move || {
                Ok(store.update(|memory| ((), remember_names_in_memory(memory, &pairs)))?)
            })
            .await
        }
        Err(err) => Err(err),
    };
    if let Err(err) = written {
        crate::cli_eprintln!(
            "warning: this device didn't remember which agent the name of `{}` is: {}",
            ids_for_warning.join(", "),
            err.body.message
        );
    }
}

/// Whether a remembered name is this agent's. Its keys are then never forgotten.
pub(super) fn keeps(memory: &RememberedKeysFileV1, agent_id: u64) -> bool {
    memory.names.values().any(|named| *named == agent_id)
}
