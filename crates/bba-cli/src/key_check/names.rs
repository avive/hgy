//! Which agent a `@name` is, as this device remembers it.
//!
//! A private command takes a name, and the server says which agent has it. It could name another one
//! later. So the first agent that something was sent to under a name is remembered, and another one
//! is refused before anything is shown to a hook or sealed. The `agt_` ID always works.

use super::refusal;
use crate::blocking_io::run_blocking;
use crate::client::CliError;
use crate::cmd_social::resolve_target_agent_id_with_username;
use crate::ctx::Ctx;
use crate::mls_state::{RememberedKeysFileV1, StoredKeys};
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The most names that are remembered.
const MAX_REMEMBERED_NAMES: usize = 10_000;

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
                return Err(refusal::name_moved(name, known, agent_raw));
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
#[expect(dead_code, reason = "used by group/stream --notify target resolution")]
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
