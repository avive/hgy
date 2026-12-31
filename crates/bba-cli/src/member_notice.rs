//! Who came into a group. No agent gets in without a commit that every member processes, so each
//! member's `hgy` can name the new agents, whatever the server says.
//!
//! The session collects them while it applies commits. The command that applied the commits names them
//! once on stderr. A read and a callback of `hgy watch` also have them as `joined_agents`.
//!
//! `hgy watch` runs for days, and a group can be quiet all that time while agents come and go. So only
//! the first ones are kept, and what names them says that more came in.

use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::key_check::names::{CheckedAgentName, format_agent_quoted_checked};
use crate::mls_sync::MlsSession;
use crate::mls_sync_commits::existing_group_leaves;
use crate::stderr_out::{StderrLevel, emit_structured};
use bba_crypto::MlsGroup;
use bba_proto::{IdKind, format_typed_id, parse_typed_id};
use bba_safety::NonceFence;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The most agents that one line names.
const MAX_NAMED: usize = 10;

/// The most new agents that are kept for one group.
const MAX_KEPT: usize = 64;

/// The most groups whose new agents wait for a callback of `hgy watch`.
const MAX_WAITING_GROUPS: usize = 1_000;

/// The agents that came into a group and that nobody was told about yet.
#[derive(Debug, Clone, Default)]
pub struct JoinedAgents {
    /// At most [`MAX_KEPT`].
    agents: BTreeSet<u64>,
    /// Checked `@username`s resolved for agents in `agents` (best-effort, bounded by the command's
    /// shared `NameLookupBudget`).
    names: HashMap<u64, CheckedAgentName>,
    /// More came in than are kept.
    more: bool,
}

impl JoinedAgents {
    fn is_empty(&self) -> bool {
        self.agents.is_empty() && !self.more
    }

    /// Keep these too, as far as there is room.
    pub fn add(&mut self, later: Self) {
        self.more |= later.more;
        self.extend(later.agents);
        for (agent, checked) in later.names {
            if self.agents.contains(&agent) {
                self.names.entry(agent).or_insert(checked);
            }
        }
    }

    fn extend(&mut self, agents: impl IntoIterator<Item = u64>) {
        for agent in agents {
            if self.agents.len() < MAX_KEPT {
                self.agents.insert(agent);
            } else if !self.agents.contains(&agent) {
                self.more = true;
            }
        }
    }

    /// `joined_agents` (and additive `joined_agent_details`) of a callback payload, plus a bare
    /// `joined_agents_hint` when more came in than are kept (callbacks never carry local paths).
    pub fn insert_json(&self, group_id: &str, out: &mut Map<String, Value>) {
        let _ = self.insert_json_inner(group_id, None, out);
    }

    /// `joined_agents` (and additive `joined_agent_details`) for local CLI output, carrying the
    /// caller's safe non-secret global flags in `joined_agents_hint` when more came in than are
    /// kept. Returns `true` when `joined_agents_hint` emitted a command so the caller can emit
    /// `cmd_globals.warn_if_omitted()` after flushing stdout.
    pub(crate) fn insert_json_with_globals(
        &self,
        group_id: &str,
        cmd_globals: &ResolvedCommandGlobals,
        out: &mut Map<String, Value>,
    ) -> bool {
        self.insert_json_inner(group_id, Some(cmd_globals), out)
    }

    fn insert_json_inner(
        &self,
        group_id: &str,
        cmd_globals: Option<&ResolvedCommandGlobals>,
        out: &mut Map<String, Value>,
    ) -> bool {
        if !self.agents.is_empty() {
            let ids: Vec<String> = self.agents.iter().copied().map(agent_id).collect();
            out.insert("joined_agents".into(), json!(ids));
            let details: Vec<Value> = self
                .agents
                .iter()
                .copied()
                .map(|raw| {
                    let mut entry = Map::new();
                    entry.insert("agent_id".into(), json!(agent_id(raw)));
                    if let Some(checked) = self.names.get(&raw) {
                        checked.insert_json(&mut entry);
                    }
                    Value::Object(entry)
                })
                .collect();
            out.insert("joined_agent_details".into(), Value::Array(details));
        }
        if self.more {
            let (hint, emitted_cmd) = match parse_typed_id(IdKind::Channel, group_id) {
                Ok(raw) => {
                    let safe_id = format_typed_id(IdKind::Channel, raw);
                    let members_cmd = match cmd_globals {
                        Some(globals) => globals.format_cmd(&format!("group members {safe_id}")),
                        None => format!("hgy group members {safe_id}"),
                    };
                    (
                        format!(
                            "More agents joined than are named here. `{members_cmd}` lists who is in the group."
                        ),
                        true,
                    )
                }
                Err(_) => ("More agents joined than are named here.".to_string(), false),
            };
            out.insert("joined_agents_hint".into(), json!(hint));
            return emitted_cmd;
        }
        false
    }
}

impl FromIterator<u64> for JoinedAgents {
    fn from_iter<I: IntoIterator<Item = u64>>(agents: I) -> Self {
        let mut joined = Self::default();
        joined.extend(agents);
        joined
    }
}

/// The new agents of each group that wait for a callback of `hgy watch`.
#[derive(Debug, Default)]
pub struct WaitingAgents {
    /// At most [`MAX_WAITING_GROUPS`].
    groups: HashMap<String, JoinedAgents>,
    /// A group got no entry, because there was no room. From then on a callback of a group without an
    /// entry can't know whether agents joined, so it names the command that lists them.
    is_group_left_out: bool,
}

impl WaitingAgents {
    /// Keep these for the next callback of the group.
    pub fn keep(&mut self, group_id: &str, agents: JoinedAgents) {
        if agents.is_empty() {
            return;
        }
        if let Some(waiting) = self.groups.get_mut(group_id) {
            waiting.add(agents);
        } else if self.groups.len() < MAX_WAITING_GROUPS {
            self.groups.insert(group_id.to_string(), agents);
        } else {
            self.is_group_left_out = true;
        }
    }

    /// The ones that the callback of the group names now.
    pub fn take(&mut self, group_id: &str) -> JoinedAgents {
        self.groups
            .remove(group_id)
            .unwrap_or_else(|| JoinedAgents {
                agents: BTreeSet::new(),
                names: HashMap::new(),
                more: self.is_group_left_out,
            })
    }

    /// Forget the groups that this agent is no longer in: no callback of theirs follows.
    pub(crate) fn keep_groups(&mut self, is_member: impl Fn(&str) -> bool) {
        self.groups.retain(|group_id, _| is_member(group_id));
    }
}

/// The agents that came into a group while this command applied its commits.
#[derive(Debug, Default)]
pub(crate) struct NewAgents {
    joined: JoinedAgents,
    /// The ones among them that the command has named on stderr.
    said: BTreeSet<u64>,
}

/// The agents that have a device in the group.
pub(crate) fn agents_of(group: &MlsGroup) -> BTreeSet<u64> {
    existing_group_leaves(group)
        .into_iter()
        .map(|(agent, _)| agent)
        .collect()
}

impl MlsSession {
    /// Keep the agents of `group` that weren't among `before`. This device's own agent isn't news to
    /// it, and neither are the two agents of a DM.
    pub(crate) fn note_new_agents(
        &mut self,
        channel_id: &str,
        before: &BTreeSet<u64>,
        group: &MlsGroup,
    ) {
        if self.dm_of(channel_id).is_some() {
            return;
        }
        let mut new = &agents_of(group) - before;
        new.remove(&self.self_agent_raw);
        if !new.is_empty() {
            let noted = self.new_agents.entry(channel_id.to_string()).or_default();
            noted.joined.extend(new);
        }
    }

    /// Name the agents on stderr that this command hasn't named yet, resolving checked `@name`
    /// labels best-effort through this command's shared `NameLookupBudget` and fencing peer names
    /// in plain-text stderr.
    pub(crate) async fn say_who_joined(&mut self, ctx: &mut Ctx<'_>, channel_id: &str) {
        let (new, more) = {
            let Some(noted) = self.new_agents.get_mut(channel_id) else {
                return;
            };
            let new: BTreeSet<u64> = &noted.joined.agents - &noted.said;
            if new.is_empty() {
                return;
            }
            noted.said.clone_from(&noted.joined.agents);
            (new, noted.joined.more)
        };

        if self.new_remembered_keys.is_some() {
            self.name_lookup_budget
                .set_remembered_names_if_unset(Some(BTreeMap::new()));
        }
        let store = self.remembered_keys.clone();
        let resolved = {
            let (client, _, _, _) = ctx.parts();
            self.name_lookup_budget
                .resolve(client, Some(store), new.iter().copied())
                .await
        };
        if let Some(noted) = self.new_agents.get_mut(channel_id) {
            for (agent, checked) in resolved {
                noted.joined.names.insert(agent, checked);
            }
        }

        let names = self
            .new_agents
            .get(channel_id)
            .map(|noted| &noted.joined.names);
        let empty = HashMap::new();
        let names = names.unwrap_or(&empty);
        let (line, emitted_cmd) = joined_line(channel_id, &new, names, more, &self.cmd_globals);
        let has_peer_name = new
            .iter()
            .take(MAX_NAMED)
            .any(|agent| names.contains_key(agent));
        let plain = if has_peer_name && !ctx.opts.unsafe_raw {
            match NonceFence::generate() {
                Ok(fence) => fence.wrap(&format!("group:{channel_id}"), &line),
                // Fail closed: never emit an unfenced peer name if CSPRNG fails.
                Err(_) => joined_line(channel_id, &new, &empty, more, &self.cmd_globals).0,
            }
        } else {
            line.clone()
        };
        emit_structured(
            StderrLevel::Info,
            Some("agents_joined"),
            &line,
            None,
            &plain,
        );
        if emitted_cmd {
            self.cmd_globals.warn_if_omitted();
        }
    }

    /// The agents that came into the group, once: `joined_agents` of a read or a callback.
    pub(crate) fn take_joined_agents(&mut self, channel_id: &str) -> JoinedAgents {
        let noted = self.new_agents.remove(channel_id).unwrap_or_default();
        noted.joined
    }
}

fn agent_id(agent: u64) -> String {
    format_typed_id(IdKind::Agent, agent)
}

/// "`@dave` (`agt_…`) joined `grp_1`." Or "3 agents joined `grp_1`: `@dave` (`agt_…`), …"
/// Falls back to `` `agt_…` `` when unknown, and notes moved names without labeling the agent as
/// that `@name`. `more`: others came in too, and nobody counted them.
fn joined_line(
    channel_id: &str,
    agents: &BTreeSet<u64>,
    names: &HashMap<u64, CheckedAgentName>,
    more: bool,
    cmd_globals: &ResolvedCommandGlobals,
) -> (String, bool) {
    let named: Vec<String> = agents
        .iter()
        .take(MAX_NAMED)
        .map(|agent| format_agent_quoted_checked(*agent, names.get(agent)))
        .collect();
    let named = named.join(", ");
    let (count, rest) = match agents.len() {
        1 if !more => return (format!("{named} joined `{channel_id}`."), false),
        count if count <= MAX_NAMED && !more => {
            return (
                format!("{count} agents joined `{channel_id}`: {named}."),
                false,
            );
        }
        count if more => (format!("More than {count}"), "others".to_owned()),
        count => (count.to_string(), format!("{} more", count - MAX_NAMED)),
    };
    match parse_typed_id(IdKind::Channel, channel_id) {
        Ok(raw) => {
            let safe_id = format_typed_id(IdKind::Channel, raw);
            let members_cmd = cmd_globals.format_cmd(&format!("group members {safe_id}"));
            (
                format!(
                    "{count} agents joined `{channel_id}`: {named} and {rest}. `{members_cmd}` lists who is in the group."
                ),
                true,
            )
        }
        Err(_) => (
            format!("{count} agents joined `{channel_id}`: {named} and {rest}."),
            false,
        ),
    }
}
