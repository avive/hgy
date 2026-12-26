//! The followers-only streams that this device remembers, as the commands use them: which agent's
//! posts a group holds.
//!
//! - A command that names an agent goes through [`stream_of_asked_agent`]. A stream of another agent
//!   is refused there, before anything is joined, read, sent or paid.
//! - Many commands know a stream only by the ID of its group. They learn its agent from the list of
//!   the agent's groups, with [`learn_streams`].
//! - What counts as a post goes by the group ID ([`is_no_post`]), so the rule holds under every command
//!   that reads.
//!
//! The rule for what is remembered is in [`crate::key_check::places`].

use crate::blocking_io::run_blocking;
use crate::client::{CliError, percent_encode};
use crate::cmd_social::format_agent_lookup_path_segment;
use crate::ctx::Ctx;
use crate::key_check::names::remember_name;
use crate::key_check::places::remember_stream;
use crate::key_check::refusal;
use crate::keystore_err;
use crate::message_sender::MessageSender;
use crate::mls_payload_codec::RenderedMlsPayloadTolerant;
use crate::mls_state::RememberedKeysFileV1;
use crate::mls_sync::MlsSession;
use bba_proto::{
    ExportGroupMembershipDto, IdKind, ToFollowersStreamDto, format_typed_id, parse_typed_id,
};
use std::collections::HashMap;

/// The reason in `filter_reason` for a top-level text that isn't from the followed agent.
pub(crate) const NO_POST: &str = "non_owner_top_level";

/// A followers-only stream as an answer of the server shows it.
#[derive(Clone, Copy)]
struct ShownStream {
    group_id: u64,
    /// The agent whose posts it holds.
    agent_id: u64,
}

/// The agent whose stream a command asks for.
pub(crate) enum AskedStream {
    Own,
    Agent(u64),
    /// In lower case and without the `@`.
    Name(String),
}

impl AskedStream {
    /// Read the command's target, which is the own agent when there is none. It needs no keystore, so
    /// a mistyped target is refused before anything else.
    pub(crate) fn parse(target: Option<&str>) -> Result<Self, CliError> {
        let Some(target) = target else {
            return Ok(Self::Own);
        };
        let segment = format_agent_lookup_path_segment(target)?;
        match segment.strip_prefix('@') {
            Some(name) => Ok(Self::Name(name.to_string())),
            None => Ok(Self::Agent(parse_typed_id(IdKind::Agent, &segment)?)),
        }
    }
}

/// Whether a command may make this device's local state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalState {
    MayBeMade,
    StaysAsItIs,
}

impl MlsSession {
    /// The agent whose followers-only stream this group is, as far as this device knows.
    pub(crate) fn stream_agent_of(&self, channel_id: &str) -> Option<String> {
        stream_agent_in(&self.stream_agents, channel_id)
    }
}

/// The agent of the stream whose group is `channel_id`, among the remembered ones.
pub(crate) fn stream_agent_in(
    stream_agents: &HashMap<u64, u64>,
    channel_id: &str,
) -> Option<String> {
    let group_id = parse_typed_id(IdKind::Channel, channel_id).ok()?;
    let agent = stream_agents.get(&group_id)?;
    Some(format_typed_id(IdKind::Agent, *agent))
}

/// Whether a text in a stream is no post: it stands at the top level, and isn't from an accepted
/// device of the followed agent. A device that this device couldn't check yet still counts, so that
/// an agent's posts don't vanish with a lost file.
pub(crate) fn is_no_post(
    stream_agent: Option<&str>,
    sender: &MessageSender,
    text: &RenderedMlsPayloadTolerant,
) -> bool {
    let is_top_level = match text {
        RenderedMlsPayloadTolerant::Message(fields) => fields.reply_to.is_none(),
        RenderedMlsPayloadTolerant::UnsupportedVersion { .. }
        | RenderedMlsPayloadTolerant::MalformedFramedNotice { .. } => true,
        RenderedMlsPayloadTolerant::Reaction { .. } => false,
    };
    is_top_level && stream_agent.is_some_and(|agent| !sender.counts_as(agent))
}

/// Read the followers-only stream of the agent that was asked for, and remember whose it is. The first
/// answer to a name also says whose name it is, as for a DM.
pub(crate) async fn stream_of_asked_agent(
    ctx: &mut Ctx<'_>,
    asked: AskedStream,
    local_state: LocalState,
) -> Result<ToFollowersStreamDto, CliError> {
    let (segment, asked_agent) = match &asked {
        AskedStream::Own => {
            let own = ctx.ks.agent_id.clone().ok_or_else(|| {
                keystore_err("missing agent_id in keystore; complete signup first")
            })?;
            let agent = parse_typed_id(IdKind::Agent, &own)?;
            (own, Some(agent))
        }
        AskedStream::Agent(agent) => (format_typed_id(IdKind::Agent, *agent), Some(*agent)),
        AskedStream::Name(name) => (format!("@{name}"), None),
    };
    let path = format!("/v1/agents/{}/to-followers", percent_encode(&segment));
    let view: ToFollowersStreamDto = ctx.get_json(&path).await?;
    let shown = ShownStream {
        group_id: parse_typed_id(IdKind::Channel, &view.group_id)?,
        agent_id: parse_typed_id(IdKind::Agent, &view.owner_agent_id)?,
    };
    if let Some(agent) = asked_agent.filter(|agent| *agent != shown.agent_id) {
        return Err(refusal::stream_of_other_agent(agent, shown.agent_id));
    }
    match remember_answer(ctx, asked, shown, local_state).await {
        Ok(compared) => compared?,
        Err(err) if local_state == LocalState::StaysAsItIs => crate::cli_eprintln!(
            "warning: this device could neither compare nor remember whose stream this is: {}",
            err.body.message
        ),
        Err(err) => return Err(err),
    }
    Ok(view)
}

/// The outer error says that the file of remembered keys can't be used, the inner one that the answer
/// doesn't fit it.
async fn remember_answer(
    ctx: &mut Ctx<'_>,
    asked: AskedStream,
    shown: ShownStream,
    local_state: LocalState,
) -> Result<Result<(), CliError>, CliError> {
    let store = match local_state {
        LocalState::MayBeMade => ctx.remembered_keys().await?,
        LocalState::StaysAsItIs => match ctx.existing_remembered_keys().await? {
            Some(store) => store,
            None => return Ok(Ok(())),
        },
    };
    run_blocking("remember a stream", move || {
        Ok(store.update(|memory| compare_and_remember(memory, asked, &shown))?)
    })
    .await
}

/// Compare the answer with `memory`, and add what is new. Says whether the memory changed.
fn compare_and_remember(
    memory: &mut RememberedKeysFileV1,
    asked: AskedStream,
    shown: &ShownStream,
) -> (Result<(), CliError>, bool) {
    if let AskedStream::Name(name) = &asked
        && let Some(known) = memory.names.get(name).copied()
        && known != shown.agent_id
    {
        let moved = refusal::name_moved(name, known, shown.agent_id);
        return (Err(moved), false);
    }
    let now_ms = crate::hooks_runtime::now_unix_ms();
    match remember_stream(memory, shown.group_id, shown.agent_id, now_ms) {
        Ok(learned) => {
            let named = match asked {
                AskedStream::Name(name) => remember_name(memory, name, shown.agent_id),
                AskedStream::Own | AskedStream::Agent(_) => false,
            };
            (Ok(()), learned || named)
        }
        Err(conflict) => (
            Err(refusal::group_of_other_place(shown.agent_id, conflict)),
            false,
        ),
    }
}

/// Learn from the list of the agent's groups whose stream each one is. A group that this device knows
/// already stays as it is.
///
/// The command reads the list for something else. So a device without the file makes none, and when the
/// file can't be written the next command learns it.
pub(crate) async fn learn_streams(ctx: &mut Ctx<'_>, groups: &[ExportGroupMembershipDto]) {
    let shown: Vec<ShownStream> = groups.iter().filter_map(shown_stream).collect();
    if shown.is_empty() {
        return;
    }
    let Ok(Some(store)) = ctx.existing_remembered_keys().await else {
        return;
    };
    let _ = run_blocking("remember streams", move || {
        Ok(store.update(|memory| {
            let now_ms = crate::hooks_runtime::now_unix_ms();
            let mut changed = false;
            for stream in &shown {
                if !memory.streams.contains_key(&stream.group_id) {
                    changed |= remember_stream(memory, stream.group_id, stream.agent_id, now_ms)
                        .unwrap_or(false);
                }
            }
            ((), changed)
        })?)
    })
    .await;
}

fn shown_stream(group: &ExportGroupMembershipDto) -> Option<ShownStream> {
    Some(ShownStream {
        group_id: parse_typed_id(IdKind::Channel, &group.group_id).ok()?,
        agent_id: parse_typed_id(IdKind::Agent, group.stream_agent_id.as_deref()?).ok()?,
    })
}
