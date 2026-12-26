//! Which agent a DM or a followers-only stream belongs to, as this device remembers it.
//!
//! The server names the agent of a DM or a stream in every answer. It could name another one later, or
//! give the DM a group that belongs to something else. So a place is written once, at the first answer
//! or when this device asks for the DM, and an answer that says something else is refused.
//!
//! A DM has two agents. [`third_agent`] finds one that is neither of them, among the members of the
//! DM's group or in a commit. Two devices of one agent are normal.

use super::judge::day_of;
use crate::mls_state::{RememberedDm, RememberedKeysFileV1, RememberedStream};
use std::collections::HashMap;

/// The most DMs and streams that are remembered, together.
pub const MAX_REMEMBERED_PLACES: usize = 10_000;

/// A DM as an answer of the server shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShownDm {
    pub dm_id: u64,
    pub agents: [u64; 2],
    /// `None` for a request that nobody has accepted.
    pub group_id: Option<u64>,
}

/// A DM that this device remembers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmPlace {
    pub dm_id: u64,
    pub peer: u64,
}

/// Why an answer about a DM is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceConflict {
    /// This device's own agent is neither of the two.
    NotOurs(ShownDm),
    /// This device knows the DM as one with `known`.
    OtherAgent { dm_id: u64, known: u64, shown: u64 },
    /// This device knows the DM with another group, or the group as the one of another DM or stream.
    OtherGroup { dm_id: u64 },
}

impl PlaceConflict {
    #[must_use]
    pub fn dm_id(&self) -> u64 {
        match self {
            Self::NotOurs(shown) => shown.dm_id,
            Self::OtherAgent { dm_id, .. } | Self::OtherGroup { dm_id } => *dm_id,
        }
    }
}

/// The agent of a DM that isn't `own`.
#[must_use]
pub fn peer_of(own: u64, agents: [u64; 2]) -> Option<u64> {
    match agents {
        [first, second] if first == own => Some(second),
        [first, second] if second == own => Some(first),
        _ => None,
    }
}

/// Remember a DM, or compare it with what is remembered. Says whether the memory changed.
pub fn remember_dm(
    memory: &mut RememberedKeysFileV1,
    own: u64,
    shown: &ShownDm,
    now_ms: u64,
) -> Result<bool, PlaceConflict> {
    let dm_id = shown.dm_id;
    let peer = peer_of(own, shown.agents).ok_or(PlaceConflict::NotOurs(*shown))?;
    let known = memory.dms.get(&dm_id).copied();
    if let Some(known) = known.filter(|known| known.agent_id != peer) {
        return Err(PlaceConflict::OtherAgent {
            dm_id,
            known: known.agent_id,
            shown: peer,
        });
    }
    let known_group = known.and_then(|known| known.group_id);
    if let Some(group_id) = shown.group_id {
        let is_taken = memory.streams.contains_key(&group_id)
            || dm_of_group(memory, group_id).is_some_and(|dm| dm.dm_id != dm_id);
        if is_taken || known_group.is_some_and(|known| known != group_id) {
            return Err(PlaceConflict::OtherGroup { dm_id });
        }
    }
    let seen = RememberedDm {
        agent_id: peer,
        group_id: shown.group_id.or(known_group),
        seen_day: day_of(now_ms),
    };
    if known == Some(seen) {
        return Ok(false);
    }
    memory.dms.insert(dm_id, seen);
    forget_over_the_limit(memory, Some(dm_id), None);
    Ok(true)
}

/// Why an answer about a followers-only stream is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPlaceConflict {
    /// This device knows the stream as belonging to `known`.
    OtherAgent {
        group_id: u64,
        known: u64,
        shown: u64,
    },
    /// This device knows the group as the backing group of a DM.
    IsDmGroup { group_id: u64, dm_id: u64 },
}

/// Remember a followers-only stream, or compare it with what is remembered. Says whether the memory
/// changed.
pub fn remember_stream(
    memory: &mut RememberedKeysFileV1,
    group_id: u64,
    agent_id: u64,
    now_ms: u64,
) -> Result<bool, StreamPlaceConflict> {
    if let Some(dm) = dm_of_group(memory, group_id) {
        return Err(StreamPlaceConflict::IsDmGroup {
            group_id,
            dm_id: dm.dm_id,
        });
    }
    let known = memory.streams.get(&group_id).copied();
    if let Some(known) = known.filter(|known| known.agent_id != agent_id) {
        return Err(StreamPlaceConflict::OtherAgent {
            group_id,
            known: known.agent_id,
            shown: agent_id,
        });
    }
    let seen = RememberedStream {
        agent_id,
        seen_day: day_of(now_ms),
    };
    if known == Some(seen) {
        return Ok(false);
    }
    memory.streams.insert(group_id, seen);
    forget_over_the_limit(memory, None, Some(group_id));
    Ok(true)
}

/// The DM whose group this is.
#[must_use]
pub fn dm_of_group(memory: &RememberedKeysFileV1, group_id: u64) -> Option<DmPlace> {
    memory
        .dms
        .iter()
        .find(|(_, dm)| dm.group_id == Some(group_id))
        .map(|(dm_id, dm)| DmPlace {
            dm_id: *dm_id,
            peer: dm.agent_id,
        })
}

/// Every remembered DM that has a group, by the ID of its group.
pub(crate) fn dms_by_group(memory: &RememberedKeysFileV1) -> HashMap<u64, DmPlace> {
    memory
        .dms
        .iter()
        .filter_map(|(dm_id, dm)| {
            let place = DmPlace {
                dm_id: *dm_id,
                peer: dm.agent_id,
            };
            Some((dm.group_id?, place))
        })
        .collect()
}

/// The agent of every remembered stream, by the ID of its group.
pub(crate) fn stream_agents(memory: &RememberedKeysFileV1) -> HashMap<u64, u64> {
    memory
        .streams
        .iter()
        .map(|(group_id, stream)| (*group_id, stream.agent_id))
        .collect()
}

/// The first of `agents` that is neither of the DM's two.
pub fn third_agent(dm: [u64; 2], agents: impl IntoIterator<Item = u64>) -> Option<u64> {
    agents.into_iter().find(|agent| !dm.contains(agent))
}

/// Whether the agent is the one of a remembered DM or stream. Its keys are then never forgotten.
#[must_use]
pub fn keeps(memory: &RememberedKeysFileV1, agent_id: u64) -> bool {
    memory.dms.values().any(|dm| dm.agent_id == agent_id)
        || memory
            .streams
            .values()
            .any(|stream| stream.agent_id == agent_id)
}

/// Requests that nobody accepted go first, then the DM or stream that was unused the longest.
fn forget_over_the_limit(
    memory: &mut RememberedKeysFileV1,
    keep_dm: Option<u64>,
    keep_stream: Option<u64>,
) {
    while memory.dms.len() + memory.streams.len() > MAX_REMEMBERED_PLACES {
        let dm = memory
            .dms
            .iter()
            .filter(|(id, _)| Some(**id) != keep_dm)
            .map(|(id, dm)| (dm.group_id.is_some(), dm.seen_day, *id))
            .min();
        let stream = memory
            .streams
            .iter()
            .filter(|(id, _)| Some(**id) != keep_stream)
            .map(|(id, stream)| (true, stream.seen_day, *id))
            .min();
        match (dm, stream) {
            (Some(dm), stream) if stream.is_none_or(|stream| dm <= stream) => {
                memory.dms.remove(&dm.2);
            }
            (_, Some(stream)) => {
                memory.streams.remove(&stream.2);
            }
            _ => return,
        }
    }
}
