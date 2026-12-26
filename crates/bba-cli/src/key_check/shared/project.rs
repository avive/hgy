//! Upload projection, envelope-derived priority-ordered budget eviction, and checked group-owner
//! succession replacement for `key_memory`.

use super::codec::encode_shared_memory;
use super::merge::{
    merge_community_grants_into, trim_own_revocations, verify_own_signed_revocation,
};
use super::{
    MAX_SHARED_AGENTS, MAX_SHARED_COMMUNITIES, MAX_SHARED_DMS, MAX_SHARED_DOMAIN_BYTES,
    MAX_SHARED_GROUP_OWNERS, MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES, MAX_SHARED_NAME_BYTES,
    MAX_SHARED_NAMES, MAX_SHARED_PENDING_GRANT_ENDINGS, MAX_SHARED_REVOKED_DEVICES_PER_AGENT,
    MAX_SHARED_STREAMS, MAX_SHARED_WITNESSES_PER_ENTRY, ProjectedSharedMemory,
    SHARED_KEY_MEMORY_SCHEMA_VERSION, SharedAgentEntry, SharedCommunityGrantsEntry, SharedDmEntry,
    SharedGrantKindEntry, SharedGroupOwnerEntry, SharedKeyMemoryV1, SharedNameEntry,
    SharedStreamEntry,
};
use crate::key_check::judge::{OwnDevice, day_of};
use crate::mls_state::{
    ConfirmedHow, ConfirmedKey, DeviceState, GroupOwnerSource, KeyHash, RememberedCommunityGrants,
    RememberedGroupOwner, RememberedKeysFileV1, SignedOwnRevocation,
};
use bba_crypto::AgentIdentity;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Replace a group's remembered owner after this device itself verified a group-owner succession
/// from `before` to `owner`. Returns whether `local` changed.
///
/// Resets the group's owner in `local.group_owners`, marks this device as having witnessed it,
/// enforces the local group-owner cap (cleaning up bookkeeping sets for any evicted group), and
/// records `group_id` in `local.shared.group_owners_replaced` so the next upload via
/// [`project_shared_memory`] replaces the old owner and resets witnesses to `[own_device_id]`.
///
/// The one before signed the succession, so the new owner counts as learned in the same way. An
/// entry that names another agent than `before` stays, so the same succession taken twice changes
/// nothing.
pub fn replace_group_owner_after_succession(
    local: &mut RememberedKeysFileV1,
    group_id: u64,
    before: &AgentIdentity,
    owner: &AgentIdentity,
    now_ms: u64,
) -> bool {
    let learned_via = match local.group_owners.get(&group_id) {
        None => GroupOwnerSource::ServerWord,
        Some(known)
            if known.agent_id == before.agent_id
                && known.identity_hash.0 == before.identity_hash =>
        {
            known.learned_via
        }
        Some(_) => return false,
    };
    local.group_owners.insert(
        group_id,
        RememberedGroupOwner {
            agent_id: owner.agent_id,
            identity_hash: KeyHash(owner.identity_hash),
            learned_via,
            seen_day: day_of(now_ms),
        },
    );
    local.shared.group_owners_seen_here.insert(group_id);
    local.shared.group_owners_replaced.insert(group_id);
    local.evict_group_owners_over_limit(group_id);
    true
}

/// Build and deterministically encode the `key_memory` upload payload from `local` (plus any
/// existing `remote` copy read before upload), enforcing [`MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES`]
/// in priority order (own revocations, confirmed/conflict/pending agents, DM peers, streams, then
/// other named agents and group owners).
///
/// **Local retention invariant:** when the shared copy exceeds the upload budget and drops
/// lower-priority entries from the uploaded payload, **those entries stay untouched in the
/// uploading device's own `remembered-keys.enc`**. Never delete dropped entries from `local`.
#[must_use]
pub fn project_shared_memory(
    local: &RememberedKeysFileV1,
    own: OwnDevice,
    remote: Option<&SharedKeyMemoryV1>,
) -> ProjectedSharedMemory {
    // Only merge a `remote` copy belonging to our own agent.
    let remote = remote.filter(|r| r.agent_id == own.agent_id);

    // 1. Own-device signed revocations: union local + remote (validating remote under local Root
    //    when available), keep newest 10, then sort ascending by `device_id` for deterministic bytes.
    let mut own_revs: BTreeMap<u64, SignedOwnRevocation> = local.shared.own_revocations.clone();
    if let Some(rem) = remote {
        for rev in &rem.own_revocations {
            let valid = local
                .own
                .root_pubkey
                .as_deref()
                .is_none_or(|root| verify_own_signed_revocation(root, own.agent_id, rev));
            if !valid {
                continue;
            }
            let take = own_revs
                .get(&rev.device_id)
                .is_none_or(|cur| rev.revoked_at_ms > cur.revoked_at_ms);
            if take {
                own_revs.insert(rev.device_id, rev.clone());
            }
        }
    }
    trim_own_revocations(&mut own_revs);
    let own_revocations: Vec<SignedOwnRevocation> = own_revs.into_values().collect();

    // Index `remote` entries for O(log n) lookup.
    let mut remote_agents: BTreeMap<u64, &SharedAgentEntry> = BTreeMap::new();
    let mut remote_dms: BTreeMap<u64, SharedDmEntry> = BTreeMap::new();
    let mut remote_streams: BTreeMap<u64, SharedStreamEntry> = BTreeMap::new();
    let mut remote_names: BTreeMap<String, u64> = BTreeMap::new();
    let mut remote_group_owners: BTreeMap<u64, &SharedGroupOwnerEntry> = BTreeMap::new();
    if let Some(rem) = remote {
        for a in &rem.agents {
            if a.agent_id != own.agent_id {
                remote_agents.insert(a.agent_id, a);
            }
        }
        for d in &rem.dms {
            remote_dms.insert(d.dm_id, *d);
        }
        for s in &rem.streams {
            remote_streams.insert(s.group_id, *s);
        }
        for n in &rem.names {
            let lower = n.name.to_ascii_lowercase();
            if !lower.is_empty() && lower.len() <= MAX_SHARED_NAME_BYTES {
                remote_names.entry(lower).or_insert(n.agent_id);
            }
        }
        for go in &rem.group_owners {
            remote_group_owners.insert(go.group_id, go);
        }
    }

    // Union places and names (additive with `remote`).
    let mut dms_map: BTreeMap<u64, SharedDmEntry> = remote_dms;
    for (&dm_id, dm) in &local.dms {
        let entry = dms_map.entry(dm_id).or_insert(SharedDmEntry {
            dm_id,
            agent_id: dm.agent_id,
            group_id: dm.group_id,
        });
        if entry.agent_id == dm.agent_id && entry.group_id.is_none() && dm.group_id.is_some() {
            entry.group_id = dm.group_id;
        }
    }

    let mut streams_map: BTreeMap<u64, SharedStreamEntry> = remote_streams;
    for (&group_id, stream) in &local.streams {
        streams_map.entry(group_id).or_insert(SharedStreamEntry {
            group_id,
            agent_id: stream.agent_id,
        });
    }

    let mut names_map: BTreeMap<String, u64> = remote_names;
    for (name, &agent_id) in &local.names {
        let lower = name.to_ascii_lowercase();
        if !lower.is_empty() && lower.len() <= MAX_SHARED_NAME_BYTES {
            names_map.entry(lower).or_insert(agent_id);
        }
    }

    // Pending contact revocations grouped by agent ID stay in the uploaded copy so another device
    // does not lose them while verification is pending.
    let mut pending_by_agent: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for &(agent_id, dev_id) in &local.shared.pending_revocations {
        if agent_id != own.agent_id {
            pending_by_agent.entry(agent_id).or_default().insert(dev_id);
        }
    }

    // Collect membership sets for "agents that matter" and priority ranking.
    let dm_peers: HashSet<u64> = dms_map.values().map(|d| d.agent_id).collect();
    let stream_agents: HashSet<u64> = streams_map.values().map(|s| s.agent_id).collect();
    let named_agents: HashSet<u64> = names_map.values().copied().collect();

    let mut candidate_agent_ids: BTreeSet<u64> = BTreeSet::new();
    for (&agent_id, agent) in &local.agents {
        if agent_id == own.agent_id {
            continue;
        }
        let matters = agent.confirmed.is_some()
            || agent.root_conflict_from_shared.is_some()
            || pending_by_agent.contains_key(&agent_id)
            || dm_peers.contains(&agent_id)
            || stream_agents.contains(&agent_id)
            || named_agents.contains(&agent_id);
        if matters {
            candidate_agent_ids.insert(agent_id);
        }
    }
    for &agent_id in remote_agents.keys() {
        candidate_agent_ids.insert(agent_id);
    }

    // Build canonical `SharedAgentEntry` records plus eviction metadata (`tier`, `seen_day`).
    // Lower `tier` number = higher priority (kept longer):
    //   0 = confirmed / root_conflict_from_shared / pending_revocations (highest among agents)
    //   1 = DM peer
    //   2 = followed / stream agent
    //   3 = other named or remote-only agent (lowest among agents)
    let mut agent_entries: BTreeMap<u64, (SharedAgentEntry, u8, u32)> = BTreeMap::new();
    for agent_id in candidate_agent_ids {
        let local_agent = local.agents.get(&agent_id);
        let remote_agent = remote_agents.get(&agent_id).copied();
        let pending_devs = pending_by_agent.get(&agent_id);

        // An agent with `root_conflict_from_shared` MUST preserve `remote`'s entry verbatim
        // without appending this device's local pending revocations, keeping the two conflicting
        // identities' revocation queues completely separate so a device shown a wrong key never
        // modifies or overwrites the right entry in `key_memory`.
        if local_agent.is_some_and(|a| a.root_conflict_from_shared.is_some()) {
            let Some(rem) = remote_agent else {
                // Local-only projection (e.g. `synced` digest with `remote = None`) refuses to
                // emit the conflicting local key.
                continue;
            };
            let seen_day = local_agent.map_or(0, |a| a.seen_day);
            agent_entries.insert(agent_id, (rem.clone(), 0, seen_day));
            continue;
        }

        let Some(identity_hash) = local_agent
            .and_then(|a| a.identity_hash)
            .or_else(|| remote_agent.map(|r| r.identity_hash))
        else {
            continue;
        };

        let remote_same_hash = remote_agent.filter(|r| r.identity_hash == identity_hash);

        let mut witnesses: BTreeSet<u64> = BTreeSet::new();
        if let Some(rem) = remote_same_hash {
            for &w in &rem.seen_by_device_ids {
                witnesses.insert(w);
            }
        }
        if local_agent.is_some_and(|a| a.seen_here) {
            witnesses.insert(own.device_id);
        }

        let confirmed = local_agent
            .and_then(|a| a.confirmed.clone())
            .or_else(|| remote_same_hash.and_then(|r| r.confirmed.clone()));

        let mut revoked_devs: BTreeSet<u64> = BTreeSet::new();
        if let Some(rem) = remote_same_hash {
            for &d in &rem.revoked_device_ids {
                revoked_devs.insert(d);
            }
        }
        if let Some(la) = local_agent {
            for (&dev_id, dev) in &la.devices {
                if matches!(dev.state, DeviceState::Revoked { .. }) {
                    revoked_devs.insert(dev_id);
                }
            }
        }
        if let Some(pending) = pending_devs {
            for &d in pending {
                revoked_devs.insert(d);
            }
        }

        let mut entry = SharedAgentEntry {
            agent_id,
            identity_hash,
            seen_by_device_ids: witnesses
                .into_iter()
                .take(MAX_SHARED_WITNESSES_PER_ENTRY)
                .collect(),
            confirmed,
            revoked_device_ids: revoked_devs
                .into_iter()
                .take(MAX_SHARED_REVOKED_DEVICES_PER_AGENT)
                .collect(),
        };
        if let Some(ConfirmedKey {
            how: ConfirmedHow::Domain(domain),
            ..
        }) = &mut entry.confirmed
            && domain.len() > MAX_SHARED_DOMAIN_BYTES
        {
            entry.confirmed = None;
        }

        let tier = if entry.confirmed.is_some() || pending_devs.is_some() {
            0
        } else if dm_peers.contains(&agent_id) {
            1
        } else if stream_agents.contains(&agent_id) {
            2
        } else {
            3
        };
        let seen_day = local_agent.map_or(0, |a| a.seen_day);
        agent_entries.insert(agent_id, (entry, tier, seen_day));
    }

    // Build canonical `SharedGroupOwnerEntry` records.
    // On an owner ID or identity mismatch between `local` and `remote`, preserve `remote`'s entry
    // unchanged unless this device checked that group's succession (`group_owners_replaced`), so
    // an offline device uploading an unrelated change never undoes another device's checked
    // succession.
    let mut group_owner_entries: BTreeMap<u64, (SharedGroupOwnerEntry, u32)> = BTreeMap::new();
    for (&group_id, local_go) in &local.group_owners {
        if local.shared.group_owners_replaced.contains(&group_id) {
            // Checked succession replaces the old owner and resets witnesses to this device.
            group_owner_entries.insert(
                group_id,
                (
                    SharedGroupOwnerEntry {
                        group_id,
                        owner_agent_id: local_go.agent_id,
                        owner_identity_hash: local_go.identity_hash,
                        learned_via: local_go.learned_via,
                        seen_by_device_ids: vec![own.device_id],
                    },
                    local_go.seen_day,
                ),
            );
            continue;
        }

        if let Some(rem) = remote_group_owners.get(&group_id).copied()
            && (rem.owner_agent_id != local_go.agent_id
                || rem.owner_identity_hash != local_go.identity_hash)
        {
            group_owner_entries.insert(group_id, (rem.clone(), local_go.seen_day));
            continue;
        }

        let mut witnesses: BTreeSet<u64> = BTreeSet::new();
        if let Some(rem) = remote_group_owners.get(&group_id).copied() {
            for &w in &rem.seen_by_device_ids {
                witnesses.insert(w);
            }
        }
        if local.shared.group_owners_seen_here.contains(&group_id) {
            witnesses.insert(own.device_id);
        }
        group_owner_entries.insert(
            group_id,
            (
                SharedGroupOwnerEntry {
                    group_id,
                    owner_agent_id: local_go.agent_id,
                    owner_identity_hash: local_go.identity_hash,
                    learned_via: local_go.learned_via,
                    seen_by_device_ids: witnesses
                        .into_iter()
                        .take(MAX_SHARED_WITNESSES_PER_ENTRY)
                        .collect(),
                },
                local_go.seen_day,
            ),
        );
    }
    for (&group_id, &rem) in &remote_group_owners {
        group_owner_entries.entry(group_id).or_insert_with(|| {
            let mut copy = rem.clone();
            copy.seen_by_device_ids.sort_unstable();
            copy.seen_by_device_ids.dedup();
            copy.seen_by_device_ids
                .truncate(MAX_SHARED_WITNESSES_PER_ENTRY);
            (copy, 0)
        });
    }

    // Community grant numbers and pending endings: additive union of local + remote (priority 2
    // in budget eviction, strictly after `own_revocations` and ahead of confirmed agents).
    let mut community_grants_map: BTreeMap<u64, RememberedCommunityGrants> =
        local.community_grants.clone();
    if let Some(rem) = remote {
        for entry in &rem.community_grants {
            let _ = merge_community_grants_into(&mut community_grants_map, entry);
        }
    }
    for state in community_grants_map.values_mut() {
        state.evict_kinds_over_limit(None, &BTreeSet::new());
        state.prune_superseded_endings();
        state
            .pending_endings
            .sort_by_key(|e| (e.agent_id, e.kind, e.at_number));
        state
            .pending_endings
            .truncate(MAX_SHARED_PENDING_GRANT_ENDINGS);
    }

    // Enforce per-collection hard caps first (oldest lowest-priority dropped first).
    let mut dropped_entries = 0usize;
    dropped_entries += trim_map_to_cap(&mut community_grants_map, MAX_SHARED_COMMUNITIES);
    dropped_entries += trim_group_owners_to_cap(&mut group_owner_entries, MAX_SHARED_GROUP_OWNERS);
    dropped_entries += trim_agents_to_cap(
        &mut agent_entries,
        &mut names_map,
        &mut dms_map,
        &mut streams_map,
        MAX_SHARED_AGENTS,
    );
    dropped_entries += trim_map_to_cap(&mut names_map, MAX_SHARED_NAMES);
    dropped_entries += trim_map_to_cap(&mut dms_map, MAX_SHARED_DMS);
    dropped_entries += trim_map_to_cap(&mut streams_map, MAX_SHARED_STREAMS);

    // Budget loop: keep dropping lowest-priority entries until encoded payload fits inside
    // `MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES` (guaranteed to fit the 256 KiB slot with 16 wraps).
    // Note: dropping an entry here NEVER removes it from `local` (`remembered-keys.enc`).
    loop {
        let payload = assemble_payload(
            own.agent_id,
            &own_revocations,
            &agent_entries,
            &names_map,
            &dms_map,
            &streams_map,
            &group_owner_entries,
            &community_grants_map,
        );
        if let Ok(encoded) = encode_shared_memory(&payload)
            && encoded.len() <= MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES
        {
            return ProjectedSharedMemory {
                payload,
                encoded,
                dropped_entries,
            };
        }
        // Drop one batch (or one entry) from the lowest-priority remaining bucket:
        // 1. Group owners (lowest priority; weaker source before stronger, then oldest seen_day).
        if !group_owner_entries.is_empty() {
            let drop_count = (group_owner_entries.len() / 8).max(1);
            let next_cap = group_owner_entries.len().saturating_sub(drop_count);
            dropped_entries += trim_group_owners_to_cap(&mut group_owner_entries, next_cap);
            continue;
        }
        // 2. Agents by lowest tier first (tier 3 -> 2 -> 1 -> 0), oldest seen_day first,
        //    together with any names/dms/streams that pointed to the dropped agents.
        if !agent_entries.is_empty() {
            let drop_count = (agent_entries.len() / 8).max(1);
            let next_cap = agent_entries.len().saturating_sub(drop_count);
            dropped_entries += trim_agents_to_cap(
                &mut agent_entries,
                &mut names_map,
                &mut dms_map,
                &mut streams_map,
                next_cap,
            );
            continue;
        }
        // 3. Standalone names, streams, then DMs (only reachable if places exist with no agents).
        if !names_map.is_empty() {
            let drop_count = (names_map.len() / 8).max(1);
            let next_cap = names_map.len().saturating_sub(drop_count);
            dropped_entries += trim_map_to_cap(&mut names_map, next_cap);
            continue;
        }
        if !streams_map.is_empty() {
            let drop_count = (streams_map.len() / 8).max(1);
            let next_cap = streams_map.len().saturating_sub(drop_count);
            dropped_entries += trim_map_to_cap(&mut streams_map, next_cap);
            continue;
        }
        if !dms_map.is_empty() {
            let drop_count = (dms_map.len() / 8).max(1);
            let next_cap = dms_map.len().saturating_sub(drop_count);
            dropped_entries += trim_map_to_cap(&mut dms_map, next_cap);
            continue;
        }
        // 4. Community grant numbers & endings (priority 2, trimmed only after all agents,
        //    places, names, and group owners are gone, right before `own_revocations`).
        if !community_grants_map.is_empty() {
            let drop_count = (community_grants_map.len() / 8).max(1);
            let next_cap = community_grants_map.len().saturating_sub(drop_count);
            dropped_entries += trim_map_to_cap(&mut community_grants_map, next_cap);
            continue;
        }
        // Own revocations alone (<= 10 * 4.7 KiB < 50 KiB) always fit inside the plaintext budget;
        // return what we have so the loop is guaranteed to terminate.
        let encoded = encode_shared_memory(&payload).unwrap_or_default();
        return ProjectedSharedMemory {
            payload,
            encoded,
            dropped_entries,
        };
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "assembles the seven top-level collections of SharedKeyMemoryV1"
)]
fn assemble_payload(
    agent_id: u64,
    own_revocations: &[SignedOwnRevocation],
    agent_entries: &BTreeMap<u64, (SharedAgentEntry, u8, u32)>,
    names_map: &BTreeMap<String, u64>,
    dms_map: &BTreeMap<u64, SharedDmEntry>,
    streams_map: &BTreeMap<u64, SharedStreamEntry>,
    group_owner_entries: &BTreeMap<u64, (SharedGroupOwnerEntry, u32)>,
    community_grants_map: &BTreeMap<u64, RememberedCommunityGrants>,
) -> SharedKeyMemoryV1 {
    SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id,
        own_revocations: own_revocations.to_vec(),
        agents: agent_entries.values().map(|(e, _, _)| e.clone()).collect(),
        names: names_map
            .iter()
            .map(|(name, &aid)| SharedNameEntry {
                name: name.clone(),
                agent_id: aid,
            })
            .collect(),
        dms: dms_map.values().copied().collect(),
        streams: streams_map.values().copied().collect(),
        group_owners: group_owner_entries
            .values()
            .map(|(e, _)| e.clone())
            .collect(),
        community_grants: community_grants_map
            .iter()
            .map(|(&community_id, state)| SharedCommunityGrantsEntry {
                community_id,
                highest_number: state.highest_number,
                kinds: state
                    .kinds
                    .iter()
                    .map(|(&kind, ks)| SharedGrantKindEntry {
                        kind,
                        rule_number: ks.rule_number,
                        last_raise_at_ms: ks.last_raise_at_ms,
                    })
                    .collect(),
                pending_endings: state.pending_endings.clone(),
            })
            .collect(),
    }
}

fn trim_group_owners_to_cap(
    entries: &mut BTreeMap<u64, (SharedGroupOwnerEntry, u32)>,
    cap: usize,
) -> usize {
    if entries.len() <= cap {
        return 0;
    }
    let to_drop = entries.len() - cap;
    let mut ordered: Vec<(u8, u32, u64)> = entries
        .iter()
        .map(|(&gid, (entry, seen_day))| (entry.learned_via.strength(), *seen_day, gid))
        .collect();
    ordered.sort_unstable();
    let mut dropped = 0;
    for (_, _, gid) in ordered.into_iter().take(to_drop) {
        if entries.remove(&gid).is_some() {
            dropped += 1;
        }
    }
    dropped
}

fn trim_agents_to_cap(
    agents: &mut BTreeMap<u64, (SharedAgentEntry, u8, u32)>,
    names: &mut BTreeMap<String, u64>,
    dms: &mut BTreeMap<u64, SharedDmEntry>,
    streams: &mut BTreeMap<u64, SharedStreamEntry>,
    cap: usize,
) -> usize {
    if agents.len() <= cap {
        return 0;
    }
    let to_drop = agents.len() - cap;
    // Higher tier number drops first (3 = named-only, 2 = stream, 1 = DM, 0 = confirmed/conflict),
    // then oldest `seen_day`, then lowest `agent_id` for determinism.
    let mut ordered: Vec<(std::cmp::Reverse<u8>, u32, u64)> = agents
        .iter()
        .map(|(&aid, (_, tier, seen_day))| (std::cmp::Reverse(*tier), *seen_day, aid))
        .collect();
    ordered.sort_unstable();
    let mut dropped_ids: HashSet<u64> = HashSet::with_capacity(to_drop);
    for (_, _, aid) in ordered.into_iter().take(to_drop) {
        if agents.remove(&aid).is_some() {
            dropped_ids.insert(aid);
        }
    }
    if dropped_ids.is_empty() {
        return 0;
    }
    let mut dropped = dropped_ids.len();
    let before_names = names.len();
    names.retain(|_, aid| !dropped_ids.contains(aid));
    dropped += before_names - names.len();
    let before_dms = dms.len();
    dms.retain(|_, dm| !dropped_ids.contains(&dm.agent_id));
    dropped += before_dms - dms.len();
    let before_streams = streams.len();
    streams.retain(|_, st| !dropped_ids.contains(&st.agent_id));
    dropped += before_streams - streams.len();
    dropped
}

fn trim_map_to_cap<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, cap: usize) -> usize {
    if map.len() <= cap {
        return 0;
    }
    let to_drop = map.len() - cap;
    let keys: Vec<K> = map.keys().take(to_drop).cloned().collect();
    let mut dropped = 0;
    for k in keys {
        if map.remove(&k).is_some() {
            dropped += 1;
        }
    }
    dropped
}
