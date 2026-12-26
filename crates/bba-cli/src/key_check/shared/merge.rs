//! Additive merge of a decoded `key_memory` payload into `RememberedKeysFileV1`, own-device
//! Root-signed revocation verification, and witness-based revoked-writer immunity.

use super::{
    MAX_ML_DSA_87_SIG_BYTES, MAX_PENDING_REVOCATIONS, MAX_SHARED_NAME_BYTES,
    MAX_SHARED_OWN_REVOCATIONS, MergeSharedInput, SharedCommunityGrantsEntry, SharedKeyMemoryV1,
    SharedMergeOutcome,
};
use crate::key_check::judge::{
    MAX_REMEMBERED_AGENTS, OwnDevice, day_of, evict_one_unprotected_agent, limit_agents,
    limit_devices, mark_own_device_revoked,
};
use crate::key_check::names::remember_name;
use crate::key_check::places::{ShownDm, remember_dm, remember_stream};
use crate::mls_state::{
    CommunityGrantKindKey, DeviceState, MAX_PENDING_GRANT_ENDINGS, MAX_REMEMBERED_COMMUNITIES,
    PendingGrantEnding, RememberedAgent, RememberedCommunityGrants, RememberedKeysFileV1,
    SharedRootConflict, SignedOwnRevocation,
};
use bba_crypto::{PROTOCOL_VERSION, canonical_device_revoke_bytes, verify_ml_dsa_87};
use bba_proto::CipherSuiteId;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Verify a Root-signed `bba-device-revoke-v1` own-device revocation under `own_root_pubkey`.
#[must_use]
pub fn verify_own_signed_revocation(
    own_root_pubkey: &[u8],
    own_agent_id: u64,
    revocation: &SignedOwnRevocation,
) -> bool {
    if revocation.protocol_version != PROTOCOL_VERSION
        || revocation.signature_suite != CipherSuiteId::MlDsa87
        || revocation.root_signature.len() > MAX_ML_DSA_87_SIG_BYTES
    {
        return false;
    }
    let signed = canonical_device_revoke_bytes(
        revocation.protocol_version,
        revocation.signature_suite,
        own_agent_id,
        revocation.device_id,
        revocation.revoked_at_ms,
    );
    verify_ml_dsa_87(own_root_pubkey, &signed, &revocation.root_signature).is_ok()
}

/// Verify and record a Root-signed revocation for one of this agent's own devices in both
/// `local.shared.own_revocations` (newest 10 kept) and `local.agents[own_agent_id].devices`.
///
/// Returns `true` when `local` changed.
pub fn record_own_signed_revocation(
    local: &mut RememberedKeysFileV1,
    own_root_pubkey: &[u8],
    own_agent_id: u64,
    revocation: SignedOwnRevocation,
    now_ms: u64,
) -> bool {
    if !verify_own_signed_revocation(own_root_pubkey, own_agent_id, &revocation) {
        return false;
    }
    store_verified_own_revocation(local, own_agent_id, revocation, now_ms).0
}

/// Store an already-verified own-device revocation; returns `(local_changed, newly_revoked)`.
fn store_verified_own_revocation(
    local: &mut RememberedKeysFileV1,
    own_agent_id: u64,
    revocation: SignedOwnRevocation,
    now_ms: u64,
) -> (bool, bool) {
    let mut changed = false;
    let dev_id = revocation.device_id;
    let revoked_at_ms = revocation.revoked_at_ms;
    let was_in_shared = local.shared.own_revocations.contains_key(&dev_id);

    // Update the kept newest-10 map of signed own revocations (bounded independently of
    // `local.agents` so verified own revocations are kept even when `local.agents` is full of
    // protected entries).
    let replace_sig = local
        .shared
        .own_revocations
        .get(&dev_id)
        .is_none_or(|existing| existing != &revocation && revoked_at_ms >= existing.revoked_at_ms);
    if replace_sig {
        let before = local.shared.own_revocations.clone();
        local.shared.own_revocations.insert(dev_id, revocation);
        trim_own_revocations(&mut local.shared.own_revocations);
        if local.shared.own_revocations != before {
            changed = true;
        }
    }

    // Record `DeviceState::Revoked` on the own agent entry when a slot is available, preserving
    // any known key hashes and `was_accepted = true`, while never exceeding `MAX_REMEMBERED_AGENTS`
    // or `MAX_REMEMBERED_DEVICES`. When every slot in `local.agents` is occupied by a protected
    // entry, `local.shared.own_revocations` still retains the verified revocation and both
    // `judge` and witness checks honor it directly.
    let today = day_of(now_ms);
    let can_store_own_agent = local.agents.contains_key(&own_agent_id)
        || local.agents.len() < MAX_REMEMBERED_AGENTS
        || evict_one_unprotected_agent(
            local,
            OwnDevice {
                agent_id: own_agent_id,
                device_id: dev_id,
            },
            Some(own_agent_id),
        );
    if !can_store_own_agent {
        let newly_revoked = !was_in_shared && local.shared.own_revocations.contains_key(&dev_id);
        return (changed, newly_revoked);
    }

    let own_agent = local
        .agents
        .entry(own_agent_id)
        .or_insert_with(|| empty_remembered_agent(today, None));
    let (entry_changed, newly_revoked) = mark_own_device_revoked(own_agent, dev_id, revoked_at_ms);
    changed |= entry_changed;
    limit_devices(own_agent);
    (changed, newly_revoked)
}

pub(super) fn trim_own_revocations(map: &mut BTreeMap<u64, SignedOwnRevocation>) {
    while map.len() > MAX_SHARED_OWN_REVOCATIONS {
        let oldest = map
            .iter()
            .min_by_key(|(dev_id, rev)| (rev.revoked_at_ms, **dev_id))
            .map(|(dev_id, _)| *dev_id);
        let Some(oldest) = oldest else {
            break;
        };
        map.remove(&oldest);
    }
}

/// Merge a verified `key_memory` payload into `local` inside `RememberedKeysStore::update`.
///
/// Rules enforced:
/// - Own-device revocations are verified directly under `input.own_root_pubkey` and applied first.
/// - Revoked own devices are read directly from `local` (after adding verified `own_revocations`)
///   so witness checks always see the complete revoked set.
/// - Root keys are never overwritten; a counting conflicting entry (backed by at least one active
///   own device witness) sets `root_conflict_from_shared`. An existing conflict clears only when
///   `remote` matches the local hash again or has no active witness (an agent missing in `remote`
///   leaves `local` untouched).
/// - Upgrading an agent to `confirmed` removes any uncertified `DeviceState::Known` entries so
///   only certified devices are used.
/// - Contact revocations are NEVER written to `DeviceState::Revoked` on the writer's word alone;
///   unverified `(agent_id, device_id)` pairs are queued in `local.shared.pending_revocations`.
/// - DMs, streams, and names are merged only through [`remember_dm`], [`remember_stream`], and
///   [`remember_name`], enforcing every local map cap.
/// - Group owners backed only by revoked devices are NOT pinned into `local.group_owners`, so a
///   stale revoked-only entry never blocks the first join.
pub fn merge_shared_memory(
    local: &mut RememberedKeysFileV1,
    remote: &SharedKeyMemoryV1,
    input: &MergeSharedInput<'_>,
) -> SharedMergeOutcome {
    let mut outcome = SharedMergeOutcome::default();
    if remote.agent_id != input.own.agent_id {
        return outcome;
    }

    // 1. Verify and record own-device Root-signed revocations first so newly learned own
    //    revocations immediately take effect on witness checks below.
    for rev in &remote.own_revocations {
        if !verify_own_signed_revocation(input.own_root_pubkey, input.own.agent_id, rev) {
            continue;
        }
        let (changed, newly_revoked) =
            store_verified_own_revocation(local, input.own.agent_id, rev.clone(), input.now_ms);
        outcome.changed |= changed;
        if newly_revoked {
            outcome.newly_revoked_own_devices.push(rev.device_id);
        }
    }

    // 2. Collect all revoked own devices directly from `local` so callers cannot omit one.
    let revoked_own = revoked_own_devices_of(local, input.own.agent_id);

    // 3. Merge DMs, streams, and names before agents so newly-merged places and names protect
    //    their peer agents during `MAX_REMEMBERED_AGENTS` eviction below.
    for dm in &remote.dms {
        let should_add = match local.dms.get(&dm.dm_id) {
            None => true,
            Some(known) => {
                known.agent_id == dm.agent_id && known.group_id.is_none() && dm.group_id.is_some()
            }
        };
        if !should_add {
            continue;
        }
        let shown = ShownDm {
            dm_id: dm.dm_id,
            agents: [input.own.agent_id, dm.agent_id],
            group_id: dm.group_id,
        };
        if let Ok(true) = remember_dm(local, input.own.agent_id, &shown, input.now_ms) {
            outcome.changed = true;
        }
    }

    for stream in &remote.streams {
        if local.streams.contains_key(&stream.group_id) {
            continue;
        }
        if let Ok(true) = remember_stream(local, stream.group_id, stream.agent_id, input.now_ms) {
            outcome.changed = true;
        }
    }

    for entry in &remote.names {
        let lower = entry.name.to_ascii_lowercase();
        if lower.is_empty() || lower.len() > MAX_SHARED_NAME_BYTES {
            continue;
        }
        if remember_name(local, lower, entry.agent_id) {
            outcome.changed = true;
        }
    }

    // 4. Merge agents, respecting `MAX_REMEMBERED_AGENTS` on every admission.
    let today = day_of(input.now_ms);
    let mut new_pending: Vec<(u64, u64)> = Vec::new();
    for entry in &remote.agents {
        if entry.agent_id == input.own.agent_id {
            continue;
        }
        let witness = active_witness(&entry.seen_by_device_ids, &revoked_own, input.own.device_id);
        let existing_hash = local
            .agents
            .get(&entry.agent_id)
            .and_then(|a| a.identity_hash);

        match existing_hash {
            Some(local_hash) if local_hash != entry.identity_hash => {
                // Never overwrite the local Root key. Set or clear `root_conflict_from_shared`
                // based on whether an active witness stands behind the conflicting entry.
                if let Some(agent) = local.agents.get_mut(&entry.agent_id) {
                    if let Some(witness_device_id) = witness {
                        let conflict = SharedRootConflict {
                            shared_identity_hash: entry.identity_hash,
                            witness_device_id,
                        };
                        if agent.root_conflict_from_shared != Some(conflict) {
                            agent.root_conflict_from_shared = Some(conflict);
                            outcome.changed = true;
                        }
                        outcome.root_conflicts.push((entry.agent_id, conflict));
                    } else if agent.root_conflict_from_shared.is_some() {
                        agent.root_conflict_from_shared = None;
                        outcome.changed = true;
                    }
                }
            }
            Some(_) => {
                // Matching Root key: clear any prior conflict, upgrade confirmation, and queue
                // contact revocations.
                if let Some(agent) = local.agents.get_mut(&entry.agent_id) {
                    if agent.root_conflict_from_shared.is_some() {
                        agent.root_conflict_from_shared = None;
                        outcome.changed = true;
                    }
                    if agent.confirmed.is_none()
                        && let Some(confirmed) = entry.confirmed.clone()
                    {
                        agent.confirmed = Some(confirmed);
                        // Confirmation removes uncertified known keys so only certified devices count.
                        agent
                            .devices
                            .retain(|_, dev| dev.state != DeviceState::Known);
                        outcome.changed = true;
                    }
                    for &dev_id in &entry.revoked_device_ids {
                        let already_revoked = agent
                            .devices
                            .get(&dev_id)
                            .is_some_and(|d| matches!(d.state, DeviceState::Revoked { .. }));
                        if !already_revoked {
                            new_pending.push((entry.agent_id, dev_id));
                        }
                    }
                }
            }
            None => {
                // Absent locally, or present without a Root key yet. Enforce the local
                // `MAX_REMEMBERED_AGENTS` cap before admitting a brand-new entry: evict an
                // unprotected agent if possible, and skip admission if all entries are protected.
                let already_present = local.agents.contains_key(&entry.agent_id);
                if !already_present && local.agents.len() >= MAX_REMEMBERED_AGENTS {
                    let evicted = evict_one_unprotected_agent(local, input.own, None);
                    if !evicted {
                        continue;
                    }
                }
                let agent = local
                    .agents
                    .entry(entry.agent_id)
                    .or_insert_with(|| empty_remembered_agent(today, Some(input.writer_device_id)));
                agent.identity_hash = Some(entry.identity_hash);
                if agent.learned_from.is_none() && !agent.seen_here {
                    agent.learned_from = Some(input.writer_device_id);
                }
                if agent.confirmed.is_none()
                    && let Some(confirmed) = entry.confirmed.clone()
                {
                    agent.confirmed = Some(confirmed);
                    // Confirmation removes uncertified known keys so only certified devices count.
                    agent
                        .devices
                        .retain(|_, dev| dev.state != DeviceState::Known);
                }
                for &dev_id in &entry.revoked_device_ids {
                    let already_revoked = agent
                        .devices
                        .get(&dev_id)
                        .is_some_and(|d| matches!(d.state, DeviceState::Revoked { .. }));
                    if !already_revoked {
                        new_pending.push((entry.agent_id, dev_id));
                    }
                }
                limit_agents(local, input.own, entry.agent_id);
                outcome.changed = true;
            }
        }
    }

    if !new_pending.is_empty() {
        outcome.changed |=
            queue_pending_revocations(&mut local.shared.pending_revocations, &new_pending);
    }

    // 5. Group owners (additive only on merge; leave empty when only revoked devices stand behind
    //    the entry so a stale revoked-only owner never pins and blocks a first join).
    for go in &remote.group_owners {
        let has_active_witness =
            active_witness(&go.seen_by_device_ids, &revoked_own, input.own.device_id).is_some();
        if !has_active_witness {
            continue;
        }
        match local.group_owners.get(&go.group_id) {
            None => {
                if let Ok(true) = local.remember_group_owner(
                    go.group_id,
                    go.owner_agent_id,
                    go.owner_identity_hash,
                    go.learned_via,
                    today,
                ) {
                    outcome.changed = true;
                }
            }
            Some(known)
                if known.agent_id == go.owner_agent_id
                    && known.identity_hash == go.owner_identity_hash =>
            {
                if let Ok(true) = local.remember_group_owner(
                    go.group_id,
                    go.owner_agent_id,
                    go.owner_identity_hash,
                    go.learned_via,
                    today,
                ) {
                    outcome.changed = true;
                }
            }
            Some(_) => {
                // Never overwrite a locally remembered different group owner on merge.
            }
        }
    }

    // 6. Community grant numbers and pending endings (strictly additive max-number merge).
    for entry in &remote.community_grants {
        if merge_community_grants_into(&mut local.community_grants, entry) {
            outcome.changed = true;
        }
    }

    outcome
}

/// Additively merge one [`SharedCommunityGrantsEntry`] into `map`, taking max numbers/timestamps,
/// deduplicating pending endings by `(agent_id, kind)` taking max `at_number`, pruning superseded
/// endings, and enforcing local collection caps. Returns `true` when `map` changed.
pub(super) fn merge_community_grants_into(
    map: &mut BTreeMap<u64, RememberedCommunityGrants>,
    remote: &SharedCommunityGrantsEntry,
) -> bool {
    if !map.contains_key(&remote.community_id) && map.len() >= MAX_REMEMBERED_COMMUNITIES {
        return false;
    }
    let before = map.get(&remote.community_id).cloned();
    let entry = map.entry(remote.community_id).or_default();
    if remote.highest_number > entry.highest_number {
        entry.highest_number = remote.highest_number;
    }
    for kind_entry in &remote.kinds {
        if matches!(kind_entry.kind, CommunityGrantKindKey::Badge(0)) {
            continue;
        }
        let ks = entry.kinds.entry(kind_entry.kind).or_default();
        if kind_entry.rule_number > ks.rule_number {
            ks.rule_number = kind_entry.rule_number;
        }
        if kind_entry.last_raise_at_ms > ks.last_raise_at_ms {
            ks.last_raise_at_ms = kind_entry.last_raise_at_ms;
        }
    }
    entry.evict_kinds_over_limit(None, &BTreeSet::new());

    if !remote.pending_endings.is_empty() || !entry.pending_endings.is_empty() {
        let mut by_key: BTreeMap<(u64, CommunityGrantKindKey), u64> = BTreeMap::new();
        for existing in &entry.pending_endings {
            if matches!(existing.kind, CommunityGrantKindKey::Badge(0)) {
                continue;
            }
            by_key
                .entry((existing.agent_id, existing.kind))
                .and_modify(|n| *n = (*n).max(existing.at_number))
                .or_insert(existing.at_number);
        }
        for incoming in &remote.pending_endings {
            if matches!(incoming.kind, CommunityGrantKindKey::Badge(0)) {
                continue;
            }
            if !by_key.contains_key(&(incoming.agent_id, incoming.kind))
                && by_key.len() >= MAX_PENDING_GRANT_ENDINGS
            {
                continue;
            }
            by_key
                .entry((incoming.agent_id, incoming.kind))
                .and_modify(|n| *n = (*n).max(incoming.at_number))
                .or_insert(incoming.at_number);
        }
        entry.pending_endings = by_key
            .into_iter()
            .map(|((agent_id, kind), at_number)| PendingGrantEnding {
                agent_id,
                kind,
                at_number,
            })
            .collect();
        entry.prune_superseded_endings();
    }

    before.as_ref() != Some(entry)
}

fn empty_remembered_agent(today: u32, learned_from: Option<u64>) -> RememberedAgent {
    RememberedAgent {
        identity_hash: None,
        seen_here: false,
        code_shown: false,
        since_day: today,
        seen_day: today,
        look_finished: false,
        list_read_at_ms: None,
        devices: BTreeMap::new(),
        confirmed: None,
        learned_from,
        root_conflict_from_shared: None,
    }
}

fn revoked_own_devices_of(local: &RememberedKeysFileV1, own_agent_id: u64) -> HashSet<u64> {
    let mut revoked: HashSet<u64> = local.shared.own_revocations.keys().copied().collect();
    if let Some(own_agent) = local.agents.get(&own_agent_id) {
        for (&dev_id, dev) in &own_agent.devices {
            if matches!(dev.state, DeviceState::Revoked { .. }) {
                revoked.insert(dev_id);
            }
        }
    }
    revoked
}

/// Pick one active (non-revoked) witness device ID from `seen_by`. Prefers another active device
/// over `own_device_id` so the `root_changed` wording names that other device when possible,
/// falling back to `own_device_id` when only an earlier file of this device stood behind the entry.
fn active_witness(seen_by: &[u64], revoked_own: &HashSet<u64>, own_device_id: u64) -> Option<u64> {
    let mut own_matched = false;
    let mut other_best: Option<u64> = None;
    for &dev_id in seen_by {
        if revoked_own.contains(&dev_id) {
            continue;
        }
        if dev_id == own_device_id {
            own_matched = true;
        } else {
            other_best = Some(other_best.map_or(dev_id, |cur| cur.min(dev_id)));
        }
    }
    other_best.or(own_matched.then_some(own_device_id))
}

fn queue_pending_revocations(queue: &mut Vec<(u64, u64)>, additions: &[(u64, u64)]) -> bool {
    let before = queue.clone();
    let mut set: BTreeSet<(u64, u64)> = queue.iter().copied().collect();
    for &pair in additions {
        if set.len() >= MAX_PENDING_REVOCATIONS && !set.contains(&pair) {
            break;
        }
        set.insert(pair);
    }
    *queue = set.into_iter().take(MAX_PENDING_REVOCATIONS).collect();
    *queue != before
}
