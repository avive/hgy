//! Bounded Postcard encoder and pre-allocation decoder for [`SharedKeyMemoryV1`].

use super::{
    MAX_ML_DSA_87_SIG_BYTES, MAX_SHARED_AGENTS, MAX_SHARED_COMMUNITIES, MAX_SHARED_DMS,
    MAX_SHARED_DOMAIN_BYTES, MAX_SHARED_GRANT_KINDS, MAX_SHARED_GROUP_OWNERS,
    MAX_SHARED_KEY_MEMORY_DECODE_BYTES, MAX_SHARED_NAME_BYTES, MAX_SHARED_NAMES,
    MAX_SHARED_OWN_REVOCATIONS, MAX_SHARED_PENDING_GRANT_ENDINGS,
    MAX_SHARED_REVOKED_DEVICES_PER_AGENT, MAX_SHARED_STREAMS, MAX_SHARED_WITNESSES_PER_ENTRY,
    SHARED_KEY_MEMORY_SCHEMA_VERSION, SharedAgentEntry, SharedCommunityGrantsEntry,
    SharedDecodeOutcome, SharedDmEntry, SharedEncodeError, SharedGrantKindEntry,
    SharedGroupOwnerEntry, SharedKeyMemoryV1, SharedNameEntry, SharedStreamEntry,
};
use crate::mls_state::{
    CommunityGrantKindKey, ConfirmedHow, ConfirmedKey, GroupOwnerSource, KeyHash,
    PendingGrantEnding, SignedOwnRevocation,
};
use bba_proto::CipherSuiteId;

/// Validate bounds and encode a [`SharedKeyMemoryV1`] into canonical Postcard bytes.
pub fn encode_shared_memory(payload: &SharedKeyMemoryV1) -> Result<Vec<u8>, SharedEncodeError> {
    if payload.schema_version != SHARED_KEY_MEMORY_SCHEMA_VERSION {
        return Err(SharedEncodeError::UnsupportedVersion(
            payload.schema_version,
        ));
    }
    validate_payload_bounds(payload)?;
    let encoded = postcard::to_allocvec(payload).map_err(|_| SharedEncodeError::SerializeFailed)?;
    if encoded.len() > MAX_SHARED_KEY_MEMORY_DECODE_BYTES {
        return Err(SharedEncodeError::TooLarge {
            len: encoded.len(),
            max: MAX_SHARED_KEY_MEMORY_DECODE_BYTES,
        });
    }
    Ok(encoded)
}

fn validate_payload_bounds(payload: &SharedKeyMemoryV1) -> Result<(), SharedEncodeError> {
    if payload.own_revocations.len() > MAX_SHARED_OWN_REVOCATIONS {
        return Err(SharedEncodeError::LimitExceeded("own_revocations"));
    }
    for rev in &payload.own_revocations {
        if rev.root_signature.len() > MAX_ML_DSA_87_SIG_BYTES {
            return Err(SharedEncodeError::LimitExceeded("root_signature"));
        }
    }
    if payload.agents.len() > MAX_SHARED_AGENTS {
        return Err(SharedEncodeError::LimitExceeded("agents"));
    }
    for agent in &payload.agents {
        if agent.seen_by_device_ids.len() > MAX_SHARED_WITNESSES_PER_ENTRY {
            return Err(SharedEncodeError::LimitExceeded("seen_by_device_ids"));
        }
        if let Some(ConfirmedKey {
            how: ConfirmedHow::Domain(domain),
            ..
        }) = &agent.confirmed
            && domain.len() > MAX_SHARED_DOMAIN_BYTES
        {
            return Err(SharedEncodeError::LimitExceeded("confirmed.domain"));
        }
        if agent.revoked_device_ids.len() > MAX_SHARED_REVOKED_DEVICES_PER_AGENT {
            return Err(SharedEncodeError::LimitExceeded("revoked_device_ids"));
        }
    }
    if payload.names.len() > MAX_SHARED_NAMES {
        return Err(SharedEncodeError::LimitExceeded("names"));
    }
    for entry in &payload.names {
        if entry.name.len() > MAX_SHARED_NAME_BYTES {
            return Err(SharedEncodeError::LimitExceeded("names.name"));
        }
    }
    if payload.dms.len() > MAX_SHARED_DMS {
        return Err(SharedEncodeError::LimitExceeded("dms"));
    }
    if payload.streams.len() > MAX_SHARED_STREAMS {
        return Err(SharedEncodeError::LimitExceeded("streams"));
    }
    if payload.group_owners.len() > MAX_SHARED_GROUP_OWNERS {
        return Err(SharedEncodeError::LimitExceeded("group_owners"));
    }
    for go in &payload.group_owners {
        if go.seen_by_device_ids.len() > MAX_SHARED_WITNESSES_PER_ENTRY {
            return Err(SharedEncodeError::LimitExceeded(
                "group_owners.seen_by_device_ids",
            ));
        }
    }
    if payload.community_grants.len() > MAX_SHARED_COMMUNITIES {
        return Err(SharedEncodeError::LimitExceeded("community_grants"));
    }
    for cg in &payload.community_grants {
        if cg.kinds.len() > MAX_SHARED_GRANT_KINDS {
            return Err(SharedEncodeError::LimitExceeded("community_grants.kinds"));
        }
        for k in &cg.kinds {
            if matches!(k.kind, CommunityGrantKindKey::Badge(0)) {
                return Err(SharedEncodeError::LimitExceeded(
                    "community_grants.kinds.badge_id",
                ));
            }
        }
        if cg.pending_endings.len() > MAX_SHARED_PENDING_GRANT_ENDINGS {
            return Err(SharedEncodeError::LimitExceeded(
                "community_grants.pending_endings",
            ));
        }
        for e in &cg.pending_endings {
            if matches!(e.kind, CommunityGrantKindKey::Badge(0)) {
                return Err(SharedEncodeError::LimitExceeded(
                    "community_grants.pending_endings.badge_id",
                ));
            }
        }
    }
    Ok(())
}

/// Decode a `key_memory` payload, checking `schema_version` first and verifying every length and
/// count against its hard bound BEFORE allocating memory. Never panics on corrupt or adversarial
/// input.
#[must_use]
pub fn decode_shared_memory(bytes: &[u8]) -> SharedDecodeOutcome {
    if bytes.len() > MAX_SHARED_KEY_MEMORY_DECODE_BYTES {
        return SharedDecodeOutcome::Unreadable;
    }
    let Ok((schema_version, rest)) = postcard::take_from_bytes::<u16>(bytes) else {
        return SharedDecodeOutcome::Unreadable;
    };
    if schema_version != SHARED_KEY_MEMORY_SCHEMA_VERSION {
        return SharedDecodeOutcome::UnsupportedVersion(schema_version);
    }
    let mut reader = BoundedReader::new(rest);
    match decode_v1_body(&mut reader, schema_version) {
        Some(payload) if reader.is_empty() => SharedDecodeOutcome::V1(Box::new(payload)),
        _ => SharedDecodeOutcome::Unreadable,
    }
}

struct BoundedReader<'a> {
    rest: &'a [u8],
}

impl<'a> BoundedReader<'a> {
    fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn read_u16(&mut self) -> Option<u16> {
        let (v, rest) = postcard::take_from_bytes(self.rest).ok()?;
        self.rest = rest;
        Some(v)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let (v, rest) = postcard::take_from_bytes(self.rest).ok()?;
        self.rest = rest;
        Some(v)
    }

    fn read_u64(&mut self) -> Option<u64> {
        let (v, rest) = postcard::take_from_bytes(self.rest).ok()?;
        self.rest = rest;
        Some(v)
    }

    fn read_usize(&mut self) -> Option<usize> {
        let (v, rest) = postcard::take_from_bytes(self.rest).ok()?;
        self.rest = rest;
        Some(v)
    }

    fn read_bool(&mut self) -> Option<bool> {
        let (v, rest) = postcard::take_from_bytes(self.rest).ok()?;
        self.rest = rest;
        Some(v)
    }

    fn read_cipher_suite(&mut self) -> Option<CipherSuiteId> {
        let (v, rest) = postcard::take_from_bytes(self.rest).ok()?;
        self.rest = rest;
        Some(v)
    }

    fn read_group_owner_source(&mut self) -> Option<GroupOwnerSource> {
        let (v, rest) = postcard::take_from_bytes(self.rest).ok()?;
        self.rest = rest;
        Some(v)
    }

    fn read_grant_kind(&mut self) -> Option<CommunityGrantKindKey> {
        let disc = self.read_u32()?;
        match disc {
            0 => Some(CommunityGrantKindKey::Staff),
            1 => {
                let badge_id = self.read_u16()?;
                (badge_id >= 1).then_some(CommunityGrantKindKey::Badge(badge_id))
            }
            _ => None,
        }
    }

    fn read_option<T>(
        &mut self,
        read_some: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<Option<T>> {
        let is_some = self.read_bool()?;
        if is_some {
            Some(Some(read_some(self)?))
        } else {
            Some(None)
        }
    }

    fn read_bytes(&mut self, max_len: usize) -> Option<Vec<u8>> {
        let len = self.read_usize()?;
        if len > max_len || len > self.rest.len() {
            return None;
        }
        let (slice, rest) = self.rest.split_at(len);
        self.rest = rest;
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(slice);
        Some(out)
    }

    fn read_key_hash(&mut self) -> Option<KeyHash> {
        let len = self.read_usize()?;
        if len != 48 || len > self.rest.len() {
            return None;
        }
        let (slice, rest) = self.rest.split_at(48);
        self.rest = rest;
        let arr: [u8; 48] = slice.try_into().ok()?;
        Some(KeyHash(arr))
    }

    fn read_string(&mut self, max_len: usize) -> Option<String> {
        let bytes = self.read_bytes(max_len)?;
        String::from_utf8(bytes).ok()
    }

    fn read_vec<T>(
        &mut self,
        max_count: usize,
        mut read_elem: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let count = self.read_usize()?;
        // Every element in Postcard takes at least 1 byte, so `count > self.rest.len()` can never
        // succeed and is refused before any allocation.
        if count > max_count || count > self.rest.len() {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read_elem(self)?);
        }
        Some(out)
    }
}

fn decode_v1_body(r: &mut BoundedReader<'_>, schema_version: u16) -> Option<SharedKeyMemoryV1> {
    let agent_id = r.read_u64()?;
    let own_revocations = r.read_vec(MAX_SHARED_OWN_REVOCATIONS, |r| {
        let protocol_version = r.read_u16()?;
        let signature_suite = r.read_cipher_suite()?;
        let device_id = r.read_u64()?;
        let revoked_at_ms = r.read_u64()?;
        let root_signature = r.read_bytes(MAX_ML_DSA_87_SIG_BYTES)?;
        Some(SignedOwnRevocation {
            protocol_version,
            signature_suite,
            device_id,
            revoked_at_ms,
            root_signature,
        })
    })?;
    let agents = r.read_vec(MAX_SHARED_AGENTS, |r| {
        let agent_id = r.read_u64()?;
        let identity_hash = r.read_key_hash()?;
        let seen_by_device_ids =
            r.read_vec(MAX_SHARED_WITNESSES_PER_ENTRY, BoundedReader::read_u64)?;
        let confirmed = r.read_option(|r| {
            let disc = r.read_u32()?;
            let how = match disc {
                0 => ConfirmedHow::Code,
                1 => ConfirmedHow::Domain(r.read_string(MAX_SHARED_DOMAIN_BYTES)?),
                _ => return None,
            };
            let day = r.read_u32()?;
            Some(ConfirmedKey { how, day })
        })?;
        let revoked_device_ids = r.read_vec(
            MAX_SHARED_REVOKED_DEVICES_PER_AGENT,
            BoundedReader::read_u64,
        )?;
        Some(SharedAgentEntry {
            agent_id,
            identity_hash,
            seen_by_device_ids,
            confirmed,
            revoked_device_ids,
        })
    })?;
    let names = r.read_vec(MAX_SHARED_NAMES, |r| {
        let name = r.read_string(MAX_SHARED_NAME_BYTES)?;
        let agent_id = r.read_u64()?;
        Some(SharedNameEntry { name, agent_id })
    })?;
    let dms = r.read_vec(MAX_SHARED_DMS, |r| {
        let dm_id = r.read_u64()?;
        let agent_id = r.read_u64()?;
        let group_id = r.read_option(BoundedReader::read_u64)?;
        Some(SharedDmEntry {
            dm_id,
            agent_id,
            group_id,
        })
    })?;
    let streams = r.read_vec(MAX_SHARED_STREAMS, |r| {
        let group_id = r.read_u64()?;
        let agent_id = r.read_u64()?;
        Some(SharedStreamEntry { group_id, agent_id })
    })?;
    let group_owners = r.read_vec(MAX_SHARED_GROUP_OWNERS, |r| {
        let group_id = r.read_u64()?;
        let owner_agent_id = r.read_u64()?;
        let owner_identity_hash = r.read_key_hash()?;
        let learned_via = r.read_group_owner_source()?;
        let seen_by_device_ids =
            r.read_vec(MAX_SHARED_WITNESSES_PER_ENTRY, BoundedReader::read_u64)?;
        Some(SharedGroupOwnerEntry {
            group_id,
            owner_agent_id,
            owner_identity_hash,
            learned_via,
            seen_by_device_ids,
        })
    })?;
    let community_grants = r.read_vec(MAX_SHARED_COMMUNITIES, |r| {
        let community_id = r.read_u64()?;
        let highest_number = r.read_u64()?;
        let kinds = r.read_vec(MAX_SHARED_GRANT_KINDS, |r| {
            let kind = r.read_grant_kind()?;
            let rule_number = r.read_u64()?;
            let last_raise_at_ms = r.read_u64()?;
            Some(SharedGrantKindEntry {
                kind,
                rule_number,
                last_raise_at_ms,
            })
        })?;
        let pending_endings = r.read_vec(MAX_SHARED_PENDING_GRANT_ENDINGS, |r| {
            let agent_id = r.read_u64()?;
            let kind = r.read_grant_kind()?;
            let at_number = r.read_u64()?;
            Some(PendingGrantEnding {
                agent_id,
                kind,
                at_number,
            })
        })?;
        Some(SharedCommunityGrantsEntry {
            community_id,
            highest_number,
            kinds,
            pending_endings,
        })
    })?;
    Some(SharedKeyMemoryV1 {
        schema_version,
        agent_id,
        own_revocations,
        agents,
        names,
        dms,
        streams,
        group_owners,
        community_grants,
    })
}
