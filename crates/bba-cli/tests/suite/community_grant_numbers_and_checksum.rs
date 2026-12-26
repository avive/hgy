//! Unit tests for community-grant list checksums, per-community remembered grant kinds and
//! 32-kind eviction, `key_memory` `community_grants` round-trip, priority-2 upload retention,
//! and additive max-number merging.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "unit test assertions"
)]

use bba_cli::community_grants::{compute_grant_list_checksum, next_number_for_direct_grant};
use bba_cli::key_check::judge::OwnDevice;
use bba_cli::key_check::shared::{
    MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES, MergeSharedInput, SHARED_KEY_MEMORY_SCHEMA_VERSION,
    SharedCommunityGrantsEntry, SharedDecodeOutcome, SharedGrantKindEntry, SharedKeyMemoryV1,
    decode_shared_memory, encode_shared_memory, merge_shared_memory, project_shared_memory,
};
use bba_cli::mls_state::{
    CommunityGrantKindKey, ConfirmedHow, ConfirmedKey, KeyHash, MAX_REMEMBERED_GRANT_KINDS,
    OwnKeys, PendingGrantEnding, RememberedAgent, RememberedCommunityGrants,
    RememberedGrantKindState, RememberedKeysFileV1, SharedMemoryState,
};
use bba_crypto::RootIdentity;
use std::collections::{BTreeMap, BTreeSet};

fn empty_file(own: OwnDevice, root_pubkey: Vec<u8>) -> RememberedKeysFileV1 {
    RememberedKeysFileV1 {
        schema_version: 1,
        agent_id: format!("agt_{}", own.agent_id),
        device_id: format!("dev_{}", own.device_id),
        trusted_origin: "https://example.test".to_string(),
        own: OwnKeys {
            root_pubkey: Some(root_pubkey),
            certificate: None,
        },
        agents: BTreeMap::new(),
        dms: BTreeMap::new(),
        streams: BTreeMap::new(),
        names: BTreeMap::new(),
        group_owners: BTreeMap::new(),
        shared: SharedMemoryState::default(),
        community_grants: BTreeMap::new(),
    }
}

#[test]
fn grant_list_checksum_is_order_independent_and_domain_sensitive() {
    let entries_a = vec![(20u64, [0x22u8; 48]), (10u64, [0x11u8; 48])];
    let entries_b = vec![(10u64, [0x11u8; 48]), (20u64, [0x22u8; 48])];

    let c1 = compute_grant_list_checksum(77, CommunityGrantKindKey::Staff, &entries_a);
    let c2 = compute_grant_list_checksum(77, CommunityGrantKindKey::Staff, &entries_b);
    assert_eq!(c1.len(), 32);
    assert!(
        c1.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert_eq!(c1, c2, "checksum must sort by agent_id deterministically");

    // Sensitive to community_id, kind, badge_id, agent_id, and identity_hash.
    assert_ne!(
        c1,
        compute_grant_list_checksum(78, CommunityGrantKindKey::Staff, &entries_b)
    );
    assert_ne!(
        c1,
        compute_grant_list_checksum(77, CommunityGrantKindKey::Badge(1), &entries_b)
    );
    assert_ne!(
        compute_grant_list_checksum(77, CommunityGrantKindKey::Badge(1), &entries_b),
        compute_grant_list_checksum(77, CommunityGrantKindKey::Badge(2), &entries_b)
    );
    let mut changed_hash = entries_b.clone();
    changed_hash[0].1[0] ^= 0xff;
    assert_ne!(
        c1,
        compute_grant_list_checksum(77, CommunityGrantKindKey::Staff, &changed_hash)
    );
    let mut longer = entries_b;
    longer.push((30, [0x33u8; 48]));
    assert_ne!(
        c1,
        compute_grant_list_checksum(77, CommunityGrantKindKey::Staff, &longer)
    );
}

#[test]
fn remembered_community_kinds_evict_lowest_inactive_badge_and_never_staff() {
    let mut state = RememberedCommunityGrants::default();
    let active: BTreeSet<u16> = [1u16, 2u16].into_iter().collect();

    assert!(state.observe_higher_number(Some(CommunityGrantKindKey::Staff), 5, &active));
    for badge_id in 1u16..=(MAX_REMEMBERED_GRANT_KINDS as u16) {
        state.observe_higher_number(Some(CommunityGrantKindKey::Badge(badge_id)), 2, &active);
    }
    // Staff + 32 badges -> evicted 1 badge: badges 1 & 2 are active, so badge 3 (lowest inactive)
    // must be evicted, while Staff and badges 1 & 2 survive.
    assert_eq!(state.kinds.len(), MAX_REMEMBERED_GRANT_KINDS);
    assert!(state.kinds.contains_key(&CommunityGrantKindKey::Staff));
    assert!(state.kinds.contains_key(&CommunityGrantKindKey::Badge(1)));
    assert!(state.kinds.contains_key(&CommunityGrantKindKey::Badge(2)));
    assert!(!state.kinds.contains_key(&CommunityGrantKindKey::Badge(3)));
    assert_eq!(state.highest_number, 5);

    // Waiting endings raise `next_number_for_direct_grant` above `at_number`.
    state.pending_endings.push(PendingGrantEnding {
        agent_id: 99,
        kind: CommunityGrantKindKey::Staff,
        at_number: 5,
    });
    assert_eq!(
        next_number_for_direct_grant(&state, CommunityGrantKindKey::Staff, 99),
        6
    );
    assert_eq!(
        next_number_for_direct_grant(&state, CommunityGrantKindKey::Staff, 100),
        5
    );
}

#[test]
fn shared_key_memory_roundtrips_prioritizes_and_merges_community_grants() {
    let own = OwnDevice {
        agent_id: 1,
        device_id: 10,
    };
    let own_root = RootIdentity::generate().expect("generate root");

    // 1. Codec round-trip with community_grants populated.
    let payload = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: own.agent_id,
        own_revocations: vec![],
        agents: vec![],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![],
        community_grants: vec![SharedCommunityGrantsEntry {
            community_id: 500,
            highest_number: 9,
            kinds: vec![
                SharedGrantKindEntry {
                    kind: CommunityGrantKindKey::Staff,
                    rule_number: 4,
                    last_raise_at_ms: 1_700_000_000_000,
                },
                SharedGrantKindEntry {
                    kind: CommunityGrantKindKey::Badge(2),
                    rule_number: 7,
                    last_raise_at_ms: 1_700_000_100_000,
                },
            ],
            pending_endings: vec![PendingGrantEnding {
                agent_id: 42,
                kind: CommunityGrantKindKey::Staff,
                at_number: 8,
            }],
        }],
    };
    let encoded = encode_shared_memory(&payload).expect("encode");
    assert_eq!(
        decode_shared_memory(&encoded),
        SharedDecodeOutcome::V1(Box::new(payload.clone()))
    );

    // 2. Additive merge takes higher numbers/timestamps and prunes endings superseded by a raise.
    let mut local = empty_file(own, own_root.public_key_bytes().to_vec());
    let mut existing = RememberedCommunityGrants {
        highest_number: 6,
        kinds: BTreeMap::new(),
        pending_endings: vec![
            // Superseded by remote Badge(2).rule_number == 7 -> pruned on merge!
            PendingGrantEnding {
                agent_id: 55,
                kind: CommunityGrantKindKey::Badge(2),
                at_number: 6,
            },
            // Same key as remote Staff ending for 42, lower at_number -> raised to 8!
            PendingGrantEnding {
                agent_id: 42,
                kind: CommunityGrantKindKey::Staff,
                at_number: 5,
            },
        ],
    };
    existing.kinds.insert(
        CommunityGrantKindKey::Staff,
        RememberedGrantKindState {
            rule_number: 5,
            last_raise_at_ms: 1_600_000_000_000,
        },
    );
    local.community_grants.insert(500, existing);

    let input = MergeSharedInput {
        own,
        own_root_pubkey: own_root.public_key_bytes(),
        writer_device_id: 11,
        now_ms: 1_700_000_200_000,
    };
    let out = merge_shared_memory(&mut local, &payload, &input);
    assert!(out.changed);
    let merged = &local.community_grants[&500];
    assert_eq!(merged.highest_number, 9);
    assert_eq!(
        merged.kinds[&CommunityGrantKindKey::Staff].rule_number,
        5,
        "local higher rule_number must win"
    );
    assert_eq!(
        merged.kinds[&CommunityGrantKindKey::Staff].last_raise_at_ms,
        1_700_000_000_000
    );
    assert_eq!(
        merged.kinds[&CommunityGrantKindKey::Badge(2)].rule_number,
        7
    );
    assert_eq!(
        merged.pending_endings,
        vec![PendingGrantEnding {
            agent_id: 42,
            kind: CommunityGrantKindKey::Staff,
            at_number: 8,
        }]
    );

    // 3. Priority-2 budget preservation: even when 2,048 confirmed agents overflow the 167 KiB
    //    slot budget and get trimmed, `community_grants` stays completely intact.
    let mut heavy = empty_file(own, own_root.public_key_bytes().to_vec());
    heavy.community_grants.insert(500, merged.clone());
    for i in 0..2_048u64 {
        let mut h = [0u8; 48];
        h[..8].copy_from_slice(&i.to_be_bytes());
        heavy.agents.insert(
            1_000 + i,
            RememberedAgent {
                identity_hash: Some(KeyHash(h)),
                seen_here: true,
                code_shown: true,
                since_day: 20_000,
                seen_day: 20_000 + (i as u32 % 50),
                look_finished: true,
                list_read_at_ms: None,
                devices: BTreeMap::new(),
                confirmed: Some(ConfirmedKey {
                    how: ConfirmedHow::Domain(format!("agent-{i}.example.test")),
                    day: 20_000,
                }),
                learned_from: None,
                root_conflict_from_shared: None,
            },
        );
    }
    let projected = project_shared_memory(&heavy, own, None);
    assert!(projected.encoded.len() <= MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES);
    assert!(projected.dropped_entries > 0);
    assert_eq!(projected.payload.community_grants.len(), 1);
    assert_eq!(projected.payload.community_grants[0].community_id, 500);
    assert_eq!(projected.payload.community_grants[0].highest_number, 9);
}
