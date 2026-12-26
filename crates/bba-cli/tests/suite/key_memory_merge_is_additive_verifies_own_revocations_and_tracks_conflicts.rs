//! Merge tests for `key_memory`: own-device revocation verification under `local` Root key,
//! witness-based revoked-writer immunity, `root_conflict_from_shared` set and clear rules,
//! contact revocations queued only in `pending_revocations`, additive DMs/streams/names via
//! `places`/`names`, revoked-only group owners left unpinned for first join, and local map caps.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "unit test assertions"
)]

use bba_cli::key_check::judge::{
    KeysAnswer, LeafVerdict, MAX_REMEMBERED_AGENTS, MAX_REMEMBERED_DEVICES, OwnDevice, ShownDevice,
    judge,
};
use bba_cli::key_check::shared::{
    MergeSharedInput, SHARED_KEY_MEMORY_SCHEMA_VERSION, SharedAgentEntry, SharedDmEntry,
    SharedGroupOwnerEntry, SharedKeyMemoryV1, SharedNameEntry, SharedStreamEntry,
    merge_shared_memory, project_shared_memory,
};
use bba_cli::mls_state::{
    ConfirmedHow, ConfirmedKey, DeviceState, GroupOwnerSource, KeyHash, LeftOutReason, OwnKeys,
    RememberedAgent, RememberedDevice, RememberedKeysFileV1, SharedMemoryState, SharedRootConflict,
    SignedOwnRevocation,
};
use bba_crypto::{DeviceKeyHashes, PROTOCOL_VERSION, RootIdentity, canonical_device_revoke_bytes};
use bba_proto::{CipherSuiteId, DeviceCertificateViewDto, b64_encode};
use std::collections::BTreeMap;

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

fn local_agent(hash: KeyHash, seen_day: u32) -> RememberedAgent {
    RememberedAgent {
        identity_hash: Some(hash),
        seen_here: true,
        code_shown: true,
        since_day: seen_day,
        seen_day,
        look_finished: true,
        list_read_at_ms: Some(1_000),
        devices: BTreeMap::new(),
        confirmed: None,
        learned_from: None,
        root_conflict_from_shared: None,
    }
}

fn sign_own_rev(
    root: &RootIdentity,
    agent_id: u64,
    device_id: u64,
    revoked_at_ms: u64,
) -> SignedOwnRevocation {
    let bytes = canonical_device_revoke_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        agent_id,
        device_id,
        revoked_at_ms,
    );
    SignedOwnRevocation {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        device_id,
        revoked_at_ms,
        root_signature: root.sign_bytes(&bytes).expect("sign revocation"),
    }
}

#[test]
fn own_revocations_verify_and_revoked_only_group_owners_leave_slot_unpinned() {
    let own_root = RootIdentity::generate().expect("own root");
    let fake_root = RootIdentity::generate().expect("fake root");
    let own = OwnDevice {
        agent_id: 1,
        device_id: 10,
    };
    let mut local = empty_file(own, own_root.public_key_bytes().to_vec());

    // Local remembers agent 50 with hash 0x50 and agent 60 with hash 0x60.
    local
        .agents
        .insert(50, local_agent(KeyHash([0x50; 48]), 20_000));
    local
        .agents
        .insert(60, local_agent(KeyHash([0x60; 48]), 20_000));

    // Device 11 is validly revoked in the same payload; device 12 has a forged revocation (ignored).
    let valid_rev = sign_own_rev(&own_root, own.agent_id, 11, 1_700_000_000_000);
    let forged_rev = sign_own_rev(&fake_root, own.agent_id, 12, 1_700_000_000_000);

    let remote = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: own.agent_id,
        own_revocations: vec![valid_rev, forged_rev],
        agents: vec![
            // Agent 50 conflict backed ONLY by newly-revoked device 11 -> stops NOTHING.
            SharedAgentEntry {
                agent_id: 50,
                identity_hash: KeyHash([0xaa; 48]),
                seen_by_device_ids: vec![11],
                confirmed: None,
                revoked_device_ids: vec![],
            },
            // Agent 60 conflict backed by revoked device 11 AND active device 12 -> stops with witness 12.
            SharedAgentEntry {
                agent_id: 60,
                identity_hash: KeyHash([0xbb; 48]),
                seen_by_device_ids: vec![11, 12],
                confirmed: None,
                revoked_device_ids: vec![],
            },
        ],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![
            // Group 700 backed ONLY by revoked device 11 -> MUST NOT be pinned locally.
            SharedGroupOwnerEntry {
                group_id: 700,
                owner_agent_id: 88,
                owner_identity_hash: KeyHash([0x88; 48]),
                learned_via: GroupOwnerSource::Invite,
                seen_by_device_ids: vec![11],
            },
            // Group 701 backed by active device 12 -> pinned with Invite.
            SharedGroupOwnerEntry {
                group_id: 701,
                owner_agent_id: 89,
                owner_identity_hash: KeyHash([0x89; 48]),
                learned_via: GroupOwnerSource::Invite,
                seen_by_device_ids: vec![12],
            },
        ],
        community_grants: vec![],
    };

    let input = MergeSharedInput {
        own,
        own_root_pubkey: own_root.public_key_bytes(),
        writer_device_id: 12,
        now_ms: 1_700_000_050_000,
    };
    let out = merge_shared_memory(&mut local, &remote, &input);
    assert!(out.changed);
    assert_eq!(out.newly_revoked_own_devices, vec![11]);
    assert!(local.shared.own_revocations.contains_key(&11));
    assert!(!local.shared.own_revocations.contains_key(&12));
    assert!(matches!(
        local.agents[&1].devices[&11].state,
        DeviceState::Revoked { .. }
    ));

    // Agent 50: no conflict (only revoked witness). Local key untouched.
    assert_eq!(local.agents[&50].identity_hash, Some(KeyHash([0x50; 48])));
    assert_eq!(local.agents[&50].root_conflict_from_shared, None);

    // Agent 60: conflict recorded with active witness 12; local key untouched.
    let expected_conflict = SharedRootConflict {
        shared_identity_hash: KeyHash([0xbb; 48]),
        witness_device_id: 12,
    };
    assert_eq!(local.agents[&60].identity_hash, Some(KeyHash([0x60; 48])));
    assert_eq!(
        local.agents[&60].root_conflict_from_shared,
        Some(expected_conflict)
    );
    assert_eq!(out.root_conflicts, vec![(60, expected_conflict)]);

    // Group 700: revoked-only witness left the slot empty so the real first owner lookup succeeds
    // with no GroupOwnerConflict! Group 701 kept Invite.
    assert!(!local.group_owners.contains_key(&700));
    assert_eq!(
        local.remember_group_owner(
            700,
            99,
            KeyHash([0x99; 48]),
            GroupOwnerSource::Invite,
            20_001
        ),
        Ok(true)
    );
    assert_eq!(local.group_owners[&700].agent_id, 99);
    assert_eq!(
        local.group_owners[&701].learned_via,
        GroupOwnerSource::Invite
    );
}

#[test]
fn conflict_clears_on_matching_hash_or_revoked_witness_but_not_when_missing_from_remote() {
    let own_root = RootIdentity::generate().expect("own root");
    let own = OwnDevice {
        agent_id: 1,
        device_id: 10,
    };
    let mut local = empty_file(own, own_root.public_key_bytes().to_vec());
    let conflict = SharedRootConflict {
        shared_identity_hash: KeyHash([0xee; 48]),
        witness_device_id: 12,
    };
    let mut a1 = local_agent(KeyHash([0x11; 48]), 20_000);
    a1.root_conflict_from_shared = Some(conflict);
    let mut a2 = local_agent(KeyHash([0x22; 48]), 20_000);
    a2.root_conflict_from_shared = Some(conflict);
    let mut a3 = local_agent(KeyHash([0x33; 48]), 20_000);
    a3.root_conflict_from_shared = Some(conflict);
    local.agents.insert(101, a1);
    local.agents.insert(102, a2);
    local.agents.insert(103, a3);

    let rev_12 = sign_own_rev(&own_root, own.agent_id, 12, 1_700_000_000_000);
    let remote = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: own.agent_id,
        own_revocations: vec![rev_12],
        agents: vec![
            SharedAgentEntry {
                agent_id: 102,
                identity_hash: KeyHash([0x22; 48]),
                seen_by_device_ids: vec![13],
                confirmed: None,
                revoked_device_ids: vec![],
            },
            SharedAgentEntry {
                agent_id: 103,
                identity_hash: KeyHash([0xee; 48]),
                seen_by_device_ids: vec![12],
                confirmed: None,
                revoked_device_ids: vec![],
            },
        ],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![],
        community_grants: vec![],
    };

    let input = MergeSharedInput {
        own,
        own_root_pubkey: own_root.public_key_bytes(),
        writer_device_id: 13,
        now_ms: 1_700_000_100_000,
    };
    let out = merge_shared_memory(&mut local, &remote, &input);
    assert!(out.changed);
    assert_eq!(local.agents[&101].root_conflict_from_shared, Some(conflict));
    assert_eq!(local.agents[&102].root_conflict_from_shared, None);
    assert_eq!(local.agents[&103].root_conflict_from_shared, None);
}

#[test]
fn merge_queues_contact_revocations_clears_known_on_confirm_and_enforces_local_caps() {
    let own_root = RootIdentity::generate().expect("own root");
    let own = OwnDevice {
        agent_id: 1,
        device_id: 10,
    };
    let mut local = empty_file(own, own_root.public_key_bytes().to_vec());

    // Agent 200 already exists locally; remote reports a contact revocation -> queued only.
    local
        .agents
        .insert(200, local_agent(KeyHash([0x20; 48]), 20_000));
    // Agent 203 has an uncertified Known device and a Certified device; remote confirms it ->
    // Known device must be removed while Certified stays.
    let mut a203 = local_agent(KeyHash([0x23; 48]), 20_000);
    a203.devices.insert(
        2031,
        RememberedDevice {
            signing_sha384: Some(KeyHash([0x81; 48])),
            hpke_sha384: None,
            state: DeviceState::Known,
        },
    );
    a203.devices.insert(
        2032,
        RememberedDevice {
            signing_sha384: Some(KeyHash([0x82; 48])),
            hpke_sha384: Some(KeyHash([0x83; 48])),
            state: DeviceState::Certified,
        },
    );
    local.agents.insert(203, a203);

    let remote = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: own.agent_id,
        own_revocations: vec![],
        agents: vec![
            SharedAgentEntry {
                agent_id: 200,
                identity_hash: KeyHash([0x20; 48]),
                seen_by_device_ids: vec![12],
                confirmed: None,
                revoked_device_ids: vec![2009],
            },
            SharedAgentEntry {
                agent_id: 202,
                identity_hash: KeyHash([0x22; 48]),
                seen_by_device_ids: vec![12],
                confirmed: Some(ConfirmedKey {
                    how: ConfirmedHow::Code,
                    day: 20_100,
                }),
                revoked_device_ids: vec![2029],
            },
            SharedAgentEntry {
                agent_id: 203,
                identity_hash: KeyHash([0x23; 48]),
                seen_by_device_ids: vec![12],
                confirmed: Some(ConfirmedKey {
                    how: ConfirmedHow::Domain("bob.example".to_string()),
                    day: 20_101,
                }),
                revoked_device_ids: vec![],
            },
        ],
        names: vec![SharedNameEntry {
            name: "Alice".to_string(),
            agent_id: 202,
        }],
        dms: vec![SharedDmEntry {
            dm_id: 500,
            agent_id: 202,
            group_id: Some(900),
        }],
        streams: vec![
            SharedStreamEntry {
                group_id: 900,
                agent_id: 200,
            },
            SharedStreamEntry {
                group_id: 901,
                agent_id: 200,
            },
        ],
        group_owners: vec![],
        community_grants: vec![],
    };

    let input = MergeSharedInput {
        own,
        own_root_pubkey: own_root.public_key_bytes(),
        writer_device_id: 12,
        now_ms: 1_700_000_200_000,
    };
    let out = merge_shared_memory(&mut local, &remote, &input);
    assert!(out.changed);

    assert!(!local.agents[&200].devices.contains_key(&2009));
    assert_eq!(local.agents[&202].learned_from, Some(12));
    assert!(!local.agents[&202].seen_here);
    assert!(local.agents[&202].confirmed.is_some());
    assert!(!local.agents[&202].devices.contains_key(&2029));

    assert!(local.agents[&203].confirmed.is_some());
    assert!(!local.agents[&203].devices.contains_key(&2031));
    assert_eq!(
        local.agents[&203].devices[&2032].state,
        DeviceState::Certified
    );

    assert_eq!(
        local.shared.pending_revocations,
        vec![(200, 2009), (202, 2029)]
    );
    assert_eq!(local.dms[&500].group_id, Some(900));
    assert!(!local.streams.contains_key(&900));
    assert_eq!(local.streams[&901].agent_id, 200);
    assert_eq!(local.names.get("alice"), Some(&202));

    // Local map caps across consecutive merges:
    // 1. Fill `agents` to `MAX_REMEMBERED_AGENTS` with one evictable group-only agent (id 10_000)
    //    and 9,999 confirmed (protected) agents. Merging one new agent evicts id 10_000 and stays
    //    at `MAX_REMEMBERED_AGENTS`.
    let mut capped = empty_file(own, own_root.public_key_bytes().to_vec());
    for i in 0..(MAX_REMEMBERED_AGENTS - 1) {
        let mut ag = local_agent(KeyHash([0x10; 48]), 20_000);
        ag.confirmed = Some(ConfirmedKey {
            how: ConfirmedHow::Code,
            day: 20_000,
        });
        capped.agents.insert(100_000 + i as u64, ag);
    }
    let evictable_id = 50_000u64;
    capped
        .agents
        .insert(evictable_id, local_agent(KeyHash([0x01; 48]), 10));
    assert_eq!(capped.agents.len(), MAX_REMEMBERED_AGENTS);

    let first_new = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: own.agent_id,
        own_revocations: vec![],
        agents: vec![SharedAgentEntry {
            agent_id: 900_001,
            identity_hash: KeyHash([0x91; 48]),
            seen_by_device_ids: vec![12],
            confirmed: Some(ConfirmedKey {
                how: ConfirmedHow::Code,
                day: 20_200,
            }),
            revoked_device_ids: vec![],
        }],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![],
        community_grants: vec![],
    };
    merge_shared_memory(&mut capped, &first_new, &input);
    assert_eq!(capped.agents.len(), MAX_REMEMBERED_AGENTS);
    assert!(!capped.agents.contains_key(&evictable_id));
    assert!(capped.agents.contains_key(&900_001));

    // 2. Now all `MAX_REMEMBERED_AGENTS` entries are confirmed (protected). A consecutive merge
    //    with another new agent MUST NOT grow `capped.agents` past `MAX_REMEMBERED_AGENTS`.
    let second_new = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: own.agent_id,
        own_revocations: vec![],
        agents: vec![SharedAgentEntry {
            agent_id: 900_002,
            identity_hash: KeyHash([0x92; 48]),
            seen_by_device_ids: vec![12],
            confirmed: Some(ConfirmedKey {
                how: ConfirmedHow::Code,
                day: 20_201,
            }),
            revoked_device_ids: vec![],
        }],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![],
        community_grants: vec![],
    };
    merge_shared_memory(&mut capped, &second_new, &input);
    assert_eq!(capped.agents.len(), MAX_REMEMBERED_AGENTS);
    assert!(!capped.agents.contains_key(&900_002));

    // 3. Per-agent device cap (`MAX_REMEMBERED_DEVICES`) enforced on own-device revocations,
    //    AND a first own-device revocation applied to `capped` (all `MAX_REMEMBERED_AGENTS`
    //    entries protected, own agent absent) retains the verified revocation in
    //    `shared.own_revocations`, keeps `agents.len() <= MAX_REMEMBERED_AGENTS`, still projects
    //    the revocation, and is honored by `judge` when the server shows that device as active.
    let rev_extra = sign_own_rev(&own_root, own.agent_id, 999, 1_700_000_000_000);
    let rev_payload = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: own.agent_id,
        own_revocations: vec![rev_extra.clone()],
        agents: vec![],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![],
        community_grants: vec![],
    };

    let capped_rev_out = merge_shared_memory(&mut capped, &rev_payload, &input);
    assert!(capped_rev_out.changed);
    assert_eq!(capped_rev_out.newly_revoked_own_devices, vec![999]);
    assert_eq!(capped.agents.len(), MAX_REMEMBERED_AGENTS);
    assert!(!capped.agents.contains_key(&own.agent_id));
    assert_eq!(capped.shared.own_revocations.get(&999), Some(&rev_extra));

    // Re-merging the same own revocation is an idempotent no-op.
    let capped_rev_repeat = merge_shared_memory(&mut capped, &rev_payload, &input);
    assert!(!capped_rev_repeat.changed);
    assert!(capped_rev_repeat.newly_revoked_own_devices.is_empty());
    assert_eq!(capped.agents.len(), MAX_REMEMBERED_AGENTS);

    // Local device check (`judge`) honors the retained revocation even without an `agents` slot,
    // refusing device 999 when the server shows it as active with a valid certificate, and still
    // never grows `agents` past `MAX_REMEMBERED_AGENTS`.
    let dev_999_sig = vec![0x99u8; 32];
    let dev_999_hpke = vec![0x88u8; 32];
    let hpke_hash = KeyHash::of(&dev_999_hpke).0;
    let cert_sig = own_root
        .certify_device_keys(&DeviceKeyHashes {
            signing_pubkey_sha384: KeyHash::of(&dev_999_sig).0,
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            hpke_pubkey_sha384: hpke_hash,
        })
        .expect("sign cert");
    let hpke_hex: String = hpke_hash.iter().map(|b| format!("{b:02x}")).collect();
    let own_answer = KeysAnswer {
        agent_id: own.agent_id,
        root_pubkey: Some(own_root.public_key_bytes().to_vec()),
        full_list: true,
        devices: vec![ShownDevice {
            device_id: 999,
            signing_pubkey: dev_999_sig,
            hpke: Some((CipherSuiteId::HpkeXwingChaCha20Poly1305, dev_999_hpke)),
            certificate: Some(DeviceCertificateViewDto {
                protocol_version: PROTOCOL_VERSION,
                signature_suite: CipherSuiteId::MlDsa87,
                hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
                hpke_pubkey_sha384: hpke_hex,
                signature_b64: b64_encode(&cert_sig),
            }),
            revoked_at_ms: None,
            revocation: None,
        }],
    };
    let (judged, judge_changed) = judge(&mut capped, own, &own_answer, 20_202 * 86_400_000);
    let judged = judged.expect("own Root matches");
    assert!(!judge_changed);
    assert_eq!(
        judged.devices.get(&999),
        Some(&LeafVerdict::Refused(LeftOutReason::Revoked))
    );
    assert!(!judged.seal_to.contains(&999));
    assert_eq!(capped.agents.len(), MAX_REMEMBERED_AGENTS);

    // Projection still carries the retained own revocation.
    let projected = project_shared_memory(&capped, own, None);
    assert_eq!(projected.payload.own_revocations, vec![rev_extra]);

    // And when the own agent IS present in `agents`, per-agent device cap is still enforced.
    let mut dev_capped = empty_file(own, own_root.public_key_bytes().to_vec());
    let mut own_entry = local_agent(KeyHash([0x01; 48]), 20_000);
    for d in 1..=MAX_REMEMBERED_DEVICES {
        own_entry.devices.insert(
            d as u64,
            RememberedDevice {
                signing_sha384: Some(KeyHash([0x02; 48])),
                hpke_sha384: Some(KeyHash([0x03; 48])),
                state: DeviceState::Certified,
            },
        );
    }
    dev_capped.agents.insert(own.agent_id, own_entry);
    merge_shared_memory(&mut dev_capped, &rev_payload, &input);
    assert_eq!(
        dev_capped.agents[&own.agent_id].devices.len(),
        MAX_REMEMBERED_DEVICES
    );
}
