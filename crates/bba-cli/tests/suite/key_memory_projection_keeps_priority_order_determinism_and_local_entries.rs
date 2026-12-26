//! Projection tests for `key_memory`: deterministic encoding for `shared.synced`, omitting
//! group-only contacts, keeping conflicting `remote` entries verbatim and separate from local
//! pending revocations, real 1-to-16-device personal-state sealer fit with local retention,
//! checked group-owner succession not undone by an offline device, and group-owner cap cleanup.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "unit test assertions"
)]

use bba_cli::key_check::judge::OwnDevice;
use bba_cli::key_check::shared::{
    MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES, MAX_SHARED_OWN_REVOCATIONS, MergeSharedInput,
    SHARED_KEY_MEMORY_SCHEMA_VERSION, SharedAgentEntry, SharedDecodeOutcome, SharedGroupOwnerEntry,
    SharedKeyMemoryV1, decode_shared_memory, merge_shared_memory, project_shared_memory,
    record_own_signed_revocation, replace_group_owner_after_succession,
};
use bba_cli::mls_state::{
    ConfirmedHow, ConfirmedKey, GroupOwnerSource, KeyHash, MAX_REMEMBERED_GROUP_OWNERS, OwnKeys,
    RememberedAgent, RememberedDm, RememberedGroupOwner, RememberedKeysFileV1, RememberedStream,
    SharedMemoryState, SharedRootConflict, SignedOwnRevocation,
};
use bba_crypto::{
    AgentIdentity, DeviceKeyMaterial, HpkePrivateKey, MAX_PERSONAL_STATE_DEVICES, PROTOCOL_VERSION,
    PersonalStateDeviceKey, RootIdentity, canonical_device_revoke_bytes,
    open_multi_device_personal_state, seal_multi_device_personal_state,
};
use bba_proto::CipherSuiteId;
use std::collections::BTreeMap;

fn empty_file(own: OwnDevice, root_pubkey: Vec<u8>) -> RememberedKeysFileV1 {
    RememberedKeysFileV1 {
        schema_version: 1,
        agent_id: format!("agt_{}", own.agent_id),
        device_id: format!("dev_{}", own.device_id),
        trusted_origin: "https://example.test".to_string(),
        own: OwnKeys {
            root_pubkey: Some(root_pubkey),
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

fn agent_entry(hash_byte: u8, seen_here: bool, seen_day: u32) -> RememberedAgent {
    RememberedAgent {
        identity_hash: Some(KeyHash([hash_byte; 48])),
        seen_here,
        code_shown: false,
        since_day: seen_day,
        seen_day,
        list_read_at_ms: Some(1_000),
        devices: BTreeMap::new(),
        confirmed: None,
        learned_from: None,
        root_conflict_from_shared: None,
    }
}

fn make_own_rev(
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
fn projection_omits_group_only_is_deterministic_and_keeps_conflicting_remote_entry_verbatim() {
    let root = RootIdentity::generate().expect("root");
    let own = OwnDevice {
        agent_id: 1,
        device_id: 10,
    };
    let mut local = empty_file(own, root.public_key_bytes().to_vec());

    // Agent 2: met only in a group -> MUST be omitted from `key_memory`.
    local.agents.insert(2, agent_entry(0x02, true, 20_000));

    // Agent 3: DM peer -> MUST be included.
    local.agents.insert(3, agent_entry(0x03, true, 20_001));
    local.dms.insert(
        30,
        RememberedDm {
            agent_id: 3,
            group_id: Some(300),
            seen_day: 20_001,
        },
    );

    // Agent 4: has a local `root_conflict_from_shared` AND a local pending revocation (4, 499) ->
    // projection with `remote` MUST preserve `remote`'s entry verbatim WITHOUT mixing local
    // pending revocation 499 into the conflicting remote identity's `revoked_device_ids`.
    let mut conflicted = agent_entry(0x44, true, 20_002);
    conflicted.root_conflict_from_shared = Some(SharedRootConflict {
        shared_identity_hash: KeyHash([0x99; 48]),
        witness_device_id: 11,
    });
    local.agents.insert(4, conflicted);
    local.shared.pending_revocations.push((4, 499));

    // Agent 5: unconflicted agent with a pending contact revocation -> MUST stay in the upload.
    local.agents.insert(5, agent_entry(0x05, true, 20_003));
    local.shared.pending_revocations.push((5, 505));

    let remote_agent_4 = SharedAgentEntry {
        agent_id: 4,
        identity_hash: KeyHash([0x99; 48]),
        seen_by_device_ids: vec![11],
        confirmed: Some(ConfirmedKey {
            how: ConfirmedHow::Code,
            day: 19_999,
        }),
        revoked_device_ids: vec![401],
    };
    let remote = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: own.agent_id,
        own_revocations: vec![],
        agents: vec![remote_agent_4.clone()],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![],
        community_grants: vec![],
    };

    // Determinism across `seen_day` changes (used for `shared.synced` SHA-384 comparison).
    let local_only_a = project_shared_memory(&local, own, None);
    local.agents.get_mut(&3).unwrap().seen_day = 25_000;
    local.dms.get_mut(&30).unwrap().seen_day = 25_000;
    let local_only_b = project_shared_memory(&local, own, None);
    assert_eq!(local_only_a.encoded, local_only_b.encoded);

    // Projection with `remote` omits group-only agent 2, keeps agent 4 verbatim (no 499 mixed in),
    // and keeps pending revocation (5, 505).
    let projected = project_shared_memory(&local, own, Some(&remote));
    let ids: Vec<u64> = projected
        .payload
        .agents
        .iter()
        .map(|a| a.agent_id)
        .collect();
    assert_eq!(ids, vec![3, 4, 5]);
    let entry_4 = projected
        .payload
        .agents
        .iter()
        .find(|a| a.agent_id == 4)
        .unwrap();
    assert_eq!(entry_4, &remote_agent_4);
    let entry_5 = projected
        .payload
        .agents
        .iter()
        .find(|a| a.agent_id == 5)
        .unwrap();
    assert_eq!(entry_5.revoked_device_ids, vec![505]);
    assert_eq!(
        decode_shared_memory(&projected.encoded),
        SharedDecodeOutcome::V1(Box::new(projected.payload))
    );
}

#[test]
fn largest_projection_seals_through_real_multi_device_sealer_for_1_and_16_recipients() {
    let root = RootIdentity::generate().expect("root");
    let own = OwnDevice {
        agent_id: 1,
        device_id: 10,
    };
    let mut local = empty_file(own, root.public_key_bytes().to_vec());

    // 12 own revocations -> only newest 10 kept in `own_revocations`.
    for i in 1u64..=12 {
        let rev = make_own_rev(&root, own.agent_id, 100 + i, 1_000_000 + i * 1_000);
        assert!(record_own_signed_revocation(
            &mut local,
            root.public_key_bytes(),
            own.agent_id,
            rev,
            2_000_000,
        ));
    }
    assert_eq!(
        local.shared.own_revocations.len(),
        MAX_SHARED_OWN_REVOCATIONS
    );

    // Confirmed agent (tier 0) + DM peer (tier 1) + stream agent (tier 2).
    let mut confirmed = agent_entry(0xa1, true, 100);
    confirmed.confirmed = Some(ConfirmedKey {
        how: ConfirmedHow::Code,
        day: 100,
    });
    local.agents.insert(10, confirmed);

    local.agents.insert(11, agent_entry(0xa2, true, 100));
    local.dms.insert(
        11,
        RememberedDm {
            agent_id: 11,
            group_id: Some(111),
            seen_day: 100,
        },
    );

    local.agents.insert(12, agent_entry(0xa3, true, 100));
    local.streams.insert(
        122,
        RememberedStream {
            agent_id: 12,
            seen_day: 100,
        },
    );

    // Push well past the envelope-derived plaintext allowance using large 9-byte Postcard IDs,
    // domains, names, and group owners.
    let base_id: u64 = 1u64 << 56;
    for i in 0u64..1_800 {
        let aid = base_id + i;
        let mut ag = agent_entry((i % 250) as u8, true, (i % 50) as u32);
        ag.confirmed = None;
        local.agents.insert(aid, ag);
        local
            .names
            .insert(format!("contact_{aid:020}_long_name"), aid);
    }
    for g in 0u64..1_200 {
        local.group_owners.insert(
            base_id + 10_000 + g,
            RememberedGroupOwner {
                agent_id: 10,
                identity_hash: KeyHash([0xa1; 48]),
                learned_via: GroupOwnerSource::ServerWord,
                seen_day: (g % 30) as u32,
            },
        );
    }

    let local_before = local.clone();
    let projected = project_shared_memory(&local, own, None);
    assert!(
        projected.encoded.len() <= MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES,
        "encoded {} > {}",
        projected.encoded.len(),
        MAX_SHARED_KEY_MEMORY_PLAINTEXT_BYTES
    );
    assert!(projected.dropped_entries > 0, "expected budget eviction");
    // Local file is untouched when budget eviction trims the upload.
    assert_eq!(local, local_before);
    // Highest-priority entries survived eviction.
    assert_eq!(
        projected.payload.own_revocations.len(),
        MAX_SHARED_OWN_REVOCATIONS
    );
    for must_keep in [10u64, 11u64, 12u64] {
        assert!(
            projected
                .payload
                .agents
                .iter()
                .any(|a| a.agent_id == must_keep),
            "high-priority agent {must_keep} was dropped"
        );
    }

    // Seal the exact largest retained projection through the real multi-device sealer for 1
    // recipient, 16 X-Wing recipients, and 16 MLKEM1024-P384 (largest PQ-HPKE suite) recipients,
    // and verify every envelope stays within 256 KiB and decrypts identically.
    for (label, suite, count) in [
        ("1-xwing", CipherSuiteId::HpkeXwingChaCha20Poly1305, 1usize),
        (
            "16-xwing",
            CipherSuiteId::HpkeXwingChaCha20Poly1305,
            MAX_PERSONAL_STATE_DEVICES,
        ),
        (
            "16-mlkem1024",
            CipherSuiteId::HpkeMlKem1024P384Aes256Gcm,
            MAX_PERSONAL_STATE_DEVICES,
        ),
    ] {
        let devices: Vec<(String, DeviceKeyMaterial)> = (0..count)
            .map(|i| {
                let id = format!("dev_zzzzzzzzzz{i:02}");
                let mat = DeviceKeyMaterial::generate(&id, suite).expect("device keys");
                (id, mat)
            })
            .collect();
        let refs: Vec<PersonalStateDeviceKey<'_>> = devices
            .iter()
            .map(|(id, mat)| PersonalStateDeviceKey {
                device_id: id.as_str(),
                cipher_suite: mat.hpke_suite,
                hpke_pubkey: &mat.hpke_public_key,
            })
            .collect();
        let sealed = seal_multi_device_personal_state(
            "agt_zzzzzzzzzzzzz",
            "key_memory",
            1,
            devices[0].0.as_str(),
            &refs,
            &projected.encoded,
        )
        .unwrap_or_else(|e| {
            panic!(
                "[{label}] failed to seal {} plaintext bytes: {e}",
                projected.encoded.len()
            )
        });
        let priv_key = HpkePrivateKey::new(devices[count - 1].1.hpke_private_key.clone());
        let opened = open_multi_device_personal_state(
            "agt_zzzzzzzzzzzzz",
            "key_memory",
            1,
            devices[count - 1].0.as_str(),
            &priv_key,
            &sealed.ciphertext,
        )
        .expect("open sealed key_memory");
        assert_eq!(opened, projected.encoded, "[{label}] round-trip mismatch");
    }
}

#[test]
fn offline_device_never_undoes_checked_group_owner_succession_and_cap_cleans_bookkeeping() {
    let root = RootIdentity::generate().expect("root");
    let dev_a = OwnDevice {
        agent_id: 1,
        device_id: 20,
    };
    let dev_b = OwnDevice {
        agent_id: 1,
        device_id: 21,
    };
    let dev_c = OwnDevice {
        agent_id: 1,
        device_id: 22,
    };

    let mut local_a = empty_file(dev_a, root.public_key_bytes().to_vec());
    let mut local_b = empty_file(dev_b, root.public_key_bytes().to_vec());
    let mut local_c = empty_file(dev_c, root.public_key_bytes().to_vec());

    // Initial copy: group 777 is owned by X (50), known by both A and B.
    let initial_remote = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: 1,
        own_revocations: vec![],
        agents: vec![],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![SharedGroupOwnerEntry {
            group_id: 777,
            owner_agent_id: 50,
            owner_identity_hash: KeyHash([0x50; 48]),
            learned_via: GroupOwnerSource::Invite,
            seen_by_device_ids: vec![20, 21],
        }],
        community_grants: vec![],
    };
    for local in [&mut local_a, &mut local_b] {
        local
            .remember_group_owner(
                777,
                50,
                KeyHash([0x50; 48]),
                GroupOwnerSource::Invite,
                20_000,
            )
            .unwrap();
        local.shared.group_owners_seen_here.insert(777);
    }

    // 1. Device A verifies succession X (50) -> Y (60) and uploads. Y counts as learned like X, and
    //    the same succession taken again changes nothing.
    let owner = |agent_id: u64, hash: u8| AgentIdentity {
        agent_id,
        identity_hash: [hash; 48],
    };
    let (x, y) = (owner(50, 0x50), owner(60, 0x60));
    let mut verify_succession =
        |now_ms| replace_group_owner_after_succession(&mut local_a, 777, &x, &y, now_ms);
    assert!(verify_succession(1_700_000_000_000));
    assert!(!verify_succession(1_800_000_000_000));
    assert_eq!(
        local_a.group_owners[&777].learned_via,
        GroupOwnerSource::Invite
    );
    let upload_a = project_shared_memory(&local_a, dev_a, Some(&initial_remote));
    assert_eq!(upload_a.payload.group_owners.len(), 1);
    assert_eq!(upload_a.payload.group_owners[0].owner_agent_id, 60);
    assert_eq!(
        upload_a.payload.group_owners[0].seen_by_device_ids,
        vec![20]
    );

    // 2. Offline Device B (still holding old owner X locally) changes an unrelated DM contact and
    //    uploads against A's `remote`: B MUST keep Y (60) with witness [20], NOT put X back!
    local_b.agents.insert(300, agent_entry(0x33, true, 20_005));
    local_b.dms.insert(
        3000,
        RememberedDm {
            agent_id: 300,
            group_id: Some(3001),
            seen_day: 20_005,
        },
    );
    let upload_b = project_shared_memory(&local_b, dev_b, Some(&upload_a.payload));
    let go_b = upload_b
        .payload
        .group_owners
        .iter()
        .find(|g| g.group_id == 777)
        .expect("group 777 present");
    assert_eq!(go_b.owner_agent_id, 60);
    assert_eq!(go_b.owner_identity_hash, KeyHash([0x60; 48]));
    assert_eq!(go_b.seen_by_device_ids, vec![20]);

    // 3. Fresh Device C merges B's upload and learns new owner Y (60), NOT old owner X (50).
    let input_c = MergeSharedInput {
        own: dev_c,
        own_root_pubkey: root.public_key_bytes(),
        writer_device_id: dev_b.device_id,
        now_ms: 1_700_000_100_000,
    };
    merge_shared_memory(&mut local_c, &upload_b.payload, &input_c);
    assert_eq!(local_c.group_owners[&777].agent_id, 60);

    // 4. Cap enforcement on `replace_group_owner_after_succession` evicts the oldest group
    //    AND removes its ID from both `group_owners_seen_here` and `group_owners_replaced`.
    let mut cap_file = empty_file(dev_a, root.public_key_bytes().to_vec());
    let victim_gid = 999_000u64;
    replace_group_owner_after_succession(
        &mut cap_file,
        victim_gid,
        &y,
        &x,
        86_400_000, // day 1 (oldest)
    );
    for i in 0..MAX_REMEMBERED_GROUP_OWNERS {
        replace_group_owner_after_succession(
            &mut cap_file,
            1_000_000 + i as u64,
            &x,
            &y,
            10 * 86_400_000, // day 10
        );
    }
    assert_eq!(cap_file.group_owners.len(), MAX_REMEMBERED_GROUP_OWNERS);
    assert!(!cap_file.group_owners.contains_key(&victim_gid));
    assert!(!cap_file.shared.group_owners_seen_here.contains(&victim_gid));
    assert!(!cap_file.shared.group_owners_replaced.contains(&victim_gid));
}
