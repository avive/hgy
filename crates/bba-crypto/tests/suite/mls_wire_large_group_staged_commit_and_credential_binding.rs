//! Verification of PQ-MLS DS wire helpers:
//! - 32-member CNSA 2.0 Level-5 group with compact v2 bound credentials + out-of-band `RatchetTree`,
//!   proving `Welcome` stays well under `256 KiB` (past the inline-tree cliff) and `GroupInfo`
//!   stays compact while `RatchetTree` scales linearly within the 32 MiB 2,000-leaf budget;
//! - Staged `Add` commit rollback via `clear_pending_commit` on simulated `409 CONFLICT` epoch
//!   race followed by clean merge of the winning commit from the parent epoch;
//! - Mandatory BBA `MlsDeviceBindingCredential` verification rejecting spoofed/unrecognized
//!   identities on KeyPackage Add, Welcome join, External Commit join, and Commit merge;
//! - Server-safe public RFC 9420 framing inspectors (`KeyPackage` + `LastResort`, `GroupInfo`,
//!   and `PublicMessage::NewMemberCommit` External Commit).

use bba_crypto::{
    ExpectedMlsCommitTransition, ExpectedMlsDeviceIdentity, MAX_MLS_GROUP_COMMIT_BYTES,
    MAX_MLS_MEMBER_COMMIT_BYTES, MlsAgentClient, ReceivedWelcome, RootIdentity,
    inspect_and_verify_external_commit, inspect_and_verify_member_commit,
    inspect_mls_commit_message, inspect_mls_external_commit, inspect_mls_group_info,
    inspect_mls_group_info_context_sha384, inspect_mls_group_info_state_sha384,
    inspect_mls_group_info_with_tree, inspect_mls_key_package, inspect_mls_key_packages_batch,
    mls_group_info_state_sha384, verify_mls_tree_leaves_credentials,
};
use openmls::prelude::RatchetTreeIn;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _, Size as _};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn mls_wire_32_member_out_of_band_tree_staged_rollback_and_credential_verification() {
    let mut registry: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    let mut clients: Vec<(u64, u64, MlsAgentClient)> = Vec::with_capacity(34);
    for i in 1u64..=34 {
        let agent_id = 10_000 + i;
        let device_id = 20_000 + i;
        let signer = RootIdentity::generate().unwrap();
        registry.insert((agent_id, device_id), signer.public_key_bytes().to_vec());
        let client = MlsAgentClient::new_bound(agent_id, device_id, &signer).unwrap();
        clients.push((agent_id, device_id, client));
    }
    let resolve = |agt: u64, dev: u64| registry.get(&(agt, dev)).cloned();

    // 1. Inspect single-use and last-resort KeyPackages.
    let kp_single = clients[1].2.create_key_package_bytes(false).unwrap();
    let kp_lr = clients[1].2.create_key_package_bytes(true).unwrap();
    let meta_single = inspect_mls_key_package(&kp_single).unwrap();
    let meta_lr = inspect_mls_key_package(&kp_lr).unwrap();
    assert!(!meta_single.is_last_resort);
    assert!(meta_lr.is_last_resort);
    assert_ne!(
        meta_single.key_package_ref_sha384,
        meta_lr.key_package_ref_sha384
    );

    // 2. Reject spoofed BBA device identity before staging Add.
    let mut alice_group = clients[0].2.create_group_for_ds().unwrap();
    assert!(
        !clients[0]
            .2
            .has_group_in_default_storage(alice_group.group_id().as_slice()),
        "DS group creation must isolate group state in per-group storage rather than default provider"
    );
    let wrong_expected = ExpectedMlsDeviceIdentity {
        agent_id: clients[2].0,
        device_id: clients[2].1,
        device_signing_pubkey: registry[&(clients[2].0, clients[2].1)].clone(),
    };
    assert!(
        clients[0]
            .2
            .stage_add_members_from_key_package_bytes(
                &mut alice_group,
                &[(&kp_single, &wrong_expected)]
            )
            .is_err(),
        "Add MUST reject KeyPackage whose bound BBA credential does not match expected target"
    );

    // 3. Stage an Add for peer #2..#32 (31 peers -> 32-member PQ-MLS group!), verify NO pre-CAS
    //    merge occurred yet, test clear_pending_commit rollback, then re-stage and merge!
    let mut kp_bufs: Vec<Vec<u8>> = Vec::with_capacity(31);
    let mut expected_ids: Vec<ExpectedMlsDeviceIdentity> = Vec::with_capacity(31);
    for (agt, dev, cli) in &clients[1..32] {
        kp_bufs.push(cli.create_key_package_bytes(false).unwrap());
        expected_ids.push(ExpectedMlsDeviceIdentity {
            agent_id: *agt,
            device_id: *dev,
            device_signing_pubkey: registry[&(*agt, *dev)].clone(),
        });
    }
    let targets: Vec<(&[u8], &ExpectedMlsDeviceIdentity)> = kp_bufs
        .iter()
        .zip(expected_ids.iter())
        .map(|(kp, exp)| (kp.as_slice(), exp))
        .collect();

    // First stage a single-peer Add, verify epoch stays 0 (not merged!), then discard via clear_pending_commit.
    let staged_discarded = clients[0]
        .2
        .stage_add_members_from_key_package_bytes(&mut alice_group, &targets[0..1])
        .unwrap();
    assert_eq!(
        alice_group.epoch().as_u64(),
        0,
        "stage_add_members MUST NOT merge pending_commit before server CAS confirmation"
    );
    assert!(staged_discarded.commit_bytes.len() < 256 * 1024);
    clients[0].2.clear_pending_commit(&mut alice_group).unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 0);

    // Now stage adding all 31 peers into a 32-member CNSA 2.0 Level-5 group.
    let staged_32 = clients[0]
        .2
        .stage_add_members_from_key_package_bytes(&mut alice_group, &targets)
        .unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 0);
    // Out-of-band RatchetTree keeps Welcome small even past the 27-leaf inline-tree cliff!
    assert!(
        staged_32.welcome_bytes.len() < 256 * 1024,
        "32-member Welcome ({} B) MUST stay comfortably under 256 KiB cap",
        staged_32.welcome_bytes.len()
    );
    assert!(
        staged_32.group_info_bytes.len() < 16 * 1024,
        "32-member GroupInfo without inline tree ({} B) MUST stay compact",
        staged_32.group_info_bytes.len()
    );
    assert!(
        staged_32.ratchet_tree_bytes.len() < 800 * 1024,
        "32-member compact-v2 RatchetTree ({} B) MUST scale cleanly within 32 MiB 2,000-leaf budget",
        staged_32.ratchet_tree_bytes.len()
    );
    let gi_meta = inspect_mls_group_info(&staged_32.group_info_bytes).unwrap();
    assert_eq!(gi_meta.epoch, 1);
    assert!(!gi_meta.has_inline_ratchet_tree);
    assert!(
        inspect_mls_external_commit(&staged_32.commit_bytes).is_err(),
        "regular Member Add Commit MUST NOT pass External Commit NewMemberCommit inspector"
    );

    clients[0].2.merge_pending_commit(&mut alice_group).unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 1);

    // 4. Peer #31 rejects a Welcome when any member's bound BBA credential fails verification
    //    (e.g. transient device-registry outage) WITHOUT consuming its local single-use KeyPackage,
    //    then recovers cleanly on the EXACT SAME device once the registry is available!
    let alice_agent_id = clients[0].0;
    assert!(
        clients[30]
            .2
            .join_from_welcome_bytes(
                &staged_32.welcome_bytes,
                Some(&staged_32.ratchet_tree_bytes),
                |agt, dev| if agt == alice_agent_id {
                    None
                } else {
                    resolve(agt, dev)
                },
            )
            .is_err(),
        "Welcome join MUST reject group when any member's bound BBA credential fails verification"
    );
    let peer31_group = clients[30]
        .2
        .join_from_welcome_bytes(
            &staged_32.welcome_bytes,
            Some(&staged_32.ratchet_tree_bytes),
            resolve,
        )
        .expect("single-use KeyPackage MUST survive transient lookup error and succeed on retry")
        .into_group()
        .unwrap();
    assert_eq!(peer31_group.epoch().as_u64(), 1);
    assert!(
        !clients[30]
            .2
            .has_group_in_default_storage(peer31_group.group_id().as_slice()),
        "Welcome join must isolate group state in per-group storage rather than default provider"
    );
    // Redelivering the exact same single-use Welcome MUST resolve idempotently to `AlreadyJoined`
    // (via the bounded authenticated Welcome receipt) without returning a second mutable handle
    // and while keeping the private single-use KeyPackage consumed!
    let single_use_redelivery = clients[30]
        .2
        .join_from_welcome_bytes(
            &staged_32.welcome_bytes,
            Some(&staged_32.ratchet_tree_bytes),
            resolve,
        )
        .expect("single-use Welcome redelivery must be recognized via authenticated receipt");
    assert!(matches!(
        single_use_redelivery,
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined {
            welcome_epoch: 1,
            current_epoch: 1,
            ..
        }
    ));
    let mut peer32_group = clients[31]
        .2
        .join_from_welcome_bytes(
            &staged_32.welcome_bytes,
            Some(&staged_32.ratchet_tree_bytes),
            resolve,
        )
        .unwrap()
        .into_group()
        .unwrap();
    assert_eq!(peer32_group.epoch().as_u64(), 1);
    assert!(
        !clients[31]
            .2
            .has_group_in_default_storage(peer32_group.group_id().as_slice()),
        "Welcome join must isolate group state in per-group storage rather than default provider"
    );

    // 5. Peer #33 joins via offline-admin External Commit using out-of-band RatchetTree.
    let ext_wire = clients[32]
        .2
        .join_by_external_commit_bytes(
            &staged_32.group_info_bytes,
            Some(&staged_32.ratchet_tree_bytes),
            resolve,
        )
        .unwrap();
    assert_eq!(ext_wire.group.epoch().as_u64(), 2);
    // Measure ACTUAL serialized LeafNode and populated ML-KEM-1024 ParentNode byte sizes directly
    // from the real 33-member External Commit RatchetTree (whose UpdatePath populates parent nodes
    // along the entire tree height) to prove a fully populated 2,000-leaf tree stays < 32 MiB.
    let ext_tree_in = RatchetTreeIn::tls_deserialize_exact(&ext_wire.ratchet_tree_bytes).unwrap();
    let max_leaf_bytes = ext_tree_in
        .leaves()
        .map(|l| l.tls_serialized_len() + 2)
        .max()
        .expect("33-member tree must contain leaves");
    let populated_parents: Vec<usize> = ext_tree_in
        .parents()
        .map(|p| p.tls_serialized_len() + 2)
        .collect();
    assert!(
        !populated_parents.is_empty(),
        "External Commit UpdatePath must populate real ML-KEM-1024 internal parent nodes"
    );
    let max_parent_bytes = *populated_parents.iter().max().unwrap();
    // Compute exact RFC 9420 worst-case `ParentNode::unmerged_leaves<V>` overhead across all
    // 1,999 internal parent nodes of a 2,000-leaf left-balanced binary tree (assuming every parent
    // node carries `subtree_leaves - 1` unmerged `u32` leaf indices plus RFC 9420 `VLBytes` length
    // prefix growth relative to an empty `unmerged_leaves` vector), PLUS measured `GroupInfo`
    // bytes and 64 KiB extension headroom against the 32 MiB (`MAX_MLS_GROUP_BUNDLE_BYTES`) cap.
    const MAX_LEAVES: usize = 2_000;
    let max_leaf_node_idx = 2 * MAX_LEAVES - 2;
    let mut worst_case_unmerged_leaves_bytes = 0usize;
    let mut internal_parent_count = 0usize;
    for node_idx in (1..max_leaf_node_idx).step_by(2) {
        internal_parent_count += 1;
        let level = node_idx.trailing_ones();
        let half_span = (1usize << level) - 1;
        let left_leaf_node = node_idx - half_span;
        let right_leaf_node = (node_idx + half_span).min(max_leaf_node_idx);
        let subtree_leaves = (right_leaf_node - left_leaf_node) / 2 + 1;
        let max_unmerged_entries = subtree_leaves.saturating_sub(1);
        let vec_payload_bytes = max_unmerged_entries * 4;
        // Empty `unmerged_leaves` already pays a 1-byte `VLBytes` length prefix in
        // `max_parent_bytes`; add any extra varint length bytes (1->2 at >=64 B, 1->4 at >=16 KiB).
        let extra_vlbytes_prefix = if vec_payload_bytes >= 16_384 {
            3
        } else if vec_payload_bytes >= 64 {
            1
        } else {
            0
        };
        worst_case_unmerged_leaves_bytes += vec_payload_bytes + extra_vlbytes_prefix;
    }
    assert_eq!(internal_parent_count, MAX_LEAVES - 1);
    let measured_group_info_bytes = staged_32
        .group_info_bytes
        .len()
        .max(ext_wire.group_info_bytes.len());
    const GROUP_INFO_HEADROOM_BYTES: usize = 64 * 1024;
    let projected_2000_full_tree =
        4 + max_leaf_bytes * MAX_LEAVES + max_parent_bytes * internal_parent_count;
    let projected_2000_bundle_with_unmerged_and_gi = projected_2000_full_tree
        + worst_case_unmerged_leaves_bytes
        + measured_group_info_bytes
        + GROUP_INFO_HEADROOM_BYTES;
    assert!(
        projected_2000_bundle_with_unmerged_and_gi < 32 * 1024 * 1024,
        "measured compact-v2 leaf ({max_leaf_bytes} B) + real populated ML-KEM-1024 parent ({max_parent_bytes} B) + worst-case 2,000-leaf unmerged_leaves ({worst_case_unmerged_leaves_bytes} B) + GroupInfo ({measured_group_info_bytes} B + 64 KiB headroom) projects bundle to {projected_2000_bundle_with_unmerged_and_gi} B (>= 32 MiB)"
    );
    // Also verify the 32 MiB ceiling leaves >= 1 MiB of real safety margin beyond worst-case tree +
    // unmerged_leaves + GroupInfo headroom.
    assert!(
        (32 * 1024 * 1024) - projected_2000_bundle_with_unmerged_and_gi >= 1024 * 1024,
        "expected >= 1 MiB safety margin under 32 MiB cap, got {} B margin (projected={projected_2000_bundle_with_unmerged_and_gi} B)",
        (32 * 1024 * 1024) - projected_2000_bundle_with_unmerged_and_gi
    );
    let ext_meta = inspect_mls_external_commit(&ext_wire.commit_bytes).unwrap();
    assert_eq!(ext_meta.group_id, gi_meta.group_id);
    assert_eq!(ext_meta.epoch, 1);
    let new_gi_meta = inspect_mls_group_info(&ext_wire.group_info_bytes).unwrap();
    assert_eq!(new_gi_meta.group_id, gi_meta.group_id);
    assert_eq!(new_gi_meta.epoch, 2);

    // 6. Simulate a 409 CONFLICT epoch race on Alice: Alice stages adding Peer #34 at epoch 1,
    //    loses CAS to Peer #33's External Commit, clears pending commit, rejects unknown cred on
    //    merge, and cleanly merges Peer #33's winning External Commit from epoch 1 -> 2!
    let kp34 = clients[33].2.create_key_package_bytes(false).unwrap();
    let exp34 = ExpectedMlsDeviceIdentity {
        agent_id: clients[33].0,
        device_id: clients[33].1,
        device_signing_pubkey: registry[&(clients[33].0, clients[33].1)].clone(),
    };
    let _lost_commit = clients[0]
        .2
        .stage_add_members_from_key_package_bytes(&mut alice_group, &[(&kp34, &exp34)])
        .unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 1);
    clients[0].2.clear_pending_commit(&mut alice_group).unwrap();

    // Missing Peer #33 from verifier MUST reject merging Peer #33's External Commit!
    assert!(
        clients[0]
            .2
            .merge_commit_bytes(&mut alice_group, &ext_wire.commit_bytes, |agt, dev| {
                if agt == clients[32].0 {
                    None
                } else {
                    resolve(agt, dev)
                }
            })
            .is_err(),
        "merge_commit_bytes MUST verify new External Commit leaf credential before merging"
    );
    assert_eq!(alice_group.epoch().as_u64(), 1);

    // With verified device registry, both Alice and Peer #32 merge epoch 1 -> 2 and exchange E2EE chat!
    clients[0]
        .2
        .merge_commit_bytes(&mut alice_group, &ext_wire.commit_bytes, resolve)
        .unwrap();
    clients[31]
        .2
        .merge_commit_bytes(&mut peer32_group, &ext_wire.commit_bytes, resolve)
        .unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 2);
    assert_eq!(peer32_group.epoch().as_u64(), 2);

    let mut peer33_group = ext_wire.group;
    let ct = clients[32]
        .2
        .encrypt_application_bytes(&mut peer33_group, b"hello 33-member pq-mls group")
        .unwrap();
    let pt_alice = clients[0]
        .2
        .decrypt_application_bytes(&mut alice_group, &ct)
        .unwrap();
    let pt_p32 = clients[31]
        .2
        .decrypt_application_bytes(&mut peer32_group, &ct)
        .unwrap();
    assert_eq!(pt_alice, b"hello 33-member pq-mls group");
    assert_eq!(pt_p32, b"hello 33-member pq-mls group");
}

#[test]
fn mls_wire_ds_crypto_verifiers_acl_bound_merge_and_isolated_external_commit_staging() {
    let mut registry: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    let mut clients: Vec<(u64, u64, MlsAgentClient)> = Vec::with_capacity(4);
    for i in 1u64..=4 {
        let agent_id = 30_000 + i;
        let device_id = 40_000 + i;
        let signer = RootIdentity::generate().unwrap();
        registry.insert((agent_id, device_id), signer.public_key_bytes().to_vec());
        let client = MlsAgentClient::new_bound(agent_id, device_id, &signer).unwrap();
        clients.push((agent_id, device_id, client));
    }
    let resolve = |agt: u64, dev: u64| registry.get(&(agt, dev)).cloned();
    let expected_ids_vec: Vec<ExpectedMlsDeviceIdentity> = clients
        .iter()
        .map(|(agt, dev, _)| ExpectedMlsDeviceIdentity {
            agent_id: *agt,
            device_id: *dev,
            device_signing_pubkey: registry[&(*agt, *dev)].clone(),
        })
        .collect();
    let alice_expected = expected_ids_vec[0].clone();
    let bob_expected = expected_ids_vec[1].clone();
    let carol_expected = expected_ids_vec[2].clone();
    let dave_expected = expected_ids_vec[3].clone();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Batch KeyPackage inspection enforces lifetime bounds and bound BBA owner identity.
    let kp_valid = clients[1]
        .2
        .create_key_package_with_lifetime_bytes(false, now_secs - 60, now_secs + 3600)
        .unwrap();
    let kp_lr = clients[1]
        .2
        .create_key_package_with_lifetime_bytes(true, now_secs - 60, now_secs + 3600)
        .unwrap();
    let kp_expired = clients[1]
        .2
        .create_key_package_with_lifetime_bytes(false, now_secs - 7200, now_secs - 60)
        .unwrap();
    let kp_future = clients[1]
        .2
        .create_key_package_with_lifetime_bytes(false, now_secs + 3600, now_secs + 7200)
        .unwrap();

    let batch_ok = inspect_mls_key_packages_batch(
        &[(kp_valid.as_slice(), false), (kp_lr.as_slice(), true)],
        Some(&bob_expected),
        now_secs,
    )
    .unwrap();
    assert_eq!(batch_ok.len(), 2);
    assert!(!batch_ok[0].is_last_resort);
    assert!(batch_ok[1].is_last_resort);
    assert_eq!(batch_ok[0].not_after_secs, now_secs + 3600);
    assert!(
        inspect_mls_key_packages_batch(
            &[(kp_valid.as_slice(), true)],
            Some(&bob_expected),
            now_secs,
        )
        .is_err(),
        "single-use KeyPackage claiming is_last_resort=true must be rejected"
    );
    assert!(
        inspect_mls_key_packages_batch(
            &[(kp_expired.as_slice(), false)],
            Some(&bob_expected),
            now_secs,
        )
        .is_err(),
        "expired KeyPackage must be rejected"
    );
    assert!(
        inspect_mls_key_packages_batch(
            &[(kp_future.as_slice(), false)],
            Some(&bob_expected),
            now_secs,
        )
        .is_err(),
        "not-yet-valid KeyPackage must be rejected"
    );
    assert!(
        inspect_mls_key_packages_batch(
            &[(kp_valid.as_slice(), false)],
            Some(&carol_expected),
            now_secs,
        )
        .is_err(),
        "KeyPackage owned by Bob must be rejected when expected owner is Carol"
    );

    // 2. Alice creates group and adds Bob (epoch 0 -> 1); verify GroupInfo + RatchetTree bundle
    //    and Commit message framing inspector.
    let mut alice_group = clients[0].2.create_group_for_ds().unwrap();
    let staged_add_bob = clients[0]
        .2
        .stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[(kp_valid.as_slice(), &bob_expected)],
        )
        .unwrap();
    let commit_meta = inspect_mls_commit_message(&staged_add_bob.commit_bytes).unwrap();
    assert_eq!(commit_meta.epoch, 0);
    let gi1_verified = inspect_mls_group_info_with_tree(
        &staged_add_bob.group_info_bytes,
        Some(&staged_add_bob.ratchet_tree_bytes),
        Some(&alice_expected),
    )
    .unwrap();
    assert_eq!(gi1_verified.epoch, 1);
    assert_eq!(gi1_verified.leaf_count, 2);
    // Verify ALL leaves' BBA credentials against the registered device registry, and confirm
    // missing or forged non-publisher leaf keys are rejected!
    verify_mls_tree_leaves_credentials(&gi1_verified.member_leaf_credentials, resolve).unwrap();
    assert!(
        verify_mls_tree_leaves_credentials(&gi1_verified.member_leaf_credentials, |agt, dev| {
            if agt == clients[1].0 {
                None
            } else {
                resolve(agt, dev)
            }
        })
        .is_err(),
        "verify_mls_tree_leaves_credentials must reject tree with unregistered non-publisher leaf"
    );
    assert!(
        verify_mls_tree_leaves_credentials(&gi1_verified.member_leaf_credentials, |agt, dev| {
            if agt == clients[1].0 {
                resolve(clients[2].0, clients[2].1)
            } else {
                resolve(agt, dev)
            }
        })
        .is_err(),
        "verify_mls_tree_leaves_credentials must reject tree with forged non-publisher device pubkey"
    );
    assert_eq!(
        inspect_mls_group_info_state_sha384(&staged_add_bob.group_info_bytes).unwrap(),
        gi1_verified.join_state_sha384,
        "header-only join_state_sha384 must exactly match full GroupInfo verification digest"
    );
    // Verify flipping external_pub or ConfirmationTag changes join_state_sha384 even with identical GroupContext.
    let mut bad_ext_pub = gi1_verified.external_pub_bytes.clone();
    bad_ext_pub[0] ^= 0x01;
    assert_ne!(
        mls_group_info_state_sha384(
            &gi1_verified.group_context_bytes,
            &bad_ext_pub,
            &gi1_verified.confirmation_tag_bytes,
        ),
        gi1_verified.join_state_sha384
    );
    let mut bad_conf_tag = gi1_verified.confirmation_tag_bytes.clone();
    bad_conf_tag[0] ^= 0x01;
    assert_ne!(
        mls_group_info_state_sha384(
            &gi1_verified.group_context_bytes,
            &gi1_verified.external_pub_bytes,
            &bad_conf_tag,
        ),
        gi1_verified.join_state_sha384
    );
    assert!(
        inspect_mls_group_info_with_tree(
            &staged_add_bob.group_info_bytes,
            None,
            Some(&alice_expected)
        )
        .is_err(),
        "GroupInfo without inline or out-of-band RatchetTree must be rejected"
    );
    assert!(
        inspect_mls_group_info_with_tree(
            &staged_add_bob.group_info_bytes,
            Some(&staged_add_bob.ratchet_tree_bytes),
            Some(&bob_expected),
        )
        .is_err(),
        "GroupInfo signed by Alice must be rejected when expected signer is Bob"
    );
    clients[0].2.merge_pending_commit(&mut alice_group).unwrap();
    let mut bob_group = clients[1]
        .2
        .join_from_welcome_bytes(
            &staged_add_bob.welcome_bytes,
            Some(&staged_add_bob.ratchet_tree_bytes),
            resolve,
        )
        .unwrap()
        .into_group()
        .unwrap();

    // 3. Carol stages an External Commit at epoch 1 -> 2. Server-side verifier accepts Carol's
    //    real identity, rejects forged caller Dave, and rejects swapped GroupInfo from another group!
    let staged_carol = clients[2]
        .2
        .stage_external_commit_bytes(
            &staged_add_bob.group_info_bytes,
            Some(&staged_add_bob.ratchet_tree_bytes),
            resolve,
        )
        .unwrap();
    let verified_ext = inspect_and_verify_external_commit(
        &staged_add_bob.group_info_bytes,
        Some(&staged_add_bob.ratchet_tree_bytes),
        &staged_carol.commit_bytes,
        &staged_carol.group_info_bytes,
        Some(&staged_carol.ratchet_tree_bytes),
        &carol_expected,
    )
    .unwrap();
    assert_eq!(verified_ext.epoch, 1);
    assert_eq!(verified_ext.new_epoch, 2);
    assert!(!verified_ext.removed_self_leaf);

    assert!(
        inspect_and_verify_external_commit(
            &staged_add_bob.group_info_bytes,
            Some(&staged_add_bob.ratchet_tree_bytes),
            &staged_carol.commit_bytes,
            &staged_carol.group_info_bytes,
            Some(&staged_carol.ratchet_tree_bytes),
            &dave_expected,
        )
        .is_err(),
        "External Commit joining as Carol must be rejected when HTTP caller is Dave"
    );
    // Swapped GroupInfo signed by Carol from a different group fails tree_hash/group_id check.
    let decoy_group = clients[2].2.create_group_for_ds().unwrap();
    let (decoy_gi, decoy_tree) = clients[2]
        .2
        .export_group_info_and_tree_bytes(&decoy_group)
        .unwrap();
    assert!(
        inspect_and_verify_external_commit(
            &staged_add_bob.group_info_bytes,
            Some(&staged_add_bob.ratchet_tree_bytes),
            &staged_carol.commit_bytes,
            &decoy_gi,
            Some(&decoy_tree),
            &carol_expected,
        )
        .is_err(),
        "External Commit paired with mismatched new_group_info must be rejected"
    );

    // 4. `merge_verified_commit_bytes` enforces signed BBA ACL transition before merge:
    //    wrong committer or unauthorized Add/Remove fails WITHOUT advancing epoch.
    assert!(
        clients[0]
            .2
            .merge_verified_commit_bytes(
                &mut alice_group,
                &staged_carol.commit_bytes,
                &ExpectedMlsCommitTransition {
                    committer_agent_id: clients[3].0, // wrong committer!
                    committer_device_id: clients[3].1,
                    allowed_add_agents: Vec::new(),
                    allowed_remove_agents: Vec::new(),
                    allowed_remove_device: None,
                },
                resolve,
            )
            .is_err(),
        "merge_verified_commit_bytes must reject mismatched External Commit committer"
    );
    assert_eq!(alice_group.epoch().as_u64(), 1);

    let carol_expected_tx = ExpectedMlsCommitTransition {
        committer_agent_id: clients[2].0,
        committer_device_id: clients[2].1,
        allowed_add_agents: Vec::new(),
        allowed_remove_agents: Vec::new(),
        allowed_remove_device: None,
    };
    clients[0]
        .2
        .merge_verified_commit_bytes(
            &mut alice_group,
            &staged_carol.commit_bytes,
            &carol_expected_tx,
            resolve,
        )
        .unwrap();
    clients[1]
        .2
        .merge_verified_commit_bytes(
            &mut bob_group,
            &staged_carol.commit_bytes,
            &carol_expected_tx,
            resolve,
        )
        .unwrap();
    let mut carol_group = clients[2]
        .2
        .promote_staged_external_commit(staged_carol)
        .unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 2);
    assert_eq!(bob_group.epoch().as_u64(), 2);
    assert_eq!(carol_group.epoch().as_u64(), 2);

    // Regular Add commit for Dave: Carol rejects if `allowed_add_agents` omits Dave (epoch stays 2),
    // while Bob merges cleanly once Dave is listed in the signed BBA transition (epoch -> 3).
    let kp_dave = clients[3].2.create_key_package_bytes(false).unwrap();
    let staged_add_dave = clients[0]
        .2
        .stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[(kp_dave.as_slice(), &dave_expected)],
        )
        .unwrap();
    assert!(
        clients[2]
            .2
            .merge_verified_commit_bytes(
                &mut carol_group,
                &staged_add_dave.commit_bytes,
                &ExpectedMlsCommitTransition {
                    committer_agent_id: clients[0].0,
                    committer_device_id: clients[0].1,
                    allowed_add_agents: Vec::new(), // Dave omitted!
                    allowed_remove_agents: Vec::new(),
                    allowed_remove_device: None,
                },
                resolve,
            )
            .is_err(),
        "merge_verified_commit_bytes must reject Add proposal absent from signed BBA add_agent_ids"
    );
    assert_eq!(carol_group.epoch().as_u64(), 2);
    let add_dave_tx = ExpectedMlsCommitTransition {
        committer_agent_id: clients[0].0,
        committer_device_id: clients[0].1,
        allowed_add_agents: vec![clients[3].0],
        allowed_remove_agents: Vec::new(),
        allowed_remove_device: None,
    };
    clients[0].2.merge_pending_commit(&mut alice_group).unwrap();
    clients[1]
        .2
        .merge_verified_commit_bytes(
            &mut bob_group,
            &staged_add_dave.commit_bytes,
            &add_dave_tx,
            resolve,
        )
        .unwrap();
    assert_eq!(bob_group.epoch().as_u64(), 3);

    // 5. Isolated External Commit staging: Bob ALREADY holds `bob_group` at epoch 3 in
    //    `clients[1].2.provider`. Staging a failing or discarded self-resync External Commit MUST
    //    NOT corrupt `bob_group` in `provider.storage()`, and promoting a valid self-resync commit
    //    replaces the local group cleanly so Bob communicates at epoch 4!
    let (gi3, tree3) = clients[0]
        .2
        .export_group_info_and_tree_bytes(&alice_group)
        .unwrap();
    // Verifier failure leaves Bob's live epoch-3 state completely untouched.
    assert!(
        clients[1]
            .2
            .stage_external_commit_bytes(&gi3, Some(&tree3), |agt, dev| {
                if agt == clients[3].0 {
                    None
                } else {
                    resolve(agt, dev)
                }
            })
            .is_err()
    );
    // Dropping a staged self-resync commit (simulating 409 Conflict) ALSO leaves Bob's live epoch-3 state untouched!
    let discarded_resync = clients[1]
        .2
        .stage_external_commit_bytes(&gi3, Some(&tree3), resolve)
        .unwrap();
    drop(discarded_resync);
    let ct_e3 = clients[1]
        .2
        .encrypt_application_bytes(&mut bob_group, b"still-healthy-at-epoch-3")
        .unwrap();
    assert_eq!(
        clients[0]
            .2
            .decrypt_application_bytes(&mut alice_group, &ct_e3)
            .unwrap(),
        b"still-healthy-at-epoch-3"
    );

    // Now Bob submits & promotes a real self-resync External Commit at epoch 3 -> 4!
    let live_resync = clients[1]
        .2
        .stage_external_commit_bytes(&gi3, Some(&tree3), resolve)
        .unwrap();
    let resync_verified = inspect_and_verify_external_commit(
        &gi3,
        Some(&tree3),
        &live_resync.commit_bytes,
        &live_resync.group_info_bytes,
        Some(&live_resync.ratchet_tree_bytes),
        &bob_expected,
    )
    .unwrap();
    assert!(
        resync_verified.removed_self_leaf,
        "self-resync External Commit should record removed_self_leaf = true"
    );
    assert_eq!(resync_verified.new_epoch, 4);

    // Alice merges Bob's self-resync External Commit via `merge_verified_commit_bytes` (self-Remove allowed).
    let resync_tx = ExpectedMlsCommitTransition {
        committer_agent_id: clients[1].0,
        committer_device_id: clients[1].1,
        allowed_add_agents: Vec::new(),
        allowed_remove_agents: Vec::new(),
        allowed_remove_device: None,
    };
    let live_resync_commit_bytes_copy = live_resync.commit_bytes.clone();
    clients[0]
        .2
        .merge_verified_commit_bytes(
            &mut alice_group,
            &live_resync.commit_bytes,
            &resync_tx,
            resolve,
        )
        .unwrap();
    let mut bob_resynced = clients[1]
        .2
        .promote_staged_external_commit(live_resync)
        .unwrap();
    assert_eq!(bob_resynced.epoch().as_u64(), 4);
    assert!(
        !clients[1]
            .2
            .has_group_in_default_storage(bob_resynced.group_id().as_slice()),
        "promote_staged_external_commit must not leave prior Welcome-joined group state in default storage"
    );
    // Old epoch-3 handle can no longer find its superseded provider entry under clients[1].
    assert!(
        clients[1]
            .2
            .encrypt_application_bytes(&mut bob_group, b"stale-epoch-3-handle")
            .is_err(),
        "superseded epoch-3 group handle must fail once per-group provider was replaced by epoch-4 promotion"
    );
    let ct_e4 = clients[1]
        .2
        .encrypt_application_bytes(&mut bob_resynced, b"resynced-at-epoch-4")
        .unwrap();
    assert_eq!(
        clients[0]
            .2
            .decrypt_application_bytes(&mut alice_group, &ct_e4)
            .unwrap(),
        b"resynced-at-epoch-4"
    );

    // 6. Verify `inspect_mls_group_info_context_sha384` and `inspect_mls_group_info_state_sha384`
    //    bind parent & successor GroupInfo state, and verify `merge_verified_commit_bytes` enforces
    //    removal postconditions for BOTH omitted device eviction AND partial multi-device removal!
    assert_eq!(
        inspect_mls_group_info_context_sha384(&gi3).unwrap(),
        resync_verified.parent_group_context_sha384
    );
    assert_eq!(
        inspect_mls_group_info_state_sha384(&gi3).unwrap(),
        resync_verified.parent_join_state_sha384
    );
    let (alice_gi4, _) = clients[0]
        .2
        .export_group_info_and_tree_bytes(&alice_group)
        .unwrap();
    assert_eq!(
        inspect_mls_group_info_context_sha384(&alice_gi4).unwrap(),
        resync_verified.new_group_context_sha384
    );
    assert_eq!(
        inspect_mls_group_info_state_sha384(&alice_gi4).unwrap(),
        resync_verified.new_join_state_sha384,
        "Alice's independently exported epoch-4 GroupInfo (signed by Alice) must match Bob's epoch-4 join_state_sha384"
    );

    // Enroll a second device for Bob (`bob_dev2`) into the group at epoch 4 -> 5 alongside
    // Alice, Bob dev1, Carol, and Dave so Bob holds TWO active leaves in the tree!
    let bob_agent = clients[1].0;
    let bob_dev1 = clients[1].1;
    let bob_dev2 = 49_999u64;
    let bob_dev2_signer = RootIdentity::generate().unwrap();
    registry.insert(
        (bob_agent, bob_dev2),
        bob_dev2_signer.public_key_bytes().to_vec(),
    );
    let mut bob_dev2_client =
        MlsAgentClient::new_bound(bob_agent, bob_dev2, &bob_dev2_signer).unwrap();
    let resolve2 = |agt: u64, dev: u64| registry.get(&(agt, dev)).cloned();
    let kp_bob_dev2 = bob_dev2_client.create_key_package_bytes(false).unwrap();
    let exp_bob_dev2 = ExpectedMlsDeviceIdentity {
        agent_id: bob_agent,
        device_id: bob_dev2,
        device_signing_pubkey: registry[&(bob_agent, bob_dev2)].clone(),
    };
    let staged_add_b2 = clients[0]
        .2
        .stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[(kp_bob_dev2.as_slice(), &exp_bob_dev2)],
        )
        .unwrap();
    clients[0].2.merge_pending_commit(&mut alice_group).unwrap();
    let mut dave_group_e5 = clients[3]
        .2
        .join_from_welcome_bytes(
            &staged_add_dave.welcome_bytes,
            Some(&staged_add_dave.ratchet_tree_bytes),
            resolve2,
        )
        .unwrap()
        .into_group()
        .unwrap();
    // Catch Dave up epoch 3 -> 4 (Bob resync) -> 5 (Bob dev2 added).
    clients[3]
        .2
        .merge_verified_commit_bytes(
            &mut dave_group_e5,
            &live_resync_commit_bytes_copy,
            &resync_tx,
            resolve2,
        )
        .unwrap();
    clients[3]
        .2
        .merge_verified_commit_bytes(
            &mut dave_group_e5,
            &staged_add_b2.commit_bytes,
            &ExpectedMlsCommitTransition {
                committer_agent_id: clients[0].0,
                committer_device_id: clients[0].1,
                allowed_add_agents: vec![bob_agent],
                allowed_remove_agents: Vec::new(),
                allowed_remove_device: None,
            },
            resolve2,
        )
        .unwrap();
    assert_eq!(dave_group_e5.epoch().as_u64(), 5);
    let mut bob_dev2_group = bob_dev2_client
        .join_from_welcome_bytes(
            &staged_add_b2.welcome_bytes,
            Some(&staged_add_b2.ratchet_tree_bytes),
            resolve2,
        )
        .unwrap()
        .into_group()
        .unwrap();
    assert_eq!(bob_dev2_group.epoch().as_u64(), 5);

    // (a) Omitted device eviction: Alice sends a commit with NO Remove proposals while the signed
    //     BBA transition claims `allowed_remove_device = Some((bob_agent, bob_dev2))` -> REJECTED!
    let omitted_remove_commit = clients[0]
        .2
        .stage_remove_device_leaves_bytes(&mut alice_group, &[])
        .unwrap();
    clients[0].2.clear_pending_commit(&mut alice_group).unwrap();
    assert!(
        bob_dev2_client
            .merge_verified_commit_bytes(
                &mut bob_dev2_group,
                &omitted_remove_commit.commit_bytes,
                &ExpectedMlsCommitTransition {
                    committer_agent_id: clients[0].0,
                    committer_device_id: clients[0].1,
                    allowed_add_agents: Vec::new(),
                    allowed_remove_agents: Vec::new(),
                    allowed_remove_device: Some((bob_agent, bob_dev2)),
                },
                resolve2,
            )
            .is_err(),
        "merge_verified_commit_bytes MUST reject commit that omits required device eviction"
    );
    assert_eq!(bob_dev2_group.epoch().as_u64(), 5);

    // (b) Partial multi-device account removal: Alice removes ONLY `bob_dev1` (leaving `bob_dev2`
    //     in the tree!) while the signed BBA transition removes account `bob_agent` -> REJECTED!
    let partial_remove_commit = clients[0]
        .2
        .stage_remove_device_leaves_bytes(&mut alice_group, &[(bob_agent, bob_dev1)])
        .unwrap();
    clients[0].2.clear_pending_commit(&mut alice_group).unwrap();
    assert!(
        clients[3]
            .2
            .merge_verified_commit_bytes(
                &mut dave_group_e5,
                &partial_remove_commit.commit_bytes,
                &ExpectedMlsCommitTransition {
                    committer_agent_id: clients[0].0,
                    committer_device_id: clients[0].1,
                    allowed_add_agents: Vec::new(),
                    allowed_remove_agents: vec![bob_agent],
                    allowed_remove_device: None,
                },
                resolve2,
            )
            .is_err(),
        "merge_verified_commit_bytes MUST reject partial multi-device account removal leaving bob_dev2"
    );
    assert_eq!(dave_group_e5.epoch().as_u64(), 5);

    // (c) Complete multi-device removal: Alice stages removing BOTH `bob_dev1` AND `bob_dev2` and
    //     inspects the staged successor `GroupInfo` + `RatchetTree` BEFORE calling
    //     `merge_pending_commit` so a DS-bootstrapped removal request never merges pre-CAS!
    let full_remove_commit = clients[0]
        .2
        .stage_remove_device_leaves_bytes(
            &mut alice_group,
            &[(bob_agent, bob_dev1), (bob_agent, bob_dev2)],
        )
        .unwrap();
    assert_eq!(
        alice_group.epoch().as_u64(),
        5,
        "stage_remove_device_leaves_bytes must NOT merge pending commit before server CAS"
    );
    let staged_rem_gi = inspect_mls_group_info_with_tree(
        &full_remove_commit.group_info_bytes,
        Some(&full_remove_commit.ratchet_tree_bytes),
        Some(&alice_expected),
    )
    .unwrap();
    assert_eq!(staged_rem_gi.epoch, 6);
    assert!(
        staged_rem_gi
            .member_devices
            .iter()
            .all(|(agt, _)| *agt != bob_agent),
        "staged removal GroupInfo RatchetTree must already omit all removed Bob leaves before merge"
    );
    verify_mls_tree_leaves_credentials(&staged_rem_gi.member_leaf_credentials, resolve2).unwrap();
    clients[0].2.merge_pending_commit(&mut alice_group).unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 6);
    assert!(
        alice_group.members().all(|m| {
            bba_crypto::MlsDeviceBindingCredential::from_bytes(m.credential.serialized_content())
                .unwrap()
                .agent_id
                != bob_agent
        }),
        "Alice's epoch-6 tree must contain zero leaves for removed account Bob"
    );
    // Confirm full_remove_commit passes merge_verified_commit_bytes on a peer holding epoch 5!
    // (Note: dave_group_e5 consumed Alice's generation-0 private message key on the rejected partial
    //  commit; Alice's next epoch-5 commit uses generation 1, so Dave decrypts generation 1 cleanly!)
    clients[3]
        .2
        .merge_verified_commit_bytes(
            &mut dave_group_e5,
            &full_remove_commit.commit_bytes,
            &ExpectedMlsCommitTransition {
                committer_agent_id: clients[0].0,
                committer_device_id: clients[0].1,
                allowed_add_agents: Vec::new(),
                allowed_remove_agents: vec![bob_agent],
                allowed_remove_device: None,
            },
            resolve2,
        )
        .unwrap();
    assert_eq!(dave_group_e5.epoch().as_u64(), 6);

    // 7. Delayed / redelivered Welcome rollback defense, last-resort KeyPackage scrubbing, single
    //    authoritative handle enforcement, and explicit newer-epoch rejoin semantics:
    //    - Reusable last-resort KeyPackage copy is scrubbed from per-group storage before adoption;
    //    - Same-epoch exact redelivery returns `AlreadyJoined` (never duplicating the live mutable
    //      `MlsGroup` handle) while the single live handle keeps decrypting cleanly;
    //    - Unseen delayed older-epoch Welcome after an epoch advance is REFUSED (even with
    //      `rejoin_from_welcome_bytes`);
    //    - Newer-epoch Welcome on an already-joined group is REFUSED by default
    //      `join_from_welcome_bytes` and accepted ONLY via explicit `rejoin_from_welcome_bytes`,
    //      immediately retiring stale prior-epoch handles via lightweight `GroupContext` check.
    let erin_signer = RootIdentity::generate().unwrap();
    let erin_pk = erin_signer.public_key_bytes().to_vec();
    let mut erin = (
        8005u64,
        9005u64,
        MlsAgentClient::new_bound(8005, 9005, &erin_signer).unwrap(),
    );
    let erin_lr_kp = erin.2.create_key_package_bytes(true).unwrap();
    let frank_signer = RootIdentity::generate().unwrap();
    let frank_pk = frank_signer.public_key_bytes().to_vec();
    let mut frank = (
        8006u64,
        9006u64,
        MlsAgentClient::new_bound(8006, 9006, &frank_signer).unwrap(),
    );
    let frank_lr_kp = frank.2.create_key_package_bytes(true).unwrap();
    let resolve3 = |agt: u64, dev: u64| -> Option<Vec<u8>> {
        if agt == erin.0 && dev == erin.1 {
            return Some(erin_pk.clone());
        }
        if agt == frank.0 && dev == frank.1 {
            return Some(frank_pk.clone());
        }
        resolve2(agt, dev)
    };
    let erin_expected = ExpectedMlsDeviceIdentity {
        agent_id: erin.0,
        device_id: erin.1,
        device_signing_pubkey: erin_pk.clone(),
    };
    let frank_expected = ExpectedMlsDeviceIdentity {
        agent_id: frank.0,
        device_id: frank.1,
        device_signing_pubkey: frank_pk.clone(),
    };
    let staged_add_erin_e7 = clients[0]
        .2
        .stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[
                (&erin_lr_kp, &erin_expected),
                (&frank_lr_kp, &frank_expected),
            ],
        )
        .unwrap();
    clients[0].2.merge_pending_commit(&mut alice_group).unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 7);

    let mut erin_group_e7 = erin
        .2
        .join_from_welcome_bytes(
            &staged_add_erin_e7.welcome_bytes,
            Some(&staged_add_erin_e7.ratchet_tree_bytes),
            resolve3,
        )
        .unwrap()
        .into_group()
        .unwrap();
    assert_eq!(erin_group_e7.epoch().as_u64(), 7);
    assert!(
        !erin
            .2
            .has_key_package_in_group_storage(erin_group_e7.group_id().as_slice(), &erin_lr_kp)
            .unwrap(),
        "reusable last-resort KeyPackage private copy MUST be scrubbed from per-group storage before adoption"
    );
    let e7_msg_a = clients[0]
        .2
        .encrypt_application_bytes(&mut alice_group, b"epoch-7-first")
        .unwrap();
    assert_eq!(
        erin.2
            .decrypt_application_bytes(&mut erin_group_e7, &e7_msg_a)
            .unwrap(),
        b"epoch-7-first"
    );
    // Exact same-epoch redelivery returns `AlreadyJoined` (no duplicate mutable handle!), and
    // Erin's single live `erin_group_e7` continues decrypting epoch-7 messages cleanly!
    let erin_e7_repeat = erin
        .2
        .join_from_welcome_bytes(
            &staged_add_erin_e7.welcome_bytes,
            Some(&staged_add_erin_e7.ratchet_tree_bytes),
            resolve3,
        )
        .unwrap();
    assert!(matches!(
        erin_e7_repeat,
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined {
            welcome_epoch: 7,
            current_epoch: 7,
            ..
        }
    ));
    let e7_msg_b = clients[0]
        .2
        .encrypt_application_bytes(&mut alice_group, b"epoch-7-second")
        .unwrap();
    assert_eq!(
        erin.2
            .decrypt_application_bytes(&mut erin_group_e7, &e7_msg_b)
            .unwrap(),
        b"epoch-7-second"
    );

    // Frank ignores the epoch-7 Welcome and joins directly at epoch 8 via External Commit;
    // then the UNSEEN delayed epoch-7 Welcome arrives at Frank and MUST be refused by both
    // `join_from_welcome_bytes` AND `rejoin_from_welcome_bytes` (zero rollback)!
    let frank_ext_e8 = frank
        .2
        .join_by_external_commit_bytes(
            &staged_add_erin_e7.group_info_bytes,
            Some(&staged_add_erin_e7.ratchet_tree_bytes),
            resolve3,
        )
        .unwrap();
    assert_eq!(frank_ext_e8.group.epoch().as_u64(), 8);
    assert!(
        frank
            .2
            .join_from_welcome_bytes(
                &staged_add_erin_e7.welcome_bytes,
                Some(&staged_add_erin_e7.ratchet_tree_bytes),
                resolve3,
            )
            .is_err(),
        "unseen delayed epoch-7 Welcome MUST be refused after joining at epoch 8"
    );
    assert!(
        frank
            .2
            .rejoin_from_welcome_bytes(
                &staged_add_erin_e7.welcome_bytes,
                Some(&staged_add_erin_e7.ratchet_tree_bytes),
                resolve3,
            )
            .is_err(),
        "even explicit rejoin_from_welcome_bytes MUST refuse unseen older epoch-7 rollback from epoch 8"
    );

    // Advance Alice and Erin to epoch 8 via Frank's External Commit, confirming already-adopted
    // epoch-7 Welcome redelivery to Erin resolves idempotently to `AlreadyJoined` without rollback!
    let frank_ext_tx = ExpectedMlsCommitTransition {
        committer_agent_id: frank.0,
        committer_device_id: frank.1,
        allowed_add_agents: Vec::new(),
        allowed_remove_agents: Vec::new(),
        allowed_remove_device: Some((frank.0, frank.1)),
    };
    clients[0]
        .2
        .merge_verified_commit_bytes(
            &mut alice_group,
            &frank_ext_e8.commit_bytes,
            &frank_ext_tx,
            resolve3,
        )
        .unwrap();
    erin.2
        .merge_verified_commit_bytes(
            &mut erin_group_e7,
            &frank_ext_e8.commit_bytes,
            &frank_ext_tx,
            resolve3,
        )
        .unwrap();
    assert_eq!(erin_group_e7.epoch().as_u64(), 8);
    let erin_post_advance_redelivery = erin
        .2
        .join_from_welcome_bytes(
            &staged_add_erin_e7.welcome_bytes,
            Some(&staged_add_erin_e7.ratchet_tree_bytes),
            resolve3,
        )
        .unwrap();
    assert!(matches!(
        erin_post_advance_redelivery,
        bba_crypto::WelcomeJoinOutcome::AlreadyJoined {
            welcome_epoch: 7,
            current_epoch: 8,
            ..
        }
    ));
    let e8_msg = clients[0]
        .2
        .encrypt_application_bytes(&mut alice_group, b"epoch-8-still-live")
        .unwrap();
    assert_eq!(
        erin.2
            .decrypt_application_bytes(&mut erin_group_e7, &e8_msg)
            .unwrap(),
        b"epoch-8-still-live"
    );

    // Alice removes Erin (epoch 9) and re-adds Erin using her reusable last-resort KP (epoch 10).
    let _rem_erin_e9 = clients[0]
        .2
        .stage_remove_device_leaves_bytes(&mut alice_group, &[(erin.0, erin.1)])
        .unwrap();
    clients[0].2.merge_pending_commit(&mut alice_group).unwrap();
    let readd_erin_e10 = clients[0]
        .2
        .stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[(&erin_lr_kp, &erin_expected)],
        )
        .unwrap();
    clients[0].2.merge_pending_commit(&mut alice_group).unwrap();
    assert_eq!(alice_group.epoch().as_u64(), 10);

    // Default `join_from_welcome_bytes` refuses silently replacing live epoch-8 state;
    // explicit `rejoin_from_welcome_bytes` succeeds, scrubs the last-resort KP copy from epoch-10
    // storage, and invalidates the old epoch-8 handle!
    assert!(
        erin.2
            .join_from_welcome_bytes(
                &readd_erin_e10.welcome_bytes,
                Some(&readd_erin_e10.ratchet_tree_bytes),
                resolve3,
            )
            .is_err(),
        "default join_from_welcome_bytes must refuse replacing live group without explicit rejoin"
    );
    let mut erin_group_e10 = erin
        .2
        .rejoin_from_welcome_bytes(
            &readd_erin_e10.welcome_bytes,
            Some(&readd_erin_e10.ratchet_tree_bytes),
            resolve3,
        )
        .unwrap()
        .into_group()
        .unwrap();
    assert_eq!(erin_group_e10.epoch().as_u64(), 10);
    assert!(
        !erin
            .2
            .has_key_package_in_group_storage(erin_group_e10.group_id().as_slice(), &erin_lr_kp)
            .unwrap(),
        "rejoin_from_welcome_bytes MUST also scrub the last-resort KP copy from per-group storage"
    );
    assert!(
        erin.2
            .encrypt_application_bytes(&mut erin_group_e7, b"stale-e8-blocked")
            .is_err(),
        "stale epoch-8 handle MUST be rejected after explicit epoch-10 rejoin"
    );
    let e10_msg = clients[0]
        .2
        .encrypt_application_bytes(&mut alice_group, b"epoch-10-rejoined")
        .unwrap();
    assert_eq!(
        erin.2
            .decrypt_application_bytes(&mut erin_group_e10, &e10_msg)
            .unwrap(),
        b"epoch-10-rejoined"
    );

    // Pre-OpenMLS zero-alloc RFC 9420 wire bounds:
    // (a) Real exported out-of-band RatchetTree and GroupInfo pass cleanly.
    let (nodes, leaves) =
        bba_crypto::validate_ratchet_tree_wire_bounds(&readd_erin_e10.ratchet_tree_bytes)
            .expect("real OpenMLS RatchetTree must pass pre-deserialization wire bounds");
    assert!(leaves >= 2 && nodes <= bba_crypto::MAX_RATCHET_TREE_NODES);
    bba_crypto::validate_group_info_wire_bounds(&readd_erin_e10.group_info_bytes)
        .expect("real OpenMLS GroupInfo must pass pre-deserialization wire bounds");

    // (b) 1 MiB all-blank RatchetTree bomb (1,048,576 blank `0x00` nodes!) aborts immediately
    //     at `MAX_RATCHET_TREE_NODES + 1` with zero OpenMLS deserialization!
    let mut blank_bomb = Vec::with_capacity(4 + 1_048_576);
    let bomb_len = 1_048_576u32 | 0x8000_0000;
    blank_bomb.extend_from_slice(&bomb_len.to_be_bytes());
    blank_bomb.resize(4 + 1_048_576, 0x00);
    let bomb_err = bba_crypto::inspect_ratchet_tree(&blank_bomb)
        .unwrap_err()
        .to_string();
    assert!(
        bomb_err.contains("maximum node slot cap"),
        "expected slot-cap abort on 1 MiB blank bomb, got: {bomb_err}"
    );

    // (c) Inline `ratchet_tree` (extension 0x0002) blank-node bomb inside an MLSMessage(GroupInfo)
    //     is rejected BEFORE `MlsMessageIn::tls_deserialize_exact` runs across all GroupInfo inspectors!
    let mut inline_gi_bomb = Vec::new();
    inline_gi_bomb.extend_from_slice(&0x0001u16.to_be_bytes()); // mls10
    inline_gi_bomb.extend_from_slice(&0x0004u16.to_be_bytes()); // mls_group_info
    // Minimal GroupContext
    inline_gi_bomb.extend_from_slice(&0x0001u16.to_be_bytes()); // mls10
    inline_gi_bomb.extend_from_slice(&0x0007u16.to_be_bytes()); // ciphersuite
    inline_gi_bomb.extend_from_slice(&[1, b'g']); // group_id<V>
    inline_gi_bomb.extend_from_slice(&1u64.to_be_bytes()); // epoch
    inline_gi_bomb.push(0); // tree_hash<V>
    inline_gi_bomb.push(0); // confirmed_transcript_hash<V>
    inline_gi_bomb.push(0); // GroupContext.extensions<V>
    // GroupInfo.extensions<V> containing extension 0x0002 with `blank_bomb` as extension_data<V>
    let mut ext_entry = Vec::with_capacity(2 + 4 + blank_bomb.len());
    ext_entry.extend_from_slice(&0x0002u16.to_be_bytes());
    ext_entry
        .extend_from_slice(&(u32::try_from(blank_bomb.len()).unwrap() | 0x8000_0000).to_be_bytes());
    ext_entry.extend_from_slice(&blank_bomb);
    inline_gi_bomb
        .extend_from_slice(&(u32::try_from(ext_entry.len()).unwrap() | 0x8000_0000).to_be_bytes());
    inline_gi_bomb.extend_from_slice(&ext_entry);
    inline_gi_bomb.push(0); // confirmation_tag<V>
    inline_gi_bomb.extend_from_slice(&0u32.to_be_bytes()); // signer
    inline_gi_bomb.push(0); // signature<V>
    for res in [
        bba_crypto::inspect_mls_group_info(&inline_gi_bomb).map(|_| ()),
        bba_crypto::inspect_mls_group_info_context_sha384(&inline_gi_bomb).map(|_| ()),
        bba_crypto::inspect_mls_group_info_state_sha384(&inline_gi_bomb).map(|_| ()),
        bba_crypto::inspect_mls_group_info_with_tree(&inline_gi_bomb, None, None).map(|_| ()),
    ] {
        let err = res.unwrap_err().to_string();
        assert!(
            err.contains("maximum node slot cap"),
            "inline ratchet_tree blank bomb must abort at slot cap before OpenMLS: {err}"
        );
    }

    // (d) Trailing blank-node padding appended to a real small RatchetTree is rejected!
    let mut padded_inner = readd_erin_e10.ratchet_tree_bytes.clone();
    // Strip outer <V> prefix and append 200 blank 0x00 nodes.
    let prefix_len = match padded_inner[0] >> 6 {
        0 => 1,
        1 => 2,
        _ => 4,
    };
    let mut inner_body = padded_inner.split_off(prefix_len);
    inner_body.extend(std::iter::repeat_n(0u8, 200));
    let mut padded_tree = Vec::with_capacity(4 + inner_body.len());
    let new_len = inner_body.len();
    if new_len < 64 {
        padded_tree.push(new_len as u8);
    } else if new_len < 16_384 {
        padded_tree.extend_from_slice(&((new_len as u16) | 0x4000).to_be_bytes());
    } else {
        padded_tree.extend_from_slice(&((new_len as u32) | 0x8000_0000).to_be_bytes());
    }
    padded_tree.extend_from_slice(&inner_body);
    let pad_err = bba_crypto::inspect_ratchet_tree(&padded_tree)
        .unwrap_err()
        .to_string();
    assert!(
        pad_err.contains("trailing blank nodes"),
        "expected trailing blank-node rejection, got: {pad_err}"
    );

    // (e) Smuggled `0x0002` ratchet_tree extension inside `GroupContext.extensions` is rejected
    //     pre-OpenMLS before `MlsMessageIn::tls_deserialize_exact` can allocate.
    let mut gctx_bomb = Vec::new();
    gctx_bomb.extend_from_slice(&0x0001u16.to_be_bytes()); // mls10
    gctx_bomb.extend_from_slice(&0x0004u16.to_be_bytes()); // mls_group_info
    gctx_bomb.extend_from_slice(&0x0001u16.to_be_bytes()); // mls10
    gctx_bomb.extend_from_slice(&0x0007u16.to_be_bytes()); // ciphersuite
    gctx_bomb.extend_from_slice(&[1, b'g']); // group_id<V>
    gctx_bomb.extend_from_slice(&1u64.to_be_bytes()); // epoch
    gctx_bomb.push(0); // tree_hash<V>
    gctx_bomb.push(0); // confirmed_transcript_hash<V>
    gctx_bomb
        .extend_from_slice(&(u32::try_from(ext_entry.len()).unwrap() | 0x8000_0000).to_be_bytes());
    gctx_bomb.extend_from_slice(&ext_entry); // smuggled 0x0002 inside GroupContext.extensions!
    gctx_bomb.push(0); // GroupInfo.extensions<V>
    gctx_bomb.push(0); // confirmation_tag<V>
    gctx_bomb.extend_from_slice(&0u32.to_be_bytes()); // signer
    gctx_bomb.push(0); // signature<V>
    let gctx_err = bba_crypto::inspect_mls_group_info(&gctx_bomb)
        .unwrap_err()
        .to_string();
    assert!(
        gctx_err.contains("outside GroupInfo"),
        "expected GroupContext.extensions 0x0002 rejection, got: {gctx_err}"
    );

    // (f) Smuggled `0x0002` ratchet_tree extension inside a PublicMessage Commit's
    //     `GroupContextExtensions` proposal (type 0x0007) is rejected pre-OpenMLS!
    let mut gce_prop = Vec::with_capacity(1 + 2 + 4 + ext_entry.len());
    gce_prop.push(1); // ProposalOrRef::Proposal
    gce_prop.extend_from_slice(&0x0007u16.to_be_bytes()); // GroupContextExtensions
    gce_prop
        .extend_from_slice(&(u32::try_from(ext_entry.len()).unwrap() | 0x8000_0000).to_be_bytes());
    gce_prop.extend_from_slice(&ext_entry);
    let mut commit_bomb = Vec::new();
    commit_bomb.extend_from_slice(&0x0001u16.to_be_bytes()); // mls10
    commit_bomb.extend_from_slice(&0x0001u16.to_be_bytes()); // mls_public_message
    commit_bomb.extend_from_slice(&[1, b'g']); // group_id<V>
    commit_bomb.extend_from_slice(&1u64.to_be_bytes()); // epoch
    commit_bomb.push(4); // Sender::NewMemberCommit
    commit_bomb.push(0); // authenticated_data<V>
    commit_bomb.push(3); // ContentType::Commit
    commit_bomb
        .extend_from_slice(&(u32::try_from(gce_prop.len()).unwrap() | 0x8000_0000).to_be_bytes());
    commit_bomb.extend_from_slice(&gce_prop);
    commit_bomb.push(0); // optional<UpdatePath> = None
    commit_bomb.push(0); // signature<V>
    commit_bomb.push(0); // confirmation_tag<V>
    for res in [
        bba_crypto::inspect_mls_commit_message(&commit_bomb).map(|_| ()),
        bba_crypto::inspect_mls_external_commit(&commit_bomb).map(|_| ()),
    ] {
        let err = res.unwrap_err().to_string();
        assert!(
            err.contains("outside GroupInfo"),
            "expected PublicMessage Commit 0x0002 rejection pre-OpenMLS, got: {err}"
        );
    }

    // (g) Passing a `GroupInfo` blank-node bomb into `join_from_welcome_bytes` MUST fail
    //     pre-OpenMLS at `validate_welcome_wire_bounds` (0x0003 required)!
    let gi_as_welcome_err = erin
        .2
        .join_from_welcome_bytes(&inline_gi_bomb, None, |a, d| registry.get(&(a, d)).cloned())
        .err()
        .expect("GroupInfo passed as Welcome must fail")
        .to_string();
    assert!(
        gi_as_welcome_err.contains("expected MLS Welcome wire format (0x0003)"),
        "expected Welcome wire_format rejection before OpenMLS, got: {gi_as_welcome_err}"
    );

    // (h) `Welcome.secrets` carrying > 2,000 empty 3-byte `EncryptedGroupSecrets` fails pre-OpenMLS!
    let mut welcome_sec_bomb = Vec::new();
    welcome_sec_bomb.extend_from_slice(&0x0001u16.to_be_bytes()); // mls10
    welcome_sec_bomb.extend_from_slice(&0x0003u16.to_be_bytes()); // mls_welcome
    welcome_sec_bomb.extend_from_slice(&0x0907u16.to_be_bytes()); // CNSA 2.0 Level-5
    let sec_payload = vec![0u8; 2_001 * 3]; // 2,001 empty [0, 0, 0] EncryptedGroupSecrets
    welcome_sec_bomb.extend_from_slice(&((sec_payload.len() as u16) | 0x4000).to_be_bytes());
    welcome_sec_bomb.extend_from_slice(&sec_payload);
    welcome_sec_bomb.extend_from_slice(&[1, 0xAA]); // encrypted_group_info<V>
    let wsec_err = bba_crypto::validate_welcome_wire_bounds(&welcome_sec_bomb)
        .err()
        .expect("2,001 EncryptedGroupSecrets must fail")
        .to_string();
    assert!(
        wsec_err.contains("maximum leaf cap"),
        "expected Welcome secrets leaf cap rejection, got: {wsec_err}"
    );

    // (i) Real HPKE + AES-256-GCM encrypted `Welcome` carrying an inner `GroupInfo` body with a
    //     128 KiB inline `0x0002` blank-node `RatchetTree` bomb MUST be decrypted and rejected at
    //     `maximum node slot cap` BEFORE `StagedWelcome::new_from_welcome` allocates!
    {
        use openmls::prelude::tls_codec::Deserialize as _;
        use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider as _};
        use openmls_traits::crypto::OpenMlsCrypto as _;

        let push_varvec = |out: &mut Vec<u8>, data: &[u8]| {
            let l = data.len();
            if l < 64 {
                out.push(l as u8);
            } else if l < 16_384 {
                out.extend_from_slice(&((l as u16) | 0x4000).to_be_bytes());
            } else {
                out.extend_from_slice(&(u32::try_from(l).unwrap() | 0x8000_0000).to_be_bytes());
            }
            out.extend_from_slice(data);
        };
        let kdf_label = |label: &str, length: usize| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&(length as u16).to_be_bytes());
            push_varvec(&mut out, format!("MLS 1.0 {label}").as_bytes());
            push_varvec(&mut out, &[]);
            out
        };

        let target_kp_bytes = erin.2.create_key_package_bytes(false).unwrap();
        let kp_msg = MlsMessageIn::tls_deserialize_exact(&target_kp_bytes).unwrap();
        let kp_in = match kp_msg.extract() {
            MlsMessageBodyIn::KeyPackage(kp) => kp,
            other => panic!("expected KeyPackage, got {other:?}"),
        };
        let prov = openmls_libcrux_crypto::Provider::new().unwrap();
        let crypto = prov.crypto();
        let kp = kp_in
            .validate(crypto, openmls::prelude::ProtocolVersion::Mls10)
            .unwrap();
        let suite = kp.ciphersuite();
        let kp_ref = kp.hash_ref(crypto).unwrap();
        let init_pub = kp.hpke_init_key().as_slice();

        // Build decrypted GroupInfo body (inline_gi_bomb without the 4-byte MLSMessage header).
        let gi_body_bomb = &inline_gi_bomb[4..];
        let joiner_secret = vec![0x42u8; suite.hash_length()];
        let zero_psk = vec![0u8; suite.hash_length()];
        let intermediate = crypto
            .hkdf_extract(suite.hash_algorithm(), &joiner_secret, &zero_psk)
            .unwrap();
        let welcome_secret = crypto
            .hkdf_expand(
                suite.hash_algorithm(),
                intermediate.as_slice(),
                &kdf_label("welcome", suite.hash_length()),
                suite.hash_length(),
            )
            .unwrap();
        let welcome_key = crypto
            .hkdf_expand(
                suite.hash_algorithm(),
                welcome_secret.as_slice(),
                &kdf_label("key", suite.aead_key_length()),
                suite.aead_key_length(),
            )
            .unwrap();
        let welcome_nonce = crypto
            .hkdf_expand(
                suite.hash_algorithm(),
                welcome_secret.as_slice(),
                &kdf_label("nonce", suite.aead_nonce_length()),
                suite.aead_nonce_length(),
            )
            .unwrap();
        let encrypted_gi = crypto
            .aead_encrypt(
                suite.aead_algorithm(),
                welcome_key.as_slice(),
                gi_body_bomb,
                welcome_nonce.as_slice(),
                &[],
            )
            .unwrap();

        // GroupSecrets { joiner_secret<V>, path_secret = None (0), psks<V> = empty (0) }
        let mut gs_plain = Vec::new();
        push_varvec(&mut gs_plain, &joiner_secret);
        gs_plain.push(0); // no PathSecret
        gs_plain.push(0); // no PSKs
        let mut encrypt_ctx = Vec::new();
        push_varvec(&mut encrypt_ctx, b"MLS 1.0 Welcome");
        push_varvec(&mut encrypt_ctx, &encrypted_gi);
        let hpke_ct = crypto
            .hpke_seal(suite.hpke_config(), init_pub, &encrypt_ctx, &[], &gs_plain)
            .unwrap();

        let mut egs_bytes = Vec::new();
        push_varvec(&mut egs_bytes, kp_ref.as_slice());
        push_varvec(&mut egs_bytes, hpke_ct.kem_output.as_slice());
        push_varvec(&mut egs_bytes, hpke_ct.ciphertext.as_slice());

        let mut encrypted_welcome_bomb = Vec::new();
        encrypted_welcome_bomb.extend_from_slice(&0x0001u16.to_be_bytes());
        encrypted_welcome_bomb.extend_from_slice(&0x0003u16.to_be_bytes());
        let suite_raw: u16 = suite.into();
        encrypted_welcome_bomb.extend_from_slice(&suite_raw.to_be_bytes());
        push_varvec(&mut encrypted_welcome_bomb, &egs_bytes);
        push_varvec(&mut encrypted_welcome_bomb, &encrypted_gi);

        // (i1) Oversized `Welcome.encrypted_group_info` (> 64 KiB) is rejected pre-decryption!
        let inner_err = erin
            .2
            .join_from_welcome_bytes(&encrypted_welcome_bomb, None, |a, d| {
                registry.get(&(a, d)).cloned()
            })
            .err()
            .expect("encrypted Welcome carrying oversized GroupInfo bomb must fail")
            .to_string();
        assert!(
            inner_err.contains("encrypted_group_info exceeds maximum size"),
            "oversized Welcome encrypted_group_info must abort pre-decryption, got: {inner_err}"
        );

        // (i2) Even a small (< 64 KiB) legitimate OpenMLS Welcome carrying an inline `ratchet_tree`
        //      extension MUST be rejected via OpenMLS `ProcessedWelcome::unverified_group_info`
        //      before `into_staged_welcome` builds `TreeSync`!
        let inline_prov = openmls_libcrux_crypto::Provider::new().unwrap();
        let inline_root = RootIdentity::generate().unwrap();
        let inline_sig = openmls_basic_credential::SignatureKeyPair::new(
            bba_crypto::BBA_PQ_MLS_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        inline_sig.store(inline_prov.storage()).unwrap();
        let inline_cred = bba_crypto::build_bound_mls_credential_v2(
            77_101,
            77_102,
            &inline_root,
            inline_sig.public(),
        )
        .unwrap();
        let inline_cwk = openmls::prelude::CredentialWithKey {
            credential: inline_cred.into(),
            signature_key: inline_sig.public().into(),
        };
        let mut inline_group = openmls::prelude::MlsGroup::new(
            &inline_prov,
            &inline_sig,
            &openmls::prelude::MlsGroupCreateConfig::builder()
                .ciphersuite(bba_crypto::BBA_PQ_MLS_CIPHERSUITE)
                .use_ratchet_tree_extension(true)
                .build(),
            inline_cwk,
        )
        .unwrap();
        let small_kp = erin.2.create_key_package_bytes(false).unwrap();
        let small_kp_in = match MlsMessageIn::tls_deserialize_exact(&small_kp)
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::KeyPackage(kp) => kp
                .validate(
                    inline_prov.crypto(),
                    openmls::prelude::ProtocolVersion::Mls10,
                )
                .unwrap(),
            other => panic!("expected KP, got {other:?}"),
        };
        let (_c, inline_welcome, _gi) = inline_group
            .add_members(&inline_prov, &inline_sig, &[small_kp_in])
            .unwrap();
        let inline_welcome_bytes = inline_welcome.tls_serialize_detached().unwrap();
        let inline_tree_err = erin
            .2
            .join_from_welcome_bytes(&inline_welcome_bytes, None, |a, d| {
                registry.get(&(a, d)).cloned()
            })
            .err()
            .expect("Welcome carrying inline ratchet_tree extension must be rejected")
            .to_string();
        assert!(
            inline_tree_err.contains("must not carry an inline ratchet_tree extension"),
            "ProcessedWelcome must refuse inline ratchet_tree extension pre-TreeSync, got: {inline_tree_err}"
        );
    }

    // (j) Amplification bombs in `extensions` (> 64), `Commit.proposals` (> 4,096), `UpdatePath`
    //     (> 16 nodes and > 2,000 HPKECiphertexts), and X.509 (`0x0002`) LeafNode credentials MUST
    //     all be rejected pre-OpenMLS!
    // j1. > 64 unknown extensions in GroupInfo.extensions
    let mut ext65 = Vec::new();
    for _ in 0..65 {
        ext65.extend_from_slice(&0xFFFFu16.to_be_bytes());
        ext65.push(0);
    }
    let mut gi_ext_bomb = Vec::new();
    gi_ext_bomb.extend_from_slice(&0x0001u16.to_be_bytes());
    gi_ext_bomb.extend_from_slice(&0x0004u16.to_be_bytes());
    gi_ext_bomb.extend_from_slice(&0x0001u16.to_be_bytes());
    gi_ext_bomb.extend_from_slice(&0x0907u16.to_be_bytes());
    gi_ext_bomb.extend_from_slice(&[1, b'g']);
    gi_ext_bomb.extend_from_slice(&1u64.to_be_bytes());
    gi_ext_bomb.push(0);
    gi_ext_bomb.push(0);
    gi_ext_bomb.push(0);
    gi_ext_bomb.extend_from_slice(&((ext65.len() as u16) | 0x4000).to_be_bytes());
    gi_ext_bomb.extend_from_slice(&ext65);
    gi_ext_bomb.push(0);
    gi_ext_bomb.extend_from_slice(&0u32.to_be_bytes());
    gi_ext_bomb.push(0);
    assert!(
        bba_crypto::inspect_mls_group_info(&gi_ext_bomb)
            .unwrap_err()
            .to_string()
            .contains("extensions vector exceeds maximum count")
    );

    // j2. > 4,096 ProposalRef entries in PublicMessage Commit
    let mut props_4097 = Vec::with_capacity(4_097 * 2);
    for _ in 0..4_097 {
        props_4097.push(2); // ProposalOrRef::Reference
        props_4097.push(0); // empty ref
    }
    let mut prop_bomb = Vec::new();
    prop_bomb.extend_from_slice(&0x0001u16.to_be_bytes());
    prop_bomb.extend_from_slice(&0x0001u16.to_be_bytes());
    prop_bomb.extend_from_slice(&[1, b'g']);
    prop_bomb.extend_from_slice(&1u64.to_be_bytes());
    prop_bomb.push(4);
    prop_bomb.push(0);
    prop_bomb.push(3);
    prop_bomb.extend_from_slice(&((props_4097.len() as u16) | 0x4000).to_be_bytes());
    prop_bomb.extend_from_slice(&props_4097);
    prop_bomb.push(0);
    prop_bomb.push(0);
    prop_bomb.push(0);
    assert!(
        bba_crypto::inspect_mls_commit_message(&prop_bomb)
            .unwrap_err()
            .to_string()
            .contains("proposals vector exceeds maximum count")
    );

    // j3. UpdatePath carrying 17 empty UpdatePathNodes AND UpdatePathNode carrying 2,001 HPKECiphertexts
    let minimal_leaf = |cred_type: u16| -> Vec<u8> {
        let mut l = Vec::new();
        l.push(0); // encryption_key<V>
        l.push(0); // signature_key<V>
        l.extend_from_slice(&cred_type.to_be_bytes());
        l.push(0); // cred body<V>
        l.extend_from_slice(&[0, 0, 0, 0, 0]); // Capabilities 5x<V>
        l.push(2); // LeafNodeSource::update
        l.push(0); // extensions<V>
        l.push(0); // signature<V>
        l
    };
    let build_commit_with_path = |leaf: &[u8], nodes_body: &[u8]| -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&0x0001u16.to_be_bytes());
        c.extend_from_slice(&0x0001u16.to_be_bytes());
        c.extend_from_slice(&[1, b'g']);
        c.extend_from_slice(&1u64.to_be_bytes());
        c.push(4);
        c.push(0);
        c.push(3);
        c.push(0); // empty proposals<V>
        c.push(1); // Some(UpdatePath)
        c.extend_from_slice(leaf);
        let nl = nodes_body.len();
        if nl < 64 {
            c.push(nl as u8);
        } else {
            c.extend_from_slice(&((nl as u16) | 0x4000).to_be_bytes());
        }
        c.extend_from_slice(nodes_body);
        c.push(0); // sig
        c.push(0); // confirmation_tag
        c
    };
    let up17 = build_commit_with_path(&minimal_leaf(0x0001), &[0u8; 17 * 2]);
    assert!(
        bba_crypto::inspect_mls_commit_message(&up17)
            .unwrap_err()
            .to_string()
            .contains("UpdatePath exceeds maximum node count")
    );
    let mut hpke2001_node = Vec::new();
    hpke2001_node.push(0); // encryption_key<V>
    let cts = vec![0u8; 2_001 * 2];
    hpke2001_node.extend_from_slice(&((cts.len() as u16) | 0x4000).to_be_bytes());
    hpke2001_node.extend_from_slice(&cts);
    let up_hpke = build_commit_with_path(&minimal_leaf(0x0001), &hpke2001_node);
    assert!(
        bba_crypto::inspect_mls_commit_message(&up_hpke)
            .unwrap_err()
            .to_string()
            .contains("encrypted_path_secret exceeds maximum leaf cap")
    );

    // j4. X.509 (`0x0002`) credential rejected pre-OpenMLS in LeafNode!
    let x509_commit = build_commit_with_path(&minimal_leaf(0x0002), &[]);
    assert!(
        bba_crypto::inspect_mls_commit_message(&x509_commit)
            .unwrap_err()
            .to_string()
            .contains("Basic (0x0001) required")
    );

    // j5. `external_senders` (`0x0005`) extension rejected pre-OpenMLS everywhere (GroupInfo,
    //     GroupContext, LeafNode, and GroupContextExtensions proposals)!
    let mut ext_sender_payload = Vec::new();
    ext_sender_payload.extend_from_slice(&0x0005u16.to_be_bytes());
    ext_sender_payload.push(4);
    ext_sender_payload.extend_from_slice(&[0, 0, 1, 0]);
    let mut gi_ext_sender = Vec::new();
    gi_ext_sender.extend_from_slice(&0x0001u16.to_be_bytes());
    gi_ext_sender.extend_from_slice(&0x0004u16.to_be_bytes());
    gi_ext_sender.extend_from_slice(&0x0001u16.to_be_bytes());
    gi_ext_sender.extend_from_slice(&0x0907u16.to_be_bytes());
    gi_ext_sender.extend_from_slice(&[1, b'g']);
    gi_ext_sender.extend_from_slice(&1u64.to_be_bytes());
    gi_ext_sender.push(0); // tree_hash
    gi_ext_sender.push(0); // confirmed_transcript_hash
    gi_ext_sender.push(ext_sender_payload.len() as u8); // GroupContext.extensions
    gi_ext_sender.extend_from_slice(&ext_sender_payload);
    gi_ext_sender.push(0); // GroupInfo.extensions
    gi_ext_sender.push(0); // confirmation_tag
    gi_ext_sender.extend_from_slice(&0u32.to_be_bytes()); // signer
    gi_ext_sender.push(0); // sig
    assert!(
        bba_crypto::inspect_mls_group_info(&gi_ext_sender)
            .unwrap_err()
            .to_string()
            .contains("external_senders extension (0x0005)")
    );
    let mut leaf_with_ext_sender = Vec::new();
    leaf_with_ext_sender.push(0); // encryption_key<V>
    leaf_with_ext_sender.push(0); // signature_key<V>
    leaf_with_ext_sender.extend_from_slice(&0x0001u16.to_be_bytes()); // Basic
    leaf_with_ext_sender.push(0); // cred body<V>
    leaf_with_ext_sender.extend_from_slice(&[0, 0, 0, 0, 0]); // Capabilities
    leaf_with_ext_sender.push(2); // LeafNodeSource::update
    leaf_with_ext_sender.push(ext_sender_payload.len() as u8); // LeafNode.extensions
    leaf_with_ext_sender.extend_from_slice(&ext_sender_payload);
    leaf_with_ext_sender.push(0); // signature<V>
    let commit_leaf_ext_sender = build_commit_with_path(&leaf_with_ext_sender, &[]);
    assert!(
        bba_crypto::inspect_mls_commit_message(&commit_leaf_ext_sender)
            .unwrap_err()
            .to_string()
            .contains("external_senders extension (0x0005)")
    );

    // (k) Recipient `PrivateMessage` visible outer-envelope pre-checks (`content_type`,
    //     `group_id`, `epoch`, and byte cap) BEFORE OpenMLS `process_message`:
    //     k1. Real `PrivateMessage(Application)` stuffed into `merge_commit_bytes` fails on
    //         `content_type mismatch: expected 3, got 1`.
    //     k2. Real `PrivateMessage(Commit)` stuffed into `decrypt_application_bytes` fails on
    //         `content_type mismatch: expected 1, got 3`.
    //     k3. Wrong `group_id`, wrong `epoch`, and > 4 MiB PrivateMessage envelopes fail cleanly
    //         before OpenMLS deserialization without mutating group state.
    {
        let app_into_commit_err = erin
            .2
            .merge_commit_bytes(&mut erin_group_e10, &e10_msg, resolve3)
            .unwrap_err()
            .to_string();
        assert!(
            app_into_commit_err.contains("content_type mismatch: expected 3, got 1"),
            "Application PrivateMessage must fail visible content_type pre-check on merge: {app_into_commit_err}"
        );
        let pub_commit_into_app_err = erin
            .2
            .decrypt_application_bytes(&mut erin_group_e10, &readd_erin_e10.commit_bytes)
            .unwrap_err()
            .to_string();
        assert!(
            pub_commit_into_app_err.contains("expected MLS PrivateMessage (0x0002)"),
            "Commit PublicMessage must fail wire_format pre-check on decrypt_application_bytes: {pub_commit_into_app_err}"
        );

        let build_priv_header = |gid: &[u8], epoch: u64, content_type: u8| -> Vec<u8> {
            let mut w = Vec::new();
            w.extend_from_slice(&0x0001u16.to_be_bytes());
            w.extend_from_slice(&0x0002u16.to_be_bytes());
            w.push(gid.len() as u8);
            w.extend_from_slice(gid);
            w.extend_from_slice(&epoch.to_be_bytes());
            w.push(content_type);
            w.push(0); // aad
            w.push(0); // enc_sd
            w.push(0); // ct
            w
        };
        let priv_commit_hdr = build_priv_header(
            erin_group_e10.group_id().as_slice(),
            erin_group_e10.epoch().as_u64(),
            3,
        );
        let priv_commit_into_app_err = erin
            .2
            .decrypt_application_bytes(&mut erin_group_e10, &priv_commit_hdr)
            .unwrap_err()
            .to_string();
        assert!(
            priv_commit_into_app_err.contains("content_type mismatch: expected 1, got 3"),
            "Commit PrivateMessage must fail visible content_type pre-check on decrypt_application_bytes: {priv_commit_into_app_err}"
        );
        let wrong_gid = build_priv_header(b"other-group", erin_group_e10.epoch().as_u64(), 3);
        assert!(
            erin.2
                .merge_commit_bytes(&mut erin_group_e10, &wrong_gid, resolve3)
                .unwrap_err()
                .to_string()
                .contains("group_id does not match")
        );
        let wrong_ep = build_priv_header(
            erin_group_e10.group_id().as_slice(),
            erin_group_e10.epoch().as_u64() + 9,
            3,
        );
        assert!(
            erin.2
                .merge_commit_bytes(&mut erin_group_e10, &wrong_ep, resolve3)
                .unwrap_err()
                .to_string()
                .contains("does not match group epoch")
        );
        let oversized = vec![0u8; MAX_MLS_GROUP_COMMIT_BYTES + 1];
        assert!(
            erin.2
                .merge_commit_bytes(&mut erin_group_e10, &oversized, resolve3)
                .unwrap_err()
                .to_string()
                .contains("exceeds maximum size")
        );
    }

    // (l) Provider-level HPKE public-key validation for GroupInfo / RatchetTree / KeyPackage
    //     (without accessing private epoch secrets) and exhaustive External Commit proposal allowlist:
    //     l1. Validly signed GroupInfo whose `external_pub` extension holds malformed or
    //         out-of-modulus ML-KEM-1024 bytes fails HPKE key validation.
    //     l2. Validly signed GroupInfo + 1-leaf RatchetTree whose leaf `encryption_key` holds
    //         out-of-modulus ML-KEM-1024 bytes (with matching `tree_hash` and valid LeafNode +
    //         GroupInfo signatures) fails HPKE key validation.
    //     l3. Validly signed KeyPackage whose `hpke_init_key` holds malformed ML-KEM-1024 bytes
    //         fails HPKE key validation.
    //     l4. Inline `GroupContextExtensions` is refused by OpenMLS, and an RFC 9420-valid
    //         External Commit carrying an inline `PreSharedKey` proposal fails the strict
    //         server-side External Commit proposal allowlist.
    {
        use openmls::messages::group_info::{GroupInfo, VerifiableGroupInfo};
        use openmls::messages::proposals::{GroupContextExtensionProposal, Proposal};
        use openmls::prelude::tls_codec::VLBytes;
        use openmls::prelude::{
            Extension, Extensions, ExternalPubExtension, HpkePublicKey, MlsGroup,
            MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider as _,
            ProposalStore, PublicGroup, Signature,
        };
        use openmls_libcrux_crypto::Provider as LibcruxMlsProvider;

        let sign_mls_label = |signer: &dyn openmls_traits::signatures::Signer,
                              label: &str,
                              content: &[u8]|
         -> Vec<u8> {
            let full_label = format!("MLS 1.0 {label}");
            let mut sc = Vec::new();
            VLBytes::from(full_label.as_bytes())
                .tls_serialize(&mut sc)
                .unwrap();
            VLBytes::from(content).tls_serialize(&mut sc).unwrap();
            signer.sign(&sc).unwrap()
        };

        let solo_group = erin.2.create_group_for_ds().unwrap();
        let (solo_gi, solo_tree) = erin
            .2
            .export_group_info_and_tree_bytes(&solo_group)
            .unwrap();
        let solo_prov = LibcruxMlsProvider::new().unwrap();
        let solo_signer = erin.2.sig_keys.signer(solo_prov.crypto());
        let erin_expected = ExpectedMlsDeviceIdentity {
            agent_id: erin.0,
            device_id: erin.1,
            device_signing_pubkey: resolve3(erin.0, erin.1).unwrap(),
        };

        let solo_vgi = match MlsMessageIn::tls_deserialize_exact(&solo_gi)
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::GroupInfo(gi) => gi,
            other => panic!("expected GroupInfo, got {other:?}"),
        };
        let solo_tree_in = RatchetTreeIn::tls_deserialize_exact(&solo_tree).unwrap();
        let (solo_pg, solo_verified_gi) = PublicGroup::from_external(
            solo_prov.crypto(),
            solo_prov.storage(),
            solo_tree_in,
            solo_vgi,
            ProposalStore::default(),
        )
        .unwrap();

        let resign_gi = |group_context_bytes: &[u8],
                         exts: &Extensions<GroupInfo>,
                         conf_tag: &openmls::messages::ConfirmationTag,
                         signer_idx: openmls::prelude::LeafNodeIndex|
         -> Vec<u8> {
            let mut tbs = Vec::new();
            tbs.extend_from_slice(group_context_bytes);
            exts.tls_serialize(&mut tbs).unwrap();
            conf_tag.tls_serialize(&mut tbs).unwrap();
            signer_idx.tls_serialize(&mut tbs).unwrap();
            let sig = sign_mls_label(&solo_signer, "GroupInfoTBS", &tbs);
            let gc =
                openmls::prelude::GroupContext::tls_deserialize_exact(group_context_bytes).unwrap();
            let vgi = VerifiableGroupInfo::new(
                gc,
                exts.clone(),
                conf_tag.clone(),
                signer_idx,
                Signature::from(sig),
            );
            let mut msg_out = Vec::new();
            msg_out.extend_from_slice(&0x0001u16.to_be_bytes()); // ProtocolVersion::Mls10
            msg_out.extend_from_slice(&0x0004u16.to_be_bytes()); // WireFormat::MlsGroupInfo
            vgi.tls_serialize(&mut msg_out).unwrap();
            msg_out
        };

        // l1. Malformed `external_pub` (both truncated 32 B and 1568 B out-of-modulus 0xFF).
        let solo_gc_bytes = solo_pg.group_context().tls_serialize_detached().unwrap();
        for bad_ext_pub in [vec![0x42u8; 32], vec![0xFFu8; 1568]] {
            let bad_exts: Extensions<GroupInfo> = Extensions::single(Extension::ExternalPub(
                ExternalPubExtension::new(HpkePublicKey::from(bad_ext_pub)),
            ))
            .unwrap();
            let forged_gi = resign_gi(
                &solo_gc_bytes,
                &bad_exts,
                solo_pg.confirmation_tag(),
                solo_verified_gi.signer(),
            );
            let err = inspect_mls_group_info_with_tree(
                &forged_gi,
                Some(&solo_tree),
                Some(&erin_expected),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("GroupInfo external_pub is not a valid HPKE public key"),
                "malformed external_pub must fail HPKE validation (not signature check): {err}"
            );
        }

        // l2. Validly signed 1-leaf RatchetTree carrying an out-of-modulus leaf `encryption_key`
        //     paired with matching `GroupContext.tree_hash` and valid `GroupInfo` signature.
        {
            let exported = solo_pg.export_ratchet_tree();
            let orig_leaf = exported.leaves().next().unwrap();
            let orig_leaf_bytes = orig_leaf.tls_serialize_detached().unwrap();
            // Layout of LeafNode: encryption_key<V> || rest_of_tbs || signature<V>.
            let mut cur = orig_leaf_bytes.as_slice();
            let orig_enc = VLBytes::tls_deserialize(&mut cur).unwrap();
            let enc_wire_len = orig_enc.tls_serialized_len();
            let orig_sig_wire_len = orig_leaf.signature().tls_serialized_len();
            let middle_tbs =
                &orig_leaf_bytes[enc_wire_len..orig_leaf_bytes.len() - orig_sig_wire_len];
            let mut forged_leaf_tbs = Vec::new();
            VLBytes::from(vec![0xFFu8; 1568])
                .tls_serialize(&mut forged_leaf_tbs)
                .unwrap();
            forged_leaf_tbs.extend_from_slice(middle_tbs);
            let forged_leaf_sig = sign_mls_label(&solo_signer, "LeafNodeTBS", &forged_leaf_tbs);
            let mut forged_leaf_bytes = forged_leaf_tbs;
            VLBytes::from(forged_leaf_sig)
                .tls_serialize(&mut forged_leaf_bytes)
                .unwrap();
            // Encode 1-element RatchetTree: outer VLBytes([NodeType::leaf (1), present (1), ...]).
            // RFC 9420 §12.4.3.3: `optional<Node> ratchet_tree<V>`, where present=1, NodeType::leaf=1.
            let mut tree_body = Vec::new();
            tree_body.push(1u8); // optional<Node> present
            tree_body.push(1u8); // NodeType::leaf
            tree_body.extend_from_slice(&forged_leaf_bytes);
            let mut forged_tree_bytes = Vec::new();
            VLBytes::from(tree_body)
                .tls_serialize(&mut forged_tree_bytes)
                .unwrap();
            // RFC 9420 §7.8 LeafNodeHashInput for leaf_index = 0, present = 1.
            let mut lnh = Vec::new();
            lnh.push(1u8); // NodeType::leaf
            lnh.extend_from_slice(&0u32.to_be_bytes());
            lnh.push(1u8); // optional<LeafNode> present
            lnh.extend_from_slice(&forged_leaf_bytes);
            let forged_tree_hash = bba_crypto::sha384(&lnh);
            // Patch `tree_hash` inside `solo_gc_bytes`:
            // version(2) + suite(2) + group_id<V> + epoch(8) + tree_hash<V>(1 + 48).
            let orig_th = solo_pg.group_context().tree_hash();
            let th_pos = solo_gc_bytes
                .windows(orig_th.len())
                .position(|w| w == orig_th)
                .expect("locate tree_hash in serialized GroupContext");
            let mut forged_gc_bytes = solo_gc_bytes.clone();
            forged_gc_bytes[th_pos..th_pos + 48].copy_from_slice(&forged_tree_hash);
            let forged_gi = resign_gi(
                &forged_gc_bytes,
                solo_verified_gi.extensions(),
                solo_pg.confirmation_tag(),
                solo_verified_gi.signer(),
            );
            let err = inspect_mls_group_info_with_tree(
                &forged_gi,
                Some(&forged_tree_bytes),
                Some(&erin_expected),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("RatchetTree leaf encryption_key is not a valid HPKE public key"),
                "malformed leaf encryption_key must fail HPKE validation: {err}"
            );
        }

        // l3. Validly signed KeyPackage with malformed `hpke_init_key` fails HPKE validation.
        {
            let kp_raw = erin.2.create_key_package_bytes(false).unwrap();
            let kp_in = match MlsMessageIn::tls_deserialize_exact(&kp_raw)
                .unwrap()
                .extract()
            {
                MlsMessageBodyIn::KeyPackage(kp) => kp,
                other => panic!("expected KeyPackage, got {other:?}"),
            };
            let kp_valid = kp_in
                .validate(solo_prov.crypto(), openmls::prelude::ProtocolVersion::Mls10)
                .unwrap();
            let orig_init = kp_valid.hpke_init_key().as_slice();
            let mut tbs = Vec::new();
            openmls::prelude::ProtocolVersion::Mls10
                .tls_serialize(&mut tbs)
                .unwrap();
            kp_valid.ciphersuite().tls_serialize(&mut tbs).unwrap();
            VLBytes::from(vec![0xFFu8; 1568])
                .tls_serialize(&mut tbs)
                .unwrap();
            kp_valid.leaf_node().tls_serialize(&mut tbs).unwrap();
            kp_valid.extensions().tls_serialize(&mut tbs).unwrap();
            assert_eq!(orig_init.len(), 1568);
            let sig = sign_mls_label(&solo_signer, "KeyPackageTBS", &tbs);
            let mut forged_kp = Vec::new();
            forged_kp.extend_from_slice(&0x0001u16.to_be_bytes()); // ProtocolVersion::Mls10
            forged_kp.extend_from_slice(&0x0005u16.to_be_bytes()); // WireFormat::MlsKeyPackage
            forged_kp.extend_from_slice(&tbs);
            VLBytes::from(sig).tls_serialize(&mut forged_kp).unwrap();
            let err = inspect_mls_key_package(&forged_kp).unwrap_err().to_string();
            assert!(
                err.contains("KeyPackage hpke_init_key is not a valid HPKE public key"),
                "malformed KeyPackage init_key must fail HPKE validation: {err}"
            );
        }

        // l4. External Commit proposal allowlist:
        //     - `GroupContextExtensions` is refused at External Commit construction (RFC 9420
        //       disallows inline `GroupContextExtensions` in External Commits) AND refused by
        //       `inspect_and_verify_external_commit` (both OpenMLS `process_message` and the
        //       exhaustive server-side proposal allowlist).
        //     - An RFC 9420-valid External Commit carrying a `PreSharedKey` proposal (which
        //       OpenMLS permits in External Commits) is rejected by the server-side exhaustive
        //       proposal allowlist.
        {
            let joiner_signer = RootIdentity::generate().unwrap();
            let joiner_client = MlsAgentClient::new_bound(99_001, 99_101, &joiner_signer).unwrap();
            let joiner_expected = ExpectedMlsDeviceIdentity {
                agent_id: 99_001,
                device_id: 99_101,
                device_signing_pubkey: joiner_signer.public_key_bytes().to_vec(),
            };
            let empty_gc_exts =
                serde_json::to_value(Extensions::<openmls::prelude::GroupContext>::empty())
                    .unwrap();
            let gce_inner: GroupContextExtensionProposal =
                serde_json::from_value(serde_json::json!({ "extensions": empty_gc_exts })).unwrap();
            let gce_proposal = Proposal::GroupContextExtensions(Box::new(gce_inner));
            let prov_j = LibcruxMlsProvider::new().unwrap();
            joiner_client.sig_keys.store(prov_j.storage()).unwrap();
            let signer_j = joiner_client.sig_keys.signer(prov_j.crypto());
            let vgi_j = match MlsMessageIn::tls_deserialize_exact(&solo_gi)
                .unwrap()
                .extract()
            {
                MlsMessageBodyIn::GroupInfo(gi) => gi,
                other => panic!("expected GroupInfo, got {other:?}"),
            };
            let rt_j = RatchetTreeIn::tls_deserialize_exact(&solo_tree).unwrap();
            let gce_build_err = MlsGroup::external_commit_builder()
                .with_config(
                    MlsGroupJoinConfig::builder()
                        .use_ratchet_tree_extension(false)
                        .build(),
                )
                .with_ratchet_tree(rt_j)
                .build_group(&prov_j, vgi_j, joiner_client.credential_with_key.clone())
                .unwrap()
                .add_proposal(gce_proposal)
                .load_psks(prov_j.storage())
                .unwrap()
                .create_group_info(true)
                .use_ratchet_tree_extension(false)
                .build(prov_j.rand(), prov_j.crypto(), &signer_j, |_| true)
                .unwrap_err();
            assert!(
                format!("{gce_build_err:?}").contains("InvalidInlineProposals"),
                "OpenMLS must reject inline GroupContextExtensions in External Commits: {gce_build_err:?}"
            );

            // Now build a real RFC 9420-valid External Commit carrying an inline PSK proposal
            // and prove `inspect_and_verify_external_commit` rejects it via the strict allowlist!
            use openmls::prelude::{ExternalPsk, PreSharedKeyId, PreSharedKeyProposal, Psk};
            let prov_p = LibcruxMlsProvider::new().unwrap();
            joiner_client.sig_keys.store(prov_p.storage()).unwrap();
            let signer_p = joiner_client.sig_keys.signer(prov_p.crypto());
            let psk_id = PreSharedKeyId::new(
                bba_crypto::BBA_PQ_MLS_CIPHERSUITE,
                prov_p.rand(),
                Psk::External(ExternalPsk::new(b"disallowed-ext-psk".to_vec())),
            )
            .unwrap();
            psk_id.store(&prov_p, &[0xA5u8; 48]).unwrap();
            let vgi_p = match MlsMessageIn::tls_deserialize_exact(&solo_gi)
                .unwrap()
                .extract()
            {
                MlsMessageBodyIn::GroupInfo(gi) => gi,
                other => panic!("expected GroupInfo, got {other:?}"),
            };
            let rt_p = RatchetTreeIn::tls_deserialize_exact(&solo_tree).unwrap();
            let (grp_p, bundle_p) = MlsGroup::external_commit_builder()
                .with_config(
                    MlsGroupJoinConfig::builder()
                        .use_ratchet_tree_extension(false)
                        .build(),
                )
                .with_ratchet_tree(rt_p)
                .build_group(&prov_p, vgi_p, joiner_client.credential_with_key.clone())
                .unwrap()
                .add_psk_proposal(PreSharedKeyProposal::new(psk_id))
                .load_psks(prov_p.storage())
                .unwrap()
                .create_group_info(true)
                .use_ratchet_tree_extension(false)
                .build(prov_p.rand(), prov_p.crypto(), &signer_p, |_| true)
                .unwrap()
                .finalize(&prov_p)
                .unwrap();
            let ext_commit_raw = bundle_p.commit().tls_serialize_detached().unwrap();
            let new_gi_raw = grp_p
                .export_group_info(prov_p.crypto(), &signer_p, false)
                .unwrap()
                .tls_serialize_detached()
                .unwrap();
            let new_rt_raw = grp_p
                .export_ratchet_tree()
                .tls_serialize_detached()
                .unwrap();
            let err = inspect_and_verify_external_commit(
                &solo_gi,
                Some(&solo_tree),
                &ext_commit_raw,
                &new_gi_raw,
                Some(&new_rt_raw),
                &joiner_expected,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("External Commit contains disallowed proposal type: PreSharedKey"),
                "External Commit smuggling PreSharedKey must be rejected by allowlist: {err}"
            );
        }
    }
}

/// Verifies that a malicious co-admin or 1:1 DM peer cannot poison a PQ-MLS group via
/// `Proposal::GroupContextExtensions` (`Extension::RequiredCapabilities`) to permanently brick
/// future evictions, revoked-device removals, or PCS key rotations:
/// - `merge_verified_commit_bytes` and `merge_commit_bytes` both reject `GroupContextExtensions`
///   commits via BBA's strict `queued_proposals()` allowlist.
/// - `inspect_mls_group_info_with_tree` (server DS + CLI GroupInfo check),
///   `stage_external_commit_bytes`, and `join_from_welcome_bytes` all reject any group carrying
///   non-empty `GroupContext` extensions.
/// - After rejecting the poisoned commit, the honest SysOp cleanly evicts the malicious peer.
#[test]
fn rejects_group_context_extensions_required_capabilities_poisoning_across_commits_group_info_and_welcome()
 {
    use bba_crypto::BBA_PQ_MLS_CIPHERSUITE;
    use openmls::prelude::*;

    let sysop_id = (30_001u64, 40_001u64);
    let coadmin_id = (30_002u64, 40_002u64);
    let observer_id = (30_003u64, 40_003u64);
    let victim_id = (30_004u64, 40_004u64);

    let sysop_root = RootIdentity::generate().unwrap();
    let coadmin_root = RootIdentity::generate().unwrap();
    let observer_root = RootIdentity::generate().unwrap();
    let victim_root = RootIdentity::generate().unwrap();

    let mut registry: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    registry.insert(sysop_id, sysop_root.public_key_bytes().to_vec());
    registry.insert(coadmin_id, coadmin_root.public_key_bytes().to_vec());
    registry.insert(observer_id, observer_root.public_key_bytes().to_vec());
    registry.insert(victim_id, victim_root.public_key_bytes().to_vec());
    let resolve = |agt: u64, dev: u64| registry.get(&(agt, dev)).cloned();

    let mut sysop = MlsAgentClient::new_bound(sysop_id.0, sysop_id.1, &sysop_root).unwrap();
    let coadmin = MlsAgentClient::new_bound(coadmin_id.0, coadmin_id.1, &coadmin_root).unwrap();
    let mut observer =
        MlsAgentClient::new_bound(observer_id.0, observer_id.1, &observer_root).unwrap();
    let mut victim = MlsAgentClient::new_bound(victim_id.0, victim_id.1, &victim_root).unwrap();

    // Build a raw OpenMLS provider holding the malicious co-admin's genuine bound BBA credential
    // so it can craft an unapproved `Proposal::GroupContextExtensions` (`RequiredCapabilities`)
    // commit, GroupInfo, and Welcome directly.
    let coadmin_prov = bba_crypto::BbaMlsProvider::new().unwrap();
    coadmin.sig_keys.store(coadmin_prov.storage()).unwrap();
    let coadmin_signer = coadmin.sig_keys.signer(coadmin_prov.crypto());
    let coadmin_caps = Capabilities::new(
        None,
        Some(&[BBA_PQ_MLS_CIPHERSUITE]),
        None,
        Some(&[ProposalType::Custom(0xFFFF)]),
        Some(&[CredentialType::Basic, CredentialType::X509]),
    );
    let coadmin_kp = KeyPackage::builder()
        .leaf_node_capabilities(coadmin_caps)
        .build(
            BBA_PQ_MLS_CIPHERSUITE,
            &coadmin_prov,
            &coadmin_signer,
            coadmin.credential_with_key.clone(),
        )
        .unwrap();
    let coadmin_kp_bytes = MlsMessageOut::from(coadmin_kp.key_package().clone())
        .tls_serialize_detached()
        .unwrap();

    let mut sysop_grp = sysop.create_group_for_ds().unwrap();
    let coadmin_expected = ExpectedMlsDeviceIdentity {
        agent_id: coadmin_id.0,
        device_id: coadmin_id.1,
        device_signing_pubkey: coadmin_root.public_key_bytes().to_vec(),
    };
    let observer_kp_bytes = observer.create_key_package_bytes(false).unwrap();
    let observer_expected = ExpectedMlsDeviceIdentity {
        agent_id: observer_id.0,
        device_id: observer_id.1,
        device_signing_pubkey: observer_root.public_key_bytes().to_vec(),
    };
    let add_coadmin = sysop
        .stage_add_members_from_key_package_bytes(
            &mut sysop_grp,
            &[
                (&coadmin_kp_bytes, &coadmin_expected),
                (&observer_kp_bytes, &observer_expected),
            ],
        )
        .unwrap();
    sysop.merge_pending_commit(&mut sysop_grp).unwrap();

    // Observer joins from the same Welcome so `merge_commit_bytes` can be tested on an unconsumed
    // handshake ratchet alongside `sysop_grp`'s `merge_verified_commit_bytes` check.
    let mut observer_grp = observer
        .join_from_welcome_bytes(
            &add_coadmin.welcome_bytes,
            Some(&add_coadmin.ratchet_tree_bytes),
            resolve,
        )
        .unwrap()
        .into_group()
        .unwrap();

    // Malicious co-admin joins from the SysOp's Welcome.
    let welcome_msg = MlsMessageIn::tls_deserialize_exact(&add_coadmin.welcome_bytes).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome_msg.extract() else {
        panic!("expected Welcome");
    };
    let tree_in = RatchetTreeIn::tls_deserialize_exact(&add_coadmin.ratchet_tree_bytes).unwrap();
    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(false)
        .max_past_epochs(0)
        .build();
    let mut coadmin_grp =
        StagedWelcome::new_from_welcome(&coadmin_prov, &join_cfg, welcome, Some(tree_in))
            .unwrap()
            .into_group(&coadmin_prov)
            .unwrap();

    // Malicious co-admin commits `GroupContextExtensions(RequiredCapabilities([Custom(0xFFFF)], [X509]))`!
    let poison_ext: Extensions<openmls::prelude::GroupContext> = Extensions::single(
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[],
            &[ProposalType::Custom(0xFFFF)],
            &[CredentialType::X509],
        )),
    )
    .unwrap();
    let (poison_commit_msg, _poison_welcome_opt, _poison_gi_opt) = coadmin_grp
        .update_group_context_extensions(&coadmin_prov, poison_ext, &coadmin_signer)
        .unwrap();
    coadmin_grp.merge_pending_commit(&coadmin_prov).unwrap();
    let poison_commit_bytes = poison_commit_msg.tls_serialize_detached().unwrap();

    // 1. Both `merge_verified_commit_bytes` and `merge_commit_bytes` MUST reject the poisoned commit!
    let err_verified = sysop
        .merge_verified_commit_bytes(
            &mut sysop_grp,
            &poison_commit_bytes,
            &ExpectedMlsCommitTransition {
                committer_agent_id: coadmin_id.0,
                committer_device_id: coadmin_id.1,
                allowed_add_agents: Vec::new(),
                allowed_remove_agents: Vec::new(),
                allowed_remove_device: None,
            },
            resolve,
        )
        .unwrap_err()
        .to_string();
    assert!(
        err_verified.contains("disallowed proposal type"),
        "merge_verified_commit_bytes must reject GroupContextExtensions: {err_verified}"
    );
    let err_plain = observer
        .merge_commit_bytes(&mut observer_grp, &poison_commit_bytes, resolve)
        .unwrap_err()
        .to_string();
    assert!(
        err_plain.contains("disallowed proposal type"),
        "merge_commit_bytes must reject GroupContextExtensions: {err_plain}"
    );

    // 2. Server DS / CLI `inspect_mls_group_info_with_tree` MUST reject the poisoned `GroupInfo`!
    //    (With incompatible leaves like `sysop`, OpenMLS itself fails `LeafNodeValidation`.)
    let poison_gi_bytes = coadmin_grp
        .export_group_info(coadmin_prov.crypto(), &coadmin_signer, false)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let poison_tree_bytes = coadmin_grp
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    assert!(
        inspect_mls_group_info_with_tree(&poison_gi_bytes, Some(&poison_tree_bytes), None).is_err(),
        "inspect_mls_group_info_with_tree must reject incompatible RequiredCapabilities GroupInfo"
    );

    // 3. Even when every leaf satisfies a `GroupContext` extension (so OpenMLS validation passes),
    //    `inspect_mls_group_info_with_tree`, `join_from_welcome_bytes`, and
    //    `stage_external_commit_bytes` MUST all reject non-empty `GroupContext` extensions!
    let solo_poison_ext: Extensions<openmls::prelude::GroupContext> =
        Extensions::single(Extension::RequiredCapabilities(
            RequiredCapabilitiesExtension::new(&[], &[], &[CredentialType::Basic]),
        ))
        .unwrap();
    let poisoned_solo_cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(BBA_PQ_MLS_CIPHERSUITE)
        .use_ratchet_tree_extension(false)
        .max_past_epochs(0)
        .with_group_context_extensions(solo_poison_ext)
        .build();
    let mut poisoned_solo = MlsGroup::new(
        &coadmin_prov,
        &coadmin_signer,
        &poisoned_solo_cfg,
        coadmin.credential_with_key.clone(),
    )
    .unwrap();
    let victim_kp_bytes = victim.create_key_package_bytes(false).unwrap();
    let MlsMessageBodyIn::KeyPackage(victim_kp_in) =
        MlsMessageIn::tls_deserialize_exact(&victim_kp_bytes)
            .unwrap()
            .extract()
    else {
        panic!("expected KeyPackage");
    };
    let victim_kp = victim_kp_in
        .validate(coadmin_prov.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let (_add_msg, poisoned_welcome_msg, _gi_opt) = poisoned_solo
        .add_members(&coadmin_prov, &coadmin_signer, &[victim_kp])
        .unwrap();
    poisoned_solo.merge_pending_commit(&coadmin_prov).unwrap();
    let poisoned_welcome_bytes = poisoned_welcome_msg.tls_serialize_detached().unwrap();
    let poisoned_solo_gi = poisoned_solo
        .export_group_info(coadmin_prov.crypto(), &coadmin_signer, false)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let poisoned_solo_tree = poisoned_solo
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();

    let err_solo_gi =
        inspect_mls_group_info_with_tree(&poisoned_solo_gi, Some(&poisoned_solo_tree), None)
            .unwrap_err()
            .to_string();
    assert!(
        err_solo_gi.contains("GroupContext extensions are forbidden"),
        "inspect_mls_group_info_with_tree must reject GroupContext extensions: {err_solo_gi}"
    );

    let err_welcome = match victim.join_from_welcome_bytes(
        &poisoned_welcome_bytes,
        Some(&poisoned_solo_tree),
        resolve,
    ) {
        Ok(_) => panic!("join_from_welcome_bytes must reject GroupContext extensions"),
        Err(e) => e.to_string(),
    };
    assert!(
        err_welcome.contains("Welcome GroupContext extensions are forbidden"),
        "join_from_welcome_bytes must reject GroupContext extensions: {err_welcome}"
    );
    let err_ext = match victim.stage_external_commit_bytes(
        &poisoned_solo_gi,
        Some(&poisoned_solo_tree),
        resolve,
    ) {
        Ok(_) => panic!("stage_external_commit_bytes must reject GroupContext extensions"),
        Err(e) => e.to_string(),
    };
    assert!(
        err_ext.contains("External Commit GroupContext extensions are forbidden"),
        "stage_external_commit_bytes must reject GroupContext extensions: {err_ext}"
    );

    // 4. Because both SysOp and observer rejected the poisoned commit, SysOp can still evict the
    //    malicious co-admin cleanly and observer merges the legitimate Remove commit!
    let remove_coadmin = sysop
        .stage_remove_device_leaves_bytes(&mut sysop_grp, &[(coadmin_id.0, coadmin_id.1)])
        .unwrap();
    sysop.merge_pending_commit(&mut sysop_grp).unwrap();
    observer
        .merge_commit_bytes(&mut observer_grp, &remove_coadmin.commit_bytes, resolve)
        .unwrap();
    assert_eq!(sysop_grp.members().count(), 2);
    assert_eq!(observer_grp.members().count(), 2);
}

#[test]
fn expired_existing_leaf_lifetime_never_freezes_group_info_external_commit_welcome_or_remove() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let sysop_id = (40_001u64, 50_001u64);
    let short_id = (40_002u64, 50_002u64);
    let ext_id = (40_003u64, 50_003u64);
    let late_id = (40_004u64, 50_004u64);

    let sysop_root = RootIdentity::generate().unwrap();
    let short_root = RootIdentity::generate().unwrap();
    let ext_root = RootIdentity::generate().unwrap();
    let late_root = RootIdentity::generate().unwrap();

    let mut registry: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    registry.insert(sysop_id, sysop_root.public_key_bytes().to_vec());
    registry.insert(short_id, short_root.public_key_bytes().to_vec());
    registry.insert(ext_id, ext_root.public_key_bytes().to_vec());
    registry.insert(late_id, late_root.public_key_bytes().to_vec());
    let resolve = |agt: u64, dev: u64| registry.get(&(agt, dev)).cloned();

    let mut sysop = MlsAgentClient::new_bound(sysop_id.0, sysop_id.1, &sysop_root).unwrap();
    let mut short_member = MlsAgentClient::new_bound(short_id.0, short_id.1, &short_root).unwrap();
    let mut ext_joiner = MlsAgentClient::new_bound(ext_id.0, ext_id.1, &ext_root).unwrap();
    let mut late_member = MlsAgentClient::new_bound(late_id.0, late_id.1, &late_root).unwrap();

    // 1. Add `short_member` with a short KeyPackage lifetime window while valid now. Create the
    //    group before sampling `now_secs` and leave a multi-second margin so sub-second truncation
    //    and CPU load can never let `stage_add_members` + `join_from_welcome` straddle `not_after`.
    let mut sysop_grp = sysop.create_group_for_ds().unwrap();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let short_not_after = now_secs + 5;
    let short_kp_bytes = short_member
        .create_key_package_with_lifetime_bytes(false, now_secs.saturating_sub(5), short_not_after)
        .unwrap();
    let short_expected = ExpectedMlsDeviceIdentity {
        agent_id: short_id.0,
        device_id: short_id.1,
        device_signing_pubkey: short_root.public_key_bytes().to_vec(),
    };
    inspect_mls_key_package(&short_kp_bytes).unwrap();

    let add_short = sysop
        .stage_add_members_from_key_package_bytes(
            &mut sysop_grp,
            &[(&short_kp_bytes, &short_expected)],
        )
        .unwrap();
    sysop.merge_pending_commit(&mut sysop_grp).unwrap();
    let mut short_grp = short_member
        .join_from_welcome_bytes(
            &add_short.welcome_bytes,
            Some(&add_short.ratchet_tree_bytes),
            resolve,
        )
        .unwrap()
        .into_group()
        .unwrap();

    // 2. Wait until `short_member`'s leaf KeyPackage lifetime (`not_after = short_not_after`) has
    //    genuinely expired against wall-clock time!
    let (_wait_tx, wait_rx) = std::sync::mpsc::channel::<()>();
    loop {
        let cur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if cur > short_not_after {
            break;
        }
        let _ = wait_rx.recv_timeout(Duration::from_millis(150));
    }

    // Negative control: an ALREADY-EXPIRED fresh KeyPackage MUST still be refused at upload AND Add!
    assert!(
        inspect_mls_key_package(&short_kp_bytes).is_err(),
        "expired KeyPackage must still be refused at upload inspection"
    );
    assert!(
        sysop
            .stage_add_members_from_key_package_bytes(
                &mut sysop_grp,
                &[(&short_kp_bytes, &short_expected)],
            )
            .is_err(),
        "expired KeyPackage must still be refused when staging Add"
    );

    // 3. Server DS `GroupInfo` inspection (`PUT /mls/group-info`) MUST still succeed with the
    //    expired pre-existing leaf in the ratchet tree!
    let (gi_e1, tree_e1) = sysop.export_group_info_and_tree_bytes(&sysop_grp).unwrap();
    let sysop_expected = ExpectedMlsDeviceIdentity {
        agent_id: sysop_id.0,
        device_id: sysop_id.1,
        device_signing_pubkey: sysop_root.public_key_bytes().to_vec(),
    };
    let meta_e1 = inspect_mls_group_info_with_tree(&gi_e1, Some(&tree_e1), Some(&sysop_expected))
        .expect("GroupInfo verification must succeed even when an existing leaf lifetime expired");
    assert_eq!(meta_e1.epoch, 1);

    // 4. Client External Commit + server DS `inspect_and_verify_external_commit` + existing member
    //    merge MUST ALL succeed while `short_member`'s leaf lifetime is expired!
    let staged_ext = ext_joiner
        .stage_external_commit_bytes(&gi_e1, Some(&tree_e1), resolve)
        .expect("stage_external_commit_bytes must succeed despite expired existing leaf");
    let ext_expected = ExpectedMlsDeviceIdentity {
        agent_id: ext_id.0,
        device_id: ext_id.1,
        device_signing_pubkey: ext_root.public_key_bytes().to_vec(),
    };
    let verified_ext = inspect_and_verify_external_commit(
        &gi_e1,
        Some(&tree_e1),
        &staged_ext.commit_bytes,
        &staged_ext.group_info_bytes,
        Some(&staged_ext.ratchet_tree_bytes),
        &ext_expected,
    )
    .expect("server External Commit verification must succeed despite expired existing leaf");
    assert_eq!(verified_ext.new_epoch, 2);
    let ext_commit_bytes = staged_ext.commit_bytes.clone();
    let mut ext_grp = ext_joiner
        .promote_staged_external_commit(staged_ext)
        .unwrap();
    sysop
        .merge_verified_commit_bytes(
            &mut sysop_grp,
            &ext_commit_bytes,
            &ExpectedMlsCommitTransition {
                committer_agent_id: ext_id.0,
                committer_device_id: ext_id.1,
                allowed_add_agents: vec![ext_id.0],
                allowed_remove_agents: Vec::new(),
                allowed_remove_device: None,
            },
            resolve,
        )
        .expect("sysop merge_verified_commit_bytes must succeed despite expired existing leaf");
    short_member
        .merge_commit_bytes(&mut short_grp, &ext_commit_bytes, resolve)
        .expect("member merge_commit_bytes must succeed despite expired existing leaf");

    // 5. Admin Add + Welcome join for `late_member` MUST still succeed while `short_member`'s
    //    leaf lifetime is expired!
    let late_kp_bytes = late_member.create_key_package_bytes(false).unwrap();
    let late_expected = ExpectedMlsDeviceIdentity {
        agent_id: late_id.0,
        device_id: late_id.1,
        device_signing_pubkey: late_root.public_key_bytes().to_vec(),
    };
    let add_late = sysop
        .stage_add_members_from_key_package_bytes(
            &mut sysop_grp,
            &[(&late_kp_bytes, &late_expected)],
        )
        .expect("stage Add must succeed with fresh KeyPackage despite expired existing leaf");
    sysop.merge_pending_commit(&mut sysop_grp).unwrap();
    let _meta_e3 = inspect_mls_group_info_with_tree(
        &add_late.group_info_bytes,
        Some(&add_late.ratchet_tree_bytes),
        Some(&sysop_expected),
    )
    .expect("post-Add GroupInfo must verify despite expired existing leaf");
    let mut late_grp = late_member
        .join_from_welcome_bytes(
            &add_late.welcome_bytes,
            Some(&add_late.ratchet_tree_bytes),
            resolve,
        )
        .expect("Welcome join must succeed despite expired existing leaf")
        .into_group()
        .unwrap();
    ext_joiner
        .merge_commit_bytes(&mut ext_grp, &add_late.commit_bytes, resolve)
        .unwrap();
    short_member
        .merge_commit_bytes(&mut short_grp, &add_late.commit_bytes, resolve)
        .unwrap();

    // 6. Admin Remove of `short_member` (or another member) MUST still succeed cleanly!
    let remove_short = sysop
        .stage_remove_device_leaves_bytes(&mut sysop_grp, &[(short_id.0, short_id.1)])
        .expect("stage Remove must succeed despite expired existing leaf");
    sysop.merge_pending_commit(&mut sysop_grp).unwrap();
    ext_joiner
        .merge_commit_bytes(&mut ext_grp, &remove_short.commit_bytes, resolve)
        .unwrap();
    late_member
        .merge_commit_bytes(&mut late_grp, &remove_short.commit_bytes, resolve)
        .unwrap();
    assert_eq!(sysop_grp.members().count(), 3);
    assert_eq!(ext_grp.members().count(), 3);
    assert_eq!(late_grp.members().count(), 3);

    // 7. Regression check: receivers, joiners, AND DS new-leaf lifetime verification MUST STILL
    //    reject a hostile Add commit that forces an ALREADY-EXPIRED KeyPackage via
    //    `commit_builder().leaf_node_lifetime_policy(Skip)`, while still accepting an offline
    //    member catching up via `merge_verified_commit_bytes_at(commit_time)` on a KeyPackage
    //    that was live when committed!
    use openmls::group::LeafNodeLifetimePolicy;
    use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
    use openmls::prelude::*;

    let hostile_id = (90_005u64, 91_005u64);
    let victim_id = (90_006u64, 91_006u64);
    let hostile_root = RootIdentity::generate().unwrap();
    let victim_root = RootIdentity::generate().unwrap();
    registry.insert(hostile_id, hostile_root.public_key_bytes().to_vec());
    registry.insert(victim_id, victim_root.public_key_bytes().to_vec());
    let resolve2 = |agt: u64, dev: u64| registry.get(&(agt, dev)).cloned();
    let hostile_client =
        MlsAgentClient::new_bound(hostile_id.0, hostile_id.1, &hostile_root).unwrap();
    let mut victim = MlsAgentClient::new_bound(victim_id.0, victim_id.1, &victim_root).unwrap();

    // Join `hostile_admin` using a raw `BbaMlsProvider` so it can bypass `bba-crypto` sender
    // checks and call `commit_builder().leaf_node_lifetime_policy(Skip)` directly.
    let hostile_prov = bba_crypto::BbaMlsProvider::new().unwrap();
    hostile_client
        .sig_keys
        .store(hostile_prov.storage())
        .unwrap();
    let hostile_signer = hostile_client.sig_keys.signer(hostile_prov.crypto());
    let hostile_kp = KeyPackage::builder()
        .build(
            bba_crypto::BBA_PQ_MLS_CIPHERSUITE,
            &hostile_prov,
            &hostile_signer,
            hostile_client.credential_with_key.clone(),
        )
        .unwrap();
    let hostile_kp_bytes = MlsMessageOut::from(hostile_kp.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    let hostile_expected = ExpectedMlsDeviceIdentity {
        agent_id: hostile_id.0,
        device_id: hostile_id.1,
        device_signing_pubkey: hostile_root.public_key_bytes().to_vec(),
    };
    let add_hostile = sysop
        .stage_add_members_from_key_package_bytes(
            &mut sysop_grp,
            &[(&hostile_kp_bytes, &hostile_expected)],
        )
        .unwrap();
    sysop.merge_pending_commit(&mut sysop_grp).unwrap();
    ext_joiner
        .merge_commit_bytes(&mut ext_grp, &add_hostile.commit_bytes, resolve2)
        .unwrap();
    late_member
        .merge_commit_bytes(&mut late_grp, &add_hostile.commit_bytes, resolve2)
        .unwrap();
    let welcome_msg = match MlsMessageIn::tls_deserialize_exact(&add_hostile.welcome_bytes)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::Welcome(w) => w,
        other => panic!("expected Welcome, got {other:?}"),
    };
    let tree_in =
        openmls::treesync::RatchetTreeIn::tls_deserialize_exact(&add_hostile.ratchet_tree_bytes)
            .unwrap();
    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(false)
        .max_past_epochs(0)
        .build();
    let mut hostile_grp = StagedWelcome::build_from_welcome(&hostile_prov, &join_cfg, welcome_msg)
        .unwrap()
        .with_ratchet_tree(tree_in)
        .build()
        .unwrap()
        .into_group(&hostile_prov)
        .unwrap();

    let cur_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expired_not_before = cur_secs.saturating_sub(3600);
    let expired_not_after = cur_secs.saturating_sub(60);
    let expired_kp_bytes = victim
        .create_key_package_with_lifetime_bytes(false, expired_not_before, expired_not_after)
        .unwrap();
    let kp_in = match MlsMessageIn::tls_deserialize_exact(&expired_kp_bytes)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        other => panic!("expected KeyPackage, got {other:?}"),
    };
    let kp_verified = kp_in
        .validate_with_lifetime_policy(
            hostile_prov.crypto(),
            ProtocolVersion::Mls10,
            LeafNodeLifetimePolicy::Skip,
        )
        .unwrap();
    let bundle = hostile_grp
        .commit_builder()
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
        .propose_adds([kp_verified])
        .load_psks(hostile_prov.storage())
        .unwrap()
        .create_group_info(true)
        .use_ratchet_tree_extension(false)
        .build(
            hostile_prov.rand(),
            hostile_prov.crypto(),
            &hostile_signer,
            |_| true,
        )
        .unwrap()
        .stage_commit(&hostile_prov)
        .unwrap();
    let hostile_commit_bytes = bundle.commit().tls_serialize_detached().unwrap();
    let hostile_welcome_bytes = bundle
        .to_welcome_msg()
        .expect("welcome")
        .tls_serialize_detached()
        .unwrap();
    let hostile_gi_bytes = MlsMessageOut::from(bundle.group_info().expect("gi").clone())
        .tls_serialize_detached()
        .unwrap();
    hostile_grp.merge_pending_commit(&hostile_prov).unwrap();
    let hostile_tree_bytes = hostile_grp
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();

    // 7a. Receivers MUST reject the expired-KeyPackage Add at current wall-clock time!
    let hostile_tx = ExpectedMlsCommitTransition {
        committer_agent_id: hostile_id.0,
        committer_device_id: hostile_id.1,
        allowed_add_agents: vec![victim_id.0],
        allowed_remove_agents: Vec::new(),
        allowed_remove_device: None,
    };
    let err_verified = ext_joiner
        .merge_verified_commit_bytes(&mut ext_grp, &hostile_commit_bytes, &hostile_tx, resolve2)
        .expect_err(
            "receiver merge_verified_commit_bytes MUST reject an Add with an expired KeyPackage",
        );
    assert!(
        err_verified.to_string().contains("Lifetime")
            || err_verified.to_string().contains("Expired")
            || err_verified.to_string().contains("InvalidLeafNodeLifetime"),
        "expected lifetime error, got: {err_verified}"
    );
    let err_merge = late_member
        .merge_commit_bytes(&mut late_grp, &hostile_commit_bytes, resolve2)
        .expect_err("receiver merge_commit_bytes MUST reject an Add with an expired KeyPackage");
    assert!(
        err_merge.to_string().contains("Lifetime")
            || err_merge.to_string().contains("Expired")
            || err_merge.to_string().contains("InvalidLeafNodeLifetime"),
        "expected lifetime error, got: {err_merge}"
    );
    // 7b. Joiner MUST reject a Welcome addressed to its own expired KeyPackage at current time!
    let err_welcome = match victim.join_from_welcome_bytes(
        &hostile_welcome_bytes,
        Some(&hostile_tree_bytes),
        resolve2,
    ) {
        Ok(_) => {
            panic!(
                "join_from_welcome_bytes MUST reject a Welcome whose matched KeyPackage is expired"
            )
        }
        Err(e) => e,
    };
    assert!(
        err_welcome.to_string().contains("lifetime") || err_welcome.to_string().contains("Expired"),
        "expected KeyPackage lifetime error, got: {err_welcome}"
    );
    // 7c. DS new-leaf lifetime verification MUST reject the newly added expired leaf, while
    //     accepting pre-existing expired leaves (`meta_e1` had `short_member` already in tree)!
    let hostile_meta = inspect_mls_group_info_with_tree(
        &hostile_gi_bytes,
        Some(&hostile_tree_bytes),
        Some(&hostile_expected),
    )
    .unwrap();
    let err_ds = bba_crypto::verify_new_mls_tree_leaf_lifetimes_at(
        &[sysop_id, ext_id, late_id, hostile_id],
        &hostile_meta.member_leaf_credentials,
        cur_secs,
    )
    .expect_err("DS new-leaf lifetime check MUST reject a newly added expired KeyPackage leaf");
    assert!(
        err_ds.to_string().contains("expired"),
        "expected DS expired error, got: {err_ds}"
    );
    assert!(
        bba_crypto::verify_new_mls_tree_leaf_lifetimes_at(
            &[sysop_id, short_id],
            &meta_e1.member_leaf_credentials,
            cur_secs,
        )
        .is_ok(),
        "DS new-leaf lifetime check MUST allow pre-existing expired leaves to remain in tree"
    );

    // 7d. Offline catch-up: `merge_verified_commit_bytes_at` and `join_from_welcome_bytes_at`
    //     SUCCEED when validated against a historical commit/welcome timestamp when the
    //     KeyPackage WAS valid!
    let valid_at_secs = expired_not_before + 60;
    ext_joiner
        .merge_verified_commit_bytes_at(
            &mut ext_grp,
            &hostile_commit_bytes,
            &hostile_tx,
            valid_at_secs,
            resolve2,
            |_, _| false,
        )
        .expect("historical catch-up with VerifyAt(commit_secs) must succeed");
    let _victim_grp = victim
        .join_from_welcome_bytes_at(
            &hostile_welcome_bytes,
            Some(&hostile_tree_bytes),
            Some(valid_at_secs),
            resolve2,
        )
        .expect("offline Welcome join validated at welcome_created_at_secs must succeed")
        .into_group()
        .unwrap();
}

#[test]
fn welcome_expected_group_id_mismatch_refuses_before_join_or_key_package_burn() {
    let mut registry: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    let mut clients: Vec<(u64, u64, MlsAgentClient)> = Vec::with_capacity(2);
    for i in 1u64..=2 {
        let agent_id = 70_000 + i;
        let device_id = 80_000 + i;
        let signer = RootIdentity::generate().unwrap();
        registry.insert((agent_id, device_id), signer.public_key_bytes().to_vec());
        let client = MlsAgentClient::new_bound(agent_id, device_id, &signer).unwrap();
        clients.push((agent_id, device_id, client));
    }
    let resolve = |agt: u64, dev: u64| registry.get(&(agt, dev)).cloned();

    let mut iter = clients.into_iter();
    let (_alice_agt, _alice_dev, mut alice) = iter.next().unwrap();
    let (bob_agt, bob_dev, mut bob) = iter.next().unwrap();
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_agt,
        device_id: bob_dev,
        device_signing_pubkey: registry[&(bob_agt, bob_dev)].clone(),
    };

    // Alice creates two distinct groups (`gid_a` and `gid_b`) and adds Bob ONLY to `gid_a`
    // using a single-use KeyPackage.
    let mut group_a = alice.create_group_for_ds().unwrap();
    let gid_a = group_a.group_id().as_slice().to_vec();
    let group_b = alice.create_group_for_ds().unwrap();
    let gid_b = group_b.group_id().as_slice().to_vec();
    assert_ne!(gid_a, gid_b);

    let bob_kp = bob.create_key_package_bytes(false).unwrap();
    let staged = alice
        .stage_add_members_from_key_package_bytes(&mut group_a, &[(&bob_kp, &bob_expected)])
        .unwrap();
    alice.merge_pending_commit(&mut group_a).unwrap();

    // 1. Misrouted Welcome claiming to belong to `gid_b` MUST fail BEFORE joining `gid_a`
    //    and WITHOUT burning Bob's single-use KeyPackage.
    let mismatch_err = match bob.join_from_welcome_bytes_for_group_at(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        &gid_b,
        None,
        resolve,
    ) {
        Ok(_) => panic!("Welcome with mismatched expected_group_id must be rejected"),
        Err(err) => err,
    };
    assert!(
        mismatch_err.to_string().contains("group_id"),
        "expected group_id mismatch error, got: {mismatch_err}"
    );
    assert!(
        bob.load_group(&gid_a).unwrap().is_none(),
        "rejected misrouted Welcome must not create group_a state"
    );
    assert!(
        bob.load_group(&gid_b).unwrap().is_none(),
        "rejected misrouted Welcome must not create group_b state"
    );

    // 2. Retrying the exact same Welcome with the authentic `gid_a` MUST succeed, proving
    //    the single-use KeyPackage was preserved before rejection.
    let mut bob_group_a = bob
        .join_from_welcome_bytes_for_group_at(
            &staged.welcome_bytes,
            Some(&staged.ratchet_tree_bytes),
            &gid_a,
            None,
            resolve,
        )
        .expect("single-use KeyPackage must survive misrouted Welcome rejection")
        .into_group()
        .unwrap();
    assert_eq!(bob_group_a.group_id().as_slice(), gid_a.as_slice());
    assert_eq!(bob_group_a.epoch().as_u64(), 1);

    // 3. Authenticated Welcome-receipt fast path MUST STILL enforce `expected_group_id` so a
    //    replayed Welcome cannot spoof `AlreadyJoined` for a different channel's `group_id`.
    let receipt_mismatch = bob.join_from_welcome_bytes_for_group_at(
        &staged.welcome_bytes,
        Some(&staged.ratchet_tree_bytes),
        &gid_b,
        None,
        resolve,
    );
    assert!(
        receipt_mismatch.is_err(),
        "Welcome receipt fast path must reject mismatched expected_group_id"
    );

    // 4. A join that replaces an older state MUST also refuse mismatched `expected_group_id`
    //    before mutating or replacing Bob's live `group_a` state.
    let bob_kp_2 = bob.create_key_package_bytes(false).unwrap();
    let mut group_c = alice.create_group_for_ds().unwrap();
    let gid_c = group_c.group_id().as_slice().to_vec();
    let staged_c = alice
        .stage_add_members_from_key_package_bytes(&mut group_c, &[(&bob_kp_2, &bob_expected)])
        .unwrap();
    alice.merge_pending_commit(&mut group_c).unwrap();
    let rejoin_mismatch = bob.stage_welcome(
        &ReceivedWelcome {
            welcome_bytes: &staged_c.welcome_bytes,
            ratchet_tree_bytes: Some(&staged_c.ratchet_tree_bytes),
            expected_group_id: Some(&gid_a),
            replaces_older_state: true,
            ..Default::default()
        },
        resolve,
    );
    assert!(
        rejoin_mismatch.is_err(),
        "a join that replaces an older state must reject mismatched expected_group_id"
    );
    assert!(
        bob.load_group(&gid_c).unwrap().is_none(),
        "rejected misrouted rejoin Welcome must not create group_c state"
    );

    // Bob's existing `group_a` state remains intact and decrypts Alice's epoch-1 traffic.
    let ct = alice
        .encrypt_application_bytes(&mut group_a, b"group_a intact after mismatch refusal")
        .unwrap();
    let pt = bob
        .decrypt_application_bytes(&mut bob_group_a, &ct)
        .unwrap();
    assert_eq!(pt, b"group_a intact after mismatch refusal");
}

#[test]
fn member_commit_public_wire_format_and_server_verification() {
    use bba_crypto::BbaMlsProvider;
    use openmls::prelude::{
        Extension, Extensions, GroupId, MlsGroup, MlsGroupJoinConfig, MlsMessageOut,
        OpenMlsProvider as _, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
        PURE_PLAINTEXT_WIRE_FORMAT_POLICY, RequiredCapabilitiesExtension,
    };
    use openmls_basic_credential::SignatureKeyPair;

    let alice_aid = 51_001u64;
    let alice_did = 61_001u64;
    let bob_aid = 51_002u64;
    let bob_did = 61_002u64;
    let carol_aid = 51_003u64;
    let carol_did = 61_003u64;
    let dave_aid = 51_004u64;
    let dave_did = 61_004u64;

    let alice_signer = RootIdentity::generate().unwrap();
    let bob_signer = RootIdentity::generate().unwrap();
    let carol_signer = RootIdentity::generate().unwrap();
    let dave_signer = RootIdentity::generate().unwrap();

    let alice_expected = ExpectedMlsDeviceIdentity {
        agent_id: alice_aid,
        device_id: alice_did,
        device_signing_pubkey: alice_signer.public_key_bytes().to_vec(),
    };
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_aid,
        device_id: bob_did,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };
    let carol_expected = ExpectedMlsDeviceIdentity {
        agent_id: carol_aid,
        device_id: carol_did,
        device_signing_pubkey: carol_signer.public_key_bytes().to_vec(),
    };
    let dave_expected = ExpectedMlsDeviceIdentity {
        agent_id: dave_aid,
        device_id: dave_did,
        device_signing_pubkey: dave_signer.public_key_bytes().to_vec(),
    };

    let mut registry: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    registry.insert(
        (alice_aid, alice_did),
        alice_expected.device_signing_pubkey.clone(),
    );
    registry.insert(
        (bob_aid, bob_did),
        bob_expected.device_signing_pubkey.clone(),
    );
    registry.insert(
        (carol_aid, carol_did),
        carol_expected.device_signing_pubkey.clone(),
    );
    registry.insert(
        (dave_aid, dave_did),
        dave_expected.device_signing_pubkey.clone(),
    );
    let resolve = |aid: u64, did: u64| registry.get(&(aid, did)).cloned();

    let mut alice = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer).unwrap();
    let mut bob = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer).unwrap();
    let mut carol = MlsAgentClient::new_bound(carol_aid, carol_did, &carol_signer).unwrap();
    let dave = MlsAgentClient::new_bound(dave_aid, dave_did, &dave_signer).unwrap();

    // 1. New DS group uses PURE_PLAINTEXT_WIRE_FORMAT_POLICY: Commits/Proposals are
    //    PublicMessage, while Application messages stay encrypted PrivateMessage (wire format 0x0002).
    let mut alice_grp = alice.create_group_for_ds().unwrap();
    assert_eq!(
        alice_grp.configuration().wire_format_policy(),
        PURE_PLAINTEXT_WIRE_FORMAT_POLICY
    );
    let gid = alice_grp.group_id().as_slice().to_vec();
    let (gi0, tree0) = alice.export_group_info_and_tree_bytes(&alice_grp).unwrap();
    let expected_parent0_join_state = inspect_mls_group_info_state_sha384(&gi0).unwrap();

    let bob_kp = bob.create_key_package_bytes(false).unwrap();
    let add_bob = alice
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&bob_kp, &bob_expected)])
        .unwrap();
    let add_bob_meta = inspect_mls_commit_message(&add_bob.commit_bytes).unwrap();
    assert!(
        add_bob_meta.is_public,
        "member Add commit must be emitted as PublicMessage"
    );

    // 2. `inspect_and_verify_member_commit` accepts honest Add commit (epoch 0 -> 1).
    let v1 = inspect_and_verify_member_commit(
        &gi0,
        Some(&tree0),
        &add_bob.commit_bytes,
        &add_bob.group_info_bytes,
        Some(&add_bob.ratchet_tree_bytes),
        &alice_expected,
    )
    .unwrap();
    assert_eq!(v1.group_id, gid);
    assert_eq!(v1.epoch, 0);
    assert_eq!(v1.new_epoch, 1);
    assert_eq!(v1.parent_join_state_sha384, expected_parent0_join_state);
    assert_eq!(v1.added_devices, vec![(bob_aid, bob_did)]);
    assert!(v1.removed_devices.is_empty());
    assert_eq!(v1.new_leaf_count, 2);
    assert!(v1.new_member_devices.contains(&(alice_aid, alice_did)));
    assert!(v1.new_member_devices.contains(&(bob_aid, bob_did)));
    verify_mls_tree_leaves_credentials(&v1.new_member_leaf_credentials, resolve).unwrap();

    // Negative: wrong expected_committer rejected!
    assert!(
        inspect_and_verify_member_commit(
            &gi0,
            Some(&tree0),
            &add_bob.commit_bytes,
            &add_bob.group_info_bytes,
            Some(&add_bob.ratchet_tree_bytes),
            &bob_expected,
        )
        .is_err(),
        "member commit verified against wrong committer identity must fail"
    );

    alice.merge_pending_commit(&mut alice_grp).unwrap();
    let mut bob_grp = bob
        .join_from_welcome_bytes_for_group_at(
            &add_bob.welcome_bytes,
            Some(&add_bob.ratchet_tree_bytes),
            &gid,
            None,
            resolve,
        )
        .unwrap()
        .into_group()
        .unwrap();
    assert_eq!(
        bob_grp.configuration().wire_format_policy(),
        PURE_PLAINTEXT_WIRE_FORMAT_POLICY
    );

    // Application messages MUST still be 100% encrypted PrivateMessage (wire_format == 0x0002)!
    let app_ct = alice
        .encrypt_application_bytes(&mut alice_grp, b"secret-app-payload")
        .unwrap();
    assert_eq!(
        &app_ct[0..4],
        &[0x00, 0x01, 0x00, 0x02],
        "Application messages must always remain encrypted PrivateMessage (0x0002)"
    );
    assert_eq!(
        bob.decrypt_application_bytes(&mut bob_grp, &app_ct)
            .unwrap(),
        b"secret-app-payload"
    );

    let (gi1, tree1) = alice.export_group_info_and_tree_bytes(&alice_grp).unwrap();

    // 3. Forged/mismatched `new_gi` + `new_tree` (e.g., from a rival epoch 1->2 commit adding Dave
    //    instead of Carol) MUST be rejected on GroupContext / ConfirmationTag mismatch!
    let carol_kp = carol.create_key_package_bytes(false).unwrap();
    let dave_kp = dave.create_key_package_bytes(false).unwrap();
    let add_dave = alice
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&dave_kp, &dave_expected)])
        .unwrap();
    alice.clear_pending_commit(&mut alice_grp).unwrap();
    let add_carol = alice
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&carol_kp, &carol_expected)])
        .unwrap();
    let mismatch_gi_err = inspect_and_verify_member_commit(
        &gi1,
        Some(&tree1),
        &add_carol.commit_bytes,
        &add_dave.group_info_bytes,
        Some(&add_dave.ratchet_tree_bytes),
        &alice_expected,
    )
    .unwrap_err()
    .to_string();
    assert!(
        mismatch_gi_err.contains("GroupContext") || mismatch_gi_err.contains("ConfirmationTag"),
        "pairing Carol's commit with Dave's valid GroupInfo must fail: {mismatch_gi_err}"
    );
    // Wrong parent epoch (`gi0` instead of `gi1`) MUST also fail!
    assert!(
        inspect_and_verify_member_commit(
            &gi0,
            Some(&tree0),
            &add_carol.commit_bytes,
            &add_carol.group_info_bytes,
            Some(&add_carol.ratchet_tree_bytes),
            &alice_expected,
        )
        .is_err(),
        "commit at epoch 1 checked against epoch 0 GroupInfo must fail"
    );
    // Honest pairing succeeds!
    let v2 = inspect_and_verify_member_commit(
        &gi1,
        Some(&tree1),
        &add_carol.commit_bytes,
        &add_carol.group_info_bytes,
        Some(&add_carol.ratchet_tree_bytes),
        &alice_expected,
    )
    .unwrap();
    assert_eq!(v2.new_epoch, 2);
    assert_eq!(v2.added_devices, vec![(carol_aid, carol_did)]);
    assert!(v2.removed_devices.is_empty());

    // Negative: External Commit (`Sender::NewMemberCommit`) rejected by `inspect_and_verify_member_commit`!
    let ext_dave = dave
        .stage_external_commit_bytes(&gi1, Some(&tree1), resolve)
        .unwrap();
    let ext_err = inspect_and_verify_member_commit(
        &gi1,
        Some(&tree1),
        &ext_dave.commit_bytes,
        &ext_dave.group_info_bytes,
        Some(&ext_dave.ratchet_tree_bytes),
        &dave_expected,
    )
    .unwrap_err()
    .to_string();
    assert!(
        ext_err.contains("sender Member"),
        "External Commit must be rejected by inspect_and_verify_member_commit: {ext_err}"
    );

    alice.merge_pending_commit(&mut alice_grp).unwrap();
    bob.merge_verified_commit_bytes(
        &mut bob_grp,
        &add_carol.commit_bytes,
        &ExpectedMlsCommitTransition {
            committer_agent_id: alice_aid,
            committer_device_id: alice_did,
            allowed_add_agents: vec![carol_aid],
            allowed_remove_agents: Vec::new(),
            allowed_remove_device: None,
        },
        resolve,
    )
    .unwrap();
    let mut carol_grp = carol
        .join_from_welcome_bytes_for_group_at(
            &add_carol.welcome_bytes,
            Some(&add_carol.ratchet_tree_bytes),
            &gid,
            None,
            resolve,
        )
        .unwrap()
        .into_group()
        .unwrap();
    let (gi2, tree2) = alice.export_group_info_and_tree_bytes(&alice_grp).unwrap();

    // 4. Disallowed proposal type (`GroupContextExtensions` in a real signed member `PublicMessage(Commit)`)
    //    MUST be rejected by `inspect_and_verify_member_commit`!
    let alice_snap_ep2 = alice.export_snapshot().unwrap();
    {
        let grp_snap = alice_snap_ep2
            .groups
            .iter()
            .find(|g| g.group_id == gid)
            .unwrap();
        let eph_prov = BbaMlsProvider::from_entries(grp_snap.entries.clone()).unwrap();
        let mut eph_grp = MlsGroup::load(eph_prov.storage(), &GroupId::from_slice(&gid))
            .unwrap()
            .unwrap();
        let sig_keys =
            SignatureKeyPair::tls_deserialize_exact(&alice_snap_ep2.sig_keys_bytes).unwrap();
        let mls_signer = sig_keys.signer(eph_prov.crypto());
        let gce_exts = Extensions::single(Extension::RequiredCapabilities(
            RequiredCapabilitiesExtension::default(),
        ))
        .unwrap();
        let gce_bundle = eph_grp
            .commit_builder()
            .propose_group_context_extensions(gce_exts)
            .unwrap()
            .load_psks(eph_prov.storage())
            .unwrap()
            .create_group_info(true)
            .use_ratchet_tree_extension(false)
            .build(eph_prov.rand(), eph_prov.crypto(), &mls_signer, |_| true)
            .unwrap()
            .stage_commit(&eph_prov)
            .unwrap();
        let gce_commit_bytes = gce_bundle.commit().tls_serialize_detached().unwrap();
        let gce_gi_bytes = MlsMessageOut::from(gce_bundle.group_info().unwrap().clone())
            .tls_serialize_detached()
            .unwrap();
        let gce_tree_bytes = eph_grp
            .pending_commit()
            .unwrap()
            .export_ratchet_tree(eph_prov.crypto(), eph_grp.export_ratchet_tree())
            .unwrap()
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        let gce_err = inspect_and_verify_member_commit(
            &gi2,
            Some(&tree2),
            &gce_commit_bytes,
            &gce_gi_bytes,
            Some(&gce_tree_bytes),
            &alice_expected,
        )
        .unwrap_err()
        .to_string();
        assert!(
            gce_err.contains("disallowed proposal type"),
            "GroupContextExtensions member commit must be rejected: {gce_err}"
        );
    }

    // 5. `PrivateMessage(Commit)` is rejected by both server-side verification and
    //    `PURE_PLAINTEXT_WIRE_FORMAT_POLICY` peers.
    {
        let grp_snap = alice_snap_ep2
            .groups
            .iter()
            .find(|g| g.group_id == gid)
            .unwrap();
        let leg_prov = BbaMlsProvider::from_entries(grp_snap.entries.clone()).unwrap();
        let mut leg_grp = MlsGroup::load(leg_prov.storage(), &GroupId::from_slice(&gid))
            .unwrap()
            .unwrap();
        let legacy_cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(false)
            .max_past_epochs(0)
            .build();
        leg_grp
            .set_configuration(leg_prov.storage(), &legacy_cfg)
            .unwrap();
        let sig_keys =
            SignatureKeyPair::tls_deserialize_exact(&alice_snap_ep2.sig_keys_bytes).unwrap();
        let mls_signer = sig_keys.signer(leg_prov.crypto());
        let priv_bundle = leg_grp
            .commit_builder()
            .load_psks(leg_prov.storage())
            .unwrap()
            .create_group_info(true)
            .use_ratchet_tree_extension(false)
            .build(leg_prov.rand(), leg_prov.crypto(), &mls_signer, |_| true)
            .unwrap()
            .stage_commit(&leg_prov)
            .unwrap();
        let priv_commit_bytes = priv_bundle.commit().tls_serialize_detached().unwrap();
        let priv_gi_bytes = MlsMessageOut::from(priv_bundle.group_info().unwrap().clone())
            .tls_serialize_detached()
            .unwrap();
        let priv_tree_bytes = leg_grp
            .pending_commit()
            .unwrap()
            .export_ratchet_tree(leg_prov.crypto(), leg_grp.export_ratchet_tree())
            .unwrap()
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        assert!(
            !inspect_mls_commit_message(&priv_commit_bytes)
                .unwrap()
                .is_public,
            "PURE_CIPHERTEXT commit must serialize as PrivateMessage"
        );
        let priv_err = inspect_and_verify_member_commit(
            &gi2,
            Some(&tree2),
            &priv_commit_bytes,
            &priv_gi_bytes,
            Some(&priv_tree_bytes),
            &alice_expected,
        )
        .unwrap_err()
        .to_string();
        assert!(
            priv_err.contains("PublicMessage") && priv_err.contains("PrivateMessage"),
            "inspect_and_verify_member_commit must reject PrivateMessage commit: {priv_err}"
        );

        // `PURE_PLAINTEXT_WIRE_FORMAT_POLICY` peer rejects `PrivateMessage(Commit)` fail-closed.
        let carol_err = carol
            .merge_verified_commit_bytes(
                &mut carol_grp,
                &priv_commit_bytes,
                &ExpectedMlsCommitTransition {
                    committer_agent_id: alice_aid,
                    committer_device_id: alice_did,
                    allowed_add_agents: Vec::new(),
                    allowed_remove_agents: Vec::new(),
                    allowed_remove_device: None,
                },
                resolve,
            )
            .unwrap_err()
            .to_string();
        assert!(
            carol_err.contains("IncompatibleWireFormat") || carol_err.contains("wire format"),
            "PURE_PLAINTEXT peer must reject PrivateMessage commit: {carol_err}"
        );
        assert_eq!(carol_grp.epoch().as_u64(), 2);
    }

    // 6. Honest `Remove` commit (epoch 2 -> 3) AND Update-only PCS rotation commit (epoch 3 -> 4).
    let rem_carol = alice
        .stage_remove_device_leaves_bytes(&mut alice_grp, &[(carol_aid, carol_did)])
        .unwrap();
    let v3 = inspect_and_verify_member_commit(
        &gi2,
        Some(&tree2),
        &rem_carol.commit_bytes,
        &rem_carol.group_info_bytes,
        Some(&rem_carol.ratchet_tree_bytes),
        &alice_expected,
    )
    .unwrap();
    assert_eq!(v3.epoch, 2);
    assert_eq!(v3.new_epoch, 3);
    assert!(v3.added_devices.is_empty());
    assert_eq!(v3.removed_devices, vec![(carol_aid, carol_did)]);
    assert_eq!(v3.new_leaf_count, 2);
    assert!(!v3.new_member_devices.contains(&(carol_aid, carol_did)));
    alice.merge_pending_commit(&mut alice_grp).unwrap();
    bob.merge_verified_commit_bytes(
        &mut bob_grp,
        &rem_carol.commit_bytes,
        &ExpectedMlsCommitTransition {
            committer_agent_id: alice_aid,
            committer_device_id: alice_did,
            allowed_add_agents: Vec::new(),
            allowed_remove_agents: vec![carol_aid],
            allowed_remove_device: None,
        },
        resolve,
    )
    .unwrap();
    let (gi3, tree3) = alice.export_group_info_and_tree_bytes(&alice_grp).unwrap();

    let pcs_update = alice
        .stage_remove_device_leaves_bytes(&mut alice_grp, &[])
        .unwrap();
    let v4 = inspect_and_verify_member_commit(
        &gi3,
        Some(&tree3),
        &pcs_update.commit_bytes,
        &pcs_update.group_info_bytes,
        Some(&pcs_update.ratchet_tree_bytes),
        &alice_expected,
    )
    .unwrap();
    assert_eq!(v4.epoch, 3);
    assert_eq!(v4.new_epoch, 4);
    assert!(v4.added_devices.is_empty());
    assert!(v4.removed_devices.is_empty());
    assert_eq!(v4.new_leaf_count, 2);
    alice.merge_pending_commit(&mut alice_grp).unwrap();
    bob.merge_verified_commit_bytes(
        &mut bob_grp,
        &pcs_update.commit_bytes,
        &ExpectedMlsCommitTransition {
            committer_agent_id: alice_aid,
            committer_device_id: alice_did,
            allowed_add_agents: Vec::new(),
            allowed_remove_agents: Vec::new(),
            allowed_remove_device: None,
        },
        resolve,
    )
    .unwrap();
    assert_eq!(bob_grp.epoch().as_u64(), 4);

    // 7. Epoch 4 -> 5 `PublicMessage(Commit)` merge, encrypted epoch-5 application message, and
    //    oversized `commit_raw` (> 4 MiB) fail-closed size cap before TLS deserialization.
    {
        let (gi4, tree4) = alice.export_group_info_and_tree_bytes(&alice_grp).unwrap();

        // Alice commits epoch 4 -> 5 as `PublicMessage(Commit)` and sends an epoch-5 message.
        let pub_commit_ep5 = alice
            .stage_remove_device_leaves_bytes(&mut alice_grp, &[])
            .unwrap();
        let v5 = inspect_and_verify_member_commit(
            &gi4,
            Some(&tree4),
            &pub_commit_ep5.commit_bytes,
            &pub_commit_ep5.group_info_bytes,
            Some(&pub_commit_ep5.ratchet_tree_bytes),
            &alice_expected,
        )
        .unwrap();
        assert_eq!(v5.new_epoch, 5);
        alice.merge_pending_commit(&mut alice_grp).unwrap();
        let ep5_app_ct = alice
            .encrypt_application_bytes(&mut alice_grp, b"epoch-5 message")
            .unwrap();

        bob.merge_verified_commit_bytes(
            &mut bob_grp,
            &pub_commit_ep5.commit_bytes,
            &ExpectedMlsCommitTransition {
                committer_agent_id: alice_aid,
                committer_device_id: alice_did,
                allowed_add_agents: Vec::new(),
                allowed_remove_agents: Vec::new(),
                allowed_remove_device: None,
            },
            resolve,
        )
        .unwrap();
        assert_eq!(bob_grp.epoch().as_u64(), 5);
        let decrypted_ep5 = bob
            .decrypt_application_bytes(&mut bob_grp, &ep5_app_ct)
            .unwrap();
        assert_eq!(decrypted_ep5, b"epoch-5 message");

        // Oversized `commit_raw` (> 4 MiB) fails closed before TLS deserialization across member,
        // generic commit, and external commit inspection entry points.
        assert_eq!(MAX_MLS_GROUP_COMMIT_BYTES, 4 * 1024 * 1024);
        assert_eq!(MAX_MLS_MEMBER_COMMIT_BYTES, MAX_MLS_GROUP_COMMIT_BYTES);
        let oversized = vec![0u8; MAX_MLS_GROUP_COMMIT_BYTES + 1];
        let size_err = inspect_and_verify_member_commit(
            &gi4,
            Some(&tree4),
            &oversized,
            &pub_commit_ep5.group_info_bytes,
            Some(&pub_commit_ep5.ratchet_tree_bytes),
            &alice_expected,
        )
        .unwrap_err()
        .to_string();
        assert!(
            size_err.contains("exceeds maximum size"),
            "oversized member commit must fail closed on size cap: {size_err}"
        );
        assert!(
            bba_crypto::inspect_mls_commit_message(&oversized)
                .unwrap_err()
                .to_string()
                .contains("exceeds maximum size")
        );
        assert!(
            bba_crypto::inspect_mls_external_commit(&oversized)
                .unwrap_err()
                .to_string()
                .contains("exceeds maximum size")
        );
        assert!(
            bba_crypto::inspect_and_verify_external_commit(
                &gi4,
                Some(&tree4),
                &oversized,
                &pub_commit_ep5.group_info_bytes,
                Some(&pub_commit_ep5.ratchet_tree_bytes),
                &alice_expected,
            )
            .unwrap_err()
            .to_string()
            .contains("exceeds maximum size")
        );
    }
}

#[test]
fn lost_mls_state_same_device_external_commit_rejoin_deterministic_and_legacy_random_key() {
    use openmls::prelude::{CredentialWithKey, OpenMlsProvider as _};
    use openmls_basic_credential::SignatureKeyPair;

    let alice_aid = 90_101u64;
    let alice_did = 80_101u64;
    let bob_aid = 90_202u64;
    let bob_did = 80_202u64;

    let alice_signer = RootIdentity::generate().unwrap();
    let bob_signer = RootIdentity::generate().unwrap();
    let mut registry: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    registry.insert(
        (alice_aid, alice_did),
        alice_signer.public_key_bytes().to_vec(),
    );
    registry.insert((bob_aid, bob_did), bob_signer.public_key_bytes().to_vec());
    let resolve = |agt: u64, dev: u64| registry.get(&(agt, dev)).cloned();
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: bob_aid,
        device_id: bob_did,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };

    // Part A: Deterministic HKDF-SHA-384 MLS leaf signature key derivation (`new_bound`).
    // Losing `mls-state.enc` and recreating `MlsAgentClient::new_bound` on the same device
    // produces the exact same MLS leaf signature key so OpenMLS emits its native self-Remove
    // and replaces Bob's leaf in-place without triggering `"duplicate BBA device leaf"`.
    let mut alice = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer).unwrap();
    let mut bob_orig = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer).unwrap();

    let mut alice_grp = alice.create_group_for_ds().unwrap();
    let bob_kp = bob_orig.create_key_package_bytes(false).unwrap();
    let staged_add = alice
        .stage_add_members_from_key_package_bytes(&mut alice_grp, &[(&bob_kp, &bob_expected)])
        .unwrap();
    alice.merge_pending_commit(&mut alice_grp).unwrap();
    let bob_join = bob_orig
        .join_from_welcome_bytes(
            &staged_add.welcome_bytes,
            Some(&staged_add.ratchet_tree_bytes),
            resolve,
        )
        .unwrap();
    let bob_orig_grp = match bob_join {
        bba_crypto::WelcomeJoinOutcome::Joined(g) => g,
        _ => panic!("expected fresh welcome join"),
    };
    assert_eq!(bob_orig_grp.epoch().as_u64(), 1);
    let orig_sig_pk = bob_orig.sig_keys.to_public_vec();
    drop(bob_orig_grp);
    drop(bob_orig); // Simulate total loss/deletion of `~/.bba/mls-state.enc`!

    let mut bob_fresh = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer).unwrap();
    assert_eq!(
        bob_fresh.sig_keys.to_public_vec(),
        orig_sig_pk,
        "recreated MlsAgentClient::new_bound on same device must derive identical MLS signature key"
    );
    let (gi1, tree1) = alice.export_group_info_and_tree_bytes(&alice_grp).unwrap();
    let staged_rejoin = bob_fresh
        .stage_external_commit_bytes(&gi1, Some(&tree1), resolve)
        .unwrap();
    let verified_ext = inspect_and_verify_external_commit(
        &gi1,
        Some(&tree1),
        &staged_rejoin.commit_bytes,
        &staged_rejoin.group_info_bytes,
        Some(&staged_rejoin.ratchet_tree_bytes),
        &bob_expected,
    )
    .expect(
        "server inspector must accept same-device rejoin External Commit without duplicate leaf",
    );
    assert!(
        verified_ext.removed_self_leaf,
        "same-device External Commit must remove prior self leaf"
    );
    assert_eq!(verified_ext.new_member_devices.len(), 2);

    let rejoin_commit_bytes = staged_rejoin.commit_bytes.clone();
    let mut bob_fresh_grp = bob_fresh
        .promote_staged_external_commit(staged_rejoin)
        .unwrap();
    assert_eq!(bob_fresh_grp.epoch().as_u64(), 2);
    alice
        .merge_verified_commit_bytes(
            &mut alice_grp,
            &rejoin_commit_bytes,
            &ExpectedMlsCommitTransition {
                committer_agent_id: bob_aid,
                committer_device_id: bob_did,
                allowed_add_agents: vec![bob_aid],
                allowed_remove_agents: vec![bob_aid],
                allowed_remove_device: None,
            },
            resolve,
        )
        .expect("Alice must merge Bob's same-device External Commit");
    assert_eq!(alice_grp.epoch().as_u64(), 2);
    assert_eq!(alice_grp.members().count(), 2);
    let ct_det = bob_fresh
        .encrypt_application_bytes(&mut bob_fresh_grp, b"back after deterministic rejoin")
        .unwrap();
    let pt_det = alice
        .decrypt_application_bytes(&mut alice_grp, &ct_det)
        .unwrap();
    assert_eq!(pt_det, b"back after deterministic rejoin");

    // Part B: Legacy pre-fix device whose tree leaf used a random MLS signature key (different
    // from the new deterministic key). When `mls-state.enc` is deleted and recreated with
    // `new_bound`, `stage_external_commit_bytes` emits an inline `Remove` proposal targeting the
    // prior `(bob_aid, bob_did)` leaf so `inspect_and_verify_external_commit` accepts the self-
    // resync with zero duplicate BBA device leaves!
    let mut alice_leg = MlsAgentClient::new_bound(alice_aid, alice_did, &alice_signer).unwrap();
    let mut bob_legacy = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer).unwrap();
    // Replace `bob_legacy`'s signature key with a random pre-fix ML-DSA-87 key and matching
    // bound credential so its leaf in the tree has a DIFFERENT `signature_key` than `new_bound`.
    let random_sig = SignatureKeyPair::generate(
        bob_legacy.provider.crypto(),
        bba_crypto::BBA_PQ_MLS_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    random_sig.store(bob_legacy.provider.storage()).unwrap();
    let random_pk = random_sig.to_public_vec();
    let legacy_cred =
        bba_crypto::build_bound_mls_credential_v2(bob_aid, bob_did, &bob_signer, &random_pk)
            .unwrap();
    bob_legacy.sig_keys = random_sig;
    bob_legacy.credential_with_key = CredentialWithKey {
        credential: legacy_cred.into(),
        signature_key: random_pk.clone().into(),
    };

    let mut alice_leg_grp = alice_leg.create_group_for_ds().unwrap();
    let legacy_kp = bob_legacy.create_key_package_bytes(false).unwrap();
    let _staged_leg_add = alice_leg
        .stage_add_members_from_key_package_bytes(
            &mut alice_leg_grp,
            &[(&legacy_kp, &bob_expected)],
        )
        .unwrap();
    alice_leg.merge_pending_commit(&mut alice_leg_grp).unwrap();
    drop(bob_legacy); // Lost pre-fix `mls-state.enc`!

    let bob_new_det = MlsAgentClient::new_bound(bob_aid, bob_did, &bob_signer).unwrap();
    assert_ne!(
        bob_new_det.sig_keys.to_public_vec(),
        random_pk,
        "sanity check: legacy random key must differ from new deterministic key"
    );
    let (gi_l1, tree_l1) = alice_leg
        .export_group_info_and_tree_bytes(&alice_leg_grp)
        .unwrap();
    let leg_err = bob_new_det
        .stage_external_commit_bytes(&gi_l1, Some(&tree_l1), resolve)
        .err()
        .expect("legacy different-key leaf must fail closed with clear CryptoError (no panic)")
        .to_string();
    assert!(
        leg_err.contains("different legacy MLS signature key"),
        "expected actionable legacy-key error message, got: {leg_err}"
    );
}

#[test]
fn local_key_package_inventory_counts_single_use_last_resort_and_expiry() {
    use bba_crypto::WelcomeJoinOutcome;

    let alice_signer = RootIdentity::generate().unwrap();
    let bob_signer = RootIdentity::generate().unwrap();
    let alice_pk = alice_signer.public_key_bytes().to_vec();
    let bob_pk = bob_signer.public_key_bytes().to_vec();

    let mut alice = MlsAgentClient::new_bound(90_001, 90_101, &alice_signer).unwrap();
    let mut bob = MlsAgentClient::new_bound(90_002, 90_102, &bob_signer).unwrap();

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(bob.local_key_package_inventory_at(now_secs), (0, 0, 0));

    let kp_single_1 = bob.create_key_package_bytes(false).unwrap();
    let _kp_single_2 = bob.create_key_package_bytes(false).unwrap();
    let _kp_lr = bob.create_key_package_bytes(true).unwrap();
    assert_eq!(bob.local_key_package_inventory_at(now_secs), (3, 2, 1));
    // Far-future horizon past the 84-day KeyPackage lifetime reports 0 live while total stays 3.
    assert_eq!(
        bob.local_key_package_inventory_at(now_secs + 120 * 86_400),
        (3, 0, 0)
    );

    // Adopting a Welcome created with `kp_single_1` consumes that single-use KeyPackage locally,
    // dropping live single-use from 2 -> 1 while preserving the last-resort KeyPackage.
    let mut alice_grp = alice.create_group_for_ds().unwrap();
    let expected_bob = ExpectedMlsDeviceIdentity {
        agent_id: 90_002,
        device_id: 90_102,
        device_signing_pubkey: bob_pk.clone(),
    };
    let staged = alice
        .stage_add_members_from_key_package_bytes(
            &mut alice_grp,
            &[(kp_single_1.as_slice(), &expected_bob)],
        )
        .unwrap();
    alice.merge_pending_commit(&mut alice_grp).unwrap();
    let (_gi, tree) = alice.export_group_info_and_tree_bytes(&alice_grp).unwrap();
    let joined = bob
        .join_from_welcome_bytes(&staged.welcome_bytes, Some(&tree), |aid, did| {
            match (aid, did) {
                (90_001, 90_101) => Some(alice_pk.clone()),
                (90_002, 90_102) => Some(bob_pk.clone()),
                _ => None,
            }
        })
        .unwrap();
    assert!(matches!(joined, WelcomeJoinOutcome::Joined(_)));
    assert_eq!(bob.local_key_package_inventory_at(now_secs), (2, 1, 1));
}
