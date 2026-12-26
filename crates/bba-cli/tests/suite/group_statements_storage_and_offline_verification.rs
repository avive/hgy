//! Tests for the local per-group signed-statement sidecar (`<grp_id>.statements.enc`), pure
//! offline statement evaluation (`apply_group_statements`), and the single member-commit staging
//! entry point that attaches this device's `DeviceProof`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use bba_cli::group_statements::{
    GroupStatementsInForce, StatementRejection, apply_group_statements,
    build_member_commit_carried_parts, local_device_proof, stage_member_add_commit,
    stage_member_remove_or_update_commit,
};
use bba_cli::keystore::{KeptDeviceCertificate, LocalKeystoreState};
use bba_cli::mls_state::{
    GroupStatementsRecord, GroupStatementsStore, HINT_GROUP_STATEMENTS_CORRUPT,
    HINT_GROUP_STATEMENTS_NEWER_VERSION, HKDF_SALT_GROUP_STATEMENTS_V1, MAGIC_GROUP_STATEMENTS_V1,
    MAX_GROUP_STATEMENTS_FILE_BYTES,
};
use bba_crypto::{
    AgentIdentity, DeviceKeyHashes, DeviceProof, ExpectedMlsDeviceIdentity, GroupAdminRole,
    GroupJoinRule, GroupRoles, JoinSetting, MlsAgentClient, MlsPart, MlsParts, PROTOCOL_VERSION,
    RootIdentity, SigningDevice, aes256_gcm_seal, derive_external_store_key_fingerprint,
    derive_external_store_subkey, inspect_and_verify_member_commit,
    inspect_mls_group_info_with_tree, sha384,
};
use bba_proto::{
    CipherSuiteId, DeviceCertificateDto, IdKind, WIRE_RIGHT_MANAGE_SPACES, b64_encode,
    format_typed_id,
};
use serde::Serialize;

struct CertifiedAgent {
    agent_id: u64,
    device_id: u64,
    identity: AgentIdentity,
    device_signer: RootIdentity,
    proof: DeviceProof,
}

impl CertifiedAgent {
    fn new(agent_id: u64, device_id: u64) -> Self {
        let root = RootIdentity::generate().unwrap();
        let device_signer = RootIdentity::generate().unwrap();
        let hpke_pubkey = [0x42u8; 32];
        let keys = DeviceKeyHashes::of_keys(
            device_signer.public_key_bytes(),
            CipherSuiteId::HpkeXwingChaCha20Poly1305,
            &hpke_pubkey,
        );
        let cert = root.certify_device_keys(&keys).unwrap();
        let identity = AgentIdentity::of(agent_id, root.public_key_bytes());
        let proof = DeviceProof {
            device: SigningDevice {
                agent_id,
                device_id,
            },
            signing_pubkey: device_signer.public_key_bytes().to_vec(),
            hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
            hpke_pubkey_sha384: sha384(&hpke_pubkey),
            root_pubkey: root.public_key_bytes().to_vec(),
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            certificate: cert,
        };
        proof.verify(&identity).unwrap();
        Self {
            agent_id,
            device_id,
            identity,
            device_signer,
            proof,
        }
    }

    fn sign_roles(
        &self,
        group_id: u64,
        number: u64,
        marked: bool,
        admins: Vec<GroupAdminRole>,
    ) -> bba_crypto::SignedGroupStatement {
        GroupRoles {
            group_id,
            number,
            marked,
            owner: self.identity,
            signer_device_id: self.device_id,
            admins,
            community_rule: None,
        }
        .sign(&self.device_signer)
        .unwrap()
    }

    fn sign_join_rule(
        &self,
        group_id: u64,
        number: u64,
        setting: JoinSetting,
    ) -> bba_crypto::SignedGroupStatement {
        GroupJoinRule {
            group_id,
            number,
            signer: SigningDevice {
                agent_id: self.agent_id,
                device_id: self.device_id,
            },
            setting,
            links: Vec::new(),
        }
        .sign(&self.device_signer)
        .unwrap()
    }
}

fn make_keystore(agent_id: u64, device_id: u64, certify: bool) -> LocalKeystoreState {
    let mut ks = LocalKeystoreState::generate("dev").unwrap();
    ks.agent_id = Some(format_typed_id(IdKind::Agent, agent_id));
    ks.device_id = Some(format_typed_id(IdKind::Device, device_id));
    if certify {
        let signer = ks.device_signer().unwrap();
        let keys = DeviceKeyHashes::of_keys(
            signer.public_key_bytes(),
            ks.device.hpke_suite,
            &ks.device.hpke_public_key,
        );
        let sig = ks
            .root_identity()
            .unwrap()
            .certify_device_keys(&keys)
            .unwrap();
        ks.set_device_certificate(KeptDeviceCertificate {
            certificate: DeviceCertificateDto {
                signature_b64: b64_encode(&sig),
                ..Default::default()
            },
            on_server: true,
        });
    }
    ks
}

fn unique_test_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("bba-cli-{label}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn group_statements_file_round_trips_and_fails_closed_on_damage_or_limits() {
    let tmp = unique_test_dir("group-statements-store");
    let mls_state_path = tmp.join("mls-state.enc");
    let agent_id = format_typed_id(IdKind::Agent, 100);
    let device_id = format_typed_id(IdKind::Device, 200);
    let grp_a_raw = 301u64;
    let grp_a = format_typed_id(IdKind::Channel, grp_a_raw);
    let grp_b = format_typed_id(IdKind::Channel, 302);
    let store_key = [0x5Au8; 32];

    let store = GroupStatementsStore::new(
        &mls_state_path,
        &agent_id,
        &device_id,
        "https://hyperground.net",
        store_key,
    )
    .unwrap();

    // Missing file returns Ok(None).
    assert!(store.read(&grp_a).unwrap().is_none());

    // A file holding only `next_check_at_ms` (empty statements, no pending numbers) is valid for
    // groups without statements yet and for ordinary members.
    let time_only = GroupStatementsRecord {
        next_check_at_ms: 1_750_000_000_000,
        ..GroupStatementsRecord::default()
    };
    store.write(&grp_a, &time_only).unwrap();
    let loaded_time_only = store
        .read(&grp_a)
        .unwrap()
        .expect("time-only file must exist");
    assert_eq!(loaded_time_only.to_record(), time_only);
    assert!(loaded_time_only.statements_bytes.is_empty());
    assert_eq!(loaded_time_only.last_accepted_join_rule_number, 0);
    assert_eq!(loaded_time_only.pending_local_roles_number, None);
    assert_eq!(loaded_time_only.pending_local_join_rule_number, None);
    assert_eq!(loaded_time_only.next_check_at_ms, 1_750_000_000_000);
    let decoded_empty = GroupStatementsInForce::decode_verified(
        grp_a_raw,
        None,
        &loaded_time_only.statements_bytes,
        loaded_time_only.last_accepted_join_rule_number,
    )
    .unwrap();
    assert_eq!(decoded_empty, GroupStatementsInForce::default());

    // Build verified statements and round-trip through disk.
    let owner = CertifiedAgent::new(100, 200);
    let parts = MlsParts(vec![
        MlsPart::Roles(owner.sign_roles(grp_a_raw, 1, false, Vec::new())),
        MlsPart::JoinRule(owner.sign_join_rule(grp_a_raw, 1, JoinSetting::InviteOnly)),
        MlsPart::DeviceProof(owner.proof.clone()),
    ]);
    let applied = apply_group_statements(
        grp_a_raw,
        &GroupStatementsInForce::default(),
        Some(&owner.identity),
        &parts,
    );
    assert!(applied.roles_updated && applied.join_rule_updated);
    let encoded = applied.in_force.encode_for_storage().unwrap();

    store
        .write(
            &grp_a,
            &GroupStatementsRecord {
                statements_bytes: encoded.clone(),
                last_accepted_join_rule_number: applied.in_force.highest_join_rule_number(),
                pending_local_roles_number: Some(2),
                pending_local_join_rule_number: Some(3),
                next_check_at_ms: 1_750_003_600_000,
            },
        )
        .unwrap();
    let loaded = store.read(&grp_a).unwrap().expect("file must exist");
    assert_eq!(loaded.statements_bytes, encoded);
    assert_eq!(loaded.last_accepted_join_rule_number, 1);
    assert_eq!(loaded.pending_local_roles_number, Some(2));
    assert_eq!(loaded.pending_local_join_rule_number, Some(3));
    assert_eq!(loaded.next_check_at_ms, 1_750_003_600_000);
    let decoded = GroupStatementsInForce::decode_verified(
        grp_a_raw,
        Some(&owner.identity),
        &loaded.statements_bytes,
        loaded.last_accepted_join_rule_number,
    )
    .unwrap();
    assert_eq!(decoded, applied.in_force);

    // Tampering with ciphertext fails closed (never silently returns Ok(None)).
    let path_a = store.path(&grp_a).unwrap();
    let mut tampered = std::fs::read(&path_a).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    std::fs::write(&path_a, &tampered).unwrap();
    let err = store.read(&grp_a).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_STATEMENTS_CORRUPT));

    // Truncated file fails closed.
    std::fs::write(&path_a, b"BBAGST01short").unwrap();
    let err = store.read(&grp_a).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_STATEMENTS_CORRUPT));

    // Oversized file (> 256 KiB) fails closed.
    let oversized = vec![0x11u8; (MAX_GROUP_STATEMENTS_FILE_BYTES as usize) + 1];
    std::fs::write(&path_a, &oversized).unwrap();
    let err = store.read(&grp_a).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_STATEMENTS_CORRUPT));

    // Restore valid file, then test cross-group copy (AAD/subkey mismatch) fails closed.
    store
        .write(
            &grp_a,
            &GroupStatementsRecord {
                statements_bytes: encoded.clone(),
                last_accepted_join_rule_number: 1,
                ..GroupStatementsRecord::default()
            },
        )
        .unwrap();
    let raw_a = std::fs::read(&path_a).unwrap();
    let path_b = store.path(&grp_b).unwrap();
    std::fs::write(&path_b, &raw_a).unwrap();
    let err = store.read(&grp_b).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_STATEMENTS_CORRUPT));
    let _ = std::fs::remove_file(&path_b);

    // Different store key (wrong key fingerprint) fails closed rather than returning Ok(None).
    let other_store = GroupStatementsStore::new(
        &mls_state_path,
        &agent_id,
        &device_id,
        "https://hyperground.net",
        [0xA5u8; 32],
    )
    .unwrap();
    let err = other_store.read(&grp_a).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_STATEMENTS_CORRUPT));

    // Newer schema version fails closed with a dedicated hint and clear message.
    #[derive(Serialize)]
    struct FutureStatementsFile {
        schema_version: u16,
        agent_id: String,
    }
    let future_raw = seal_group_statements_for_test(
        &store_key,
        &agent_id,
        &device_id,
        "https://hyperground.net",
        &grp_a,
        &FutureStatementsFile {
            schema_version: 99,
            agent_id: agent_id.clone(),
        },
    );
    std::fs::write(&path_a, &future_raw).unwrap();
    let err = store.read(&grp_a).unwrap_err();
    assert_eq!(
        err.hint.as_deref(),
        Some(HINT_GROUP_STATEMENTS_NEWER_VERSION)
    );
    assert!(err.message.contains("newer hgy"), "{}", err.message);

    // Symlink at target path fails closed.
    #[cfg(unix)]
    {
        store.delete(&grp_a).unwrap();
        let target = tmp.join("outside.txt");
        std::fs::write(&target, b"not-a-store-file").unwrap();
        std::os::unix::fs::symlink(&target, &path_a).unwrap();
        let err = store.read(&grp_a).unwrap_err();
        assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_STATEMENTS_CORRUPT));
        std::fs::remove_file(&path_a).unwrap();
    }

    // Write valid again and delete cleanly.
    store
        .write(
            &grp_a,
            &GroupStatementsRecord {
                statements_bytes: encoded,
                last_accepted_join_rule_number: 1,
                ..GroupStatementsRecord::default()
            },
        )
        .unwrap();
    assert!(store.read(&grp_a).unwrap().is_some());
    store.delete(&grp_a).unwrap();
    assert!(store.read(&grp_a).unwrap().is_none());
    let _ = std::fs::remove_dir_all(&tmp);
}

fn seal_group_statements_for_test<T: Serialize>(
    store_key: &[u8; 32],
    agent_id: &str,
    device_id: &str,
    trusted_origin: &str,
    group_id: &str,
    value: &T,
) -> Vec<u8> {
    let key_fp =
        derive_external_store_key_fingerprint(store_key, agent_id, device_id, trusted_origin)
            .unwrap();
    let info = format!("{agent_id}\0{device_id}\0{trusted_origin}\0{group_id}");
    let subkey =
        derive_external_store_subkey(store_key, HKDF_SALT_GROUP_STATEMENTS_V1, info.as_bytes())
            .unwrap();
    let mut aad = Vec::new();
    aad.extend_from_slice(b"bba-mls-group-statements-v1:");
    aad.extend_from_slice(group_id.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(&key_fp);
    let plain = postcard::to_allocvec(value).unwrap();
    let (nonce, ct) = aes256_gcm_seal(&subkey, &aad, &plain).unwrap();
    let mut out = Vec::with_capacity(8 + key_fp.len() + nonce.len() + ct.len());
    out.extend_from_slice(MAGIC_GROUP_STATEMENTS_V1);
    out.extend_from_slice(&key_fp);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

fn assert_persists_and_reloads_identically(
    store: &GroupStatementsStore,
    grp_typed: &str,
    grp_raw: u64,
    known_owner: Option<&AgentIdentity>,
    state: &GroupStatementsInForce,
) -> GroupStatementsInForce {
    let encoded = state.encode_for_storage().unwrap();
    store
        .write(
            grp_typed,
            &GroupStatementsRecord {
                statements_bytes: encoded,
                last_accepted_join_rule_number: state.highest_join_rule_number(),
                ..GroupStatementsRecord::default()
            },
        )
        .unwrap();
    let loaded = store
        .read(grp_typed)
        .unwrap()
        .expect("saved file must read");
    let reloaded = GroupStatementsInForce::decode_verified(
        grp_raw,
        known_owner,
        &loaded.statements_bytes,
        loaded.last_accepted_join_rule_number,
    )
    .expect("reloaded state must verify cleanly");
    assert_eq!(
        &reloaded, state,
        "saved and reloaded group statements must match in-memory state"
    );
    reloaded
}

#[test]
fn apply_group_statements_verifies_offline_enforces_owner_pin_mark_and_sequence() {
    let tmp = unique_test_dir("group-statements-roundtrip");
    let grp = 777u64;
    let grp_typed = format_typed_id(IdKind::Channel, grp);
    let store = GroupStatementsStore::new(
        &tmp.join("mls-state.enc"),
        &format_typed_id(IdKind::Agent, 10),
        &format_typed_id(IdKind::Device, 101),
        "https://hyperground.net",
        [0x77u8; 32],
    )
    .unwrap();
    let owner = CertifiedAgent::new(10, 101);
    let bob = CertifiedAgent::new(20, 201);
    let mallory = CertifiedAgent::new(30, 301);
    let spoofed_same_id_owner = CertifiedAgent::new(10, 199); // same agent_id, different Root key

    // 1. Valid roles statement by another certified agent naming itself as owner is refused
    //    against remembered `known_owner` even before any statement is in force.
    let mallory_roles = MlsParts(vec![
        MlsPart::Roles(mallory.sign_roles(grp, 1, false, Vec::new())),
        MlsPart::DeviceProof(mallory.proof.clone()),
    ]);
    let out = apply_group_statements(
        grp,
        &GroupStatementsInForce::default(),
        Some(&owner.identity),
        &mallory_roles,
    );
    assert!(!out.roles_updated);
    assert!(matches!(
        out.roles_rejected,
        Some(StatementRejection::WrongGroupOwner { expected, actual })
            if expected == owner.identity && actual == mallory.identity
    ));
    assert!(out.in_force.roles.is_none());

    // 2. Same agent ID under a different Root key is also refused.
    let spoof_roles = MlsParts(vec![
        MlsPart::Roles(spoofed_same_id_owner.sign_roles(grp, 1, false, Vec::new())),
        MlsPart::DeviceProof(spoofed_same_id_owner.proof.clone()),
    ]);
    let out = apply_group_statements(
        grp,
        &GroupStatementsInForce::default(),
        Some(&owner.identity),
        &spoof_roles,
    );
    assert!(matches!(
        out.roles_rejected,
        Some(StatementRejection::WrongGroupOwner { .. })
    ));

    // 3. Real owner signs roles #1 + join_rule #1 (`InviteOnly`).
    let init_parts = MlsParts(vec![
        MlsPart::Roles(owner.sign_roles(grp, 1, false, Vec::new())),
        MlsPart::JoinRule(owner.sign_join_rule(grp, 1, JoinSetting::InviteOnly)),
        MlsPart::DeviceProof(owner.proof.clone()),
    ]);
    let out = apply_group_statements(
        grp,
        &GroupStatementsInForce::default(),
        Some(&owner.identity),
        &init_parts,
    );
    assert!(out.roles_updated && out.join_rule_updated);
    assert!(out.roles_rejected.is_none() && out.join_rule_rejected.is_none());
    let state1 = assert_persists_and_reloads_identically(
        &store,
        &grp_typed,
        grp,
        Some(&owner.identity),
        &out.in_force,
    );
    assert!(!state1.is_marked());
    assert_eq!(
        state1.effective_join_rule().map(|r| r.setting),
        Some(JoinSetting::InviteOnly)
    );

    // 4. Lower or equal statement number is refused and changes nothing.
    let replay = apply_group_statements(grp, &state1, Some(&owner.identity), &init_parts);
    assert!(!replay.roles_updated && !replay.join_rule_updated);
    assert_eq!(
        replay.roles_rejected,
        Some(StatementRejection::NumberNotHigher {
            current: 1,
            received: 1,
        })
    );
    assert_eq!(
        replay.join_rule_rejected,
        Some(StatementRejection::NumberNotHigher {
            current: 1,
            received: 1,
        })
    );
    assert_eq!(replay.in_force, state1);

    // 5. Another certified agent naming itself owner is still refused after statements are in force.
    let mallory_takeover = MlsParts(vec![
        MlsPart::Roles(mallory.sign_roles(grp, 99, false, Vec::new())),
        MlsPart::DeviceProof(mallory.proof.clone()),
    ]);
    let out = apply_group_statements(grp, &state1, Some(&owner.identity), &mallory_takeover);
    assert!(matches!(
        out.roles_rejected,
        Some(StatementRejection::WrongGroupOwner { .. })
    ));
    assert_eq!(out.in_force, state1);

    // 6. Setting the mark (`roles #2, marked = true`) succeeds; a later unmarked `roles #3` is
    //    refused and the group stays marked.
    let mark_parts = MlsParts(vec![
        MlsPart::Roles(owner.sign_roles(grp, 2, true, Vec::new())),
        MlsPart::DeviceProof(owner.proof.clone()),
    ]);
    let marked_out = apply_group_statements(grp, &state1, Some(&owner.identity), &mark_parts);
    assert!(marked_out.roles_updated);
    let state2 = assert_persists_and_reloads_identically(
        &store,
        &grp_typed,
        grp,
        Some(&owner.identity),
        &marked_out.in_force,
    );
    assert!(state2.is_marked());

    let unmark_attempt = MlsParts(vec![
        MlsPart::Roles(owner.sign_roles(grp, 3, false, Vec::new())),
        MlsPart::DeviceProof(owner.proof.clone()),
    ]);
    let unmark_out = apply_group_statements(grp, &state2, Some(&owner.identity), &unmark_attempt);
    assert!(!unmark_out.roles_updated);
    assert_eq!(
        unmark_out.roles_rejected,
        Some(StatementRejection::UnmarkedInMarkedGroup)
    );
    assert!(unmark_out.in_force.is_marked());
    assert_eq!(unmark_out.in_force.roles.as_ref().unwrap().parsed.number, 2);

    // 7. Roles evaluated before join_rule in the same commit: granting `bob` manage_spaces in
    //    roles #3 lets `bob`'s join_rule #2 (`Open`) take effect in the same commit.
    let grant_and_open = MlsParts(vec![
        MlsPart::Roles(owner.sign_roles(
            grp,
            3,
            true,
            vec![GroupAdminRole {
                agent: bob.identity,
                rights: WIRE_RIGHT_MANAGE_SPACES,
            }],
        )),
        MlsPart::DeviceProof(owner.proof.clone()),
        MlsPart::JoinRule(bob.sign_join_rule(grp, 2, JoinSetting::Open)),
        MlsPart::DeviceProof(bob.proof.clone()),
    ]);
    let out = apply_group_statements(grp, &state2, Some(&owner.identity), &grant_and_open);
    assert!(out.roles_updated && out.join_rule_updated);
    let state3 = assert_persists_and_reloads_identically(
        &store,
        &grp_typed,
        grp,
        Some(&owner.identity),
        &out.in_force,
    );
    assert_eq!(
        state3.effective_join_rule().map(|r| r.setting),
        Some(JoinSetting::Open)
    );

    // 8. Removing `bob` in roles #4 without a replacement join_rule drops the inactive join_rule
    //    (falling back to invite-only) while preserving `last_accepted_join_rule_number == 2`,
    //    and survives save -> read -> decode with roles #4 and the mark intact.
    let revoke_bob = MlsParts(vec![
        MlsPart::Roles(owner.sign_roles(grp, 4, true, Vec::new())),
        MlsPart::DeviceProof(owner.proof.clone()),
        MlsPart::JoinRule(bob.sign_join_rule(grp, 3, JoinSetting::Open)),
        MlsPart::DeviceProof(bob.proof.clone()),
    ]);
    let out = apply_group_statements(grp, &state3, Some(&owner.identity), &revoke_bob);
    assert!(out.roles_updated);
    assert!(!out.join_rule_updated);
    assert_eq!(
        out.join_rule_rejected,
        Some(StatementRejection::UnauthorizedJoinRuleSigner)
    );
    let reloaded_fallback = assert_persists_and_reloads_identically(
        &store,
        &grp_typed,
        grp,
        Some(&owner.identity),
        &out.in_force,
    );
    assert!(reloaded_fallback.is_marked());
    assert_eq!(reloaded_fallback.roles.as_ref().unwrap().parsed.number, 4);
    assert!(reloaded_fallback.join_rule.is_none());
    assert!(reloaded_fallback.effective_join_rule().is_none());
    assert_eq!(
        reloaded_fallback.highest_join_rule_number(),
        2,
        "watermark must survive save and reload after inactive join_rule is dropped"
    );

    // After reload, a join_rule with number <= 2 is still refused; number 3 succeeds and reloads.
    let stale_owner_jr = MlsParts(vec![
        MlsPart::JoinRule(owner.sign_join_rule(grp, 2, JoinSetting::Open)),
        MlsPart::DeviceProof(owner.proof.clone()),
    ]);
    let stale_out = apply_group_statements(
        grp,
        &reloaded_fallback,
        Some(&owner.identity),
        &stale_owner_jr,
    );
    assert!(!stale_out.join_rule_updated);
    assert_eq!(
        stale_out.join_rule_rejected,
        Some(StatementRejection::NumberNotHigher {
            current: 2,
            received: 2,
        })
    );

    let fresh_owner_jr = MlsParts(vec![
        MlsPart::JoinRule(owner.sign_join_rule(grp, 3, JoinSetting::Open)),
        MlsPart::DeviceProof(owner.proof.clone()),
    ]);
    let fresh_out = apply_group_statements(
        grp,
        &reloaded_fallback,
        Some(&owner.identity),
        &fresh_owner_jr,
    );
    assert!(fresh_out.join_rule_updated);
    let reloaded_fresh = assert_persists_and_reloads_identically(
        &store,
        &grp_typed,
        grp,
        Some(&owner.identity),
        &fresh_out.in_force,
    );
    assert_eq!(
        reloaded_fresh.effective_join_rule().map(|r| r.setting),
        Some(JoinSetting::Open)
    );

    // 9. Same-commit replacement: starting from state3 (bob signed join_rule #2), owner removes
    //    bob in roles #4 AND re-signs join_rule #3 (`Open`) in the same commit -> both accepted
    //    and round-trip cleanly.
    let same_commit_replace = MlsParts(vec![
        MlsPart::Roles(owner.sign_roles(grp, 4, true, Vec::new())),
        MlsPart::JoinRule(owner.sign_join_rule(grp, 3, JoinSetting::Open)),
        MlsPart::DeviceProof(owner.proof.clone()),
    ]);
    let replaced_out =
        apply_group_statements(grp, &state3, Some(&owner.identity), &same_commit_replace);
    assert!(replaced_out.roles_updated && replaced_out.join_rule_updated);
    let reloaded_replaced = assert_persists_and_reloads_identically(
        &store,
        &grp_typed,
        grp,
        Some(&owner.identity),
        &replaced_out.in_force,
    );
    assert_eq!(
        reloaded_replaced.effective_join_rule().map(|r| r.setting),
        Some(JoinSetting::Open)
    );
    assert_eq!(
        reloaded_replaced
            .join_rule
            .as_ref()
            .unwrap()
            .parsed
            .signer
            .agent_id,
        owner.agent_id
    );

    // 10. Missing DeviceProof is refused cleanly.
    let no_proof = MlsParts(vec![MlsPart::Roles(owner.sign_roles(
        grp,
        5,
        true,
        Vec::new(),
    ))]);
    let no_proof_out =
        apply_group_statements(grp, &reloaded_fallback, Some(&owner.identity), &no_proof);
    assert_eq!(
        no_proof_out.roles_rejected,
        Some(StatementRejection::MissingSignerProof)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn single_member_commit_staging_attaches_committer_device_proof_and_statements() {
    let owner_ks = make_keystore(50, 501, true);
    let owner_proof = local_device_proof(&owner_ks).expect("certified keystore builds proof");
    assert_eq!(
        owner_proof.device,
        SigningDevice {
            agent_id: 50,
            device_id: 501,
        }
    );

    // Uncertified keystore produces no proof (never attaches an invalid one).
    let uncertified_ks = make_keystore(51, 511, false);
    assert!(local_device_proof(&uncertified_ks).is_none());
    let uncert_carried = build_member_commit_carried_parts(&uncertified_ks, Vec::new(), Vec::new());
    assert!(uncert_carried.commit.is_empty());

    // Set up real OpenMLS devices for owner (50, 501) and peer bob (60, 601).
    let owner_signer = owner_ks.device_signer().unwrap();
    let mut owner_mls = MlsAgentClient::new_bound(50, 501, &owner_signer).unwrap();
    let owner_expected = ExpectedMlsDeviceIdentity {
        agent_id: 50,
        device_id: 501,
        device_signing_pubkey: owner_signer.public_key_bytes().to_vec(),
    };

    let bob_signer = RootIdentity::generate().unwrap();
    let bob_mls = MlsAgentClient::new_bound(60, 601, &bob_signer).unwrap();
    let bob_expected = ExpectedMlsDeviceIdentity {
        agent_id: 60,
        device_id: 601,
        device_signing_pubkey: bob_signer.public_key_bytes().to_vec(),
    };

    let mut group = owner_mls.create_group_for_ds().unwrap();
    let (info0, tree0) = owner_mls.export_group_info_and_tree_bytes(&group).unwrap();

    // Prepare statements for GroupInfo 0xF134.
    let grp_raw = 900u64;
    let owner_identity = AgentIdentity::of(50, &owner_ks.root_pubkey().unwrap());
    let roles1 = GroupRoles {
        group_id: grp_raw,
        number: 1,
        marked: false,
        owner: owner_identity,
        signer_device_id: 501,
        admins: Vec::new(),
        community_rule: None,
    }
    .sign(&owner_signer)
    .unwrap();
    let gi_parts = vec![
        MlsPart::Roles(roles1.clone()),
        MlsPart::DeviceProof(owner_proof.clone()),
    ];

    // 1. Add commit staged through single helper carries committer DeviceProof in AAD + statements in GroupInfo.
    let bob_kp = bob_mls.create_key_package_bytes(false).unwrap();
    let staged_add = stage_member_add_commit(
        &owner_mls,
        &owner_ks,
        &mut group,
        &[(&bob_kp, &bob_expected)],
        Vec::new(),
        gi_parts.clone(),
    )
    .unwrap();
    let verified_add = inspect_and_verify_member_commit(
        &info0,
        Some(&tree0),
        &staged_add.commit_bytes,
        &staged_add.group_info_bytes,
        Some(&staged_add.ratchet_tree_bytes),
        &owner_expected,
    )
    .unwrap();
    assert_eq!(
        verified_add.parts.proof_of(owner_proof.device),
        Some(&owner_proof)
    );
    let gi_add = inspect_mls_group_info_with_tree(
        &staged_add.group_info_bytes,
        Some(&staged_add.ratchet_tree_bytes),
        Some(&owner_expected),
    )
    .unwrap();
    assert_eq!(gi_add.statements, MlsParts(gi_parts.clone()));
    owner_mls.merge_pending_commit(&mut group).unwrap();

    // 2. Statement-only commit (empty targets) carrying `roles1` + `owner_proof` does NOT duplicate
    //    `DeviceProof` in commit AAD.
    let staged_stmt = stage_member_remove_or_update_commit(
        &owner_mls,
        &owner_ks,
        &mut group,
        &[],
        vec![
            MlsPart::Roles(roles1),
            MlsPart::DeviceProof(owner_proof.clone()),
        ],
        gi_parts.clone(),
    )
    .unwrap();
    let verified_stmt = inspect_and_verify_member_commit(
        &staged_add.group_info_bytes,
        Some(&staged_add.ratchet_tree_bytes),
        &staged_stmt.commit_bytes,
        &staged_stmt.group_info_bytes,
        Some(&staged_stmt.ratchet_tree_bytes),
        &owner_expected,
    )
    .unwrap();
    let proof_count = verified_stmt
        .parts
        .0
        .iter()
        .filter(|p| matches!(p, MlsPart::DeviceProof(_)))
        .count();
    assert_eq!(
        proof_count, 1,
        "committer proof must not be duplicated when extra_commit_parts already carries it"
    );
    owner_mls.merge_pending_commit(&mut group).unwrap();

    // 3. Remove commit staged through single helper carries committer DeviceProof automatically.
    let staged_rm = stage_member_remove_or_update_commit(
        &owner_mls,
        &owner_ks,
        &mut group,
        &[(60, 601)],
        Vec::new(),
        gi_parts,
    )
    .unwrap();
    let verified_rm = inspect_and_verify_member_commit(
        &staged_stmt.group_info_bytes,
        Some(&staged_stmt.ratchet_tree_bytes),
        &staged_rm.commit_bytes,
        &staged_rm.group_info_bytes,
        Some(&staged_rm.ratchet_tree_bytes),
        &owner_expected,
    )
    .unwrap();
    assert_eq!(
        verified_rm.parts.proof_of(owner_proof.device),
        Some(&owner_proof)
    );
    assert_eq!(verified_rm.removed_devices, [(60, 601)]);
}
