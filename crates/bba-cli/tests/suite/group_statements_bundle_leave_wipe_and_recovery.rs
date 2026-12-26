//! Lifecycle tests for `<grp_id>.statements.enc` (`BBAGST01`) across a real OpenMLS group:
//! - state bundle pack (`hgy bundle pack --first`) and unpack (`hgy bundle unpack`), including
//!   tampered-entry fail-closed refusal and stale sidecar cleanup on unpack
//! - orphan `.bba-gst-*.tmp` sweep on store open and deletion on `MlsGroupStore::forget_group`
//! - `--wipe-local` (`wipe_mls_state_if_owned`) deleting owned sidecars (including forward-compat
//!   trailing fields) while preserving foreign-key sidecars, and keeping `BBAGST01` out of
//!   wrong-key quarantine so tampered/wrong-key sidecars fail closed
//! - in-place device recovery (`rotate_mls_state_for_device_recovery`) re-sealing healthy
//!   sidecars under the replacement device's key while skipping a damaged one with a warning.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::run::HgyRun;
use bba_cli::group_statements::{GroupStatementsInForce, apply_group_statements};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::bundle::{decode_state_bundle, encode_state_bundle};
use bba_cli::mls_state::{
    BundleSlotV1, ChannelGroupIndexFileV1, EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
    GroupStatementsRecord, GroupStatementsStore, HINT_GROUP_STATEMENTS_CORRUPT,
    HKDF_SALT_GROUP_STATEMENTS_V1, LocalFileWipeOutcome, LocalMlsStateV2,
    MAGIC_GROUP_STATEMENTS_V1, MlsGroupStore, MlsStateRotationOutcome, acquire_mls_state_lock,
    load_or_init_mls_state, rotate_mls_state_for_device_recovery, save_mls_state_locked,
    wipe_mls_state_if_owned,
};
use bba_crypto::{
    AgentIdentity, DeviceKeyHashes, DeviceProof, GroupAdminRole, GroupJoinRule, GroupRoles,
    JoinSetting, MlsPart, MlsParts, PROTOCOL_VERSION, RootIdentity, SigningDevice, aes256_gcm_seal,
    derive_external_store_key_fingerprint, derive_external_store_subkey, random_bytes, sha384,
};
use bba_proto::{CipherSuiteId, IdKind, WIRE_RIGHT_MANAGE_SPACES, format_typed_id, parse_typed_id};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const ORIGIN: &str = "http://127.0.0.1:19450";

struct TestDir(PathBuf);

impl TestDir {
    fn new(prefix: &str) -> Self {
        let salt = random_bytes::<8>().expect("random salt");
        let mut hex = String::with_capacity(16);
        for b in salt {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("bba-{prefix}-{hex}"));
        fs::create_dir_all(&path).expect("create test tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_0600(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, bytes).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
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

struct CertifiedSigner {
    agent_id: u64,
    device_id: u64,
    identity: AgentIdentity,
    device_signer: RootIdentity,
    proof: DeviceProof,
}

impl CertifiedSigner {
    fn new(agent_id: u64, device_id: u64) -> Self {
        let root = RootIdentity::generate().unwrap();
        let device_signer = RootIdentity::generate().unwrap();
        let hpke_pubkey = [0x33u8; 32];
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

    fn build_verified_statements(
        &self,
        group_id: u64,
        roles_number: u64,
        join_rule_number: u64,
        admin: Option<AgentIdentity>,
    ) -> GroupStatementsInForce {
        let admins = admin
            .map(|agent| {
                vec![GroupAdminRole {
                    agent,
                    rights: WIRE_RIGHT_MANAGE_SPACES,
                }]
            })
            .unwrap_or_default();
        let roles = GroupRoles {
            group_id,
            number: roles_number,
            owner: self.identity,
            signer_device_id: self.device_id,
            admins,
            community_rule: None,
        }
        .sign(&self.device_signer)
        .unwrap();
        let join_rule = GroupJoinRule {
            group_id,
            number: join_rule_number,
            setting: JoinSetting::RequestToJoin,
            signer: SigningDevice {
                agent_id: self.agent_id,
                device_id: self.device_id,
            },
            links: vec![],
        }
        .sign(&self.device_signer)
        .unwrap();
        let parts = MlsParts(vec![
            MlsPart::Roles(roles),
            MlsPart::JoinRule(join_rule),
            MlsPart::DeviceProof(self.proof.clone()),
        ]);

        let outcome = apply_group_statements(
            group_id,
            &GroupStatementsInForce::default(),
            Some(&self.identity),
            &parts,
        );
        assert!(outcome.roles_updated);
        assert!(outcome.join_rule_updated);
        assert!(outcome.roles_rejected.is_none());
        assert!(outcome.join_rule_rejected.is_none());
        outcome.in_force
    }
}

fn create_real_groups_in_store(
    mls_state_path: &Path,
    passphrase: &[u8],
    agent_id: &str,
    device_id: &str,
    device_signer: &RootIdentity,
    group_ids: &[&str],
) -> (LocalMlsStateV2, MlsGroupStore, ChannelGroupIndexFileV1) {
    let lock = acquire_mls_state_lock(mls_state_path).expect("acquire lock");
    let mut loaded = load_or_init_mls_state(
        mls_state_path,
        passphrase,
        agent_id,
        device_id,
        ORIGIN,
        device_signer,
        100_000,
        &lock,
    )
    .expect("load or init mls state");
    let mut gmap = BTreeMap::new();
    for &grp_id in group_ids {
        let group = loaded
            .client
            .create_group_for_ds()
            .expect("create real OpenMLS group");
        gmap.insert(grp_id.to_string(), group.group_id().as_slice().to_vec());
    }
    loaded
        .persist_self_groups_locked(&gmap, passphrase, 100_000, &lock)
        .expect("persist real groups");
    drop(lock);
    (loaded.state, loaded.group_store, loaded.group_index)
}

fn setup_enrolled_dir(
    dir: &Path,
    passphrase: &str,
    agent_id: &str,
    device_id: &str,
) -> (LocalKeystoreState, RootIdentity) {
    let mut ks = LocalKeystoreState::generate("test-dev").expect("generate keystore");
    ks.agent_id = Some(agent_id.to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks)
        .expect("a certificate for the test keystore");
    ks.device_id = Some(device_id.to_string());
    ks.username = Some("alice".to_string());
    let _ = ks.bind_trusted_origin(ORIGIN, true);
    let signer = ks.device_signer().expect("device signer");
    save_keystore(&dir.join("keystore.json"), passphrase.as_bytes(), &ks).expect("save keystore");
    write_0600(&dir.join("pass.txt"), passphrase.as_bytes());
    (ks, signer)
}

async fn run_hgy_bundle(dir: &Path, args: &[&str]) -> std::process::Output {
    HgyRun::new(dir)
        .server_env(ORIGIN)
        .env("HGY_HOME", dir)
        .passphrase_file_env(dir.join("pass.txt"))
        .output(args)
        .await
        .expect("run hgy")
}

#[tokio::test]
async fn group_statements_survive_bundle_pack_and_unpack_and_reject_tamper() {
    let dir_a = TestDir::new("gst-bundle-a");
    let dir_b = TestDir::new("gst-bundle-b");
    let dir_c = TestDir::new("gst-bundle-c");
    let out_dir = TestDir::new("gst-bundle-out");

    let pass = "correct-horse-battery-staple-99";
    let agent_id = format_typed_id(IdKind::Agent, 1001);
    let device_id = format_typed_id(IdKind::Device, 2001);
    let grp_id = format_typed_id(IdKind::Channel, 3001);
    let stale_grp_id = format_typed_id(IdKind::Channel, 3999);

    let (_ks, signer) = setup_enrolled_dir(dir_a.path(), pass, &agent_id, &device_id);
    // Copy the exact keystore + passfile into B and C so they represent the same device unpacking.
    for dst in [dir_b.path(), dir_c.path()] {
        write_0600(
            &dst.join("keystore.json"),
            &fs::read(dir_a.path().join("keystore.json")).unwrap(),
        );
        write_0600(&dst.join("pass.txt"), pass.as_bytes());
    }

    let mls_a = dir_a.path().join("mls-state.enc");
    let (_state_a, store_a, _index_a) = create_real_groups_in_store(
        &mls_a,
        pass.as_bytes(),
        &agent_id,
        &device_id,
        &signer,
        &[&grp_id],
    );

    let owner = CertifiedSigner::new(1001, 2001);
    let admin = CertifiedSigner::new(1002, 2002);
    let in_force = owner.build_verified_statements(3001, 3, 4, Some(admin.identity));
    let encoded_bytes = in_force.encode_for_storage().expect("encode statements");
    store_a
        .group_statements()
        .write(
            &grp_id,
            &GroupStatementsRecord {
                statements_bytes: encoded_bytes.clone(),
                last_accepted_join_rule_number: 4,
                pending_local_roles_number: Some(5),
                pending_local_join_rule_number: None,
                next_check_at_ms: 1_750_003_600_000,
                ..Default::default()
            },
        )
        .expect("write group statements sidecar");

    // 1. Pack state bundle on dir_a with zero server calls.
    let bundle_path = out_dir.path().join("state.hgbundle");
    let out_pack = run_hgy_bundle(
        dir_a.path(),
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bundle_path.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        out_pack.status.success(),
        "bundle pack --first failed: {}",
        String::from_utf8_lossy(&out_pack.stderr)
    );

    // Verify `<grp_id>.statements.enc` was actually included in the packed HGSTBN01 bundle.
    let raw_bundle = fs::read(&bundle_path).expect("read packed bundle");
    let (_header, mut decoded_payload) =
        decode_state_bundle(pass.as_bytes(), &raw_bundle).expect("decode packed bundle");
    let expected_slot = BundleSlotV1::GroupStoreFile(format!("{grp_id}.statements.enc"));
    assert!(
        decoded_payload
            .entries
            .iter()
            .any(|e| e.slot == expected_slot),
        "packed state bundle must contain {grp_id}.statements.enc"
    );

    // 2. Plant a stale `<stale_grp_id>.statements.enc` in dir_b before unpack and verify unpack
    //    both materializes `<grp_id>.statements.enc` and cleans up the stale one.
    let stale_path_b = dir_b
        .path()
        .join("mls-state.enc.groups")
        .join(&device_id)
        .join(format!("{stale_grp_id}.statements.enc"));
    write_0600(&stale_path_b, b"stale-sidecar-bytes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            dir_b.path().join("mls-state.enc.groups"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(
            dir_b.path().join("mls-state.enc.groups").join(&device_id),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }

    let out_unpack = run_hgy_bundle(
        dir_b.path(),
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_path.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        out_unpack.status.success(),
        "bundle unpack failed: {}",
        String::from_utf8_lossy(&out_unpack.stderr)
    );
    assert!(
        !stale_path_b.exists(),
        "bundle unpack must delete stale <grp>.statements.enc not present in the bundle"
    );

    // Reload dir_b's store and confirm the unpacked statements match and verify offline.
    let mls_b = dir_b.path().join("mls-state.enc");
    let lock_b = acquire_mls_state_lock(&mls_b).expect("lock b");
    let loaded_b = load_or_init_mls_state(
        &mls_b,
        pass.as_bytes(),
        &agent_id,
        &device_id,
        ORIGIN,
        &signer,
        200_000,
        &lock_b,
    )
    .expect("load unpacked mls state");
    drop(lock_b);
    let read_b = loaded_b
        .group_store
        .group_statements()
        .read(&grp_id)
        .expect("read unpacked statements")
        .expect("statements sidecar must exist after bundle unpack");
    assert_eq!(read_b.statements_bytes, encoded_bytes);
    assert_eq!(read_b.last_accepted_join_rule_number, 4);
    assert_eq!(read_b.pending_local_roles_number, Some(5));
    assert_eq!(read_b.pending_local_join_rule_number, None);
    assert_eq!(read_b.next_check_at_ms, 1_750_003_600_000);

    let verified_b = GroupStatementsInForce::decode_verified(
        3001,
        Some(&owner.identity),
        &read_b.statements_bytes,
        read_b.last_accepted_join_rule_number,
    )
    .expect("verified statements after unpack");
    assert_eq!(verified_b.roles.as_ref().unwrap().parsed.number, 3);
    assert_eq!(verified_b.highest_join_rule_number(), 4);
    assert_eq!(
        verified_b
            .roles
            .as_ref()
            .unwrap()
            .parsed
            .holder_of(admin.identity.agent_id, WIRE_RIGHT_MANAGE_SPACES),
        Some(&admin.identity)
    );

    // 3. Tamper one byte of `<grp_id>.statements.enc` inside the bundle, re-seal, and confirm
    //    `hgy bundle unpack` fails closed (`bundle_corrupt`).
    let entry = decoded_payload
        .entries
        .iter_mut()
        .find(|e| e.slot == expected_slot)
        .expect("find statements entry");
    let last = entry.bytes.last_mut().expect("non-empty statements file");
    *last ^= 0xFF;
    let tampered_bundle = out_dir.path().join("tampered.hgbundle");
    let tampered_bytes =
        encode_state_bundle(pass.as_bytes(), &decoded_payload).expect("re-seal tampered bundle");
    write_0600(&tampered_bundle, &tampered_bytes);

    let out_tampered = run_hgy_bundle(
        dir_c.path(),
        &[
            "bundle",
            "unpack",
            "--in",
            tampered_bundle.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(!out_tampered.status.success());
    let err_json: serde_json::Value =
        serde_json::from_slice(&out_tampered.stderr).expect("json error on tampered statements");
    assert_eq!(err_json["hint"], "bundle_corrupt");
}

#[test]
fn group_statements_removed_on_forget_group_and_orphan_tmp_swept() {
    let dir = TestDir::new("gst-forget-sweep");
    let pass = b"forget-sweep-passphrase-42";
    let agent_id = format_typed_id(IdKind::Agent, 1101);
    let device_id = format_typed_id(IdKind::Device, 2101);
    let grp_id = format_typed_id(IdKind::Channel, 3101);
    let signer = RootIdentity::generate().unwrap();

    let mls_path = dir.path().join("mls-state.enc");
    let (mut state, store, mut index) =
        create_real_groups_in_store(&mls_path, pass, &agent_id, &device_id, &signer, &[&grp_id]);

    let owner = CertifiedSigner::new(1101, 2101);
    let in_force = owner.build_verified_statements(3101, 1, 1, None);
    let encoded = in_force.encode_for_storage().expect("encode statements");
    store
        .group_statements()
        .write(
            &grp_id,
            &GroupStatementsRecord {
                statements_bytes: encoded,
                last_accepted_join_rule_number: 1,
                ..GroupStatementsRecord::default()
            },
        )
        .expect("write statements");
    let stmt_path = store.group_statements_path(&grp_id).unwrap();
    assert!(stmt_path.exists());

    // Plant an orphan `.bba-gst-*.tmp` temp file and reopen the store via `load_or_reconcile_index`.
    let orphan_tmp = store
        .device_dir()
        .join(format!(".bba-gst-{grp_id}-deadbeef.tmp"));
    write_0600(&orphan_tmp, b"partial-write");
    assert!(orphan_tmp.exists());

    let lock = acquire_mls_state_lock(&mls_path).unwrap();
    let _reconciled = store
        .load_or_reconcile_index(&mut state, pass, 150_000, true, &lock)
        .expect("reconcile index");
    assert!(
        !orphan_tmp.exists(),
        "orphan .bba-gst-*.tmp must be swept on store open"
    );
    assert!(
        stmt_path.exists(),
        "live <grp>.statements.enc must remain after orphan temp sweep"
    );

    // Forget the group (the exact path `hgy group leave` calls) and confirm both `.enc` and
    // `.statements.enc` are deleted.
    store
        .forget_group(&mut index, &mut state, &grp_id)
        .expect("forget group");
    drop(lock);

    assert!(
        !store.group_state_path(&grp_id).unwrap().exists(),
        "<grp>.enc must be removed by forget_group"
    );
    assert!(
        !stmt_path.exists(),
        "<grp>.statements.enc must be removed by forget_group"
    );
}

#[derive(Serialize)]
struct ForwardCompatStatementsRecord {
    schema_version: u16,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
    group_id_typed: String,
    statements_bytes: Vec<u8>,
    last_accepted_join_rule_number: u64,
    pending_local_roles_number: Option<u64>,
    pending_local_join_rule_number: Option<u64>,
    next_check_at_ms: u64,
    future_extra_tag: u64,
}

#[test]
fn group_statements_removed_on_wipe_local_while_preserving_foreign_and_unquarantined() {
    let dir = TestDir::new("gst-wipe");
    let pass = b"wipe-local-passphrase-42";
    let agent_id = format_typed_id(IdKind::Agent, 1201);
    let device_id = format_typed_id(IdKind::Device, 2201);
    let grp_1 = format_typed_id(IdKind::Channel, 3201);
    let grp_2 = format_typed_id(IdKind::Channel, 3202);
    let grp_foreign = format_typed_id(IdKind::Channel, 3203);
    let signer = RootIdentity::generate().unwrap();

    let mls_path = dir.path().join("mls-state.enc");
    let (state, store, _index) =
        create_real_groups_in_store(&mls_path, pass, &agent_id, &device_id, &signer, &[&grp_1]);

    // 1. Owned v1 statements file for grp_1.
    let owner = CertifiedSigner::new(1201, 2201);
    let in_force = owner.build_verified_statements(3201, 1, 1, None);
    let encoded = in_force.encode_for_storage().expect("encode statements");
    store
        .group_statements()
        .write(
            &grp_1,
            &GroupStatementsRecord {
                statements_bytes: encoded.clone(),
                last_accepted_join_rule_number: 1,
                ..GroupStatementsRecord::default()
            },
        )
        .expect("write grp_1 statements");

    // 2. Owned v1 statements file for grp_2 carrying an extra trailing field (still owned by this
    //    store and must be removed by `--wipe-local`).
    let forward_raw = seal_group_statements_for_test(
        &state.external_store_key,
        &agent_id,
        &device_id,
        ORIGIN,
        &grp_2,
        &ForwardCompatStatementsRecord {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: agent_id.clone(),
            device_id: device_id.clone(),
            trusted_origin: ORIGIN.to_string(),
            group_id_typed: grp_2.clone(),
            statements_bytes: encoded.clone(),
            last_accepted_join_rule_number: 1,
            pending_local_roles_number: None,
            pending_local_join_rule_number: None,
            next_check_at_ms: 0,
            future_extra_tag: 0xDEAD_BEEF,
        },
    );
    let p2 = store.group_statements_path(&grp_2).unwrap();
    write_0600(&p2, &forward_raw);

    // 3. Foreign-key statements file for grp_foreign sealed under a completely different
    //    external_store_key in the same device dir.
    let foreign_store =
        GroupStatementsStore::new(&mls_path, &agent_id, &device_id, ORIGIN, [0x7Au8; 32])
            .expect("foreign statements store");
    foreign_store
        .write(
            &grp_foreign,
            &GroupStatementsRecord {
                statements_bytes: encoded,
                last_accepted_join_rule_number: 1,
                ..GroupStatementsRecord::default()
            },
        )
        .expect("write foreign statements");

    let p1 = store.group_statements_path(&grp_1).unwrap();
    let p_foreign = store.group_statements_path(&grp_foreign).unwrap();
    assert!(p1.exists() && p2.exists() && p_foreign.exists());

    // Confirm wrong-key quarantine on a fresh generation-0 state does NOT quarantine BBAGST01,
    // and reading the foreign sidecar fails closed with HINT_GROUP_STATEMENTS_CORRUPT.
    {
        let mut fresh_gen0 = state.clone();
        fresh_gen0.group_index_generation = 0;
        let lock = acquire_mls_state_lock(&mls_path).unwrap();
        let _ = store
            .load_or_reconcile_index(&mut fresh_gen0, pass, 160_000, false, &lock)
            .expect("reconcile gen0");
        drop(lock);
        assert!(
            p_foreign.exists(),
            "BBAGST01 must never be silently quarantined away on wrong-key scan"
        );
        let err = store
            .group_statements()
            .read(&grp_foreign)
            .expect_err("wrong-key BBAGST01 must fail closed");
        assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_STATEMENTS_CORRUPT));
    }

    // Now run `--wipe-local`'s ownership-verified wipe.
    let report = wipe_mls_state_if_owned(&mls_path, pass, &agent_id, &device_id, ORIGIN)
        .expect("wipe mls state");
    assert!(
        matches!(report.outcome, LocalFileWipeOutcome::Removed),
        "expected LocalFileWipeOutcome::Removed, got {:?}",
        report.outcome
    );
    assert!(!p1.exists(), "owned <grp_1>.statements.enc must be wiped");
    assert!(
        !p2.exists(),
        "owned forward-compat <grp_2>.statements.enc must be wiped"
    );
    assert!(
        p_foreign.exists(),
        "foreign-key <grp_foreign>.statements.enc must be preserved"
    );
    assert!(
        report.skipped_group_paths.contains(&p_foreign),
        "foreign-key sidecar must be reported in skipped_group_paths: {:?}",
        report.skipped_group_paths
    );
}

#[tokio::test]
async fn group_statements_carried_over_on_in_place_device_recovery() {
    let dir = TestDir::new("gst-recovery");
    let out_dir = TestDir::new("gst-recovery-bundle");
    let old_pass = b"old-device-passphrase-11";
    let new_pass_str = "new-device-passphrase-22";
    let new_pass = new_pass_str.as_bytes();
    let agent_id = format_typed_id(IdKind::Agent, 1301);
    let old_dev_id = format_typed_id(IdKind::Device, 2301);
    let new_dev_id = format_typed_id(IdKind::Device, 2302);
    let grp_good = format_typed_id(IdKind::Channel, 3301);
    let grp_corrupt = format_typed_id(IdKind::Channel, 3302);

    let old_signer = RootIdentity::generate().unwrap();
    let (_new_ks, new_signer) =
        setup_enrolled_dir(dir.path(), new_pass_str, &agent_id, &new_dev_id);
    let mls_path = dir.path().join("mls-state.enc");

    let (_old_state, old_store, _old_index) = create_real_groups_in_store(
        &mls_path,
        old_pass,
        &agent_id,
        &old_dev_id,
        &old_signer,
        &[&grp_good, &grp_corrupt],
    );

    let owner = CertifiedSigner::new(1301, 2301);
    let admin = CertifiedSigner::new(1302, 2302);
    let in_force = owner.build_verified_statements(3301, 5, 7, Some(admin.identity));
    let expected_bytes = in_force.encode_for_storage().expect("encode statements");
    old_store
        .group_statements()
        .write(
            &grp_good,
            &GroupStatementsRecord {
                statements_bytes: expected_bytes.clone(),
                last_accepted_join_rule_number: 7,
                pending_local_roles_number: Some(9),
                pending_local_join_rule_number: Some(8),
                next_check_at_ms: 1_750_003_600_000,
                ..Default::default()
            },
        )
        .expect("write healthy statements");
    old_store
        .group_statements()
        .write(
            &grp_corrupt,
            &GroupStatementsRecord {
                statements_bytes: expected_bytes.clone(),
                last_accepted_join_rule_number: 7,
                ..GroupStatementsRecord::default()
            },
        )
        .expect("write second statements to corrupt");

    // Corrupt one byte of `grp_corrupt`'s ciphertext so recovery must skip it with a warning
    // while still carrying over `grp_good`.
    let corrupt_path = old_store.group_statements_path(&grp_corrupt).unwrap();
    let mut raw_corrupt = fs::read(&corrupt_path).unwrap();
    *raw_corrupt.last_mut().unwrap() ^= 0x55;
    write_0600(&corrupt_path, &raw_corrupt);

    // Run real in-place device recovery rotation.
    let outcome = rotate_mls_state_for_device_recovery(
        &mls_path,
        old_pass,
        &agent_id,
        &old_dev_id,
        ORIGIN,
        new_pass,
        &agent_id,
        &new_dev_id,
        &new_signer,
        300_000,
    )
    .expect("rotate mls state for device recovery");
    match outcome {
        MlsStateRotationOutcome::Rotated { prior_channels, .. } => {
            assert_eq!(prior_channels.len(), 2);
        }
        other => panic!("expected Rotated, got {other:?}"),
    }

    let old_good_path = old_store.group_statements_path(&grp_good).unwrap();
    let old_good_backup_bytes = fs::read(&old_good_path).unwrap();

    // Open the replacement device's MLS state under `new_pass` and verify `grp_good` carried over
    // re-sealed under `new_dev_id` while `grp_corrupt` was skipped cleanly.
    let lock_new = acquire_mls_state_lock(&mls_path).expect("lock new");
    let mut loaded_new = load_or_init_mls_state(
        &mls_path,
        new_pass,
        &agent_id,
        &new_dev_id,
        ORIGIN,
        &new_signer,
        301_000,
        &lock_new,
    )
    .expect("load rotated mls state");
    let carried = loaded_new
        .group_store
        .group_statements()
        .read(&grp_good)
        .expect("read carried-over statements")
        .expect("healthy group statements must be carried over to replacement device");
    assert_eq!(carried.device_id, new_dev_id);
    assert_eq!(carried.statements_bytes, expected_bytes);
    assert_eq!(carried.last_accepted_join_rule_number, 7);
    assert_eq!(carried.pending_local_roles_number, Some(9));
    assert_eq!(carried.pending_local_join_rule_number, Some(8));
    assert_eq!(
        carried.next_check_at_ms, 0,
        "in-place recovery must reset next_check_at_ms to 0 so the replacement device checks at once"
    );

    let raw_grp_good = parse_typed_id(IdKind::Channel, &grp_good).unwrap();
    let verified = GroupStatementsInForce::decode_verified(
        raw_grp_good,
        Some(&owner.identity),
        &carried.statements_bytes,
        carried.last_accepted_join_rule_number,
    )
    .expect("decode carried-over statements");
    assert_eq!(verified.roles.as_ref().unwrap().parsed.number, 5);
    assert_eq!(verified.highest_join_rule_number(), 7);
    assert_eq!(
        verified
            .roles
            .as_ref()
            .unwrap()
            .parsed
            .holder_of(admin.identity.agent_id, WIRE_RIGHT_MANAGE_SPACES),
        Some(&admin.identity)
    );

    assert!(
        loaded_new
            .group_store
            .group_statements()
            .read(&grp_corrupt)
            .expect("corrupt sidecar should not have been copied")
            .is_none()
    );

    // Leaving/forgetting a recovered group BEFORE rejoining (no entry in `index.groups` yet) must
    // still delete the carried-over `<grp>.statements.enc` sidecar, stay idempotent on a second
    // forget, omit it from the next packed state bundle, and leave the old device's backup intact.
    assert!(
        !loaded_new.group_index.groups.contains_key(&grp_good),
        "recovered group is not indexed until rejoined"
    );
    let new_good_path = loaded_new
        .group_store
        .group_statements_path(&grp_good)
        .unwrap();
    assert!(new_good_path.exists());
    loaded_new
        .group_store
        .forget_group(
            &mut loaded_new.group_index,
            &mut loaded_new.state,
            &grp_good,
        )
        .expect("forget unindexed recovered group");
    assert!(
        !new_good_path.exists(),
        "forget_group must delete carried-over <grp>.statements.enc even without an index entry"
    );
    assert!(
        loaded_new
            .group_store
            .group_statements()
            .read(&grp_good)
            .expect("read after forget")
            .is_none()
    );
    // A second forget on the now-absent file succeeds cleanly.
    loaded_new
        .group_store
        .forget_group(
            &mut loaded_new.group_index,
            &mut loaded_new.state,
            &grp_good,
        )
        .expect("second forget must succeed cleanly");
    save_mls_state_locked(&mls_path, new_pass, &mut loaded_new.state, &lock_new)
        .expect("save replacement mls state");
    drop(lock_new);

    // Packing a state bundle on the replacement device must not contain `<grp_good>.statements.enc`.
    let bundle_path = out_dir.path().join("recovered.hgbundle");
    let out_pack = run_hgy_bundle(
        dir.path(),
        &[
            "bundle",
            "pack",
            "--first",
            "--out",
            bundle_path.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        out_pack.status.success(),
        "bundle pack after pre-rejoin forget failed: {}",
        String::from_utf8_lossy(&out_pack.stderr)
    );
    let raw_bundle = fs::read(&bundle_path).expect("read recovered bundle");
    let (_hdr, payload) =
        decode_state_bundle(new_pass, &raw_bundle).expect("decode recovered bundle");
    let forbidden_slot = BundleSlotV1::GroupStoreFile(format!("{grp_good}.statements.enc"));
    assert!(
        !payload.entries.iter().any(|e| e.slot == forbidden_slot),
        "packed state bundle must omit forgotten recovered group's statements file"
    );

    // Forgetting on a brand-new store whose device directory does not exist yet also succeeds.
    let empty_dir = TestDir::new("gst-forget-no-devdir");
    let empty_mls = empty_dir.path().join("mls-state.enc");
    let (mut empty_state, _client) =
        LocalMlsStateV2::init_fresh(&agent_id, &new_dev_id, ORIGIN, &new_signer).unwrap();
    let empty_store = MlsGroupStore::from_state(&empty_mls, &empty_state).unwrap();
    let mut empty_index = ChannelGroupIndexFileV1::empty(&agent_id, &new_dev_id, ORIGIN);
    assert!(!empty_store.device_dir().exists());
    empty_store
        .forget_group(&mut empty_index, &mut empty_state, &grp_good)
        .expect("forget_group without device dir must succeed");

    // Old device's healthy sidecar backup stays completely unchanged in `<old_dev_id>/`.
    assert_eq!(
        fs::read(&old_good_path).unwrap(),
        old_good_backup_bytes,
        "old device backup sidecar must remain unchanged"
    );
}
