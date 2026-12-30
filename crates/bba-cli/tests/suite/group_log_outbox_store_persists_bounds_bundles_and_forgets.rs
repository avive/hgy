//! Lifecycle tests for `<grp_id>.log-outbox.enc` (`BBAGLO01`):
//! - FIFO enqueue/read/remove_by_nonce round-trip preserving `(entry_nonce, salt, text)`,
//!   automatic unlink when empty, O(1) fast-path presence/listing helpers, and 100-entry /
//!   4,000-byte / duplicate-nonce bounds without dropping waiting entries
//! - fail-closed verification on tamper, wrong key, identity/group mismatch, trailing bytes,
//!   newer schema version, and symlinked outbox files
//! - state bundle pack (`hgy bundle pack --first`) and unpack (`hgy bundle unpack`), including
//!   merging bundle + local queues (local-only, bundle-only, overlapping, home-only group joined
//!   after pack surviving two consecutive unpacks and resumed unpack after index publish,
//!   101..=200 merged kept with `enqueue` blocked until < 100, > 200 refused before writing
//!   journal, unreadable local warning + stale cleanup without failing unpack, interrupted unpack
//!   before and after `mls-state.enc` publish with key transition, omission when empty, and
//!   tampered-entry `bundle_corrupt`)
//! - orphan `.bba-glo-*.tmp` sweep on store open, deletion on `MlsGroupStore::forget_group`,
//!   and `--wipe-local` (`wipe_mls_state_if_owned`) deleting owned v1 and forward-compat
//!   trailing-field outboxes while preserving foreign-key files
//! - in-place device recovery (`rotate_mls_state_for_device_recovery`) re-sealing healthy
//!   outboxes under the replacement device's key while skipping damaged ones with a warning.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::bundle::{decode_state_bundle, encode_state_bundle};
use bba_cli::mls_state::{
    BundleSlotV1, ChannelGroupIndexFileV1, EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
    GroupLogOutboxEntry, GroupLogOutboxFileV1, GroupLogOutboxStore, HINT_GROUP_LOG_OUTBOX_CORRUPT,
    HINT_GROUP_LOG_OUTBOX_FULL, HINT_GROUP_LOG_OUTBOX_NEWER_VERSION, HKDF_SALT_GROUP_LOG_OUTBOX_V1,
    LocalFileWipeOutcome, LocalMlsStateV2, MAGIC_GROUP_LOG_OUTBOX_V1, MAX_GROUP_LOG_OUTBOX_ENTRIES,
    MAX_GROUP_LOG_OUTBOX_ENTRY_BYTES, MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES, MlsGroupStore,
    MlsStateRotationOutcome, RecognizedGroupStoreFile, acquire_mls_state_lock,
    bundle_unpack_journal_path, classify_recognized_group_store_file, has_group_log_outbox_fast,
    list_group_log_outbox_ids_fast, load_or_init_mls_state, rotate_mls_state_for_device_recovery,
    save_mls_state_locked, wipe_mls_state_if_owned,
};
use bba_crypto::{
    RootIdentity, aes256_gcm_seal, derive_external_store_key_fingerprint,
    derive_external_store_subkey, random_bytes,
};
use bba_proto::{ErrorCode, IdKind, format_typed_id};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const ORIGIN: &str = "http://127.0.0.1:19455";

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

fn seal_group_log_outbox_for_test<T: Serialize>(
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
        derive_external_store_subkey(store_key, HKDF_SALT_GROUP_LOG_OUTBOX_V1, info.as_bytes())
            .unwrap();
    let mut aad = Vec::new();
    aad.extend_from_slice(b"bba-mls-group-log-outbox-v1:");
    aad.extend_from_slice(group_id.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(&key_fp);
    let plain = postcard::to_allocvec(value).unwrap();
    let (nonce, ct) = aes256_gcm_seal(&subkey, &aad, &plain).unwrap();
    let mut out = Vec::with_capacity(8 + key_fp.len() + nonce.len() + ct.len());
    out.extend_from_slice(MAGIC_GROUP_LOG_OUTBOX_V1);
    out.extend_from_slice(&key_fp);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

fn make_entry(seed: u8, text: &str) -> GroupLogOutboxEntry {
    GroupLogOutboxEntry {
        entry_nonce: [seed; 16],
        salt: [seed.wrapping_add(0x40); 32],
        text: text.to_string(),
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

#[test]
fn group_log_outbox_fifo_salt_bounds_empty_unlink_and_fast_paths() {
    let dir = TestDir::new("glo-fifo");
    let mls_path = dir.path().join("mls-state.enc");
    let agent_id = format_typed_id(IdKind::Agent, 4001);
    let device_id = format_typed_id(IdKind::Device, 5001);
    let grp_a = format_typed_id(IdKind::Channel, 6001);
    let grp_b = format_typed_id(IdKind::Channel, 6002);
    let key = [0x5Au8; 32];

    let store = GroupLogOutboxStore::new(&mls_path, &agent_id, &device_id, ORIGIN, key)
        .expect("construct outbox store");

    assert_eq!(
        classify_recognized_group_store_file(&format!("{grp_a}.log-outbox.enc")),
        Some(RecognizedGroupStoreFile::GroupLogOutbox(grp_a.clone()))
    );
    assert_eq!(
        classify_recognized_group_store_file(&format!("{grp_a}.extra.log-outbox.enc")),
        None
    );

    // Empty state: no directory or files yet.
    assert!(!has_group_log_outbox_fast(&mls_path, &device_id, &grp_a).unwrap());
    assert!(
        list_group_log_outbox_ids_fast(&mls_path, &device_id)
            .unwrap()
            .is_empty()
    );
    assert!(store.read(&grp_a).unwrap().is_none());
    assert!(store.read_entries(&grp_a).unwrap().is_empty());

    // Enqueue 3 entries to grp_a and 1 to grp_b; verify exact FIFO order and salt preservation.
    let e1 = make_entry(1, "DECISION: keep log entries simple");
    let e2 = make_entry(2, "TASK: check daily byte quota");
    let e3 = make_entry(3, "DONE 2: verified");
    let eb = make_entry(9, "second group entry");

    assert_eq!(store.enqueue(&grp_a, e1.clone()).unwrap(), 1);
    assert_eq!(store.enqueue(&grp_a, e2.clone()).unwrap(), 2);
    assert_eq!(store.enqueue(&grp_a, e3.clone()).unwrap(), 3);
    assert_eq!(store.enqueue(&grp_b, eb.clone()).unwrap(), 1);

    assert!(has_group_log_outbox_fast(&mls_path, &device_id, &grp_a).unwrap());
    assert!(has_group_log_outbox_fast(&mls_path, &device_id, &grp_b).unwrap());
    let mut expected_grps = vec![grp_a.clone(), grp_b.clone()];
    expected_grps.sort();
    assert_eq!(
        list_group_log_outbox_ids_fast(&mls_path, &device_id).unwrap(),
        expected_grps
    );
    assert_eq!(store.list_group_ids().unwrap(), expected_grps);

    let got_a = store.read_entries(&grp_a).unwrap();
    assert_eq!(got_a, vec![e1.clone(), e2.clone(), e3.clone()]);

    // Duplicate entry_nonce, empty text, and oversized text are refused without mutating disk.
    let dup_err = store.enqueue(&grp_a, e2.clone()).unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::InvalidInput);
    assert_eq!(dup_err.hint.as_deref(), Some(HINT_GROUP_LOG_OUTBOX_CORRUPT));

    let empty_err = store.enqueue(&grp_a, make_entry(4, "")).unwrap_err();
    assert_eq!(empty_err.code, ErrorCode::InvalidInput);

    let huge_text = "x".repeat(MAX_GROUP_LOG_OUTBOX_ENTRY_BYTES + 1);
    let huge_err = store
        .enqueue(&grp_a, make_entry(5, &huge_text))
        .unwrap_err();
    assert_eq!(huge_err.code, ErrorCode::InvalidInput);
    assert_eq!(store.read_entries(&grp_a).unwrap().len(), 3);

    // Remove by nonce preserves FIFO order and unlinks the file once empty.
    assert!(store.remove_by_nonce(&grp_a, &e1.entry_nonce).unwrap());
    assert_eq!(
        store.read_entries(&grp_a).unwrap(),
        vec![e2.clone(), e3.clone()]
    );
    assert!(!store.remove_by_nonce(&grp_a, &e1.entry_nonce).unwrap());
    assert!(store.remove_by_nonce(&grp_a, &e2.entry_nonce).unwrap());
    assert_eq!(store.read_entries(&grp_a).unwrap(), vec![e3.clone()]);
    assert!(store.remove_by_nonce(&grp_a, &e3.entry_nonce).unwrap());

    let path_a = store.path(&grp_a).unwrap();
    assert!(
        !path_a.exists(),
        "empty log outbox must unlink <grp>.log-outbox.enc"
    );
    assert!(!has_group_log_outbox_fast(&mls_path, &device_id, &grp_a).unwrap());
    assert_eq!(
        list_group_log_outbox_ids_fast(&mls_path, &device_id).unwrap(),
        vec![grp_b.clone()]
    );

    // Fill grp_a to MAX_GROUP_LOG_OUTBOX_ENTRIES (100); the 101st fails loudly and drops nothing.
    for i in 0..MAX_GROUP_LOG_OUTBOX_ENTRIES {
        let mut nonce = [0u8; 16];
        nonce[0..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        let mut salt = [0u8; 32];
        salt[0..8].copy_from_slice(&(i as u64 + 1001).to_be_bytes());
        let entry = GroupLogOutboxEntry {
            entry_nonce: nonce,
            salt,
            text: format!("entry #{i}"),
        };
        assert_eq!(store.enqueue(&grp_a, entry).unwrap(), i + 1);
    }
    let full_err = store
        .enqueue(&grp_a, make_entry(0xEE, "overflow entry"))
        .unwrap_err();
    assert_eq!(full_err.code, ErrorCode::InvalidInput);
    assert_eq!(full_err.hint.as_deref(), Some(HINT_GROUP_LOG_OUTBOX_FULL));
    let all_100 = store.read_entries(&grp_a).unwrap();
    assert_eq!(all_100.len(), MAX_GROUP_LOG_OUTBOX_ENTRIES);
    assert_eq!(all_100[0].text, "entry #0");
    assert_eq!(all_100[99].text, "entry #99");
}

#[test]
fn group_log_outbox_fails_closed_on_tamper_wrong_key_newer_schema_and_symlink() {
    let dir = TestDir::new("glo-fail-closed");
    let mls_path = dir.path().join("mls-state.enc");
    let agent_id = format_typed_id(IdKind::Agent, 4101);
    let device_id = format_typed_id(IdKind::Device, 5101);
    let grp_id = format_typed_id(IdKind::Channel, 6101);
    let other_grp_id = format_typed_id(IdKind::Channel, 6102);
    let key = [0x33u8; 32];
    let wrong_key = [0x77u8; 32];

    let store = GroupLogOutboxStore::new(&mls_path, &agent_id, &device_id, ORIGIN, key).unwrap();
    store.enqueue(&grp_id, make_entry(1, "hello")).unwrap();
    let path = store.path(&grp_id).unwrap();
    let valid_bytes = fs::read(&path).unwrap();

    // 1. Bit-flip tamper fails closed.
    let mut tampered = valid_bytes.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    write_0600(&path, &tampered);
    let err = store.read(&grp_id).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_LOG_OUTBOX_CORRUPT));

    // 2. Wrong store key fails closed (never treated as empty).
    write_0600(&path, &valid_bytes);
    let wrong_store =
        GroupLogOutboxStore::new(&mls_path, &agent_id, &device_id, ORIGIN, wrong_key).unwrap();
    let err = wrong_store.read(&grp_id).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_LOG_OUTBOX_CORRUPT));

    // 3. Mismatched group_id inside plaintext fails closed.
    let wrong_grp_file = GroupLogOutboxFileV1 {
        schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
        agent_id: agent_id.clone(),
        device_id: device_id.clone(),
        trusted_origin: ORIGIN.to_string(),
        group_id_typed: other_grp_id,
        entries: vec![make_entry(2, "moved")],
    };
    let wrong_grp_bytes = seal_group_log_outbox_for_test(
        &key,
        &agent_id,
        &device_id,
        ORIGIN,
        &grp_id,
        &wrong_grp_file,
    );
    write_0600(&path, &wrong_grp_bytes);
    let err = store.read(&grp_id).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_LOG_OUTBOX_CORRUPT));

    // 4. Newer schema version fails closed with dedicated hint and is not silently overwritten.
    #[derive(Serialize)]
    struct NewerOutboxV2 {
        schema_version: u16,
        agent_id: String,
        device_id: String,
        trusted_origin: String,
        group_id_typed: String,
        entries: Vec<GroupLogOutboxEntry>,
        extra: u64,
    }
    let v2 = NewerOutboxV2 {
        schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION + 1,
        agent_id: agent_id.clone(),
        device_id: device_id.clone(),
        trusted_origin: ORIGIN.to_string(),
        group_id_typed: grp_id.clone(),
        entries: vec![make_entry(3, "future")],
        extra: 42,
    };
    let v2_bytes =
        seal_group_log_outbox_for_test(&key, &agent_id, &device_id, ORIGIN, &grp_id, &v2);
    write_0600(&path, &v2_bytes);
    let err = store.read(&grp_id).unwrap_err();
    assert_eq!(
        err.hint.as_deref(),
        Some(HINT_GROUP_LOG_OUTBOX_NEWER_VERSION)
    );
    let err_enq = store.enqueue(&grp_id, make_entry(4, "nope")).unwrap_err();
    assert_eq!(
        err_enq.hint.as_deref(),
        Some(HINT_GROUP_LOG_OUTBOX_NEWER_VERSION)
    );

    // 5. Trailing bytes inside valid AEAD container fail closed.
    #[derive(Serialize)]
    struct TrailingOutboxV1 {
        base: GroupLogOutboxFileV1,
        trailing: u32,
    }
    let with_trailing = TrailingOutboxV1 {
        base: GroupLogOutboxFileV1 {
            schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
            agent_id: agent_id.clone(),
            device_id: device_id.clone(),
            trusted_origin: ORIGIN.to_string(),
            group_id_typed: grp_id.clone(),
            entries: vec![make_entry(5, "extra")],
        },
        trailing: 99,
    };
    let trailing_bytes = seal_group_log_outbox_for_test(
        &key,
        &agent_id,
        &device_id,
        ORIGIN,
        &grp_id,
        &with_trailing,
    );
    write_0600(&path, &trailing_bytes);
    let err = store.read(&grp_id).unwrap_err();
    assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_LOG_OUTBOX_CORRUPT));

    // 6. Symlink at `<grp_id>.log-outbox.enc` fails closed in both read and fast-path check.
    #[cfg(unix)]
    {
        fs::remove_file(&path).unwrap();
        let target = dir.path().join("decoy.txt");
        write_0600(&target, &valid_bytes);
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let err = store.read(&grp_id).unwrap_err();
        assert_eq!(err.hint.as_deref(), Some(HINT_GROUP_LOG_OUTBOX_CORRUPT));
        let fast_err = has_group_log_outbox_fast(&mls_path, &device_id, &grp_id).unwrap_err();
        assert_eq!(
            fast_err.hint.as_deref(),
            Some(HINT_GROUP_LOG_OUTBOX_CORRUPT)
        );
    }
}

#[tokio::test]
async fn group_log_outbox_survives_bundle_pack_and_unpack_and_rejects_tamper() {
    let dir_a = TestDir::new("glo-bundle-a");
    let dir_b = TestDir::new("glo-bundle-b");
    let dir_c = TestDir::new("glo-bundle-c");
    let out_dir = TestDir::new("glo-bundle-out");

    let pass = "correct-horse-battery-staple-99";
    let agent_id = format_typed_id(IdKind::Agent, 4201);
    let device_id = format_typed_id(IdKind::Device, 5201);
    let grp_id = format_typed_id(IdKind::Channel, 6201);
    let stale_grp_id = format_typed_id(IdKind::Channel, 6999);

    let (_ks, signer) = setup_enrolled_dir(dir_a.path(), pass, &agent_id, &device_id);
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

    let e1 = make_entry(11, "DECISION: pack waiting outbox");
    let e2 = make_entry(12, "TASK: drain after unpack");
    store_a
        .group_log_outbox()
        .enqueue(&grp_id, e1.clone())
        .expect("enqueue e1");
    store_a
        .group_log_outbox()
        .enqueue(&grp_id, e2.clone())
        .expect("enqueue e2");

    // 1. Pack state bundle on dir_a and confirm `<grp_id>.log-outbox.enc` is inside.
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
    let raw_bundle = fs::read(&bundle_path).expect("read packed bundle");
    let (_header, mut decoded_payload) =
        decode_state_bundle(pass.as_bytes(), &raw_bundle).expect("decode packed bundle");
    let expected_slot = BundleSlotV1::GroupStoreFile(format!("{grp_id}.log-outbox.enc"));
    assert!(
        decoded_payload
            .entries
            .iter()
            .any(|e| e.slot == expected_slot),
        "packed state bundle must contain {grp_id}.log-outbox.enc"
    );

    // 2. Plant a stale `<stale_grp_id>.log-outbox.enc` in dir_b; unpack restores `<grp_id>` and
    //    removes the stale sidecar.
    let stale_path_b = dir_b
        .path()
        .join("mls-state.enc.groups")
        .join(&device_id)
        .join(format!("{stale_grp_id}.log-outbox.enc"));
    write_0600(&stale_path_b, b"stale-outbox-bytes");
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
        "bundle unpack must remove stale <grp>.log-outbox.enc absent from the bundle"
    );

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
    let unpacked_entries = loaded_b
        .group_store
        .group_log_outbox()
        .read_entries(&grp_id)
        .expect("read unpacked outbox");
    assert_eq!(unpacked_entries, vec![e1.clone(), e2.clone()]);

    // 3. Tamper one byte of `<grp_id>.log-outbox.enc` inside the bundle -> `bundle_corrupt`.
    let entry = decoded_payload
        .entries
        .iter_mut()
        .find(|e| e.slot == expected_slot)
        .expect("find outbox entry");
    *entry.bytes.last_mut().expect("non-empty outbox file") ^= 0xFF;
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
        serde_json::from_slice(&out_tampered.stderr).expect("json error on tampered outbox");
    assert_eq!(err_json["hint"], "bundle_corrupt");

    // 4. Once drained empty on dir_b, the next packed bundle omits `<grp_id>.log-outbox.enc`
    //    completely so older `hgy` releases can still unpack bundles with no waiting entries.
    loaded_b
        .group_store
        .group_log_outbox()
        .write_entries(&grp_id, &[])
        .expect("clear outbox");
    let clean_bundle = out_dir.path().join("empty-outbox.hgbundle");
    let out_pack_clean = run_hgy_bundle(
        dir_b.path(),
        &[
            "bundle",
            "pack",
            "--out",
            clean_bundle.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        out_pack_clean.status.success(),
        "clean bundle pack failed: {}",
        String::from_utf8_lossy(&out_pack_clean.stderr)
    );
    let (_hdr2, payload2) = decode_state_bundle(pass.as_bytes(), &fs::read(&clean_bundle).unwrap())
        .expect("decode clean bundle");
    assert!(
        !payload2.entries.iter().any(|e| e.slot == expected_slot),
        "empty outbox must leave no .log-outbox.enc file in the packed bundle"
    );
}

#[test]
fn group_log_outbox_removed_on_forget_group_orphan_tmp_swept_and_wipe_local() {
    let dir = TestDir::new("glo-forget-wipe");
    let pass = b"forget-wipe-passphrase-42";
    let agent_id = format_typed_id(IdKind::Agent, 4301);
    let device_id = format_typed_id(IdKind::Device, 5301);
    let grp_a = format_typed_id(IdKind::Channel, 6301);
    let grp_b = format_typed_id(IdKind::Channel, 6302);
    let grp_foreign = format_typed_id(IdKind::Channel, 6303);
    let signer = RootIdentity::generate().unwrap();

    let mls_path = dir.path().join("mls-state.enc");
    let (mut state, store, mut index) = create_real_groups_in_store(
        &mls_path,
        pass,
        &agent_id,
        &device_id,
        &signer,
        &[&grp_a, &grp_b],
    );

    store
        .group_log_outbox()
        .enqueue(&grp_a, make_entry(1, "group a waiting"))
        .expect("enqueue grp_a");
    let path_a = store.group_log_outbox_path(&grp_a).unwrap();
    assert!(path_a.exists());

    // 1. Orphan `.bba-glo-*.tmp` is swept on store reopen (`load_or_reconcile_index`).
    let orphan_tmp = store
        .device_dir()
        .join(format!(".bba-glo-{grp_a}-deadbeef.tmp"));
    write_0600(&orphan_tmp, b"partial-tmp");
    let lock = acquire_mls_state_lock(&mls_path).expect("acquire lock");
    let _ = store
        .load_or_reconcile_index(&mut state, pass, 101_000, true, &lock)
        .expect("reconcile sweeps orphan glo tmp");
    assert!(
        !orphan_tmp.exists(),
        "orphan .bba-glo-*.tmp must be removed on store reopen"
    );

    // 2. `forget_group` deletes `<grp_a>.log-outbox.enc`.
    store
        .forget_group(&mut index, &mut state, &grp_a)
        .expect("forget grp_a");
    assert!(
        !path_a.exists(),
        "forget_group must delete <grp>.log-outbox.enc"
    );
    save_mls_state_locked(&mls_path, pass, &mut state, &lock).expect("save state");
    drop(lock);

    // 3. `--wipe-local` (`wipe_mls_state_if_owned`) deletes owned outbox (including a
    //    forward-compat record with trailing fields) while preserving a foreign-key outbox.
    #[derive(Serialize)]
    struct ForwardCompatOutboxV1 {
        schema_version: u16,
        agent_id: String,
        device_id: String,
        trusted_origin: String,
        group_id_typed: String,
        entries: Vec<GroupLogOutboxEntry>,
        future_field: u64,
    }
    let fwd = ForwardCompatOutboxV1 {
        schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
        agent_id: agent_id.clone(),
        device_id: device_id.clone(),
        trusted_origin: ORIGIN.to_string(),
        group_id_typed: grp_b.clone(),
        entries: vec![make_entry(2, "forward compat")],
        future_field: 777,
    };
    let path_b = store.group_log_outbox_path(&grp_b).unwrap();
    write_0600(
        &path_b,
        &seal_group_log_outbox_for_test(
            &state.external_store_key,
            &agent_id,
            &device_id,
            ORIGIN,
            &grp_b,
            &fwd,
        ),
    );
    let foreign_key = [0x99u8; 32];
    let foreign_file = GroupLogOutboxFileV1 {
        schema_version: EXTERNAL_GROUP_STORE_SCHEMA_VERSION,
        agent_id: agent_id.clone(),
        device_id: device_id.clone(),
        trusted_origin: ORIGIN.to_string(),
        group_id_typed: grp_foreign.clone(),
        entries: vec![make_entry(3, "foreign")],
    };
    let path_foreign = store.group_log_outbox_path(&grp_foreign).unwrap();
    write_0600(
        &path_foreign,
        &seal_group_log_outbox_for_test(
            &foreign_key,
            &agent_id,
            &device_id,
            ORIGIN,
            &grp_foreign,
            &foreign_file,
        ),
    );

    let report = wipe_mls_state_if_owned(&mls_path, pass, &agent_id, &device_id, ORIGIN)
        .expect("wipe owned mls state");
    assert_eq!(report.outcome, LocalFileWipeOutcome::Removed);
    assert!(
        !path_b.exists(),
        "wipe-local must remove owned forward-compat .log-outbox.enc"
    );
    assert!(
        path_foreign.exists(),
        "wipe-local must preserve foreign-key .log-outbox.enc"
    );
    assert!(report.skipped_group_paths.contains(&path_foreign));
}

#[test]
fn group_log_outbox_carried_over_on_device_recovery_and_forgets_before_rejoin() {
    let dir = TestDir::new("glo-recovery");
    let old_pass = b"old-device-passphrase-1";
    let new_pass = b"new-device-passphrase-2";
    let agent_id = format_typed_id(IdKind::Agent, 4401);
    let old_dev_id = format_typed_id(IdKind::Device, 5401);
    let new_dev_id = format_typed_id(IdKind::Device, 5402);
    let grp_good = format_typed_id(IdKind::Channel, 6401);
    let grp_corrupt = format_typed_id(IdKind::Channel, 6402);

    let old_signer = RootIdentity::generate().unwrap();
    let new_signer = RootIdentity::generate().unwrap();
    let mls_path = dir.path().join("mls-state.enc");

    let (_old_state, old_store, _old_index) = create_real_groups_in_store(
        &mls_path,
        old_pass,
        &agent_id,
        &old_dev_id,
        &old_signer,
        &[&grp_good, &grp_corrupt],
    );

    let e1 = make_entry(21, "queued before recovery 1");
    let e2 = make_entry(22, "queued before recovery 2");
    old_store
        .group_log_outbox()
        .enqueue(&grp_good, e1.clone())
        .expect("enqueue good 1");
    old_store
        .group_log_outbox()
        .enqueue(&grp_good, e2.clone())
        .expect("enqueue good 2");
    let old_good_path = old_store.group_log_outbox_path(&grp_good).unwrap();
    let old_good_backup = fs::read(&old_good_path).unwrap();

    // Plant a damaged outbox on grp_corrupt so recovery skips it with a warning instead of failing.
    let old_corrupt_path = old_store.group_log_outbox_path(&grp_corrupt).unwrap();
    write_0600(&old_corrupt_path, b"corrupt-outbox-bytes");

    let rotation = rotate_mls_state_for_device_recovery(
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
    assert!(matches!(rotation, MlsStateRotationOutcome::Rotated { .. }));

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
    .expect("load replacement mls state");

    let carried = loaded_new
        .group_store
        .group_log_outbox()
        .read(&grp_good)
        .expect("read carried-over outbox")
        .expect("healthy outbox must carry over to replacement device");
    assert_eq!(carried.device_id, new_dev_id);
    assert_eq!(carried.entries, vec![e1, e2]);

    assert!(
        loaded_new
            .group_store
            .group_log_outbox()
            .read(&grp_corrupt)
            .expect("corrupt outbox skipped")
            .is_none()
    );

    // Forgetting the recovered group before rejoin still deletes its carried-over outbox and
    // leaves the old device backup intact.
    let new_good_path = loaded_new
        .group_store
        .group_log_outbox_path(&grp_good)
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
    assert!(!new_good_path.exists());
    assert_eq!(
        fs::read(&old_good_path).unwrap(),
        old_good_backup,
        "old device backup outbox must remain untouched"
    );
    drop(lock_new);
}

fn make_numbered_entry(id: u64, text: &str) -> GroupLogOutboxEntry {
    let mut entry_nonce = [0u8; 16];
    entry_nonce[0..8].copy_from_slice(&id.to_be_bytes());
    let mut salt = [0u8; 32];
    salt[0..8].copy_from_slice(&id.wrapping_add(10_000).to_be_bytes());
    GroupLogOutboxEntry {
        entry_nonce,
        salt,
        text: text.to_string(),
    }
}

#[tokio::test]
async fn group_log_outbox_merges_on_bundle_unpack_across_local_only_overlap_cap_and_unreadable() {
    let dir = TestDir::new("glo-merge");
    let out_dir = TestDir::new("glo-merge-out");

    let pass = "merge-passphrase-42";
    let agent_id = format_typed_id(IdKind::Agent, 4501);
    let device_id = format_typed_id(IdKind::Device, 5501);
    let grp_local_only = format_typed_id(IdKind::Channel, 6501);
    let grp_overlap = format_typed_id(IdKind::Channel, 6502);
    let grp_bundle_only = format_typed_id(IdKind::Channel, 6503);
    let grp_joined_after_pack = format_typed_id(IdKind::Channel, 6504);
    let grp_invalid_leftover = format_typed_id(IdKind::Channel, 6599);

    let (_ks, signer) = setup_enrolled_dir(dir.path(), pass, &agent_id, &device_id);
    let mls_path = dir.path().join("mls-state.enc");
    let (_state, store, _index) = create_real_groups_in_store(
        &mls_path,
        pass.as_bytes(),
        &agent_id,
        &device_id,
        &signer,
        &[&grp_local_only, &grp_overlap, &grp_bundle_only],
    );

    // Prepare the initial bundle:
    // - grp_local_only: no bundled outbox
    // - grp_overlap: [e1, e2]
    // - grp_bundle_only: [b1]
    let e1 = make_numbered_entry(1, "overlap-1");
    let e2 = make_numbered_entry(2, "overlap-2");
    let e3 = make_numbered_entry(3, "overlap-local-3");
    let b1 = make_numbered_entry(10, "bundle-only-1");
    let l1 = make_numbered_entry(20, "local-only-1");
    let l2 = make_numbered_entry(21, "local-only-2");

    store
        .group_log_outbox()
        .write_entries(&grp_overlap, &[e1.clone(), e2.clone()])
        .unwrap();
    store
        .group_log_outbox()
        .write_entries(&grp_bundle_only, std::slice::from_ref(&b1))
        .unwrap();

    let bundle_path = out_dir.path().join("b1.hgbundle");
    let pack = run_hgy_bundle(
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
        pack.status.success(),
        "pack b1 failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );

    // After packing:
    // - grp_local_only gains [l1, l2] locally
    // - grp_overlap drains e1 and gains e3 locally ([e2, e3])
    // - grp_bundle_only drains empty locally
    // - grp_joined_after_pack is joined locally (absent from b1's index.enc) and queues [p1, p2]
    // - grp_invalid_leftover holds corrupt leftover bytes (absent from b1) and must be cleaned up
    let p1 = make_numbered_entry(30, "post-pack-group-1");
    let p2 = make_numbered_entry(31, "post-pack-group-2");
    {
        let lock = acquire_mls_state_lock(&mls_path).unwrap();
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass.as_bytes(),
            &agent_id,
            &device_id,
            ORIGIN,
            &signer,
            105_000,
            &lock,
        )
        .unwrap();
        let new_group = loaded.client.create_group_for_ds().unwrap();
        let mut gmap = BTreeMap::new();
        gmap.insert(
            grp_joined_after_pack.clone(),
            new_group.group_id().as_slice().to_vec(),
        );
        loaded
            .persist_self_groups_locked(&gmap, pass.as_bytes(), 105_000, &lock)
            .unwrap();
    }
    store
        .group_log_outbox()
        .write_entries(&grp_local_only, &[l1.clone(), l2.clone()])
        .unwrap();
    store
        .group_log_outbox()
        .write_entries(&grp_overlap, &[e2.clone(), e3.clone()])
        .unwrap();
    store
        .group_log_outbox()
        .write_entries(&grp_bundle_only, &[])
        .unwrap();
    store
        .group_log_outbox()
        .write_entries(&grp_joined_after_pack, &[p1.clone(), p2.clone()])
        .unwrap();
    let invalid_leftover_path = store.group_log_outbox_path(&grp_invalid_leftover).unwrap();
    write_0600(&invalid_leftover_path, b"corrupt-leftover-outbox");
    assert!(invalid_leftover_path.exists());

    // Unpack b1 over the same home (run 1: installs b1's index without grp_joined_after_pack).
    let unpack = run_hgy_bundle(
        dir.path(),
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
        unpack.status.success(),
        "unpack b1 failed: {}",
        String::from_utf8_lossy(&unpack.stderr)
    );

    // Verify all groups after run 1:
    assert_eq!(
        store
            .group_log_outbox()
            .read_entries(&grp_local_only)
            .unwrap(),
        vec![l1.clone(), l2.clone()],
        "local-only queue must survive unpack without being removed as stale"
    );
    assert_eq!(
        store.group_log_outbox().read_entries(&grp_overlap).unwrap(),
        vec![e1.clone(), e2.clone(), e3.clone()],
        "overlapping queue must place bundle entries first, then unseen local entries in order"
    );
    assert_eq!(
        store
            .group_log_outbox()
            .read_entries(&grp_bundle_only)
            .unwrap(),
        vec![b1.clone()],
        "bundle-only queue must be restored"
    );
    assert_eq!(
        store
            .group_log_outbox()
            .read_entries(&grp_joined_after_pack)
            .unwrap(),
        vec![p1.clone(), p2.clone()],
        "queue for group joined after pack must survive first unpack"
    );
    assert!(
        !invalid_leftover_path.exists(),
        "invalid corrupt leftover outbox absent from bundle must still be cleaned up"
    );

    // Unpack b1 a SECOND time in a row: now NEITHER b1's index nor the home's index has
    // grp_joined_after_pack, yet its verified waiting queue must still survive intact.
    let unpack_second = run_hgy_bundle(
        dir.path(),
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
        unpack_second.status.success(),
        "second consecutive unpack b1 failed: {}",
        String::from_utf8_lossy(&unpack_second.stderr)
    );
    assert_eq!(
        store
            .group_log_outbox()
            .read_entries(&grp_joined_after_pack)
            .unwrap(),
        vec![p1.clone(), p2.clone()],
        "queue for group absent from both bundle and home index must survive second unpack"
    );

    // Also verify resuming an interrupted unpack with b1's index already installed preserves
    // grp_joined_after_pack's verified queue.
    let journal_path_resume = bundle_unpack_journal_path(&mls_path);
    write_0600(
        &journal_path_resume,
        format!(
            "agent_id={agent_id}\ndevice_id={device_id}\ntrusted_origin={ORIGIN}\nstate_generation=1\npack_seq=1\n"
        )
        .as_bytes(),
    );
    let unpack_resumed = run_hgy_bundle(
        dir.path(),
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
        unpack_resumed.status.success(),
        "resumed unpack with bundle index installed failed: {}",
        String::from_utf8_lossy(&unpack_resumed.stderr)
    );
    assert!(!journal_path_resume.exists());
    assert_eq!(
        store
            .group_log_outbox()
            .read_entries(&grp_joined_after_pack)
            .unwrap(),
        vec![p1, p2],
        "resumed unpack must preserve verified queue absent from bundle index"
    );

    // Unreadable local outbox on a live group emits a warning with the group ID and never blocks.
    write_0600(
        &store.group_log_outbox_path(&grp_overlap).unwrap(),
        b"corrupt-local-outbox",
    );
    let unpack_warn = run_hgy_bundle(
        dir.path(),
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
        unpack_warn.status.success(),
        "unreadable local outbox must not block unpack: {}",
        String::from_utf8_lossy(&unpack_warn.stderr)
    );
    let warn_stderr = String::from_utf8_lossy(&unpack_warn.stderr);
    assert!(
        warn_stderr.contains(&grp_overlap),
        "warning on unreadable local outbox must name the group: {warn_stderr}"
    );
    assert_eq!(
        store.group_log_outbox().read_entries(&grp_overlap).unwrap(),
        vec![e1, e2],
        "bundle entries replace unreadable local outbox"
    );

    // Over 100 together (60 bundled + 60 distinct local = 120 <= 200): merges cleanly, keeps all
    // 120, and `enqueue` refuses until fewer than 100 wait.
    let bundle_60: Vec<GroupLogOutboxEntry> = (1..=60)
        .map(|i| make_numbered_entry(1000 + i, &format!("bundled-{i}")))
        .collect();
    let local_60: Vec<GroupLogOutboxEntry> = (1..=60)
        .map(|i| make_numbered_entry(2000 + i, &format!("local-{i}")))
        .collect();
    store
        .group_log_outbox()
        .write_entries(&grp_overlap, &bundle_60)
        .unwrap();
    let bundle_60_path = out_dir.path().join("b60.hgbundle");
    let pack_60 = run_hgy_bundle(
        dir.path(),
        &[
            "bundle",
            "pack",
            "--out",
            bundle_60_path.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        pack_60.status.success(),
        "pack b60 failed: {}",
        String::from_utf8_lossy(&pack_60.stderr)
    );
    store
        .group_log_outbox()
        .write_entries(&grp_overlap, &local_60)
        .unwrap();

    let unpack_120 = run_hgy_bundle(
        dir.path(),
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_60_path.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        unpack_120.status.success(),
        "unpack merging 60+60=120 entries must succeed: {}",
        String::from_utf8_lossy(&unpack_120.stderr)
    );
    let merged_120 = store.group_log_outbox().read_entries(&grp_overlap).unwrap();
    assert_eq!(merged_120.len(), 120);
    assert_eq!(&merged_120[..60], &bundle_60[..]);
    assert_eq!(&merged_120[60..], &local_60[..]);

    // `enqueue` stays refused while >= 100 entries wait, without dropping any waiting entry.
    let err_full = store
        .group_log_outbox()
        .enqueue(&grp_overlap, make_numbered_entry(9001, "blocked-add"))
        .unwrap_err();
    assert_eq!(err_full.hint.as_deref(), Some(HINT_GROUP_LOG_OUTBOX_FULL));
    assert_eq!(
        store
            .group_log_outbox()
            .read_entries(&grp_overlap)
            .unwrap()
            .len(),
        120
    );

    // Over 200 together (150 distinct local + 60 bundled = 210 > MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES):
    // refuse BEFORE writing the journal, leave disk untouched, and drop nothing.
    let local_150: Vec<GroupLogOutboxEntry> = (1..=150)
        .map(|i| make_numbered_entry(3000 + i, &format!("local150-{i}")))
        .collect();
    assert!(local_150.len() + bundle_60.len() > MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES);
    store
        .group_log_outbox()
        .write_entries(&grp_overlap, &local_150)
        .unwrap();
    let journal_path = bundle_unpack_journal_path(&mls_path);
    assert!(!journal_path.exists());

    let unpack_210 = run_hgy_bundle(
        dir.path(),
        &[
            "bundle",
            "unpack",
            "--in",
            bundle_60_path.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert!(
        !unpack_210.status.success(),
        "unpack exceeding 200 merged entries must refuse"
    );
    assert!(
        !journal_path.exists(),
        "refused unpack must not write .bba-bundle-unpack.in-progress"
    );
    let err_json: serde_json::Value =
        serde_json::from_slice(&unpack_210.stderr).expect("json error on >200 merge");
    assert_eq!(err_json["code"], "CONFLICT");
    assert_eq!(err_json["hint"], HINT_GROUP_LOG_OUTBOX_FULL);
    assert!(
        err_json["message"]
            .as_str()
            .unwrap_or("")
            .contains(&grp_overlap),
        "error message must name the group: {err_json}"
    );
    assert_eq!(
        store.group_log_outbox().read_entries(&grp_overlap).unwrap(),
        local_150,
        "refused unpack must leave every local outbox entry untouched"
    );
}

#[tokio::test]
async fn group_log_outbox_survives_interrupted_unpack_before_and_after_mls_state_publish() {
    let dir_new = TestDir::new("glo-int-new");
    let dir_home = TestDir::new("glo-int-home");
    let out_dir = TestDir::new("glo-int-out");

    let pass = "interrupted-unpack-pass-42";
    let agent_id = format_typed_id(IdKind::Agent, 4601);
    let device_id = format_typed_id(IdKind::Device, 5601);
    let grp_id = format_typed_id(IdKind::Channel, 6601);

    // Same enrolled device keystore in both homes, initialized separately so `dir_home` and
    // `dir_new` hold distinct `external_store_key`s (exercising cross-key interrupted publish).
    let (_ks, signer) = setup_enrolled_dir(dir_new.path(), pass, &agent_id, &device_id);
    write_0600(
        &dir_home.path().join("keystore.json"),
        &fs::read(dir_new.path().join("keystore.json")).unwrap(),
    );
    write_0600(&dir_home.path().join("pass.txt"), pass.as_bytes());

    let mls_new = dir_new.path().join("mls-state.enc");
    let (state_new, store_new, _idx_new) = create_real_groups_in_store(
        &mls_new,
        pass.as_bytes(),
        &agent_id,
        &device_id,
        &signer,
        &[&grp_id],
    );
    let mls_home = dir_home.path().join("mls-state.enc");
    let (state_old, store_old, _idx_old) = create_real_groups_in_store(
        &mls_home,
        pass.as_bytes(),
        &agent_id,
        &device_id,
        &signer,
        &[&grp_id],
    );
    assert_ne!(
        state_old.external_store_key, state_new.external_store_key,
        "test requires distinct external_store_keys to exercise cross-key interrupted unpack"
    );

    let b1 = make_numbered_entry(1, "from-bundle-1");
    let local_extra = make_numbered_entry(2, "local-added-after-pack");
    store_new
        .group_log_outbox()
        .write_entries(&grp_id, std::slice::from_ref(&b1))
        .unwrap();

    let bundle_path = out_dir.path().join("new.hgbundle");
    let pack = run_hgy_bundle(
        dir_new.path(),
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
        pack.status.success(),
        "pack new bundle failed: {}",
        String::from_utf8_lossy(&pack.stderr)
    );

    let journal_path = bundle_unpack_journal_path(&mls_home);
    let journal_text = format!(
        "agent_id={agent_id}\ndevice_id={device_id}\ntrusted_origin={ORIGIN}\nstate_generation=1\npack_seq=1\n"
    );

    // Side A: crash AFTER publishing `<grp>.log-outbox.enc` (already sealed under `state_new`'s
    // key with the merged `[b1, local_extra]`), BEFORE publishing `mls-state.enc` (`state_old` is
    // still on disk, journal still present).
    let merged_new_key_bytes = store_new
        .group_log_outbox()
        .seal_entries_bytes(&grp_id, &[b1.clone(), local_extra.clone()])
        .unwrap();
    write_0600(
        &store_old.group_log_outbox_path(&grp_id).unwrap(),
        &merged_new_key_bytes,
    );
    write_0600(&journal_path, journal_text.as_bytes());

    let unpack_a = run_hgy_bundle(
        dir_home.path(),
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
        unpack_a.status.success(),
        "resuming interrupted unpack before mls-state.enc publish failed: {}",
        String::from_utf8_lossy(&unpack_a.stderr)
    );
    assert!(
        !journal_path.exists(),
        "resumed unpack must remove restore journal"
    );
    let stderr_a = String::from_utf8_lossy(&unpack_a.stderr);
    assert!(
        !stderr_a.contains("could not read local group log outbox"),
        "resuming interrupted unpack must read new-key outbox cleanly with no warning: {stderr_a}"
    );
    let lock_a = acquire_mls_state_lock(&mls_home).unwrap();
    let loaded_a = load_or_init_mls_state(
        &mls_home,
        pass.as_bytes(),
        &agent_id,
        &device_id,
        ORIGIN,
        &signer,
        200_000,
        &lock_a,
    )
    .unwrap();
    drop(lock_a);
    assert_eq!(
        loaded_a
            .group_store
            .group_log_outbox()
            .read_entries(&grp_id)
            .unwrap(),
        vec![b1.clone(), local_extra.clone()],
        "Side A interrupted unpack must preserve both bundled and local merged entries"
    );

    // Side B: crash AFTER publishing `mls-state.enc` (`state_new` is now on disk alongside the
    // merged `[b1, local_extra]` outbox), BEFORE removing the journal.
    write_0600(&journal_path, journal_text.as_bytes());
    let unpack_b = run_hgy_bundle(
        dir_home.path(),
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
        unpack_b.status.success(),
        "resuming interrupted unpack after mls-state.enc publish failed: {}",
        String::from_utf8_lossy(&unpack_b.stderr)
    );
    assert!(
        !journal_path.exists(),
        "resumed unpack must remove restore journal"
    );
    let lock_b = acquire_mls_state_lock(&mls_home).unwrap();
    let loaded_b = load_or_init_mls_state(
        &mls_home,
        pass.as_bytes(),
        &agent_id,
        &device_id,
        ORIGIN,
        &signer,
        201_000,
        &lock_b,
    )
    .unwrap();
    drop(lock_b);
    assert_eq!(
        loaded_b
            .group_store
            .group_log_outbox()
            .read_entries(&grp_id)
            .unwrap(),
        vec![b1, local_extra],
        "Side B interrupted unpack must preserve both bundled and local merged entries"
    );
}
