//! What a device does when it has a state and no file of remembered keys, with the real `hgy` and a
//! real group, offline. Removing the file is the repair for a device that remembers a wrong key, and
//! the device with that key can be in a group. So nothing is taken from the groups, and one line
//! says that the device starts again. A state bundle brings the file.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions and test fixture setup"
)]

use crate::common::files::{TempDir, temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_cli::mls_state::{
    LoadedMlsState, MlsStateLock, StoredKeys, acquire_mls_state_lock, canonical_group_id,
    load_or_init_mls_state,
};
use bba_crypto::{ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity};
use bba_proto::{IdKind, format_typed_id};
use std::collections::BTreeMap;
use std::path::PathBuf;

const PASSPHRASE: &str = "remembered-keys-offline";
const ORIGIN: &str = "https://hg.example";
const ALICE: (u64, u64) = (81_001, 82_001);
const BOB: (u64, u64) = (81_002, 82_002);
const NOW_MS: u64 = 50_000;
const STARTED_AGAIN: &str = "remembered_keys_started_again";

/// A computer on which Alice's device runs.
struct Computer {
    home: TempDir,
    keystore: LocalKeystoreState,
}

impl Computer {
    fn new(keystore: LocalKeystoreState) -> Self {
        let home = TempDir::new(temp_dir("remembered-offline").expect("home"));
        save_keystore(
            &home.join("keystore.json"),
            PASSPHRASE.as_bytes(),
            &keystore,
        )
        .expect("save the keystore");
        Self { home, keystore }
    }

    /// Alice's device in a group with Bob, whose key it has cached, without a file of remembered
    /// keys.
    fn with_a_group() -> Self {
        let mut keystore = LocalKeystoreState::generate("alice").expect("keystore");
        keystore.agent_id = Some(format_typed_id(IdKind::Agent, ALICE.0));
        crate::common::certified_keystore::certify_own_device(&mut keystore)
            .expect("a certificate for the test keystore");
        keystore.device_id = Some(format_typed_id(IdKind::Device, ALICE.1));
        keystore
            .bind_trusted_origin(ORIGIN, true)
            .expect("bind the server address");
        let alice = Self::new(keystore);

        let bob_signer = RootIdentity::generate().expect("Bob's key");
        let bob_key = bob_signer.public_key_bytes().to_vec();
        let bob = MlsAgentClient::new_bound(BOB.0, BOB.1, &bob_signer).expect("Bob's client");
        let key_package = bob.create_key_package_bytes(false).expect("key package");
        let expected = ExpectedMlsDeviceIdentity {
            agent_id: BOB.0,
            device_id: BOB.1,
            device_signing_pubkey: bob_key.clone(),
        };
        let (mut loaded, lock) = alice.load();
        let mut group = loaded.client.create_group_for_ds().expect("group");
        loaded
            .client
            .stage_add_members_from_key_package_bytes(
                &mut group,
                &[(key_package.as_slice(), &expected)],
            )
            .expect("add Bob");
        loaded
            .client
            .merge_pending_commit(&mut group)
            .expect("merge the commit");
        assert!(loaded.state.record_device_key(BOB.0, BOB.1, bob_key));
        let id = canonical_group_id(&format_typed_id(IdKind::Channel, 83_001)).expect("group ID");
        let groups = BTreeMap::from([(id, group.group_id().as_slice().to_vec())]);
        loaded
            .persist_self_groups_locked(&groups, PASSPHRASE.as_bytes(), NOW_MS, &lock)
            .expect("save the group");
        alice
    }

    /// The next computer: the same keystore, and what `bundle` brings.
    fn next(&self, bundle: &[u8]) -> Self {
        let next = Self::new(self.keystore.clone());
        let path = next.home.join("brought.hgbundle");
        write_mode(&path, bundle, 0o600).expect("write the bundle");
        next.run(&["bundle", "unpack", "--in", path.to_str().expect("path")]);
        next
    }

    fn load(&self) -> (LoadedMlsState, MlsStateLock) {
        let path = self.home.join("mls-state.enc");
        let lock = acquire_mls_state_lock(&path).expect("lock the state");
        let loaded = load_or_init_mls_state(
            &path,
            PASSPHRASE.as_bytes(),
            self.keystore.agent_id.as_deref().expect("agent ID"),
            self.keystore.device_id.as_deref().expect("device ID"),
            ORIGIN,
            &self.keystore.device_signer().expect("signer"),
            NOW_MS,
            &lock,
        )
        .expect("load the state");
        (loaded, lock)
    }

    /// Run `hgy`, which must succeed, and count how often it says that the device starts again.
    fn run(&self, args: &[&str]) -> usize {
        let out = HgyRun::new(self.home.to_path_buf())
            .env("HGY_HOME", self.home.as_os_str())
            .env("HGY_NO_KEYCHAIN", "1")
            .passphrase_env(PASSPHRASE)
            .output_sync(&[args, &["--json"]].concat())
            .expect("start hgy");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {stderr}");
        stderr.matches(STARTED_AGAIN).count()
    }

    fn bundle_path(&self) -> PathBuf {
        self.home.join("packed.hgbundle")
    }

    /// `hgy bundle pack` opens the file and asks no server. Returns how often the line was printed.
    fn pack(&self, more: &[&str]) -> usize {
        let path = self.bundle_path();
        let pack = ["bundle", "pack", "--out", path.to_str().expect("path")];
        self.run(&[&pack, more].concat())
    }

    fn remembers_bob(&self) -> bool {
        let (loaded, _lock) = self.load();
        let StoredKeys::Ours(file) = loaded.group_store.remembered_keys().read().expect("read")
        else {
            panic!("there is no file of remembered keys");
        };
        file.agents.contains_key(&BOB.0)
    }

    fn remove_the_file(&self) {
        let path = self.load().0.group_store.remembered_keys().path();
        std::fs::remove_file(path).expect("remove the file");
    }
}

#[test]
fn a_missing_file_starts_empty_with_one_line_and_a_bundle_brings_it_along() {
    let alice = Computer::with_a_group();
    assert_eq!(alice.pack(&["--first"]), 1);
    assert!(!alice.remembers_bob());
    assert_eq!(alice.pack(&[]), 0);

    let bundle = std::fs::read(alice.bundle_path()).expect("read the bundle");
    let next = alice.next(&bundle);
    assert_eq!(next.pack(&[]), 0);

    next.remove_the_file();
    assert_eq!(next.pack(&[]), 1);
    assert_eq!(next.pack(&[]), 0);
    assert!(!next.remembers_bob());
}
