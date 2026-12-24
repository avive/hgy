//! A caller decides what to do with a refused Welcome or a message it can't decrypt by the
//! variant of `CryptoError`, never by its wording. Each test here causes one refusal through the
//! same call `hgy` makes, with real PQ-MLS state, and checks the variant. The decrypt tests fail
//! if an OpenMLS update reports the sender ratchet's refusal in another place.

use bba_crypto::{
    CryptoError, ExpectedMlsDeviceIdentity, MlsAgentClient, RootIdentity, StagedMlsAddCommit,
};
use openmls::group::MlsGroup;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Two enrolled devices, a group that Alice created, and the staged commit that added Bob to it.
/// Bob has not joined yet.
struct AliceAddedBob {
    registry: HashMap<(u64, u64), Vec<u8>>,
    alice: MlsAgentClient,
    alice_group: MlsGroup,
    bob: MlsAgentClient,
    group_id: Vec<u8>,
    staged: StagedMlsAddCommit,
}

impl AliceAddedBob {
    fn new(bob_key_package_is_last_resort: bool) -> Result<Self, CryptoError> {
        let mut registry = HashMap::new();
        let alice_root = RootIdentity::generate()?;
        registry.insert((71_001, 81_001), alice_root.public_key_bytes().to_vec());
        let mut alice = MlsAgentClient::new_bound(71_001, 81_001, &alice_root)?;
        let bob_root = RootIdentity::generate()?;
        registry.insert((71_002, 81_002), bob_root.public_key_bytes().to_vec());
        let bob = MlsAgentClient::new_bound(71_002, 81_002, &bob_root)?;
        let bob_expected = ExpectedMlsDeviceIdentity {
            agent_id: 71_002,
            device_id: 81_002,
            device_signing_pubkey: registry[&(71_002, 81_002)].clone(),
        };

        let mut alice_group = alice.create_group_for_ds()?;
        let group_id = alice_group.group_id().as_slice().to_vec();
        let bob_key_package = bob.create_key_package_bytes(bob_key_package_is_last_resort)?;
        let staged = alice.stage_add_members_from_key_package_bytes(
            &mut alice_group,
            &[(&bob_key_package, &bob_expected)],
        )?;
        alice.merge_pending_commit(&mut alice_group)?;
        Ok(Self {
            registry,
            alice,
            alice_group,
            bob,
            group_id,
            staged,
        })
    }

    /// Bob joins from the Welcome and returns his group.
    fn bob_joins(&mut self) -> Result<MlsGroup, CryptoError> {
        let registry = self.registry.clone();
        self.bob
            .join_from_welcome_bytes_for_group_at(
                &self.staged.welcome_bytes,
                Some(&self.staged.ratchet_tree_bytes),
                &self.group_id,
                None,
                |agent, device| registry.get(&(agent, device)).cloned(),
            )?
            .into_group()
    }
}

#[test]
fn a_welcome_for_another_group_is_a_group_mismatch() {
    let mut s = AliceAddedBob::new(false).unwrap();
    let registry = s.registry.clone();
    let resolve = |agent: u64, device: u64| registry.get(&(agent, device)).cloned();
    let other_group_id = s
        .alice
        .create_group_for_ds()
        .unwrap()
        .group_id()
        .as_slice()
        .to_vec();

    // Before Bob joined.
    let before_join = s.bob.join_from_welcome_bytes_for_group_at(
        &s.staged.welcome_bytes,
        Some(&s.staged.ratchet_tree_bytes),
        &other_group_id,
        None,
        resolve,
    );
    assert!(
        matches!(before_join, Err(CryptoError::MlsWelcomeGroupMismatch)),
        "{:?}",
        before_join.err()
    );

    // After Bob joined, when the same Welcome is delivered again.
    let _bob_group = s.bob_joins().unwrap();
    let after_join = s.bob.join_from_welcome_bytes_for_group_at(
        &s.staged.welcome_bytes,
        Some(&s.staged.ratchet_tree_bytes),
        &other_group_id,
        None,
        resolve,
    );
    assert!(
        matches!(after_join, Err(CryptoError::MlsWelcomeGroupMismatch)),
        "{:?}",
        after_join.err()
    );
}

#[test]
fn a_welcome_for_a_key_package_this_device_does_not_hold_is_key_package_missing() {
    let s = AliceAddedBob::new(false).unwrap();
    let registry = s.registry.clone();
    let carol_root = RootIdentity::generate().unwrap();
    let mut carol = MlsAgentClient::new_bound(71_003, 81_003, &carol_root).unwrap();

    let joined = carol.join_from_welcome_bytes_for_group_at(
        &s.staged.welcome_bytes,
        Some(&s.staged.ratchet_tree_bytes),
        &s.group_id,
        None,
        |agent, device| registry.get(&(agent, device)).cloned(),
    );
    assert!(
        matches!(joined, Err(CryptoError::MlsWelcomeKeyPackageMissing)),
        "{:?}",
        joined.err()
    );
}

#[test]
fn a_welcome_dated_after_its_key_package_expired_is_key_package_invalid() {
    let mut s = AliceAddedBob::new(false).unwrap();
    let registry = s.registry.clone();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let twenty_years_secs = 20 * 365 * 24 * 60 * 60;

    let joined = s.bob.join_from_welcome_bytes_for_group_at(
        &s.staged.welcome_bytes,
        Some(&s.staged.ratchet_tree_bytes),
        &s.group_id,
        Some(now_secs + twenty_years_secs),
        |agent, device| registry.get(&(agent, device)).cloned(),
    );
    assert!(
        matches!(joined, Err(CryptoError::MlsWelcomeKeyPackageInvalid(_))),
        "{:?}",
        joined.err()
    );
}

#[test]
fn a_welcome_older_than_the_epoch_this_device_holds_is_a_rollback() {
    // Bob's KeyPackage is a last-resort one, so it is still on his device when the Welcome
    // arrives late.
    let mut s = AliceAddedBob::new(true).unwrap();
    let registry = s.registry.clone();
    let resolve = |agent: u64, device: u64| registry.get(&(agent, device)).cloned();

    // Bob skips the Welcome and joins by External Commit, one epoch later.
    let joined = s
        .bob
        .join_by_external_commit_bytes(
            &s.staged.group_info_bytes,
            Some(&s.staged.ratchet_tree_bytes),
            resolve,
        )
        .unwrap();
    let welcome_epoch = s.alice_group.epoch().as_u64();
    assert_eq!(joined.group.epoch().as_u64(), welcome_epoch + 1);

    let late = s.bob.join_from_welcome_bytes_for_group_at(
        &s.staged.welcome_bytes,
        Some(&s.staged.ratchet_tree_bytes),
        &s.group_id,
        None,
        resolve,
    );
    match late {
        Err(CryptoError::MlsWelcomeRollback {
            current_epoch,
            welcome_epoch: refused_epoch,
        }) => {
            assert_eq!(current_epoch, welcome_epoch + 1);
            assert_eq!(refused_epoch, welcome_epoch);
        }
        other => panic!("expected a rollback refusal, got {:?}", other.err()),
    }
}

#[test]
fn a_message_this_device_already_decrypted_is_secret_reuse() {
    let mut s = AliceAddedBob::new(false).unwrap();
    let mut bob_group = s.bob_joins().unwrap();
    let message = s
        .alice
        .encrypt_application_bytes(&mut s.alice_group, b"read once")
        .unwrap();

    let first = s
        .bob
        .decrypt_application_with_sender_bytes(&mut bob_group, &message)
        .unwrap();
    assert_eq!(first.plaintext, b"read once");

    let second = s
        .bob
        .decrypt_application_with_sender_bytes(&mut bob_group, &message);
    assert!(
        matches!(second, Err(CryptoError::MlsSecretReuse)),
        "{:?}",
        second.err()
    );
}

#[test]
fn a_message_behind_the_out_of_order_window_is_generation_too_distant_in_past() {
    let mut s = AliceAddedBob::new(false).unwrap();
    let mut bob_group = s.bob_joins().unwrap();
    let messages: Vec<Vec<u8>> = (0..10u8)
        .map(|i| {
            s.alice
                .encrypt_application_bytes(&mut s.alice_group, &[i])
                .unwrap()
        })
        .collect();

    // Bob reads the newest message first. The oldest is then further behind his ratchet than
    // the window OpenMLS keeps, and he never decrypted it.
    let newest = s
        .bob
        .decrypt_application_with_sender_bytes(&mut bob_group, &messages[9])
        .unwrap();
    assert_eq!(newest.plaintext, [9]);

    let oldest = s
        .bob
        .decrypt_application_with_sender_bytes(&mut bob_group, &messages[0]);
    assert!(
        matches!(oldest, Err(CryptoError::MlsGenerationTooDistantInPast)),
        "{:?}",
        oldest.err()
    );
}
