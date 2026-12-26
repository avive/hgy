//! A member that reads late meets a commit that brought in a device whose account is deleted since.
//! The server no longer has that device's key. The member applies the commit, with a leaf that nobody
//! can verify any more, and reads on. It does so only when it is told that the key is gone: a key that
//! couldn't be fetched, or one that doesn't fit the leaf, refuses the commit and leaves the group as it
//! was.

use bba_crypto::{
    ExpectedMlsCommitTransition, ExpectedMlsDeviceIdentity, MlsAgentClient, MlsGroup, RootIdentity,
};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DELETED: (u64, u64) = (3, 31);

fn signer(device_id: u64) -> Result<RootIdentity, bba_crypto::CryptoError> {
    RootIdentity::from_seed([device_id as u8; 32])
}

/// The keys that the server still has: all but the one of the deleted account.
fn key_of(agent_id: u64, device_id: u64) -> Option<Vec<u8>> {
    let known = (agent_id, device_id) != DELETED;
    known
        .then(|| signer(device_id).ok())
        .flatten()
        .map(|key| key.public_key_bytes().to_vec())
}

fn every_key(_: u64, device_id: u64) -> Option<Vec<u8>> {
    signer(device_id)
        .ok()
        .map(|key| key.public_key_bytes().to_vec())
}

fn device(agent_id: u64, device_id: u64) -> Result<MlsAgentClient, bba_crypto::CryptoError> {
    MlsAgentClient::new_bound(agent_id, device_id, &signer(device_id)?)
}

fn added(
    agent_id: u64,
    device_id: u64,
) -> Result<ExpectedMlsDeviceIdentity, bba_crypto::CryptoError> {
    Ok(ExpectedMlsDeviceIdentity {
        agent_id,
        device_id,
        device_signing_pubkey: signer(device_id)?.public_key_bytes().to_vec(),
    })
}

/// The late member can't merge the commit without the word that the key is gone, then merges it, and
/// reads what the group owner writes after it.
fn reads_on(
    member: &MlsAgentClient,
    group: &mut MlsGroup,
    commit: &[u8],
    expected: &ExpectedMlsCommitTransition,
    write: impl FnOnce() -> Result<Vec<u8>, bba_crypto::CryptoError>,
) -> TestResult {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let epoch = group.epoch();
    let not_fetched =
        member.merge_verified_commit_bytes_at(group, commit, expected, now, key_of, |_, _| false);
    assert!(not_fetched.is_err(), "a key that wasn't fetched");
    let another_key = |agent_id, device_id| {
        key_of(agent_id, device_id).or_else(|| key_of(agent_id, device_id + 1))
    };
    let does_not_fit =
        member
            .merge_verified_commit_bytes_at(group, commit, expected, now, another_key, |_, _| true);
    assert!(does_not_fit.is_err(), "a key that doesn't fit the leaf");
    assert_eq!(group.epoch(), epoch);

    member.merge_verified_commit_bytes_at(
        group,
        commit,
        expected,
        now,
        key_of,
        |agent_id, device_id| (agent_id, device_id) == DELETED,
    )?;
    let text = member.decrypt_application_bytes(group, &write()?)?;
    assert_eq!(text, b"read this later");
    Ok(())
}

#[test]
fn a_leaf_whose_key_is_gone_joins_as_unverified() -> TestResult {
    // The device came in by an admin's add, or it joined by itself.
    for by_itself in [false, true] {
        let mut owner = device(1, 11)?;
        let mut member = device(2, 21)?;
        let deleted = device(DELETED.0, DELETED.1)?;
        let mut group = owner.create_group_for_ds()?;
        let package = member.create_key_package_bytes(false)?;
        let first = owner
            .stage_add_members_from_key_package_bytes(&mut group, &[(&package, &added(2, 21)?)])?;
        owner.merge_pending_commit(&mut group)?;
        let mut members_group = member
            .join_from_welcome_bytes(
                &first.per_target_welcomes[0],
                Some(&first.ratchet_tree_bytes),
                every_key,
            )?
            .into_group()?;

        let mut expected = ExpectedMlsCommitTransition {
            committer_agent_id: 1,
            committer_device_id: 11,
            allowed_add_agents: vec![DELETED.0],
            allowed_remove_agents: Vec::new(),
            allowed_remove_device: None,
        };
        let commit = if by_itself {
            (expected.committer_agent_id, expected.committer_device_id) = DELETED;
            expected.allowed_add_agents.clear();
            let joined = deleted.stage_external_commit_bytes(
                &first.group_info_bytes,
                Some(&first.ratchet_tree_bytes),
                every_key,
            )?;
            owner.merge_verified_commit_bytes(
                &mut group,
                &joined.commit_bytes,
                &expected,
                every_key,
            )?;
            joined.commit_bytes
        } else {
            let package = deleted.create_key_package_bytes(false)?;
            let add = owner.stage_add_members_from_key_package_bytes(
                &mut group,
                &[(&package, &added(DELETED.0, DELETED.1)?)],
            )?;
            owner.merge_pending_commit(&mut group)?;
            add.commit_bytes
        };
        reads_on(&member, &mut members_group, &commit, &expected, || {
            owner.encrypt_application_bytes(&mut group, b"read this later")
        })?;
    }
    Ok(())
}
