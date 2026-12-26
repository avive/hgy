//! What a member puts into a commit and into a GroupInfo comes back from the functions with which
//! the server verifies them: the parts from the commit's authenticated data, and the group's
//! statements from the GroupInfo. Without them the messages verify as before.

use bba_crypto::{
    CarriedParts, DeviceKey, ExpectedMlsDeviceIdentity, MAX_GROUP_STATEMENTS_BYTES, MlsAgentClient,
    MlsPart, MlsParts, PROTOCOL_VERSION, RootIdentity, SignedDeviceRevocation,
    SignedGroupStatement, SigningDevice, encode_group_statements,
    inspect_and_verify_external_commit, inspect_and_verify_member_commit,
    inspect_mls_group_info_with_tree,
};
use bba_proto::CipherSuiteId;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Device {
    client: MlsAgentClient,
    identity: ExpectedMlsDeviceIdentity,
}

fn device(agent_id: u64, device_id: u64) -> Result<Device, Box<dyn std::error::Error>> {
    let signer = RootIdentity::generate()?;
    Ok(Device {
        client: MlsAgentClient::new_bound(agent_id, device_id, &signer)?,
        identity: ExpectedMlsDeviceIdentity {
            agent_id,
            device_id,
            device_signing_pubkey: signer.public_key_bytes().to_vec(),
        },
    })
}

fn statement(text: &[u8]) -> SignedGroupStatement {
    SignedGroupStatement {
        signed_bytes: text.to_vec(),
        signature: vec![1, 2, 3],
    }
}

/// The largest list that a GroupInfo may carry.
fn statements_of_the_largest_size() -> Result<Vec<MlsPart>, Box<dyn std::error::Error>> {
    let empty = encode_group_statements(&[MlsPart::Roles(statement(b""))])?;
    let text = vec![7; MAX_GROUP_STATEMENTS_BYTES - empty.len()];
    let largest = vec![MlsPart::Roles(statement(&text))];
    assert_eq!(
        encode_group_statements(&largest)?.len(),
        MAX_GROUP_STATEMENTS_BYTES
    );
    Ok(largest)
}

#[test]
fn the_verifiers_return_what_each_message_carries() -> TestResult {
    let mut owner = device(1, 11)?;
    let mut bob = device(2, 21)?;
    let carol = device(3, 31)?;
    let known = [&owner.identity, &bob.identity, &carol.identity].map(|identity| {
        (
            (identity.agent_id, identity.device_id),
            identity.device_signing_pubkey.clone(),
        )
    });
    let key_of = |agent_id, device_id| {
        known
            .iter()
            .find(|(ids, _)| *ids == (agent_id, device_id))
            .map(|(_, key)| key.clone())
    };
    let largest = statements_of_the_largest_size()?;
    let mut group = owner.client.create_group_for_ds()?;

    // The first GroupInfo of a group.
    let first = CarriedParts {
        group_info: largest.clone(),
        ..CarriedParts::default()
    };
    let (info, tree) = owner
        .client
        .export_group_info_and_tree_carrying(&group, &first)?;
    let seen = inspect_mls_group_info_with_tree(&info, Some(&tree), Some(&owner.identity))?;
    assert_eq!(seen.statements, MlsParts(largest.clone()));

    // A commit that adds a member. It names a revocation for each of the 16 places.
    let revocation = MlsPart::DeviceRevocation(SignedDeviceRevocation {
        agent_id: 4,
        device_id: 41,
        signed_at_ms: 1_798_000_000_000,
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        root_pubkey: vec![8; 2_592],
        signature: vec![9; 4_627],
    });
    let adds = CarriedParts {
        commit: vec![revocation; 16],
        group_info: largest.clone(),
    };
    let key_package = bob.client.create_key_package_bytes(false)?;
    let added = owner.client.stage_add_members_carrying(
        &mut group,
        &[(&key_package, &bob.identity)],
        &adds,
    )?;
    let verified = inspect_and_verify_member_commit(
        &info,
        Some(&tree),
        &added.commit_bytes,
        &added.group_info_bytes,
        Some(&added.ratchet_tree_bytes),
        &owner.identity,
    )?;
    assert_eq!(verified.facts.parts, MlsParts(adds.commit));
    assert_eq!(verified.new_statements, MlsParts(largest.clone()));
    assert_eq!(verified.added_devices, [(2, 21)]);
    owner.client.merge_pending_commit(&mut group)?;
    bob.client
        .join_from_welcome_bytes(
            &added.per_target_welcomes[0],
            Some(&added.ratchet_tree_bytes),
            key_of,
        )?
        .into_group()?;

    // A commit that only carries: it adds and removes nobody.
    let only_carries = CarriedParts {
        commit: vec![MlsPart::Roles(statement(b"roles"))],
        group_info: vec![MlsPart::Roles(statement(b"roles"))],
    };
    let carried =
        owner
            .client
            .stage_remove_device_leaves_carrying(&mut group, &[], &only_carries)?;
    let verified = inspect_and_verify_member_commit(
        &added.group_info_bytes,
        Some(&added.ratchet_tree_bytes),
        &carried.commit_bytes,
        &carried.group_info_bytes,
        Some(&carried.ratchet_tree_bytes),
        &owner.identity,
    )?;
    assert_eq!(verified.facts.parts, MlsParts(only_carries.commit));
    assert!(verified.added_devices.is_empty() && verified.removed_devices.is_empty());
    owner.client.merge_pending_commit(&mut group)?;

    // A device that joins by itself.
    let joins = CarriedParts {
        commit: vec![MlsPart::DeviceKey(DeviceKey {
            device: SigningDevice {
                agent_id: 3,
                device_id: 31,
            },
            signing_pubkey: carol.identity.device_signing_pubkey.clone(),
        })],
        group_info: largest.clone(),
    };
    let joined = carol.client.stage_external_commit_carrying(
        &carried.group_info_bytes,
        Some(&carried.ratchet_tree_bytes),
        key_of,
        &joins,
    )?;
    let verified = inspect_and_verify_external_commit(
        &carried.group_info_bytes,
        Some(&carried.ratchet_tree_bytes),
        &joined.commit_bytes,
        &joined.group_info_bytes,
        Some(&joined.ratchet_tree_bytes),
        &carol.identity,
    )?;
    assert_eq!(verified.facts.parts, MlsParts(joins.commit));
    assert_eq!(verified.new_statements, MlsParts(largest.clone()));
    let seen = inspect_mls_group_info_with_tree(
        &joined.group_info_bytes,
        Some(&joined.ratchet_tree_bytes),
        Some(&carol.identity),
    )?;
    assert_eq!(seen.statements, MlsParts(largest));

    // As `hgy` made them before: nothing carried, nothing returned.
    let plain = owner
        .client
        .stage_remove_device_leaves_bytes(&mut group, &[])?;
    let verified = inspect_and_verify_member_commit(
        &carried.group_info_bytes,
        Some(&carried.ratchet_tree_bytes),
        &plain.commit_bytes,
        &plain.group_info_bytes,
        Some(&plain.ratchet_tree_bytes),
        &owner.identity,
    )?;
    assert_eq!(verified.facts.parts, MlsParts::default());
    assert_eq!(verified.new_statements, MlsParts::default());
    let seen = inspect_mls_group_info_with_tree(
        &plain.group_info_bytes,
        Some(&plain.ratchet_tree_bytes),
        Some(&owner.identity),
    )?;
    assert_eq!(seen.statements, MlsParts::default());
    Ok(())
}
