//! The signed statements of a group that a test makes by hand, and groups that are open from their
//! first epoch. `hgy` reads, sends and joins only in a group with signed roles, so each group needs
//! them.

#![allow(clippy::expect_used, reason = "test fixture setup")]

use super::files::now_unix_ms;
use super::signed_rows::stored_group_info;
use bba_cli::group_statements::{
    GroupStatementsInForce, apply_group_statements, local_device_proof,
};
use bba_cli::keystore::LocalKeystoreState;
use bba_cli::mls_state::{
    GroupStatementsRecord, MlsGroupStore, acquire_mls_state_lock, load_or_init_mls_state,
};
use bba_crypto::{
    AgentIdentity, CarriedParts, GroupAdminRole, GroupJoinRule, GroupRoles, JoinSetting, MlsPart,
    MlsParts,
};
use bba_proto::{
    GroupInfoViewDto, IdKind, PutGroupInfoRequestDto, WIRE_ALL_GROUP_RIGHTS, b64_encode,
    parse_typed_id,
};
use std::collections::BTreeMap;
use std::path::Path;

/// The first roles and join rule of a group whose owner is the agent of `owner`, signed by the
/// device of that keystore, with the proof of the device. The keystore needs its certificate.
pub fn first_statements(
    owner: &LocalKeystoreState,
    group_id: &str,
    setting: JoinSetting,
) -> Vec<MlsPart> {
    first_statements_with_admins(owner, &[], group_id, setting)
}

/// The same, with admins that have every right.
fn first_statements_with_admins(
    owner: &LocalKeystoreState,
    admins: &[AgentIdentity],
    group_id: &str,
    setting: JoinSetting,
) -> Vec<MlsPart> {
    let group_id = parse_typed_id(IdKind::Channel, group_id).expect("group ID");
    let proof = local_device_proof(owner).expect("a certified device");
    let key = owner.device_signer().expect("device key");
    let roles = GroupRoles {
        group_id,
        number: 1,
        owner: proof.claimed_agent(),
        signer_device_id: proof.device.device_id,
        admins: admins
            .iter()
            .map(|agent| GroupAdminRole {
                agent: *agent,
                rights: WIRE_ALL_GROUP_RIGHTS,
            })
            .collect(),
        community_rule: None,
    };
    let rule = GroupJoinRule {
        group_id,
        number: 1,
        signer: proof.device,
        setting,
        links: Vec::new(),
    };
    vec![
        MlsPart::Roles(roles.sign(&key).expect("sign the roles")),
        MlsPart::JoinRule(rule.sign(&key).expect("sign the join rule")),
        MlsPart::DeviceProof(proof),
    ]
}

/// Put the first statements of `owner`'s groups into a device's state, as its own `hgy` keeps them
/// once the device is in them. The groups have to be in the state already.
pub fn keep_first_statements<'a>(
    store: &MlsGroupStore,
    owner: &LocalKeystoreState,
    groups: impl IntoIterator<Item = &'a String>,
) {
    for group_id in groups {
        let parts = first_statements(owner, group_id, JoinSetting::InviteOnly);
        keep_statements(store, group_id, parts);
    }
}

/// The same with statements that a test also serves in a GroupInfo.
pub fn keep_statements(store: &MlsGroupStore, group_id: &str, parts: Vec<MlsPart>) {
    let raw = parse_typed_id(IdKind::Channel, group_id).expect("group ID");
    let none = GroupStatementsInForce::default();
    let in_force = apply_group_statements(raw, &none, None, &MlsParts(parts)).in_force;
    let record = GroupStatementsRecord {
        statements_bytes: in_force.encode_for_storage().expect("statements"),
        last_accepted_join_rule_number: in_force.highest_join_rule_number(),
        ..Default::default()
    };
    store
        .group_statements()
        .write(group_id, &record)
        .expect("keep the statements");
}

/// Make `groups` on the device of `owner`, whose agent owns them, and let anyone join them by
/// itself. `admins` have every right there. Returns the GroupInfo of each one at epoch 0, which the
/// test's server has to serve.
///
/// A group that `hgy` makes lets nobody in by itself until its owner opens it with a commit. Here
/// they are open from the start, for a test whose members join by an External Commit.
pub fn make_open_groups(
    mls_path: &Path,
    passphrase: &str,
    server_url: &str,
    owner: &LocalKeystoreState,
    admins: &[AgentIdentity],
    groups: &[String],
) -> Result<Vec<GroupInfoViewDto>, Box<dyn std::error::Error>> {
    let agent_id = owner.agent_id.as_deref().expect("agent_id");
    let device_id = owner.device_id.as_deref().expect("device_id");
    let signer = owner.device_signer()?;
    let now = now_unix_ms();
    let lock = acquire_mls_state_lock(mls_path)?;
    let mut loaded = load_or_init_mls_state(
        mls_path,
        passphrase.as_bytes(),
        agent_id,
        device_id,
        server_url,
        &signer,
        now,
        &lock,
    )?;
    let mut in_state = BTreeMap::new();
    let mut shown = Vec::new();
    for group_id in groups {
        let parts = first_statements_with_admins(owner, admins, group_id, JoinSetting::Open);
        let group = loaded.client.create_group_for_ds()?;
        let carried = CarriedParts {
            group_info: parts.clone(),
            ..Default::default()
        };
        let (group_info, tree) = loaded
            .client
            .export_group_info_and_tree_carrying(&group, &carried)?;
        shown.push(stored_group_info(
            &signer,
            parse_typed_id(IdKind::Channel, group_id)?,
            agent_id,
            device_id,
            PutGroupInfoRequestDto {
                group_info_b64: b64_encode(&group_info),
                ratchet_tree_b64: Some(b64_encode(&tree)),
                signed_at_ms: now,
                client_nonce_b64: b64_encode(&[0x21; 16]),
                ..Default::default()
            },
        )?);
        in_state.insert(
            group_id.clone(),
            (group.group_id().as_slice().to_vec(), parts),
        );
    }
    let group_ids = in_state
        .iter()
        .map(|(group_id, (mls_id, _))| (group_id.clone(), mls_id.clone()))
        .collect();
    loaded.persist_self_groups_locked(&group_ids, passphrase.as_bytes(), now, &lock)?;
    for (group_id, (_, parts)) in in_state {
        keep_statements(&loaded.group_store, &group_id, parts);
    }
    Ok(shown)
}
