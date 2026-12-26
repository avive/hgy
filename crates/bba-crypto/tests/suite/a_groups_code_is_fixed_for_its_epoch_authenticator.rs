//! A group's 40-digit code is fixed for its group ID, epoch, and MLS epoch authenticator.
//!
//! Two members at the same MLS epoch compare this code out of band across `hgy` releases, so the
//! SHA-384 layout (`bba-group-code-v1`) and its shared 40-digit formatting must never drift.
//!
//! The expected hash and digits in the first test were computed outside this crate with Node/Bun
//! `crypto.createHash("sha384")` following `docs/crypto-and-auth-spec.md` §3.2, with inputs picked
//! so that two of the eight groups start with leading zeros.

use bba_crypto::{
    MlsAgentClient, format_key_code, group_code_for_mls_group, group_code_from_parts,
    group_code_hash, key_code_groups,
};
use openmls::prelude::*;

const GROUP_ID: &[u8] = b"grp_0000000000042";
const EPOCH: u64 = 2;
const EXPECTED_HASH_HEX: &str = "\
    d3b2dab515d280795c27d2abaf4e602be9311232deb0b3dbb6dce99a4471c0d123421834d458be97b49a224fdd654bb9";
const EXPECTED_GROUP_CODE: &str = "7710 9692 5524 9600 0978 1691 8065 1369 6568 5143";

#[test]
fn group_code_matches_independent_known_answer_and_binds_group_epoch_and_authenticator() {
    let auth: [u8; 48] = std::array::from_fn(|i| i as u8);
    let hash = group_code_hash(GROUP_ID, EPOCH, &auth);
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, EXPECTED_HASH_HEX);

    let code = group_code_from_parts(GROUP_ID, EPOCH, &auth);
    assert_eq!(code, EXPECTED_GROUP_CODE);
    // The 40 decimal digits must match the key-code step verbatim (just grouped 10x4 instead of 8x5).
    assert_eq!(
        code.replace(' ', ""),
        format_key_code(&key_code_groups(&hash)).replace(' ', "")
    );
    assert_eq!(code.split(' ').count(), 10);
    assert!(code.split(' ').all(|g| g.len() == 4));

    // Changing group ID, epoch, or epoch authenticator changes both hash and code.
    assert_ne!(
        group_code_hash(b"grp_0000000000043", EPOCH, &auth),
        hash,
        "different group ID must produce a different digest"
    );
    assert_ne!(
        group_code_from_parts(b"grp_0000000000043", EPOCH, &auth),
        code
    );
    assert_ne!(
        group_code_hash(GROUP_ID, EPOCH + 1, &auth),
        hash,
        "different epoch must produce a different digest"
    );
    assert_ne!(group_code_from_parts(GROUP_ID, EPOCH + 1, &auth), code);

    let mut other_auth = auth;
    other_auth[0] ^= 0x01;
    assert_ne!(
        group_code_hash(GROUP_ID, EPOCH, &other_auth),
        hash,
        "different epoch authenticator must produce a different digest"
    );
    assert_ne!(group_code_from_parts(GROUP_ID, EPOCH, &other_auth), code);
}

#[test]
fn two_mls_members_compute_the_same_group_code_at_each_epoch_and_it_changes_on_commit() {
    let alice = MlsAgentClient::new("@alice").expect("alice client");
    let bob = MlsAgentClient::new("@bob").expect("bob client");

    let mut alice_group = alice.create_group().expect("alice group");
    let epoch0_code = group_code_for_mls_group(&alice_group);
    assert_eq!(
        epoch0_code,
        group_code_from_parts(
            alice_group.group_id().as_slice(),
            alice_group.epoch().as_u64(),
            alice_group.epoch_authenticator().as_slice(),
        )
    );

    let bob_kp = bob.create_key_package().expect("bob kp");
    let alice_signer = alice.sig_keys.signer(alice.provider.crypto());
    let (_commit, welcome_out, _group_info) = alice_group
        .add_members(
            &alice.provider,
            &alice_signer,
            &[bob_kp.key_package().clone()],
        )
        .expect("add bob");
    alice_group
        .merge_pending_commit(&alice.provider)
        .expect("merge add");

    let join_cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let welcome_in = match MlsMessageIn::from(welcome_out).extract() {
        MlsMessageBodyIn::Welcome(w) => w,
        other => panic!("expected Welcome, got {other:?}"),
    };
    let mut bob_group = StagedWelcome::new_from_welcome(&bob.provider, &join_cfg, welcome_in, None)
        .expect("staged welcome")
        .into_group(&bob.provider)
        .expect("bob group");

    let alice_epoch1 = group_code_for_mls_group(&alice_group);
    let bob_epoch1 = group_code_for_mls_group(&bob_group);
    assert_eq!(alice_epoch1, bob_epoch1);
    assert_ne!(alice_epoch1, epoch0_code);

    // A self-update commit advances the epoch and changes the code for both members identically.
    let update_bundle = alice_group
        .self_update(
            &alice.provider,
            &alice_signer,
            LeafNodeParameters::default(),
        )
        .expect("self update");
    alice_group
        .merge_pending_commit(&alice.provider)
        .expect("merge self update");
    let msg_in = MlsMessageIn::from(update_bundle.into_commit());
    let processed = bob_group
        .process_message(
            &bob.provider,
            msg_in.try_into_protocol_message().expect("pm"),
        )
        .expect("bob process update");
    match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            bob_group
                .merge_staged_commit(&bob.provider, *staged)
                .expect("bob merge update");
        }
        other => panic!("expected StagedCommitMessage, got {other:?}"),
    }

    let alice_epoch2 = group_code_for_mls_group(&alice_group);
    let bob_epoch2 = group_code_for_mls_group(&bob_group);
    assert_eq!(alice_epoch2, bob_epoch2);
    assert_ne!(alice_epoch2, alice_epoch1);
}
