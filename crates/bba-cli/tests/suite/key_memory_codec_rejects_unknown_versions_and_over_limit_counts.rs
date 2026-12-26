//! Codec tests for `key_memory` (`SharedKeyMemoryV1`): round-trip, unknown `schema_version`
//! distinct from `Unreadable`, and pre-allocation rejection of oversized varint counts and bytes.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "unit test assertions"
)]

use bba_cli::key_check::shared::{
    MAX_ML_DSA_87_SIG_BYTES, MAX_SHARED_KEY_MEMORY_DECODE_BYTES, SHARED_KEY_MEMORY_SCHEMA_VERSION,
    SharedAgentEntry, SharedDecodeOutcome, SharedDmEntry, SharedEncodeError, SharedGroupOwnerEntry,
    SharedKeyMemoryV1, SharedNameEntry, SharedStreamEntry, decode_shared_memory,
    encode_shared_memory,
};
use bba_cli::mls_state::{
    ConfirmedHow, ConfirmedKey, GroupOwnerSource, KeyHash, SignedOwnRevocation,
};
use bba_crypto::{PROTOCOL_VERSION, RootIdentity, canonical_device_revoke_bytes};
use bba_proto::CipherSuiteId;

fn signed_own_rev(
    root: &RootIdentity,
    agent_id: u64,
    device_id: u64,
    revoked_at_ms: u64,
) -> SignedOwnRevocation {
    let bytes = canonical_device_revoke_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        agent_id,
        device_id,
        revoked_at_ms,
    );
    let sig = root.sign_bytes(&bytes).expect("sign revocation");
    SignedOwnRevocation {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        device_id,
        revoked_at_ms,
        root_signature: sig,
    }
}

#[test]
fn round_trip_populated_v1_payload() {
    let root = RootIdentity::generate().expect("root key");
    let payload = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: 42,
        own_revocations: vec![signed_own_rev(&root, 42, 7, 1_700_000_000_000)],
        agents: vec![
            SharedAgentEntry {
                agent_id: 100,
                identity_hash: KeyHash([0x11; 48]),
                seen_by_device_ids: vec![1, 2],
                confirmed: Some(ConfirmedKey {
                    how: ConfirmedHow::Code,
                    day: 20_400,
                }),
                revoked_device_ids: vec![9, 10],
            },
            SharedAgentEntry {
                agent_id: 200,
                identity_hash: KeyHash([0x22; 48]),
                seen_by_device_ids: vec![2],
                confirmed: Some(ConfirmedKey {
                    how: ConfirmedHow::Domain("alice.example".to_string()),
                    day: 20_401,
                }),
                revoked_device_ids: vec![],
            },
        ],
        names: vec![SharedNameEntry {
            name: "alice".to_string(),
            agent_id: 200,
        }],
        dms: vec![SharedDmEntry {
            dm_id: 501,
            agent_id: 100,
            group_id: Some(901),
        }],
        streams: vec![SharedStreamEntry {
            group_id: 902,
            agent_id: 200,
        }],
        group_owners: vec![SharedGroupOwnerEntry {
            group_id: 903,
            owner_agent_id: 100,
            owner_identity_hash: KeyHash([0x11; 48]),
            learned_via: GroupOwnerSource::Invite,
            seen_by_device_ids: vec![1, 2],
        }],
        community_grants: vec![],
    };

    let encoded = encode_shared_memory(&payload).expect("encode");
    let decoded = decode_shared_memory(&encoded);
    assert_eq!(decoded, SharedDecodeOutcome::V1(Box::new(payload)));
}

#[test]
fn unknown_schema_version_is_distinct_from_unreadable() {
    for unknown in [0u16, 2u16, 42u16, u16::MAX] {
        let mut raw = postcard::to_allocvec(&unknown).expect("encode u16");
        raw.extend_from_slice(&[0xff, 0xff, 0xff]);
        assert_eq!(
            decode_shared_memory(&raw),
            SharedDecodeOutcome::UnsupportedVersion(unknown)
        );
    }

    assert_eq!(decode_shared_memory(&[]), SharedDecodeOutcome::Unreadable);
    assert_eq!(
        decode_shared_memory(&[1u8]),
        SharedDecodeOutcome::Unreadable
    );
    assert_eq!(
        decode_shared_memory(&vec![0u8; MAX_SHARED_KEY_MEMORY_DECODE_BYTES + 1]),
        SharedDecodeOutcome::Unreadable
    );
}

#[test]
fn crafted_oversized_varint_counts_and_trailing_bytes_are_rejected_without_panic() {
    // Valid version (1), valid agent_id (42), then `own_revocations` count = u32::MAX.
    let mut huge_count = postcard::to_allocvec(&1u16).unwrap();
    huge_count.extend_from_slice(&postcard::to_allocvec(&42u64).unwrap());
    huge_count.extend_from_slice(&postcard::to_allocvec(&(u32::MAX as usize)).unwrap());
    assert_eq!(
        decode_shared_memory(&huge_count),
        SharedDecodeOutcome::Unreadable
    );

    // Valid empty payload plus one trailing byte -> Unreadable.
    let empty = SharedKeyMemoryV1 {
        schema_version: SHARED_KEY_MEMORY_SCHEMA_VERSION,
        agent_id: 42,
        own_revocations: vec![],
        agents: vec![],
        names: vec![],
        dms: vec![],
        streams: vec![],
        group_owners: vec![],
        community_grants: vec![],
    };
    let mut with_trailing = encode_shared_memory(&empty).expect("encode empty");
    with_trailing.push(0x00);
    assert_eq!(
        decode_shared_memory(&with_trailing),
        SharedDecodeOutcome::Unreadable
    );

    // Oversized own revocation signature rejected by encoder too.
    let mut bad_sig = empty;
    bad_sig.own_revocations.push(SignedOwnRevocation {
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        device_id: 1,
        revoked_at_ms: 1,
        root_signature: vec![0u8; MAX_ML_DSA_87_SIG_BYTES + 1],
    });
    assert_eq!(
        encode_shared_memory(&bad_sig),
        Err(SharedEncodeError::LimitExceeded("root_signature"))
    );
}
