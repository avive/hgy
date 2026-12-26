//! The signature that a joiner makes with an invite link's key signs fixed bytes, and it counts for
//! one group, one device and one Root key.
//!
//! Without the Root key in it, a server could hold a join back, and pass a device of its own under
//! the same agent ID with the same signature.
//!
//! The expected bytes were made outside this crate, with a script that follows the layout in
//! `docs/crypto-and-auth-spec.md` §3.1.

use bba_crypto::{
    AgentIdentity, CryptoError, GroupJoinRule, GroupLinkProof, JoinSetting, PROTOCOL_VERSION,
    RootIdentity, SigningDevice, canonical_group_link_join_v1_bytes, sha384,
};
use bba_proto::CipherSuiteId;

const SIGNED_HEX: &str = "\
    6262612d67726f75702d6c696e6b2d6a6f696e2d76310000010101\
    000000000000004d\
    222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222\
    0000000000000063\
    d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1\
    000000000000000c\
";

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn the_signed_bytes_are_the_documented_147() {
    let joiner = AgentIdentity {
        agent_id: 99,
        identity_hash: [0xd1; 48],
    };
    let bytes = canonical_group_link_join_v1_bytes(
        PROTOCOL_VERSION,
        CipherSuiteId::MlDsa87,
        77,
        &[0x22; 48],
        &joiner,
        12,
    );
    assert_eq!(bytes.len(), 147);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, SIGNED_HEX);
}

#[test]
fn a_proof_counts_only_for_its_own_group_joiner_and_link() -> TestResult {
    let link = RootIdentity::from_seed([1; 32])?;
    let joiner = AgentIdentity::of(99, RootIdentity::from_seed([2; 32])?.public_key_bytes());
    let proof = GroupLinkProof::sign(&link, 77, &joiner, 12)?;
    let rule = GroupJoinRule {
        group_id: 77,
        number: 1,
        signer: SigningDevice {
            agent_id: 42,
            device_id: 7,
        },
        setting: JoinSetting::InviteOnly,
        links: vec![sha384(link.public_key_bytes())],
    };
    proof.verify(&rule, &joiner, 12)?;

    let other_root = AgentIdentity::of(99, RootIdentity::from_seed([3; 32])?.public_key_bytes());
    let other_agent = AgentIdentity {
        agent_id: 98,
        ..joiner
    };
    let other_group = GroupJoinRule {
        group_id: 78,
        ..rule.clone()
    };
    for (rule, joiner, device_id) in [
        (&rule, &other_root, 12),
        (&rule, &other_agent, 12),
        (&rule, &joiner, 13),
        (&other_group, &joiner, 12),
    ] {
        assert!(matches!(
            proof.verify(rule, joiner, device_id),
            Err(CryptoError::MlDsaVerify)
        ));
    }
    let link_taken_out = GroupJoinRule {
        links: vec![[7; 48]],
        ..rule
    };
    assert!(matches!(
        proof.verify(&link_taken_out, &joiner, 12),
        Err(CryptoError::GroupStatement(_))
    ));
    Ok(())
}
