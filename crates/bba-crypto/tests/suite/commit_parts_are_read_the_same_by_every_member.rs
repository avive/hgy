//! Every member reads the parts in a commit's authenticated data the same way, whatever release
//! of `hgy` it runs.
//!
//! Members that decide differently about one commit can no longer read each other. So bytes that
//! aren't a list count as no parts, a part from a later `hgy` is skipped, and of a kind that a
//! commit carries once the first part counts. A GroupInfo carries the same kind of list.
//!
//! The expected bytes were made outside this crate, with a script that follows the layout in
//! `docs/crypto-and-auth-spec.md` §5.3.

use bba_crypto::{
    AgentIdentity, CommunityRule, CommunityRuleAdmits, CryptoError, DeviceKey, DeviceProof,
    GroupAdminRole, GroupJoinRule, GroupLinkProof, GroupRoles, GroupStatementNames, JoinSetting,
    MAX_ADDED_AGENTS, MAX_COMMIT_PARTS_BYTES, MAX_GROUP_STATEMENTS_BYTES, MAX_MLS_PARTS,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, MlsPart, PROTOCOL_VERSION, RootIdentity,
    SignedDeviceRevocation, SignedGroupStatement, SignedOwnerDeletion, SigningDevice,
    bounded_commit_parts, canonical_device_revoke_bytes, decode_commit_parts,
    decode_group_statements, encode_commit_parts, encode_group_statements,
};
use bba_proto::CipherSuiteId;

/// The label and a zero byte, the version and the MLS suite.
const HEADER_HEX: &str = "6262612d636f6d6d69742d70617274732d7631\
    00\
    00010201";
/// Kind 1, its length of 42 bytes, and the part: agent 42, device 7, the time, the version, the
/// suite, and a Root public key and a signature of three bytes, each with its length.
const REVOCATION_HEX: &str = "0001\
    0000002a\
    000000000000002a\
    0000000000000007\
    000001a2a126bc00\
    0001\
    0101\
    00000003030405\
    00000003aabbcc";

/// The label, the version and the suite of the list in a GroupInfo.
const GROUP_STATEMENTS_HEADER_HEX: &str = "6262612d67726f75702d73746174656d656e74732d763100\
    00010201";
/// One part of each kind from 2 to 10, each with its kind and its length, in the order of
/// [`one_part_of_each_kind`].
const OTHER_PARTS_HEX: [&str; 9] = [
    "00020000001000000005726f6c657300000003aabbcc",
    "00030000000f0000000472756c6500000003aabbcc",
    "00040000005a000000000000002a000000000000000700000002010203\
        01e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1\
        000000030304050001010100000003aabbcc",
    "000500000070\
        0000000000000005f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1\
        0000000000000006f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2",
    "0006000000110001010100000002010200000003aabbcc",
    "000700000070\
        0000000000000062d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0\
        0000000000000063d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1",
    "0008000000190000000201020000000864656c6574696f6e00000003aabbcc",
    "000900000016000000000000002a0000000000000007000000020102",
    "000a00000010000000056772616e7400000003aabbcc",
];
const DEVICE: SigningDevice = SigningDevice {
    agent_id: 42,
    device_id: 7,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn bytes_of(hex: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
        .collect()
}

fn revocation(root_pubkey: Vec<u8>, signature: Vec<u8>) -> SignedDeviceRevocation {
    SignedDeviceRevocation {
        agent_id: 42,
        device_id: 7,
        signed_at_ms: 1_798_000_000_000,
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        root_pubkey,
        signature,
    }
}

fn short_part() -> MlsPart {
    MlsPart::DeviceRevocation(revocation(vec![3, 4, 5], vec![0xaa, 0xbb, 0xcc]))
}

fn agent(agent_id: u64, hash_byte: u8) -> AgentIdentity {
    AgentIdentity {
        agent_id,
        identity_hash: [hash_byte; 48],
    }
}

fn statement(signed_bytes: &[u8]) -> SignedGroupStatement {
    SignedGroupStatement {
        signed_bytes: signed_bytes.to_vec(),
        signature: vec![0xaa, 0xbb, 0xcc],
    }
}

fn names(roles_number: u64) -> GroupStatementNames {
    GroupStatementNames {
        roles_number,
        roles_sha384: [0xf1; 48],
        join_rule_number: 6,
        join_rule_sha384: [0xf2; 48],
    }
}

fn proof(root_pubkey: Vec<u8>) -> DeviceProof {
    DeviceProof {
        device: DEVICE,
        signing_pubkey: vec![1, 2],
        hpke_suite: CipherSuiteId::HpkeXwingChaCha20Poly1305,
        hpke_pubkey_sha384: [0xe1; 48],
        root_pubkey,
        protocol_version: PROTOCOL_VERSION,
        signature_suite: CipherSuiteId::MlDsa87,
        certificate: vec![0xaa, 0xbb, 0xcc],
    }
}

fn device_key(device: SigningDevice, first_byte: u8) -> DeviceKey {
    DeviceKey {
        device,
        signing_pubkey: vec![first_byte, 2],
    }
}

fn one_part_of_each_kind() -> [MlsPart; 9] {
    [
        MlsPart::Roles(statement(b"roles")),
        MlsPart::JoinRule(statement(b"rule")),
        MlsPart::DeviceProof(proof(vec![3, 4, 5])),
        MlsPart::StatementNames(names(5)),
        MlsPart::LinkProof(GroupLinkProof {
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            link_pubkey: vec![1, 2],
            signature: vec![0xaa, 0xbb, 0xcc],
        }),
        MlsPart::AddedAgents(vec![agent(98, 0xd0), agent(99, 0xd1)]),
        MlsPart::OwnerDeletion(SignedOwnerDeletion {
            root_pubkey: vec![1, 2],
            signed_bytes: b"deletion".to_vec(),
            signature: vec![0xaa, 0xbb, 0xcc],
        }),
        MlsPart::DeviceKey(device_key(DEVICE, 1)),
        MlsPart::CommunityGrant(statement(b"grant")),
    ]
}

#[test]
fn a_list_has_its_documented_bytes() -> TestResult {
    let documented = bytes_of(&format!("{HEADER_HEX}0001{REVOCATION_HEX}"))?;
    assert_eq!(encode_commit_parts(&[short_part()])?, documented);
    assert_eq!(decode_commit_parts(&documented).0, [short_part()]);
    assert!(encode_commit_parts(&[])?.is_empty());
    Ok(())
}

#[test]
fn every_other_kind_has_its_documented_bytes_in_both_lists() -> TestResult {
    let parts = one_part_of_each_kind();
    for (part, part_hex) in parts.iter().zip(OTHER_PARTS_HEX) {
        let one = std::slice::from_ref(part);
        let documented = bytes_of(&format!("{HEADER_HEX}0001{part_hex}"))?;
        assert_eq!(encode_commit_parts(one)?, documented, "{part:?}");
        assert_eq!(decode_commit_parts(&documented).0, one);
        // One byte more inside the part: this part can't be read.
        let length = part_hex.len() / 2 - 6 + 1;
        let longer = format!("{}{length:08x}{}00", &part_hex[..4], &part_hex[12..]);
        let list = bytes_of(&format!("{HEADER_HEX}0001{longer}"))?;
        assert_eq!(decode_commit_parts(&list).0, [], "{part:?}");
    }

    let in_group_info = bytes_of(&format!(
        "{GROUP_STATEMENTS_HEADER_HEX}0009{}",
        OTHER_PARTS_HEX.concat()
    ))?;
    assert_eq!(encode_group_statements(&parts)?, in_group_info);
    assert_eq!(decode_group_statements(&in_group_info).0, parts);
    // A list counts only in the place that its label names.
    assert_eq!(decode_commit_parts(&in_group_info).0, []);
    assert_eq!(decode_group_statements(&encode_commit_parts(&parts)?).0, []);
    Ok(())
}

#[test]
fn the_first_part_of_a_kind_counts() -> TestResult {
    let another_device = SigningDevice {
        device_id: 8,
        ..DEVICE
    };
    let sent = [
        MlsPart::StatementNames(names(5)),
        MlsPart::StatementNames(names(4)),
        MlsPart::DeviceProof(proof(vec![1])),
        MlsPart::DeviceProof(proof(vec![2])),
        MlsPart::DeviceKey(device_key(DEVICE, 1)),
        MlsPart::DeviceKey(device_key(DEVICE, 2)),
        MlsPart::DeviceKey(device_key(another_device, 3)),
        MlsPart::Roles(statement(b"first")),
        MlsPart::Roles(statement(b"second")),
        MlsPart::CommunityGrant(statement(b"first grant")),
        MlsPart::CommunityGrant(statement(b"second grant")),
        short_part(),
        short_part(),
    ];
    let read = decode_commit_parts(&encode_commit_parts(&sent)?);
    assert_eq!(read.statement_names(), Some(&names(5)));
    assert_eq!(read.proof_of(DEVICE), Some(&proof(vec![1])));
    assert_eq!(read.roles(), Some(&statement(b"first")));
    assert_eq!(read.community_grant(), Some(&statement(b"first grant")));
    assert_eq!(read.revocations().count(), 2);
    assert_eq!(read.proof_of(another_device), None);
    assert_eq!(read.key_of(DEVICE), Some(&device_key(DEVICE, 1)));
    let key_of_another = device_key(another_device, 3);
    assert_eq!(read.key_of(another_device), Some(&key_of_another));
    assert_eq!(read.join_rule(), None);
    assert!(read.added_agents().is_empty());
    Ok(())
}

#[test]
fn the_agents_that_a_commit_adds_are_named_once_each_in_rising_order() -> TestResult {
    let most: Vec<_> = (1..=MAX_ADDED_AGENTS as u64)
        .map(|id| agent(id, 1))
        .collect();
    let list = encode_commit_parts(&[MlsPart::AddedAgents(most.clone())])?;
    assert_eq!(decode_commit_parts(&list).added_agents(), most);

    let too_many = (0..=MAX_ADDED_AGENTS as u64)
        .map(|id| agent(id, 1))
        .collect();
    for agents in [
        too_many,
        Vec::new(),
        vec![agent(2, 1), agent(1, 1)],
        vec![agent(1, 1), agent(1, 2)],
    ] {
        let hex: String = agents
            .iter()
            .map(|a: &AgentIdentity| {
                format!(
                    "{:016x}{}",
                    a.agent_id,
                    format!("{:02x}", a.identity_hash[0]).repeat(48)
                )
            })
            .collect();
        assert!(encode_commit_parts(&[MlsPart::AddedAgents(agents)]).is_err());
        let list = bytes_of(&format!("{HEADER_HEX}00010007{:08x}{hex}", hex.len() / 2))?;
        assert_eq!(decode_commit_parts(&list).0, []);
    }
    Ok(())
}

/// The largest commit and GroupInfo that the design of signed joins makes: both statements full,
/// each signed by another device than the one that commits, after a change of the group owner.
#[test]
fn the_largest_statements_fit_both_limits() -> TestResult {
    let agents = |ids: std::ops::Range<u64>| ids.map(|id| agent(id, 1));
    let signer = agent(1, 1);
    let roles = GroupRoles {
        group_id: 77,
        number: 1,
        marked: true,
        owner: signer,
        signer_device_id: 7,
        admins: agents(100..132)
            .map(|agent| GroupAdminRole { agent, rights: 15 })
            .collect(),
        community_rule: Some(CommunityRule {
            community_id: 60,
            admits: CommunityRuleAdmits::Staff,
            number: 1,
            staff: agents(200..232).collect(),
        }),
    };
    let join_rule = GroupJoinRule {
        group_id: 77,
        number: 1,
        signer: DEVICE,
        setting: JoinSetting::Open,
        links: (0..32).map(|i| [i; 48]).collect(),
    };
    let signature = vec![0; ML_DSA_87_SIGNATURE_BYTES];
    let key = vec![0; ML_DSA_87_PUBLIC_KEY_BYTES];
    let signed = |signed_bytes| SignedGroupStatement {
        signed_bytes,
        signature: signature.clone(),
    };
    let full_proof = MlsPart::DeviceProof(DeviceProof {
        signing_pubkey: key.clone(),
        certificate: signature.clone(),
        ..proof(key.clone())
    });
    let mut parts = vec![
        MlsPart::Roles(signed(roles.signed_bytes()?)),
        MlsPart::JoinRule(signed(join_rule.signed_bytes()?)),
        full_proof.clone(),
        full_proof.clone(),
        MlsPart::OwnerDeletion(SignedOwnerDeletion {
            root_pubkey: key.clone(),
            signed_bytes: vec![0; 126],
            signature: signature.clone(),
        }),
    ];
    let extension = encode_group_statements(&parts)?;
    assert_eq!(decode_group_statements(&extension).0, parts);
    assert!(extension.len() <= MAX_GROUP_STATEMENTS_BYTES);

    parts.push(full_proof);
    parts.push(MlsPart::AddedAgents(agents(300..364).collect()));
    parts.resize(
        MAX_MLS_PARTS,
        MlsPart::DeviceRevocation(revocation(key, signature)),
    );
    let authenticated_data = encode_commit_parts(&parts)?;
    assert_eq!(decode_commit_parts(&authenticated_data).0, parts);
    assert!(authenticated_data.len() <= MAX_COMMIT_PARTS_BYTES);
    // Such a list is too long for a GroupInfo.
    assert!(encode_group_statements(&parts).is_err());
    Ok(())
}

#[test]
fn a_part_that_this_hgy_cannot_read_is_skipped_and_the_others_count() -> TestResult {
    // A kind of a later release, and a revocation with a signature suite of a later release.
    let later_kind = "7fff00000002beef";
    let later_suite = REVOCATION_HEX.replace("00010101", "00010102");
    let list = bytes_of(&format!(
        "{HEADER_HEX}0003{later_kind}{REVOCATION_HEX}{later_suite}"
    ))?;
    assert_eq!(decode_commit_parts(&list).0, [short_part()]);
    Ok(())
}

#[test]
fn bytes_that_are_not_a_list_count_as_no_parts() -> TestResult {
    let good = format!("{HEADER_HEX}0001{REVOCATION_HEX}");
    let another_version = good.replacen("00010201", "00020201", 1);
    let another_suite = good.replacen("00010201", "00010202", 1);
    let count_too_high = good.replacen(
        &format!("{HEADER_HEX}0001"),
        &format!("{HEADER_HEX}0002"),
        1,
    );
    let no_parts = format!("{HEADER_HEX}0000");
    let more_after_the_end = format!("{good}00");
    let cut_off = good[..good.len() - 2].to_string();
    for not_a_list in [
        String::new(),
        "00".to_string(),
        another_version,
        another_suite,
        count_too_high,
        no_parts,
        more_after_the_end,
        cut_off,
    ] {
        assert!(
            decode_commit_parts(&bytes_of(&not_a_list)?).0.is_empty(),
            "{not_a_list}"
        );
    }
    Ok(())
}

#[test]
fn a_list_over_a_limit_is_neither_made_nor_read() -> TestResult {
    let most = vec![short_part(); MAX_MLS_PARTS];
    assert_eq!(decode_commit_parts(&encode_commit_parts(&most)?).0, most);

    let one_more = vec![short_part(); MAX_MLS_PARTS + 1];
    assert!(encode_commit_parts(&one_more).is_err());
    let list = bytes_of(&format!(
        "{HEADER_HEX}{:04x}{}",
        MAX_MLS_PARTS + 1,
        REVOCATION_HEX.repeat(MAX_MLS_PARTS + 1)
    ))?;
    assert!(decode_commit_parts(&list).0.is_empty());

    // The header, the count, one kind and one length, and one byte more than the rest allows.
    let part_len = MAX_COMMIT_PARTS_BYTES - 24 - 2 - 6 + 1;
    let mut too_long = bytes_of(&format!("{HEADER_HEX}00017fff{part_len:08x}"))?;
    too_long.resize(MAX_COMMIT_PARTS_BYTES + 1, 0);
    assert!(decode_commit_parts(&too_long).0.is_empty());
    let signature = vec![0; MAX_COMMIT_PARTS_BYTES];
    let too_large = MlsPart::DeviceRevocation(revocation(Vec::new(), signature));
    assert!(encode_commit_parts(&[too_large]).is_err());

    // The server refuses exactly these two, so that no member has to read them.
    assert!(bounded_commit_parts(&list).is_err());
    assert!(bounded_commit_parts(&too_long).is_err());
    assert_eq!(bounded_commit_parts(&encode_commit_parts(&most)?)?.0, most);
    let not_a_list = vec![0; MAX_COMMIT_PARTS_BYTES];
    assert!(bounded_commit_parts(&not_a_list)?.0.is_empty());
    assert!(bounded_commit_parts(&[])?.0.is_empty());
    Ok(())
}

#[test]
fn a_revocation_from_a_commit_counts_only_under_its_agents_root_key() -> TestResult {
    let root = RootIdentity::from_seed([1; 32])?;
    let other_root = RootIdentity::from_seed([2; 32])?;
    // What the reader remembers of the agent: a hash, and no key.
    let remembered = AgentIdentity::of(42, root.public_key_bytes());
    let signed_by = |signer: &RootIdentity, shown_key: &RootIdentity| {
        let unsigned = revocation(shown_key.public_key_bytes().to_vec(), Vec::new());
        // The signature that the agent's owner makes with `hgy device revoke`.
        let signature = signer.sign_bytes(&canonical_device_revoke_bytes(
            PROTOCOL_VERSION,
            CipherSuiteId::MlDsa87,
            unsigned.agent_id,
            unsigned.device_id,
            unsigned.signed_at_ms,
        ))?;
        Ok::<_, CryptoError>(SignedDeviceRevocation {
            signature,
            ..unsigned
        })
    };
    let sent = [MlsPart::DeviceRevocation(signed_by(&root, &root)?)];
    let read = decode_commit_parts(&encode_commit_parts(&sent)?);
    let [MlsPart::DeviceRevocation(from_commit)] = read.0.as_slice() else {
        return Err(format!("expected one revocation, got {read:?}").into());
    };
    from_commit.verify(&remembered)?;

    // Another Root key signed it, shown with that key or with the agent's own.
    assert!(matches!(
        signed_by(&other_root, &other_root)?.verify(&remembered),
        Err(CryptoError::GroupStatement(_))
    ));
    assert!(matches!(
        signed_by(&other_root, &root)?.verify(&remembered),
        Err(CryptoError::MlDsaVerify)
    ));
    // It names a device of its own agent only.
    let another_agent = AgentIdentity::of(43, root.public_key_bytes());
    assert!(from_commit.verify(&another_agent).is_err());
    let another_device = SignedDeviceRevocation {
        device_id: 8,
        ..from_commit.clone()
    };
    assert!(matches!(
        another_device.verify(&remembered),
        Err(CryptoError::MlDsaVerify)
    ));
    Ok(())
}
