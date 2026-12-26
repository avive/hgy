//! A group's roles statement and join rule sign fixed bytes, and they count only from a certified
//! device of an agent that may make them.
//!
//! Members on different releases must read a statement the same way, or they decide differently
//! about a commit and can no longer read each other. So a statement has one form for its content,
//! and any other form of it isn't one.
//!
//! The expected bytes were made outside this crate, with a script that follows the layouts in
//! `docs/crypto-and-auth-spec.md` §3.1. One field, or one entry of a list, stands on each line.

use bba_crypto::{
    AgentIdentity, CommunityRule, CommunityRuleAdmits, CryptoError, DeviceKeyHashes, DeviceProof,
    GroupAdminRole, GroupJoinRule, GroupRoles, JoinSetting, PROTOCOL_VERSION, RootIdentity,
    SignedGroupStatement, SigningDevice, sha384,
};
use bba_proto::{CipherSuiteId, WIRE_RIGHT_BAN_MEMBERS, WIRE_RIGHT_MANAGE_SPACES};

const ROLES_HEX: &str = "\
    6262612d67726f75702d726f6c65732d76310000010101\
    000000000000004d\
    0000000000000005\
    01\
    000000000000002aa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\
    0000000000000007\
    00000002\
    0000000000000032b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b108\
    0000000000000033b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b203\
";
const JOIN_RULE_HEX: &str = "\
    6262612d67726f75702d6a6f696e2d72756c652d76310000010101\
    000000000000004d\
    0000000000000006\
    0000000000000032\
    0000000000000008\
    03\
    00000002\
    111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111\
    222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222\
";
const BADGE_RULE_HEX: &str = "\
    000000000000003c\
    03\
    0003\
    0000000000000009\
    00000002\
    000000000000002aa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\
    000000000000003dc1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1\
";

const GROUP: u64 = 77;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn agent(agent_id: u64, hash_byte: u8) -> AgentIdentity {
    AgentIdentity {
        agent_id,
        identity_hash: [hash_byte; 48],
    }
}

fn documented_roles() -> GroupRoles {
    GroupRoles {
        group_id: GROUP,
        number: 5,
        marked: true,
        owner: agent(42, 0xa1),
        signer_device_id: 7,
        admins: vec![
            GroupAdminRole {
                agent: agent(50, 0xb1),
                rights: 8,
            },
            GroupAdminRole {
                agent: agent(51, 0xb2),
                rights: 3,
            },
        ],
        community_rule: None,
    }
}

fn documented_join_rule() -> GroupJoinRule {
    GroupJoinRule {
        group_id: GROUP,
        number: 6,
        signer: SigningDevice {
            agent_id: 50,
            device_id: 8,
        },
        setting: JoinSetting::Open,
        links: vec![[0x11; 48], [0x22; 48]],
    }
}

/// An agent with its Root key and one device.
struct Member {
    root: RootIdentity,
    device: RootIdentity,
    id: SigningDevice,
}

impl Member {
    fn new(agent_id: u64, device_id: u64, seed: u8) -> Result<Self, CryptoError> {
        Ok(Self {
            root: RootIdentity::from_seed([seed; 32])?,
            device: RootIdentity::from_seed([seed + 100; 32])?,
            id: SigningDevice {
                agent_id,
                device_id,
            },
        })
    }

    fn identity(&self) -> AgentIdentity {
        AgentIdentity::of(self.id.agent_id, self.root.public_key_bytes())
    }

    fn proof(&self) -> Result<DeviceProof, CryptoError> {
        let signing_pubkey = self.device.public_key_bytes().to_vec();
        let hpke_suite = CipherSuiteId::HpkeXwingChaCha20Poly1305;
        let certificate = self.root.certify_device_keys(&DeviceKeyHashes::of_keys(
            &signing_pubkey,
            hpke_suite,
            b"hpke key",
        ))?;
        Ok(DeviceProof {
            device: self.id,
            signing_pubkey,
            hpke_suite,
            hpke_pubkey_sha384: sha384(b"hpke key"),
            root_pubkey: self.root.public_key_bytes().to_vec(),
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            certificate,
        })
    }
}

/// A group owner, an admin with the manage spaces right, and one with another right only.
struct Group {
    owner: Member,
    spaces_admin: Member,
    other_admin: Member,
}

impl Group {
    fn new() -> Result<Self, CryptoError> {
        Ok(Self {
            owner: Member::new(42, 7, 1)?,
            spaces_admin: Member::new(50, 8, 2)?,
            other_admin: Member::new(51, 9, 3)?,
        })
    }

    fn roles(&self) -> GroupRoles {
        GroupRoles {
            owner: self.owner.identity(),
            admins: vec![
                GroupAdminRole {
                    agent: self.spaces_admin.identity(),
                    rights: WIRE_RIGHT_MANAGE_SPACES,
                },
                GroupAdminRole {
                    agent: self.other_admin.identity(),
                    rights: WIRE_RIGHT_BAN_MEMBERS,
                },
            ],
            ..documented_roles()
        }
    }

    fn join_rule_by(&self, signer: &Member) -> GroupJoinRule {
        GroupJoinRule {
            signer: signer.id,
            ..documented_join_rule()
        }
    }
}

/// Bytes signed as they are, whether they have the one form or not.
fn signed_by(member: &Member, signed_bytes: Vec<u8>) -> Result<SignedGroupStatement, CryptoError> {
    Ok(SignedGroupStatement {
        signature: member.device.sign_bytes(&signed_bytes)?,
        signed_bytes,
    })
}

#[test]
fn both_statements_sign_their_documented_bytes() -> TestResult {
    let no_community_rule = "00";
    assert_eq!(
        hex(&documented_roles().signed_bytes()?),
        format!("{ROLES_HEX}{no_community_rule}")
    );
    assert_eq!(hex(&documented_join_rule().signed_bytes()?), JOIN_RULE_HEX);
    for (setting, byte) in [
        (JoinSetting::InviteOnly, "01"),
        (JoinSetting::RequestToJoin, "02"),
        (JoinSetting::Open, "03"),
        (JoinSetting::StreamOpen, "04"),
        (JoinSetting::StreamApprovalRequired, "05"),
        (JoinSetting::StreamPaidSubscription, "06"),
    ] {
        let rule = GroupJoinRule {
            setting,
            links: Vec::new(),
            ..documented_join_rule()
        };
        assert!(hex(&rule.signed_bytes()?).ends_with(&format!("{byte}00000000")));
    }
    Ok(())
}

#[test]
fn the_community_rule_stands_last_in_the_roles_with_its_documented_bytes() -> TestResult {
    let badge_rule = CommunityRule {
        community_id: 60,
        admits: CommunityRuleAdmits::Badge(3),
        number: 9,
        staff: vec![agent(42, 0xa1), agent(61, 0xc1)],
    };
    let without_staff = |admits| CommunityRule {
        admits,
        staff: Vec::new(),
        ..badge_rule.clone()
    };
    for (rule, bytes) in [
        (badge_rule.clone(), BADGE_RULE_HEX),
        (
            without_staff(CommunityRuleAdmits::Members),
            "000000000000003c010000000000000000000900000000",
        ),
        (
            without_staff(CommunityRuleAdmits::Staff),
            "000000000000003c020000000000000000000900000000",
        ),
    ] {
        let roles = GroupRoles {
            community_rule: Some(rule),
            ..documented_roles()
        };
        assert_eq!(hex(&roles.signed_bytes()?), format!("{ROLES_HEX}01{bytes}"));
    }
    Ok(())
}

#[test]
fn roles_count_only_from_a_certified_device_of_the_group_owner_that_they_name() -> TestResult {
    let group = Group::new()?;
    let mut roles = group.roles();
    roles.community_rule = Some(CommunityRule {
        community_id: 60,
        admits: CommunityRuleAdmits::Staff,
        number: 9,
        staff: vec![group.owner.identity()],
    });
    let signed = roles.sign(&group.owner.device)?;
    let proof = group.owner.proof()?;
    assert_eq!(signed.verify_roles(GROUP, &proof)?, roles);
    assert_eq!(signed.roles_signer()?, group.owner.id);

    assert!(signed.verify_roles(GROUP + 1, &proof).is_err());
    let by_an_admin = roles.sign(&group.spaces_admin.device)?;
    assert!(by_an_admin.verify_roles(GROUP, &proof).is_err());
    assert!(
        by_an_admin
            .verify_roles(GROUP, &group.spaces_admin.proof()?)
            .is_err()
    );
    // The same agent ID and device under a Root key that isn't the group owner's.
    let other_root = Member {
        root: RootIdentity::from_seed([9; 32])?,
        ..Member::new(42, 7, 1)?
    };
    assert!(signed.verify_roles(GROUP, &other_root.proof()?).is_err());
    // The group owner's Root key with a certificate that it didn't make.
    let not_certified = DeviceProof {
        certificate: other_root.proof()?.certificate,
        ..proof.clone()
    };
    assert!(signed.verify_roles(GROUP, &not_certified).is_err());
    let another_device = DeviceProof {
        device: SigningDevice {
            device_id: 6,
            ..proof.device
        },
        ..proof.clone()
    };
    assert!(signed.verify_roles(GROUP, &another_device).is_err());
    let unmarked = GroupRoles {
        marked: false,
        ..roles
    };
    let changed = SignedGroupStatement {
        signed_bytes: unmarked.signed_bytes()?,
        ..signed
    };
    assert!(matches!(
        changed.verify_roles(GROUP, &proof),
        Err(CryptoError::MlDsaVerify)
    ));
    Ok(())
}

#[test]
fn a_join_rule_counts_from_the_group_owner_or_an_admin_with_manage_spaces() -> TestResult {
    let group = Group::new()?;
    let roles = group.roles();
    for signer in [&group.owner, &group.spaces_admin] {
        let rule = group.join_rule_by(signer);
        let signed = rule.sign(&signer.device)?;
        assert_eq!(signed.join_rule_signer()?, signer.id);
        assert_eq!(signed.verify_join_rule(&roles, &signer.proof()?)?, rule);
    }

    let stranger = Member::new(99, 12, 4)?;
    for signer in [&group.other_admin, &stranger] {
        let signed = group.join_rule_by(signer).sign(&signer.device)?;
        assert!(signed.verify_join_rule(&roles, &signer.proof()?).is_err());
    }
    let signed = group.join_rule_by(&group.owner).sign(&group.owner.device)?;
    let another_group = GroupRoles {
        group_id: GROUP + 1,
        ..roles
    };
    assert!(
        signed
            .verify_join_rule(&another_group, &group.owner.proof()?)
            .is_err()
    );
    Ok(())
}

#[test]
fn neither_statement_counts_as_the_other() -> TestResult {
    let group = Group::new()?;
    let (roles, proof) = (group.roles(), group.owner.proof()?);
    let signed_roles = roles.sign(&group.owner.device)?;
    let signed_rule = group.join_rule_by(&group.owner).sign(&group.owner.device)?;
    assert!(signed_roles.verify_join_rule(&roles, &proof).is_err());
    assert!(signed_rule.verify_roles(GROUP, &proof).is_err());
    Ok(())
}

#[test]
fn a_statement_in_another_form_is_neither_signed_nor_read() -> TestResult {
    let group = Group::new()?;
    let good = group.roles();
    let rule = group.join_rule_by(&group.owner);
    let proof = group.owner.proof()?;
    let admin = |agent_id: u64, rights: u8| GroupAdminRole {
        agent: agent(agent_id, 1),
        rights,
    };
    for admins in [
        vec![admin(51, 1), admin(50, 1)],
        vec![admin(50, 1), admin(50, 2)],
        vec![admin(good.owner.agent_id, 1)],
        vec![admin(50, 0)],
        vec![admin(50, 0b1_0000)],
        (100..133).map(|id| admin(id, 1)).collect(),
    ] {
        let roles = GroupRoles {
            admins,
            ..good.clone()
        };
        assert!(roles.signed_bytes().is_err(), "{:?}", roles.admins);
    }
    let no_number = GroupRoles {
        number: 0,
        ..good.clone()
    };
    assert!(no_number.signed_bytes().is_err());
    for links in [
        vec![[2; 48], [1; 48]],
        vec![[1; 48], [1; 48]],
        (0..33).map(|i| [i; 48]).collect(),
    ] {
        let rule = GroupJoinRule {
            links,
            ..rule.clone()
        };
        assert!(rule.signed_bytes().is_err());
    }

    // The same faults in bytes that the group owner's device signed all the same.
    let bytes = good.signed_bytes()?;
    let mark_at = 23 + 8 + 8;
    let admins_at = mark_at + 1 + 56 + 8 + 4;
    let mut mark_two = bytes.clone();
    mark_two[mark_at] = 2;
    let mut admins_swapped = bytes.clone();
    admins_swapped[admins_at..admins_at + 2 * 57].rotate_left(57);
    let mut unknown_right = bytes.clone();
    unknown_right[admins_at + 56] = 0b1_0000;
    let mut more_after_the_end = bytes.clone();
    more_after_the_end.push(0);
    let mut another_version = bytes.clone();
    another_version[20] = 2;
    let cut_off = bytes[..bytes.len() - 1].to_vec();
    for other_form in [
        mark_two,
        admins_swapped,
        unknown_right,
        more_after_the_end,
        another_version,
        cut_off,
    ] {
        let signed = signed_by(&group.owner, other_form)?;
        assert!(matches!(
            signed.verify_roles(GROUP, &proof),
            Err(CryptoError::GroupStatement(_))
        ));
    }
    signed_by(&group.owner, bytes)?.verify_roles(GROUP, &proof)?;
    Ok(())
}
