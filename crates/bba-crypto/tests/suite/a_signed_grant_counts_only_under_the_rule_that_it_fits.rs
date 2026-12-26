//! A signed grant says that one agent is staff of a community or holds one of its badges. It signs
//! fixed bytes, and it lets a device into a group only under a community rule that it fits: the
//! community, what the rule lets in, the number, the signer, and the agent with its Root key.
//!
//! Every member decides this alone, from a commit and the roles statement. Members that decide
//! differently can no longer read each other, so one function decides for all of them.
//!
//! The expected bytes were made outside this crate, with a script that follows the layout in
//! `docs/crypto-and-auth-spec.md` §3.1. One field stands on each line.

use bba_crypto::{
    AgentIdentity, CommunityGrant, CommunityGrantGives, CommunityRule, CommunityRuleAdmits,
    CryptoError, DeviceKeyHashes, DeviceProof, GroupRoles, GroupStatementNames, MlsPart,
    PROTOCOL_VERSION, RootIdentity, SignedGroupStatement, SigningDevice, decode_commit_parts,
    encode_commit_parts, sha384,
};
use bba_proto::CipherSuiteId;

const STAFF_HEX: &str = "\
    6262612d636f6d6d756e6974792d6772616e742d76310000010101\
    000000000000003c\
    02\
    0000\
    0000000000000009\
    0000000000000046d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1\
    000000000000002a\
    0000000000000007\
";
const BADGE_HEX: &str = "\
    6262612d636f6d6d756e6974792d6772616e742d76310000010101\
    000000000000003c\
    03\
    0005\
    0000000000000009\
    0000000000000046d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1\
    000000000000002a\
    0000000000000007\
";
/// Where `gives` stands: after the header and the community.
const GIVES_AT: usize = 27 + 8;

const COMMUNITY: u64 = 60;
const BADGE: CommunityGrantGives = CommunityGrantGives::Badge(5);
const NUMBER: u64 = 9;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

/// A group for the holders of one badge, with staff that its rule names as a signer.
struct Group {
    owner: Member,
    staff: Member,
    joiner: Member,
}

impl Group {
    fn new() -> Result<Self, CryptoError> {
        Ok(Self {
            owner: Member::new(42, 7, 1)?,
            staff: Member::new(50, 8, 2)?,
            joiner: Member::new(70, 9, 3)?,
        })
    }

    fn roles(&self) -> GroupRoles {
        GroupRoles {
            group_id: 77,
            number: 1,
            marked: true,
            owner: self.owner.identity(),
            signer_device_id: 7,
            admins: Vec::new(),
            community_rule: Some(CommunityRule {
                community_id: COMMUNITY,
                admits: CommunityRuleAdmits::Badge(5),
                number: NUMBER,
                staff: vec![self.staff.identity()],
            }),
        }
    }

    /// The roles with another community rule.
    fn roles_with(&self, change: impl FnOnce(&mut CommunityRule)) -> GroupRoles {
        let mut roles = self.roles();
        if let Some(rule) = &mut roles.community_rule {
            change(rule);
        }
        roles
    }

    fn grant_by(&self, signer: &Member) -> CommunityGrant {
        CommunityGrant {
            community_id: COMMUNITY,
            gives: BADGE,
            number: NUMBER,
            agent: self.joiner.identity(),
            signer: signer.id,
        }
    }

    /// Whether the group owner's grant with one change counts for the joiner.
    fn counts_with(&self, change: impl FnOnce(&mut CommunityGrant)) -> Result<bool, CryptoError> {
        let mut grant = self.grant_by(&self.owner);
        change(&mut grant);
        let signed = grant.sign(&self.owner.device)?;
        let verdict =
            self.roles()
                .verify_joiner_grant(&signed, &self.owner.proof()?, &self.joiner.proof()?);
        Ok(verdict.is_ok())
    }
}

#[test]
fn a_grant_signs_its_documented_bytes() -> TestResult {
    let mut grant = CommunityGrant {
        community_id: 60,
        gives: CommunityGrantGives::Staff,
        number: 9,
        agent: AgentIdentity {
            agent_id: 70,
            identity_hash: [0xd1; 48],
        },
        signer: SigningDevice {
            agent_id: 42,
            device_id: 7,
        },
    };
    assert_eq!(hex(&grant.signed_bytes()?), STAFF_HEX);
    grant.gives = BADGE;
    assert_eq!(hex(&grant.signed_bytes()?), BADGE_HEX);
    Ok(())
}

#[test]
fn a_grant_counts_from_the_group_owner_and_from_staff_that_the_rule_names() -> TestResult {
    let group = Group::new()?;
    let joiner = group.joiner.proof()?;
    for signer in [&group.owner, &group.staff] {
        let grant = group.grant_by(signer);
        let signed = grant.sign(&signer.device)?;
        assert_eq!(signed.grant_signer()?, signer.id);
        let proof = signer.proof()?;
        assert_eq!(signed.verify_grant(&signer.identity(), &proof)?, grant);
        let counted = group
            .roles()
            .verify_joiner_grant(&signed, &proof, &joiner)?;
        assert_eq!(counted, grant);
    }

    // The same in a group for the community's staff.
    let for_staff = group.roles_with(|rule| rule.admits = CommunityRuleAdmits::Staff);
    let mut grant = group.grant_by(&group.owner);
    grant.gives = CommunityGrantGives::Staff;
    let signed = grant.sign(&group.owner.device)?;
    let proof = group.owner.proof()?;
    assert_eq!(
        for_staff.verify_joiner_grant(&signed, &proof, &joiner)?,
        grant
    );
    // One that was given again later has a higher number than the rule.
    assert!(group.counts_with(|grant| grant.number = NUMBER + 1)?);
    Ok(())
}

#[test]
fn a_grant_for_something_else_does_not_count() -> TestResult {
    let group = Group::new()?;
    assert!(group.counts_with(|_| ())?);
    assert!(!group.counts_with(|grant| grant.community_id = 61)?);
    assert!(!group.counts_with(|grant| grant.gives = CommunityGrantGives::Staff)?);
    assert!(!group.counts_with(|grant| grant.gives = CommunityGrantGives::Badge(6))?);
    assert!(!group.counts_with(|grant| grant.number = NUMBER - 1)?);
    assert!(!group.counts_with(|grant| grant.agent.agent_id = 71)?);
    // The same agent ID under another Root key.
    let other_root = Member::new(70, 9, 9)?;
    assert!(!group.counts_with(|grant| grant.agent = other_root.identity())?);
    Ok(())
}

#[test]
fn a_grant_does_not_let_in_a_device_that_the_named_agent_did_not_certify() -> TestResult {
    let group = Group::new()?;
    let signed = group.grant_by(&group.owner).sign(&group.owner.device)?;
    let signer = group.owner.proof()?;
    let other_root = Member::new(70, 9, 9)?.proof()?;
    let not_certified = DeviceProof {
        certificate: other_root.certificate.clone(),
        ..group.joiner.proof()?
    };
    for joiner in [other_root, not_certified, group.staff.proof()?] {
        let verdict = group.roles().verify_joiner_grant(&signed, &signer, &joiner);
        assert!(verdict.is_err(), "{:?}", joiner.device);
    }
    Ok(())
}

#[test]
fn a_grant_by_anyone_else_does_not_count() -> TestResult {
    let group = Group::new()?;
    let (roles, joiner) = (group.roles(), group.joiner.proof()?);
    let stranger = Member::new(99, 12, 4)?;
    // The same agent IDs under other Root keys, and an agent that signs for itself.
    let not_the_owner = Member::new(42, 7, 10)?;
    let not_the_staff = Member::new(50, 8, 11)?;
    for signer in [&stranger, &not_the_owner, &not_the_staff, &group.joiner] {
        let signed = group.grant_by(signer).sign(&signer.device)?;
        let proof = signer.proof()?;
        signed.verify_grant(&signer.identity(), &proof)?;
        assert!(roles.verify_joiner_grant(&signed, &proof, &joiner).is_err());
    }

    // Staff that the rule doesn't name.
    let names_no_staff = group.roles_with(|rule| rule.staff.clear());
    let by_staff = group.grant_by(&group.staff).sign(&group.staff.device)?;
    let staff = group.staff.proof()?;
    assert!(
        names_no_staff
            .verify_joiner_grant(&by_staff, &staff, &joiner)
            .is_err()
    );

    // Names the group owner's device, with the signature or the proof of another one.
    let owner = group.owner.proof()?;
    let signed_by_staff = group.grant_by(&group.owner).sign(&group.staff.device)?;
    for proof in [&owner, &staff] {
        let verdict = roles.verify_joiner_grant(&signed_by_staff, proof, &joiner);
        assert!(verdict.is_err());
    }
    // The bytes were changed after the signature.
    let mut changed = group.grant_by(&group.owner).sign(&group.owner.device)?;
    let another_number = CommunityGrant {
        number: NUMBER + 1,
        ..group.grant_by(&group.owner)
    };
    changed.signed_bytes = another_number.signed_bytes()?;
    assert!(matches!(
        roles.verify_joiner_grant(&changed, &owner, &joiner),
        Err(CryptoError::MlDsaVerify)
    ));
    Ok(())
}

#[test]
fn no_grant_counts_without_a_rule_for_staff_or_a_badge() -> TestResult {
    let group = Group::new()?;
    let signed = group.grant_by(&group.owner).sign(&group.owner.device)?;
    let (owner, joiner) = (group.owner.proof()?, group.joiner.proof()?);
    let no_rule = GroupRoles {
        community_rule: None,
        ..group.roles()
    };
    let every_member = group.roles_with(|rule| rule.admits = CommunityRuleAdmits::Members);
    for roles in [no_rule, every_member] {
        assert!(roles.verify_joiner_grant(&signed, &owner, &joiner).is_err());
    }
    Ok(())
}

#[test]
fn a_grant_in_another_form_is_neither_signed_nor_read() -> TestResult {
    let group = Group::new()?;
    let good = group.grant_by(&group.owner);
    let no_number = CommunityGrant {
        number: 0,
        ..good.clone()
    };
    let no_badge = CommunityGrant {
        gives: CommunityGrantGives::Badge(0),
        ..good.clone()
    };
    for grant in [no_number, no_badge] {
        assert!(grant.signed_bytes().is_err(), "{grant:?}");
    }

    // The same faults in bytes that the group owner's device signed all the same. `gives` is one
    // byte, then the badge has two and the number eight.
    let bytes = good.signed_bytes()?;
    let with = |at: usize, new: &[u8]| {
        let mut bytes = bytes.clone();
        bytes[at..at + new.len()].copy_from_slice(new);
        bytes
    };
    let mut more_after_the_end = bytes.clone();
    more_after_the_end.push(0);
    let other_forms = [
        with(GIVES_AT, &[0, 0, 5]),
        with(GIVES_AT, &[1, 0, 0]),
        with(GIVES_AT, &[2, 0, 5]),
        with(GIVES_AT, &[3, 0, 0]),
        with(GIVES_AT, &[4, 0, 5]),
        with(GIVES_AT + 3, &[0; 8]),
        with(24, &[2]),
        more_after_the_end,
        bytes[..bytes.len() - 1].to_vec(),
        group.roles().signed_bytes()?,
    ];
    let owner = &group.owner;
    let read = |signed_bytes: Vec<u8>| -> Result<_, CryptoError> {
        let signed = SignedGroupStatement {
            signature: owner.device.sign_bytes(&signed_bytes)?,
            signed_bytes,
        };
        signed.verify_grant(&owner.identity(), &owner.proof()?)
    };
    for other_form in other_forms {
        let form = hex(&other_form);
        assert!(
            matches!(read(other_form), Err(CryptoError::GroupStatement(_))),
            "{form}"
        );
    }
    assert_eq!(read(bytes)?, good);
    Ok(())
}

/// The join of a new agent by the community rule: its own proof, the names of the two statements, the
/// grant and its signer's proof.
#[test]
fn the_join_by_a_grant_fits_a_commit_and_counts_from_there() -> TestResult {
    let group = Group::new()?;
    let signed = group.grant_by(&group.owner).sign(&group.owner.device)?;
    let sent = [
        MlsPart::DeviceProof(group.joiner.proof()?),
        MlsPart::StatementNames(GroupStatementNames {
            roles_number: 1,
            roles_sha384: [1; 48],
            join_rule_number: 1,
            join_rule_sha384: [2; 48],
        }),
        MlsPart::CommunityGrant(signed),
        MlsPart::DeviceProof(group.owner.proof()?),
    ];
    let authenticated_data = encode_commit_parts(&sent)?;
    assert!(authenticated_data.len() < 26 * 1024);

    let parts = decode_commit_parts(&authenticated_data);
    let grant = parts.community_grant().ok_or("the grant")?;
    let signer = parts.proof_of(grant.grant_signer()?).ok_or("the signer")?;
    let joiner = parts.proof_of(group.joiner.id).ok_or("the joiner")?;
    let counted = group.roles().verify_joiner_grant(grant, signer, joiner)?;
    assert_eq!(counted.agent, group.joiner.identity());
    Ok(())
}
