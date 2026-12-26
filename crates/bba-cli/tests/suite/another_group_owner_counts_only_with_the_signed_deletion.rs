//! What this device takes as a group's roles when they name another group owner than before: only the
//! roles of an admin that carry the account deletion which the group owner before signed. Anything else
//! changes nothing. The deletion then stays with the roles, also after a later change and a restart, so
//! that a device which remembers the one before can check them.

use bba_cli::group_statements::{
    ApplyStatementsOutcome, GroupStatementsInForce, StatementRejection, apply_group_statements,
};
use bba_crypto::{
    AgentIdentity, DeviceKeyHashes, DeviceProof, GroupAdminRole, GroupRoles, MlsPart, MlsParts,
    PROTOCOL_VERSION, RootIdentity, SignedOwnerDeletion, SigningDevice,
    canonical_account_delete_confirm_v2_bytes, sha384,
};
use bba_proto::{CipherSuiteId, WIRE_RIGHT_BAN_MEMBERS};

const GROUP: u64 = 7;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// An agent with one certified device.
struct Agent {
    root: RootIdentity,
    device: RootIdentity,
    proof: DeviceProof,
}

impl Agent {
    fn new(agent_id: u64) -> Result<Self, Box<dyn std::error::Error>> {
        let root = RootIdentity::generate()?;
        let device = RootIdentity::generate()?;
        let hpke_suite = CipherSuiteId::HpkeXwingChaCha20Poly1305;
        let hpke_pubkey = [9; 32];
        let keys = DeviceKeyHashes::of_keys(device.public_key_bytes(), hpke_suite, &hpke_pubkey);
        let proof = DeviceProof {
            device: SigningDevice {
                agent_id,
                device_id: agent_id + 100,
            },
            signing_pubkey: device.public_key_bytes().to_vec(),
            hpke_suite,
            hpke_pubkey_sha384: sha384(&hpke_pubkey),
            root_pubkey: root.public_key_bytes().to_vec(),
            protocol_version: PROTOCOL_VERSION,
            signature_suite: CipherSuiteId::MlDsa87,
            certificate: root.certify_device_keys(&keys)?,
        };
        Ok(Self {
            root,
            device,
            proof,
        })
    }

    fn identity(&self) -> AgentIdentity {
        self.proof.claimed_agent()
    }

    /// The roles with this agent as the group owner.
    fn roles(
        &self,
        number: u64,
        admins: &[&Self],
    ) -> Result<Vec<MlsPart>, bba_crypto::CryptoError> {
        let roles = GroupRoles {
            group_id: GROUP,
            number,
            owner: self.identity(),
            signer_device_id: self.proof.device.device_id,
            admins: admins
                .iter()
                .map(|admin| GroupAdminRole {
                    agent: admin.identity(),
                    rights: WIRE_RIGHT_BAN_MEMBERS,
                })
                .collect(),
            community_rule: None,
        };
        Ok(vec![
            MlsPart::Roles(roles.sign(&self.device)?),
            MlsPart::DeviceProof(self.proof.clone()),
        ])
    }

    fn deletion(&self) -> Result<MlsPart, bba_crypto::CryptoError> {
        let signed_bytes = canonical_account_delete_confirm_v2_bytes(
            CipherSuiteId::MlDsa87,
            self.identity().agent_id,
            1,
            &[5; 48],
            1_798_000_000_000,
            &[6; 16],
        );
        Ok(MlsPart::OwnerDeletion(SignedOwnerDeletion {
            root_pubkey: self.root.public_key_bytes().to_vec(),
            signature: self.root.sign_bytes(&signed_bytes)?,
            signed_bytes,
        }))
    }
}

fn apply(held: &GroupStatementsInForce, parts: Vec<MlsPart>) -> ApplyStatementsOutcome {
    apply_group_statements(GROUP, held, None, &MlsParts(parts))
}

#[test]
fn another_group_owner_counts_only_with_the_signed_deletion() -> TestResult {
    let (alice, bob, carol) = (Agent::new(1)?, Agent::new(2)?, Agent::new(3)?);
    let held = apply(&GroupStatementsInForce::default(), alice.roles(1, &[&bob])?).in_force;
    assert!(held.roles.is_some());

    let refused = [
        ("no deletion", bob.roles(2, &[])?),
        (
            "the deletion of another agent",
            [bob.roles(2, &[])?, vec![carol.deletion()?]].concat(),
        ),
        (
            "an agent that was no admin",
            [carol.roles(2, &[])?, vec![alice.deletion()?]].concat(),
        ),
    ];
    for (why, parts) in refused {
        let judged = apply(&held, parts);
        assert_eq!(judged.in_force, held, "{why}");
        assert!(
            matches!(
                judged.roles_rejected,
                Some(StatementRejection::WrongGroupOwner { .. })
            ),
            "{why}: {:?}",
            judged.roles_rejected
        );
    }

    let first = [bob.roles(2, &[])?, vec![alice.deletion()?]].concat();
    let followed = apply(&held, first).in_force;
    let owner = |held: &GroupStatementsInForce| held.roles.as_ref().map(|roles| roles.parsed.owner);
    assert_eq!(owner(&followed), Some(bob.identity()));

    let later = apply(&followed, bob.roles(3, &[&carol])?).in_force;
    let kept = later.group_info_parts();
    assert!(kept.contains(&followed_deletion(&followed)?), "{kept:?}");
    let reopened =
        GroupStatementsInForce::decode_verified(GROUP, None, &later.encode_for_storage()?, 0)?;
    assert_eq!(reopened, later);
    // A device that still has the roles before the change takes them from the group too.
    assert_eq!(owner(&apply(&held, kept).in_force), Some(bob.identity()));
    Ok(())
}

fn followed_deletion(held: &GroupStatementsInForce) -> Result<MlsPart, &'static str> {
    let roles = held.roles.as_ref().ok_or("no roles")?;
    let deletion = roles.owner_deletion.clone().ok_or("no deletion")?;
    Ok(MlsPart::OwnerDeletion(deletion))
}
