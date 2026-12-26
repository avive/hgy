//! A device that remembers a group's owner accepts another one only with the old owner's own
//! signature on the deletion of its account.

use bba_crypto::{
    AgentIdentity, CryptoError, RootIdentity, SignedOwnerDeletion,
    canonical_account_delete_cancel_v2_bytes, canonical_account_delete_confirm_v2_bytes,
};
use bba_proto::CipherSuiteId;

const OWNER: u64 = 42;
const SUITE: CipherSuiteId = CipherSuiteId::MlDsa87;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn signed(root: &RootIdentity, signed_bytes: Vec<u8>) -> Result<SignedOwnerDeletion, CryptoError> {
    Ok(SignedOwnerDeletion {
        root_pubkey: root.public_key_bytes().to_vec(),
        signature: root.sign_bytes(&signed_bytes)?,
        signed_bytes,
    })
}

fn deletion_of(agent_id: u64) -> Vec<u8> {
    canonical_account_delete_confirm_v2_bytes(
        SUITE,
        agent_id,
        3,
        &[5; 48],
        1_798_000_000_000,
        &[6; 16],
    )
}

#[test]
fn only_the_old_owners_root_key_shows_that_its_account_is_deleted() -> TestResult {
    let root = RootIdentity::from_seed([1; 32])?;
    let owner = AgentIdentity::of(OWNER, root.public_key_bytes());
    let deletion = signed(&root, deletion_of(OWNER))?;
    deletion.verify(&owner)?;

    let other_root = RootIdentity::from_seed([2; 32])?;
    assert!(
        signed(&other_root, deletion_of(OWNER))?
            .verify(&owner)
            .is_err()
    );
    assert!(
        signed(&root, deletion_of(OWNER + 1))?
            .verify(&owner)
            .is_err()
    );
    let cancelled =
        canonical_account_delete_cancel_v2_bytes(SUITE, OWNER, 3, 1_798_000_000_000, &[6; 16]);
    assert!(signed(&root, cancelled)?.verify(&owner).is_err());
    let changed = SignedOwnerDeletion {
        signature: signed(&other_root, deletion_of(OWNER))?.signature,
        ..deletion
    };
    assert!(matches!(
        changed.verify(&owner),
        Err(CryptoError::MlDsaVerify)
    ));
    Ok(())
}
