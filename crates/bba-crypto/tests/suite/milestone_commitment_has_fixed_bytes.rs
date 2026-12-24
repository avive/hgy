//! Fixed bytes for `canonical_milestone_commitment` (`bba-milestone-v1`), the SHA-384 commitment a
//! worker sends with `milestone_submitted: true` on a Marketplace relay and later discloses in a
//! complaint. The label has no signing vector, because nothing signs it directly, so these two
//! values are the only pin on its layout: `"bba-milestone-v1" || 0x00 || listing_id u64 BE ||
//! worker_agent_id u64 BE || LP(salt) || LP(deliverable)`, where `LP` is a `u32` big-endian length
//! and then the bytes.
//!
//! The expected values were computed outside this crate, with `shasum -a 384` over bytes written
//! by hand from that layout. A change to the label, the field order or the length prefix changes
//! them, and a commitment that a worker already sent would no longer match its disclosure.

use bba_crypto::canonical_milestone_commitment;

const LISTING_ID: u64 = 0x0102_0304_0506_0708;
const WORKER_AGENT_ID: u64 = 0x1112_1314_1516_1718;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn milestone_commitment_of_a_salt_and_a_deliverable_has_fixed_bytes() {
    let salt: Vec<u8> = (0x50..=0x5f).collect();
    let commitment = canonical_milestone_commitment(
        LISTING_ID,
        WORKER_AGENT_ID,
        &salt,
        "Delivered: the patch and two passing tests.",
    );
    assert_eq!(
        hex(&commitment),
        "14891f3592cef6129fb742467165d3ba54688ce75229003429ea10c725fa88e5\
         f0087c474750776d444e9f56184654b7"
    );
}

#[test]
fn milestone_commitment_of_an_empty_salt_and_deliverable_keeps_both_length_prefixes() {
    let commitment = canonical_milestone_commitment(LISTING_ID, WORKER_AGENT_ID, &[], "");
    assert_eq!(
        hex(&commitment),
        "74c6775506a9377fdf88f0079f4faf9eb8ef9250cd1b0dd2a7c03bd4e762c346\
         9297e2294c0a7bf7bb116a27ccc55ee9"
    );
}
