//! A revocation that the agent's Root key signed holds for the device's key, whatever the server
//! lists later, and can't be turned against another device.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test assertions and test fixture setup"
)]

use crate::common::shown_keys::{DAY_MS, Memory, TestAgent, TestDevice};
use bba_cli::key_check::judge::AcceptedAs::Certified;
use bba_cli::key_check::judge::LeafVerdict::{self, Accepted, Refused};
use bba_cli::key_check::judge::ShownDevice;
use bba_cli::mls_state::LeftOutReason::{KeyOfDevice, Revoked};

const AT: u64 = 20_005 * DAY_MS;

#[test]
fn a_revoked_key_is_refused_under_its_own_id_and_under_a_new_one() {
    let bob = TestAgent::new(2);
    let (phone, laptop) = (TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();
    memory
        .see(&bob.full_list(vec![phone.certified(10, &bob), laptop.certified(11, &bob)]))
        .expect("first contact");

    let list = bob.full_list(vec![
        phone.certified(10, &bob),
        laptop.revoked(11, AT, Some(bob.revoke(11, AT))),
    ]);
    assert_eq!(
        memory.verdict(&list, 11),
        LeafVerdict::Revoked {
            at_ms: AT,
            signed: true,
            counts_before: true
        }
    );

    // The server shows it as active again, under its ID and under a new one.
    let list = bob.full_list(vec![
        phone.certified(10, &bob),
        laptop.certified(11, &bob),
        laptop.certified(12, &bob),
    ]);
    assert_eq!(memory.verdict(&list, 10), Accepted(Certified));
    assert_eq!(memory.verdict(&list, 11), Refused(Revoked));
    assert_eq!(memory.verdict(&list, 12), Refused(Revoked));
}

#[test]
fn a_key_that_is_listed_twice_belongs_to_the_first_device() {
    let bob = TestAgent::new(2);
    let laptop = TestDevice::new();
    let mut memory = Memory::new();
    memory
        .see(&bob.full_list(vec![laptop.certified(11, &bob)]))
        .expect("first contact");

    let twice = bob.full_list(vec![laptop.certified(11, &bob), laptop.certified(12, &bob)]);
    assert_eq!(memory.verdict(&twice, 12), Refused(KeyOfDevice(11)));
    memory
        .see(&bob.full_list(vec![laptop.revoked(11, AT, Some(bob.revoke(11, AT)))]))
        .expect("same Root key");
    assert_eq!(memory.verdict(&twice, 12), Refused(Revoked));
}

#[test]
fn a_true_revocation_shown_with_another_devices_key_leaves_that_device_alone() {
    let bob = TestAgent::new(2);
    let phone = TestDevice::new();
    let mut memory = Memory::new();
    memory
        .see(&bob.full_list(vec![phone.certified(10, &bob)]))
        .expect("first contact");

    // Device 11 was revoked before this device met the agent. The key beside it is the phone's.
    let list = bob.full_list(vec![
        ShownDevice {
            certificate: Some(bob.certify(&phone)),
            ..phone.revoked(11, AT, Some(bob.revoke(11, AT)))
        },
        phone.active(10),
    ]);
    assert_eq!(memory.verdict(&list, 11), Refused(KeyOfDevice(10)));
    assert_eq!(memory.verdict(&list, 10), Accepted(Certified));
    let remembered = &memory.file.agents[&2].devices[&11];
    assert_eq!(remembered.signing_sha384, None);
    assert_eq!(remembered.hpke_sha384, None);
}

#[test]
fn a_revocation_counts_for_its_own_agent_only() {
    let (bob, mallory) = (TestAgent::new(2), TestAgent::new(3));
    let phone = TestDevice::new();
    let mut memory = Memory::new();
    memory
        .see(&mallory.full_list(vec![phone.revoked(30, AT, Some(mallory.revoke(30, AT)))]))
        .expect("first contact");
    let list = bob.full_list(vec![phone.certified(10, &bob)]);
    assert_eq!(memory.verdict(&list, 10), Accepted(Certified));
}

#[test]
fn a_revocation_without_the_root_keys_signature_is_not_remembered() {
    let (bob, stranger) = (TestAgent::new(2), TestAgent::new(2));
    let phone = TestDevice::new();
    let mut memory = Memory::new();
    memory
        .see(&bob.full_list(vec![phone.certified(10, &bob)]))
        .expect("first contact");

    for revocation in [
        None,
        Some(stranger.revoke(10, AT)),
        Some(bob.revoke(11, AT)),
    ] {
        let list = bob.full_list(vec![phone.revoked(10, AT, revocation)]);
        assert_eq!(
            memory.verdict(&list, 10),
            LeafVerdict::Revoked {
                at_ms: AT,
                signed: false,
                counts_before: true
            }
        );
    }
    let list = bob.full_list(vec![phone.active(10)]);
    assert_eq!(memory.verdict(&list, 10), Accepted(Certified));
}
