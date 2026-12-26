//! Which device keys of another agent `hgy` accepts: a certified one always, one without a
//! certificate only at the first look at its agent, and never another key for a device it knows.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test assertions and test fixture setup"
)]

use crate::common::shown_keys::{Memory, TestAgent, TestDevice};
use bba_cli::key_check::judge::AcceptedAs::{Certified, Known};
use bba_cli::key_check::judge::LeafVerdict::{Accepted, Refused};
use bba_cli::key_check::judge::ShownDevice;
use bba_cli::mls_state::KeyHash;
use bba_cli::mls_state::LeftOutReason::{BadCertificate, NoCertificate, OtherKey};

#[test]
fn a_device_without_a_certificate_is_accepted_only_at_the_first_look() {
    let bob = TestAgent::new(2);
    let (phone, laptop, late, later) = (
        TestDevice::new(),
        TestDevice::new(),
        TestDevice::new(),
        TestDevice::new(),
    );
    let mut memory = Memory::new();

    // The first meeting is a group's member list. A second device there is no part of the look.
    let first = bob.in_a_group(vec![phone.active(10)]);
    assert_eq!(memory.verdict(&first, 10), Accepted(Known));
    let second = bob.in_a_group(vec![phone.active(10), late.active(12)]);
    assert_eq!(memory.verdict(&second, 10), Accepted(Known));
    assert_eq!(memory.verdict(&second, 12), Refused(NoCertificate));

    // The first full list is the other moment of the look. After it, the look is over.
    let list = bob.full_list(vec![phone.active(10), laptop.active(11)]);
    let judged = memory.see(&list).expect("same Root key");
    assert_eq!(judged.devices[&11], Accepted(Known));
    let list = bob.full_list(vec![phone.active(10), laptop.active(11), later.active(13)]);
    assert_eq!(memory.verdict(&list, 11), Accepted(Known));
    assert_eq!(memory.verdict(&list, 13), Refused(NoCertificate));

    // The refusal ends when the device gets its certificate.
    let list = bob.full_list(vec![later.certified(13, &bob)]);
    assert_eq!(memory.verdict(&list, 13), Accepted(Certified));
}

#[test]
fn a_certificate_counts_only_from_the_agents_own_root_key_and_stays_seen() {
    let (bob, stranger) = (TestAgent::new(2), TestAgent::new(3));
    let (phone, laptop) = (TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();

    let list = bob.full_list(vec![
        phone.certified(10, &bob),
        laptop.certified(11, &stranger),
    ]);
    assert_eq!(memory.verdict(&list, 10), Accepted(Certified));
    assert_eq!(memory.verdict(&list, 11), Refused(BadCertificate));

    // A server that was restored from a backup has lost the certificate.
    let list = bob.full_list(vec![phone.active(10)]);
    assert_eq!(memory.verdict(&list, 10), Accepted(Certified));
}

#[test]
fn a_known_device_never_gets_another_key() {
    let bob = TestAgent::new(2);
    let (phone, other) = (TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();
    memory
        .see(&bob.full_list(vec![phone.active(10)]))
        .expect("first contact");

    // Another signing key, also with a valid certificate.
    for shown in [other.active(10), other.certified(10, &bob)] {
        assert_eq!(
            memory.verdict(&bob.full_list(vec![shown]), 10),
            Refused(OtherKey)
        );
    }
    // Its own signing key with another key to seal to.
    let other_hpke = ShownDevice {
        hpke: other.active(10).hpke,
        ..phone.active(10)
    };
    assert_eq!(
        memory.verdict(&bob.full_list(vec![other_hpke]), 10),
        Refused(OtherKey)
    );
    assert_eq!(
        memory.verdict(&bob.full_list(vec![phone.active(10)]), 10),
        Accepted(Known)
    );
}

#[test]
fn a_device_met_in_a_group_gets_its_sealing_key_from_the_first_full_list_only() {
    let bob = TestAgent::new(2);
    let (phone, other) = (TestDevice::new(), TestDevice::new());
    let hpke_of =
        |memory: &Memory, device: u64| memory.file.agents[&2].devices[&device].hpke_sha384;
    let mut memory = Memory::new();
    let met = memory
        .see(&bob.in_a_group(vec![phone.active(10), other.active(11)]))
        .expect("first contact");
    assert_eq!(hpke_of(&memory, 10), None);
    assert!(met.seal_to.is_empty());

    let listed = memory
        .see(&bob.full_list(vec![phone.active(10)]))
        .expect("same Root key");
    assert!(listed.seal_to.contains(&10));
    assert_eq!(
        hpke_of(&memory, 10),
        Some(KeyHash::of(&phone.keys.hpke_public_key))
    );
    // The first list didn't show this one. It still counts for signatures.
    let list = bob.full_list(vec![other.active(11)]);
    assert_eq!(memory.verdict(&list, 11), Accepted(Known));
    assert_eq!(hpke_of(&memory, 11), None);
    assert!(memory.see(&list).expect("same").seal_to.is_empty());
}

#[test]
fn another_root_key_is_refused_and_changes_nothing() {
    let bob = TestAgent::new(2);
    let impostor = TestAgent::new(2);
    let (phone, swapped) = (TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();
    memory
        .see(&bob.full_list(vec![phone.certified(10, &bob)]))
        .expect("first contact");
    let before = memory.file.clone();

    let answer = impostor.full_list(vec![swapped.certified(11, &impostor)]);
    let changed = memory.see(&answer).expect_err("another Root key");
    assert_eq!(changed.agent_id, 2);
    assert_eq!(changed.since_day, Some(before.agents[&2].since_day));
    assert_eq!(memory.file, before);
}

#[test]
fn confirming_an_agent_drops_known_devices_keeps_revoked_and_survives_the_agent_cap() {
    let bob = TestAgent::new(2);
    let (certified_dev, known_dev, revoked_dev) =
        (TestDevice::new(), TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();

    // First look: certified_dev (Certified), known_dev (Known), revoked_dev (signed Revoked).
    let list = bob.full_list(vec![
        certified_dev.certified(10, &bob),
        known_dev.active(11),
        revoked_dev.revoked(12, 1_000, Some(bob.revoke(12, 1_000))),
    ]);
    let initial = memory.see(&list).expect("first look");
    assert_eq!(initial.devices[&10], Accepted(Certified));
    assert_eq!(initial.devices[&11], Accepted(Known));
    assert!(matches!(
        initial.devices[&12],
        bba_cli::key_check::judge::LeafVerdict::Revoked { signed: true, .. }
    ));

    // Confirm Bob: Known device 11 is removed, Certified 10 and Revoked 12 stay.
    let own = bba_cli::key_check::judge::OwnDevice {
        agent_id: 1,
        device_id: 1,
    };
    let bob_hash = KeyHash::of_identity(2, bob.root.public_key_bytes());
    let changed = bba_cli::key_check::judge::confirm_agent(
        &mut memory.file,
        own,
        2,
        bob_hash,
        bba_cli::mls_state::ConfirmedHow::Code,
        2_000,
    );
    assert!(changed);
    let bob_entry = &memory.file.agents[&2];
    assert!(bob_entry.confirmed.is_some());
    assert!(bob_entry.seen_here);
    assert!(bob_entry.devices.contains_key(&10));
    assert!(!bob_entry.devices.contains_key(&11));
    assert!(bob_entry.devices.contains_key(&12));

    // Re-checking the same list refuses uncertified device 11 with NoCertificate.
    let after = memory.see(&list).expect("after confirm");
    assert!(after.confirmed);
    assert_eq!(after.devices[&10], Accepted(Certified));
    assert_eq!(after.devices[&11], Refused(NoCertificate));
    assert!(!after.seal_to.contains(&11));

    // Filling above MAX_REMEMBERED_AGENTS never forgets confirmed Bob (even with the oldest seen_day).
    memory.file.agents.get_mut(&2).expect("bob").seen_day = 0;
    let filler_root = bob.root.public_key_bytes().to_vec();
    let filler_dev = certified_dev.active(1);
    let filler_count = bba_cli::key_check::judge::MAX_REMEMBERED_AGENTS + 5;
    for id in 100..(100 + filler_count as u64) {
        let ans = bba_cli::key_check::judge::KeysAnswer {
            agent_id: id,
            root_pubkey: Some(filler_root.clone()),
            full_list: false,
            devices: vec![filler_dev.clone()],
        };
        let _ = bba_cli::key_check::judge::judge(&mut memory.file, own, &ans, 86_400_000 * 5);
    }
    assert!(
        memory.file.agents.contains_key(&2),
        "confirmed agent must never be evicted above MAX_REMEMBERED_AGENTS"
    );
}
