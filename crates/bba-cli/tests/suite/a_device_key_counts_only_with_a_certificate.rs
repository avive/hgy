//! Which device keys of another agent `hgy` accepts: only one that the agent's Root key certified, now
//! or at an earlier answer, and never another key for a device that it accepted.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test assertions and test fixture setup"
)]

use crate::common::shown_keys::{Memory, TestAgent, TestDevice};
use bba_cli::key_check::judge::AcceptedAs::Certified;
use bba_cli::key_check::judge::LeafVerdict::{Accepted, Refused};
use bba_cli::key_check::judge::ShownDevice;
use bba_cli::mls_state::KeyHash;
use bba_cli::mls_state::LeftOutReason::{BadCertificate, NoCertificate, OtherKey};

#[test]
fn a_device_without_a_certificate_is_refused_until_its_certificate_is_shown() {
    let bob = TestAgent::new(2);
    let (phone, laptop) = (TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();

    // Also at the first answer about the agent, whichever answer that is.
    for first in [
        bob.in_a_group(vec![phone.active(10)]),
        bob.full_list(vec![phone.active(10)]),
    ] {
        assert_eq!(Memory::new().verdict(&first, 10), Refused(NoCertificate));
        assert_eq!(memory.verdict(&first, 10), Refused(NoCertificate));
    }

    let list = bob.full_list(vec![phone.certified(10, &bob), laptop.active(11)]);
    assert_eq!(memory.verdict(&list, 10), Accepted(Certified));
    assert_eq!(memory.verdict(&list, 11), Refused(NoCertificate));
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
fn an_accepted_device_never_gets_another_key() {
    let bob = TestAgent::new(2);
    let (phone, other) = (TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();
    memory
        .see(&bob.full_list(vec![phone.certified(10, &bob)]))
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
        Accepted(Certified)
    );
}

#[test]
fn a_device_met_in_a_group_is_sealed_to_only_with_the_key_that_its_certificate_names() {
    let bob = TestAgent::new(2);
    let (phone, other) = (TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();
    // The member keys of a group have no key to seal to.
    let met = memory
        .see(&bob.in_a_group(vec![phone.certified(10, &bob)]))
        .expect("first contact");
    assert_eq!(met.devices[&10], Accepted(Certified));
    assert!(met.seal_to.is_empty());

    let swapped = ShownDevice {
        hpke: other.active(10).hpke,
        ..phone.certified(10, &bob)
    };
    let judged = memory
        .see(&bob.full_list(vec![swapped]))
        .expect("same Root key");
    assert_eq!(judged.devices[&10], Refused(OtherKey));
    assert!(judged.seal_to.is_empty());

    let judged = memory
        .see(&bob.full_list(vec![phone.certified(10, &bob)]))
        .expect("same Root key");
    assert!(judged.seal_to.contains(&10));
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
fn a_confirmed_agent_keeps_its_devices_and_survives_the_agent_cap() {
    let bob = TestAgent::new(2);
    let (certified_dev, revoked_dev) = (TestDevice::new(), TestDevice::new());
    let mut memory = Memory::new();
    let list = bob.full_list(vec![
        certified_dev.certified(10, &bob),
        revoked_dev.revoked(12, 1_000, Some(bob.revoke(12, 1_000))),
    ]);
    let initial = memory.see(&list).expect("first contact");
    assert_eq!(initial.devices[&10], Accepted(Certified));
    assert!(matches!(
        initial.devices[&12],
        bba_cli::key_check::judge::LeafVerdict::Revoked { signed: true, .. }
    ));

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
    assert!(bob_entry.devices.contains_key(&12));

    let after = memory.see(&list).expect("after confirm");
    assert!(after.confirmed);
    assert_eq!(after.devices[&10], Accepted(Certified));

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
