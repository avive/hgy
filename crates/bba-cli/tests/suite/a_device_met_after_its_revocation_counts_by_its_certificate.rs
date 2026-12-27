//! A device that `hgy` meets only after its Root key revoked it. With a valid certificate, what it
//! signed before counts, at the first look and from memory. Without one it counts for nothing.

#![allow(clippy::expect_used, reason = "test fixture setup")]

use crate::common::shown_keys::{DAY_MS, Memory, TestAgent, TestDevice};
use bba_cli::key_check::judge::LeafVerdict::{self, Refused};
use bba_cli::key_check::judge::{KeysAnswer, ShownDevice, remembered_verdict};
use bba_cli::mls_state::LeftOutReason::Revoked;
use bba_cli::mls_state::{DeviceState, RememberedDevice};

const AT: u64 = 20_005 * DAY_MS;

/// Bob's list with his laptop, device 11, as a revoked one with this certificate.
fn revoked_laptop(
    bob: &TestAgent,
    laptop: &TestDevice,
    certified_by: Option<&TestAgent>,
) -> KeysAnswer {
    bob.full_list(vec![ShownDevice {
        certificate: certified_by.map(|agent| agent.certify(laptop)),
        ..laptop.revoked(11, AT, Some(bob.revoke(11, AT)))
    }])
}

fn revoked(counts_before: bool) -> LeafVerdict {
    LeafVerdict::Revoked {
        at_ms: AT,
        signed: true,
        counts_before,
    }
}

fn remembered_laptop(memory: &mut Memory) -> &mut RememberedDevice {
    let bob = memory.file.agents.get_mut(&2).expect("Bob");
    bob.devices.get_mut(&11).expect("his laptop")
}

#[test]
fn without_a_valid_certificate_it_never_counts() {
    let (bob, stranger) = (TestAgent::new(2), TestAgent::new(3));
    let laptop = TestDevice::new();
    for certified_by in [None, Some(&stranger)] {
        let list = revoked_laptop(&bob, &laptop, certified_by);
        let mut memory = Memory::new();
        for _ in 0..2 {
            assert_eq!(memory.verdict(&list, 11), revoked(false));
            let remembered = remembered_laptop(&mut memory);
            assert_eq!(remembered_verdict(remembered), revoked(false));
            assert_eq!(remembered.hpke_sha384, None);
        }
    }
}

#[test]
fn a_file_that_says_it_was_not_accepted_is_corrected_at_the_next_answer() {
    let bob = TestAgent::new(2);
    let (laptop, tablet) = (TestDevice::new(), TestDevice::new());
    let list = revoked_laptop(&bob, &laptop, Some(&bob));
    let mut memory = Memory::new();
    memory.see(&list).expect("first contact");

    // What release 0.1.21 wrote for such a device.
    let remembered = remembered_laptop(&mut memory);
    remembered.hpke_sha384 = None;
    remembered.state = DeviceState::Revoked {
        signed_at_ms: AT,
        was_accepted: false,
    };
    assert_eq!(remembered_verdict(remembered), revoked(false));

    assert_eq!(memory.verdict(&list, 11), revoked(true));
    let remembered = remembered_laptop(&mut memory);
    assert_eq!(remembered_verdict(remembered), revoked(true));

    // Its key to seal to is known now too, and refused beside another signing key.
    let list = bob.full_list(vec![ShownDevice {
        hpke: laptop.active(12).hpke,
        ..tablet.active(12)
    }]);
    assert_eq!(memory.verdict(&list, 12), Refused(Revoked));
}
