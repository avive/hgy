//! A DM that this device remembers stays with its agent and its group, whatever the server says
//! later. When the memory is full, requests that nobody accepted are forgotten first.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "test assertions and test fixture setup"
)]

use crate::common::shown_keys::{DAY_MS, Memory};
use bba_cli::key_check::places::{
    MAX_REMEMBERED_PLACES, PlaceConflict, ShownDm, dm_of_group, keeps, remember_dm,
};
use bba_cli::mls_state::RememberedStream;

const OWN: u64 = 1;
const BOB: u64 = 2;
const MALLORY: u64 = 3;
const TODAY: u64 = 20_000 * DAY_MS;

fn dm(dm_id: u64, peer: u64, group_id: Option<u64>) -> ShownDm {
    ShownDm {
        dm_id,
        agents: [peer, OWN],
        group_id,
    }
}

#[test]
fn an_answer_with_another_agent_or_another_group_is_refused() {
    let mut memory = Memory::new().file;
    // The request comes first, and its group with the accept.
    assert_eq!(
        remember_dm(&mut memory, OWN, &dm(10, BOB, None), TODAY),
        Ok(true)
    );
    let accepted = dm(10, BOB, Some(100));
    assert_eq!(remember_dm(&mut memory, OWN, &accepted, TODAY), Ok(true));
    assert_eq!(remember_dm(&mut memory, OWN, &accepted, TODAY), Ok(false));
    memory.streams.insert(
        200,
        RememberedStream {
            agent_id: BOB,
            seen_day: 20_000,
        },
    );
    let before = memory.clone();

    let other_agent = PlaceConflict::OtherAgent {
        dm_id: 10,
        known: BOB,
        shown: MALLORY,
    };
    let not_ours = ShownDm {
        dm_id: 11,
        agents: [BOB, MALLORY],
        group_id: None,
    };
    for (shown, conflict) in [
        (dm(10, MALLORY, Some(100)), other_agent),
        (
            dm(10, BOB, Some(101)),
            PlaceConflict::OtherGroup { dm_id: 10 },
        ),
        (
            dm(11, MALLORY, Some(100)),
            PlaceConflict::OtherGroup { dm_id: 11 },
        ),
        (
            dm(11, BOB, Some(200)),
            PlaceConflict::OtherGroup { dm_id: 11 },
        ),
        (not_ours, PlaceConflict::NotOurs(not_ours)),
    ] {
        let answer = remember_dm(&mut memory, OWN, &shown, TODAY);
        assert_eq!(answer, Err(conflict), "{shown:?}");
    }
    assert_eq!(memory, before);
    let known = dm_of_group(&memory, 100).expect("the DM of the group");
    assert_eq!((known.dm_id, known.peer), (10, BOB));
}

#[test]
fn a_full_memory_forgets_open_requests_first_and_then_the_longest_unused() {
    let mut memory = Memory::new().file;
    let count = MAX_REMEMBERED_PLACES as u64;
    // The DMs 1 to 9,998 have a group each. DM 1 was used last a day earlier than the others.
    for dm_id in 1..count - 1 {
        let day = TODAY + u64::from(dm_id > 1) * DAY_MS;
        let shown = dm(dm_id, 1_000 + dm_id, Some(100_000 + dm_id));
        remember_dm(&mut memory, OWN, &shown, day).expect("a DM");
    }
    for request in [count - 1, count] {
        let shown = dm(request, 1_000 + request, None);
        remember_dm(&mut memory, OWN, &shown, TODAY + 2 * DAY_MS).expect("a request");
    }
    let mut add = |dm_id: u64| {
        let shown = dm(dm_id, 1_000 + dm_id, Some(100_000 + dm_id));
        remember_dm(&mut memory, OWN, &shown, TODAY + 3 * DAY_MS).expect("one more DM");
        assert_eq!(memory.dms.len(), MAX_REMEMBERED_PLACES);
        [1, count - 1, count].map(|dm_id| keeps(&memory, 1_000 + dm_id))
    };
    assert_eq!(add(count + 1), [true, false, true]);
    assert_eq!(add(count + 2), [true, false, false]);
    assert_eq!(add(count + 3), [false, false, false]);
}
