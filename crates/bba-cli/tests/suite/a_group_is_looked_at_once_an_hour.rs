//! When `hgy` looks at a group by itself: once an hour, five minutes after a failure, and at once
//! after a change that this device signed. A computer whose clock was set back must not wait for the
//! old time, and no end-to-end test can wait an hour.

use bba_cli::group_upkeep::is_due;

const MINUTE: u64 = 60_000;
const NOW: u64 = 1_000 * 60 * MINUTE;

#[test]
fn a_group_is_looked_at_once_an_hour() {
    // The time that is stored, whether a commit of this device is staged, and whether it is due.
    for (next_run_at_ms, has_staged_commit, due) in [
        (0, false, true),
        (NOW - 1, false, true),
        (NOW, false, true),
        (NOW + 1, false, false),
        (NOW + 60 * MINUTE, false, false),
        (NOW + 60 * MINUTE + 1, false, true),
        // A staged commit waits only for the five minutes after a failure.
        (NOW + 5 * MINUTE, true, false),
        (NOW + 5 * MINUTE + 1, true, true),
        (NOW + 60 * MINUTE, true, true),
    ] {
        assert_eq!(
            is_due(next_run_at_ms, NOW, has_staged_commit),
            due,
            "{next_run_at_ms}, staged: {has_staged_commit}"
        );
    }
}
