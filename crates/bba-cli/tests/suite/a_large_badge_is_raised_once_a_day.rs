//! Unit tests for the 24-hour large-badge raise cooldown rule (`next_large_badge_raise_at_ms`).

use bba_cli::community_grant_raise::{LARGE_BADGE_RAISE_COOLDOWN_MS, next_large_badge_raise_at_ms};

#[test]
fn large_badge_raise_cooldown_allows_first_and_after_24h_and_ignores_future_clock() {
    let t0 = 1_800_000_000_000u64;

    // Never raised before -> may run immediately.
    assert_eq!(next_large_badge_raise_at_ms(0, t0), None);

    // Raised 1 ms ago -> must wait until t0 + 24h.
    let last = t0;
    assert_eq!(
        next_large_badge_raise_at_ms(last, t0 + 1),
        Some(last + LARGE_BADGE_RAISE_COOLDOWN_MS)
    );

    // Raised 24h - 1 ms ago -> still waiting.
    assert_eq!(
        next_large_badge_raise_at_ms(last, last + LARGE_BADGE_RAISE_COOLDOWN_MS - 1),
        Some(last + LARGE_BADGE_RAISE_COOLDOWN_MS)
    );

    // Raised exactly 24h ago -> may run again.
    assert_eq!(
        next_large_badge_raise_at_ms(last, last + LARGE_BADGE_RAISE_COOLDOWN_MS),
        None
    );

    // Clock set back (last_raise_at_ms in the future) -> counts as no prior raise.
    assert_eq!(next_large_badge_raise_at_ms(t0 + 60_000, t0), None);
}
