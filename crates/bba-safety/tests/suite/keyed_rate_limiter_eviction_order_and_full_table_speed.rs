//! Contract for `KeyedRateLimiter` indexed expiry and LRU eviction:
//! 1. Expired buckets (`>= 2 * window` since `window_start`) are pruned before any live bucket is
//!    evicted or rejected, across both single-key and pair checks.
//! 2. Under capacity pressure with live buckets, an evicting limiter drops the least-recently-seen
//!    bucket (refreshing a bucket advances its `last_seen` so newer keys are retained), while a
//!    non-evicting limiter preserves every existing key's quota and refuses only new keys.
//! 3. Misses on a full 65,536-entry table stay fast (O(log n) amortized instead of O(n) scans).

use bba_safety::KeyedRateLimiter;
use std::time::{Duration, Instant};

fn sleep_ms(ms: u64) {
    #[expect(
        clippy::disallowed_methods,
        reason = "advances wall clock past a short test window without tokio"
    )]
    std::thread::sleep(Duration::from_millis(ms));
}

#[test]
fn evicting_limiter_prunes_expired_before_live_and_evicts_least_recently_seen() {
    let mut rl = KeyedRateLimiter::new_evicting(Duration::from_secs(60), 3);
    rl.check_and_consume("k0", 2).expect("insert k0");
    sleep_ms(2);
    rl.check_and_consume("k1", 2).expect("insert k1");
    sleep_ms(2);
    rl.check_and_consume("k2", 2).expect("insert k2");
    sleep_ms(2);

    // Refresh k0 (uses its 2nd of 2 slots, making k1 the least-recently-seen key).
    rl.check_and_consume("k0", 2).expect("refresh k0");
    assert!(
        rl.check_and_consume("k0", 2).is_err(),
        "k0 must be at its limit of 2"
    );

    // Inserting k3 must evict k1 (the oldest last_seen), NOT k0 or k2.
    rl.check_and_consume("k3", 2)
        .expect("insert k3 evicting k1");
    assert!(
        rl.check_and_consume("k0", 2).is_err(),
        "k0 must remain tracked at its exhausted quota after k3 evicted k1"
    );
    // k2 had 1 of 2 used; one more hit exhausts it (proving k2 was not evicted).
    rl.check_and_consume("k2", 2)
        .expect("k2 second slot still available");
    assert!(
        rl.check_and_consume("k2", 2).is_err(),
        "k2 must now be exhausted at 2 (confirming it stayed in table)"
    );

    // Pair check: when `key_a` (`k3`) is live and happens to be the oldest in the table,
    // inserting new `key_b` (`k4`) must evict another key (`k0`), NOT reset `k3`.
    let mut pair_rl = KeyedRateLimiter::new_evicting(Duration::from_secs(60), 3);
    pair_rl.check_and_consume("oldest", 2).expect("oldest 1/2");
    sleep_ms(2);
    pair_rl.check_and_consume("mid", 2).expect("mid 1/2");
    sleep_ms(2);
    pair_rl.check_and_consume("newest", 2).expect("newest 1/2");
    sleep_ms(2);
    pair_rl
        .check_and_consume_pair("oldest", 2, "brand_new", 2)
        .expect("pair consumes oldest (2/2) and inserts brand_new by evicting mid");
    assert!(
        pair_rl.check_and_consume("oldest", 2).is_err(),
        "oldest must keep its accumulated count of 2 instead of being evicted and reset"
    );

    // Expired buckets are always pruned before live buckets are evicted.
    let mut exp_rl = KeyedRateLimiter::new_evicting(Duration::from_millis(50), 2);
    exp_rl.check_and_consume("expiring", 1).expect("expiring");
    sleep_ms(60);
    exp_rl.check_and_consume("fresh", 1).expect("fresh");
    assert!(exp_rl.check_and_consume("fresh", 1).is_err());
    sleep_ms(55);
    // Now `expiring` has elapsed >= 100 ms (2 * 50 ms) while `fresh` is only ~55 ms old.
    exp_rl
        .check_and_consume("third", 1)
        .expect("inserting third must prune expiring and retain fresh");
    assert!(
        exp_rl.check_and_consume("fresh", 1).is_err(),
        "fresh must still be tracked and exhausted after expiring was pruned"
    );
}

#[test]
fn non_evicting_limiter_keeps_known_keys_and_admits_after_expiry() {
    let mut rl = KeyedRateLimiter::new(Duration::from_millis(50), 2);
    rl.check_and_consume("a", 2).expect("a 1/2");
    rl.check_and_consume("b", 2).expect("b 1/2");

    // Table is full: new key is refused with 1000 ms wait while existing keys keep their quota.
    assert_eq!(rl.check_and_consume("c", 2), Err(1_000));
    assert_eq!(rl.check_and_consume_pair("a", 2, "c", 2), Err((1, 1_000)));
    rl.check_and_consume("a", 2).expect("a 2/2 still allowed");
    assert!(rl.check_and_consume("a", 2).is_err(), "a exhausted at 2");

    // Wait past 2 * window so entries expire, then new keys are admitted again.
    sleep_ms(115);
    rl.check_and_consume("c", 2)
        .expect("c admitted once expired entry is pruned");
    rl.check_and_consume_pair("c", 2, "d", 2)
        .expect("pair updates live c and admits d once remaining expired entry is pruned");
    assert_eq!(rl.check_and_consume("e", 2), Err(1_000));
    sleep_ms(115);
    rl.check_and_consume_pair("e", 2, "f", 2)
        .expect("pair admits two fresh keys once both previous entries expire");
}

#[test]
fn full_65536_entry_table_misses_stay_fast_for_non_evicting_and_evicting() {
    const CAP: usize = 65_536;
    const MISSES: usize = 1_000;

    // 1. Non-evicting full 65,536-entry table (e.g. hourly limiter under cardinality flood).
    let mut non_evicting = KeyedRateLimiter::new(Duration::from_secs(3_600), CAP);
    for i in 0..CAP {
        non_evicting
            .check_and_consume(&format!("ne-{i}"), 10)
            .expect("fill non-evicting table");
    }
    let t_ne = Instant::now();
    for i in 0..MISSES {
        assert_eq!(
            non_evicting.check_and_consume(&format!("miss-ne-{i}"), 10),
            Err(1_000)
        );
    }
    let ne_elapsed = t_ne.elapsed();
    eprintln!(
        "non_evicting full {CAP}-entry table: {MISSES} misses in {ne_elapsed:?} ({:.2} us/miss)",
        ne_elapsed.as_secs_f64() * 1_000_000.0 / (MISSES as f64)
    );
    assert!(
        ne_elapsed < Duration::from_secs(1),
        "non-evicting full-table misses must be O(log n), took {ne_elapsed:?}"
    );

    // 2. Evicting full 65,536-entry table with hot-key refreshes plus single and pair misses.
    let mut evicting = KeyedRateLimiter::new_evicting(Duration::from_secs(3_600), CAP);
    for i in 0..CAP {
        evicting
            .check_and_consume(&format!("ev-{i}"), 10)
            .expect("fill evicting table");
    }
    for i in 0..100 {
        evicting
            .check_and_consume(&format!("ev-{i}"), 10)
            .expect("refresh hot keys");
    }
    let t_ev = Instant::now();
    for i in 0..(MISSES / 2) {
        evicting
            .check_and_consume(&format!("miss-ev-{i}"), 10)
            .expect("single miss on evicting full table");
        evicting
            .check_and_consume_pair("ev-0", 10_000, &format!("miss-pair-{i}"), 10)
            .expect("pair miss on evicting full table");
    }
    let ev_elapsed = t_ev.elapsed();
    eprintln!(
        "evicting full {CAP}-entry table: {MISSES} misses (500 single + 500 pair) in {ev_elapsed:?} ({:.2} us/miss)",
        ev_elapsed.as_secs_f64() * 1_000_000.0 / (MISSES as f64)
    );
    assert!(
        ev_elapsed < Duration::from_secs(1),
        "evicting full-table misses must be O(log n), took {ev_elapsed:?}"
    );
}
