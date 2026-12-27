//! Contract: when a sliding-window rate limiter refuses a request with `retry_after_ms`, waiting
//! exactly that duration makes the next request pass, and a subsequent refusal in the rolling
//! window asks only for the time until the next single slot frees rather than the whole window.

use bba_safety::{KeyedRateLimiter, StandingRateLimiter};
use std::time::Duration;

fn sleep_ms(ms: u64) {
    #[expect(
        clippy::disallowed_methods,
        reason = "waits out the sliding-window retry_after_ms in a sync test without tokio"
    )]
    std::thread::sleep(Duration::from_millis(ms));
}

#[test]
fn limit_of_three_passes_after_waiting_retry_after_ms() {
    let mut rl = KeyedRateLimiter::new(Duration::from_secs(3), 16);
    for _ in 0..3 {
        rl.check_and_consume_with_quota("k3", 3)
            .expect("initial quota passes");
    }

    let (retry_ms, quota) = rl
        .check_and_consume_with_quota("k3", 3)
        .expect_err("fourth call in window is refused");
    assert_eq!(quota.limit, 3);
    assert_eq!(quota.remaining, 0);
    assert_eq!(quota.reset_secs, retry_ms.div_ceil(1_000).max(1));

    sleep_ms(retry_ms);
    rl.check_and_consume_with_quota("k3", 3)
        .expect("waiting exactly retry_after_ms frees one slot");

    // A second call right away may be refused while the previous window's carry decays,
    // but its wait must be at most one slot interval (1,000 ms for 3 per 3 s), not the rest
    // of the window (~2,000 ms).
    if let Err((second_retry_ms, second_quota)) = rl.check_and_consume_with_quota("k3", 3) {
        assert!(
            second_retry_ms <= 1_000,
            "second wait after carry decay should be <= 1000 ms, got {second_retry_ms} ms"
        );
        assert_eq!(
            second_quota.reset_secs,
            second_retry_ms.div_ceil(1_000).max(1)
        );
        sleep_ms(second_retry_ms);
        rl.check_and_consume_with_quota("k3", 3)
            .expect("waiting the second retry_after_ms frees the next slot");
    }
}

#[test]
fn limit_of_thirty_passes_after_waiting_retry_after_ms() {
    let mut rl = KeyedRateLimiter::new(Duration::from_secs(3), 16);
    for _ in 0..30 {
        rl.check_and_consume("k30", 30)
            .expect("initial quota passes");
    }

    let retry_ms = rl
        .check_and_consume("k30", 30)
        .expect_err("thirty-first call in window is refused");
    sleep_ms(retry_ms);
    rl.check_and_consume("k30", 30)
        .expect("waiting exactly retry_after_ms frees one slot at limit 30");

    if let Err(second_retry_ms) = rl.check_and_consume("k30", 30) {
        assert!(
            second_retry_ms <= 100,
            "second wait at 30 per 3 s should be <= 100 ms, got {second_retry_ms} ms"
        );
        sleep_ms(second_retry_ms);
        rl.check_and_consume("k30", 30)
            .expect("waiting the second retry_after_ms frees the next slot at limit 30");
    }
}

#[test]
fn check_and_consume_pair_peek_wait_passes_after_sleeping() {
    let mut rl = KeyedRateLimiter::new(Duration::from_secs(3), 16);
    for _ in 0..3 {
        rl.check_and_consume_pair("pair-a", 3, "pair-b", 10)
            .expect("initial pair quota passes");
    }

    let (which, retry_ms) = rl
        .check_and_consume_pair("pair-a", 3, "pair-b", 10)
        .expect_err("pair-a reaches limit 3");
    assert_eq!(which, 0);
    sleep_ms(retry_ms);
    rl.check_and_consume_pair("pair-a", 3, "pair-b", 10)
        .expect("pair-a passes after waiting peek's retry_after_ms");

    let mut rl_b = KeyedRateLimiter::new(Duration::from_secs(3), 16);
    for _ in 0..3 {
        rl_b.check_and_consume_pair("wide-a", 10, "tight-b", 3)
            .expect("initial second-key quota passes");
    }
    let (which_b, retry_ms_b) = rl_b
        .check_and_consume_pair("wide-a", 10, "tight-b", 3)
        .expect_err("tight-b reaches limit 3");
    assert_eq!(which_b, 1);
    sleep_ms(retry_ms_b);
    rl_b.check_and_consume_pair("wide-a", 10, "tight-b", 3)
        .expect("tight-b passes after waiting peek's retry_after_ms");
}

#[test]
fn standing_rate_limiter_passes_after_waiting_retry_after_ms() {
    let mut rl = StandingRateLimiter::new(Duration::from_secs(3), 3, 30);
    for _ in 0..3 {
        rl.check_and_consume_with_quota(42, false)
            .expect("initial standing quota passes");
    }

    let (retry_ms, quota) = rl
        .check_and_consume_with_quota(42, false)
        .expect_err("fourth probationary write is refused");
    assert_eq!(quota.remaining, 0);
    assert_eq!(quota.reset_secs, retry_ms.div_ceil(1_000).max(1));
    sleep_ms(retry_ms);
    rl.check_and_consume_with_quota(42, false)
        .expect("probationary write passes after waiting retry_after_ms");
}
