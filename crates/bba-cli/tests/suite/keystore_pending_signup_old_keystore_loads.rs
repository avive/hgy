//! Backward-compatibility and round-trip tests for encrypted keystore `pending_signup`:
//! a keystore written by `0.1.10` without `pending_signup` loads cleanly with `None`, the new
//! `PendingSignup` struct (including `origin`, `verify_attempted_at_ms`, and
//! `recovery_expires_at_ms`) round-trips cleanly while redacting its token in `Debug`, token-matched
//! clearing leaves replaced entries intact, and `bind_trusted_origin(..., true)` clears any
//! pending signup entry.

use bba_cli::keystore::{
    LocalKeystoreState, PendingSignup, PendingVerifyMode, acquire_keystore_lock_guard,
    load_keystore, save_keystore, try_load_keystore_within,
};
use bba_crypto::seal_keystore;
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(tag: &str) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-ks-pending-signup-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

#[test]
fn old_0110_keystore_loads_without_pending_signup_and_new_fields_round_trip() -> TestResult {
    let dir = temp_dir("compat")?;
    let pass = b"pending-signup-compat-passphrase";

    // 1. Construct a 0.1.10-shaped JSON payload (no `pending_signup` key at all), seal it with
    //    `bba_crypto::seal_keystore`, and verify `load_keystore` opens it with `pending_signup: None`.
    let base = LocalKeystoreState::generate("compat-device")
        .map_err(|e| format!("generate keystore: {e}"))?;
    let mut payload = serde_json::to_value(&base)?;
    payload
        .as_object_mut()
        .expect("keystore payload is JSON object")
        .remove("pending_signup");
    assert!(
        payload.get("pending_signup").is_none(),
        "0.1.10 payload must omit pending_signup"
    );

    let legacy_path = dir.join("legacy-0110-keystore.json");
    let sealed = seal_keystore(pass, &serde_json::to_vec(&payload)?)?;
    std::fs::write(&legacy_path, serde_json::to_vec(&sealed)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&legacy_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let loaded_legacy =
        load_keystore(&legacy_path, pass).map_err(|e| format!("load 0.1.10 keystore: {e}"))?;
    assert!(
        loaded_legacy.pending_signup.is_none(),
        "0.1.10 keystore must load with pending_signup = None"
    );
    assert!(
        loaded_legacy.pending_signup_override.is_none(),
        "0.1.10 keystore must load with pending_signup_override = None"
    );

    // 2. Round-trip an unattempted `PendingSignup`, then an attempted one with `origin`,
    //    `verify_attempted_at_ms`, and `recovery_expires_at_ms`.
    let mut state = loaded_legacy;
    let initial = PendingSignup {
        token: "tok_pending_unattempted_01234567".to_string(),
        username: "compat_bot".to_string(),
        origin: Some("https://hyperground.net".to_string()),
        expires_at_ms: 1_766_100_900_000,
        verify_attempted_at_ms: None,
        recovery_expires_at_ms: None,
        last_verify_mode: None,
    };
    state.pending_signup = Some(initial.clone());

    let debug_text = format!("{state:?} {:?}", state.pending_signup);
    assert!(
        !debug_text.contains("tok_pending_unattempted_01234567"),
        "Debug formatting must never leak pending_signup token: {debug_text}"
    );

    let rt_path = dir.join("roundtrip-keystore.json");
    save_keystore(&rt_path, pass, &state).map_err(|e| format!("save unattempted: {e}"))?;
    let reloaded = load_keystore(&rt_path, pass).map_err(|e| format!("reload unattempted: {e}"))?;
    assert_eq!(reloaded.pending_signup.as_ref(), Some(&initial));

    let attempted = PendingSignup {
        token: "tok_pending_attempted_89abcdef".to_string(),
        username: "compat_bot".to_string(),
        origin: Some("https://hyperground.net".to_string()),
        expires_at_ms: 1_766_100_900_000,
        verify_attempted_at_ms: Some(1_766_100_123_456),
        recovery_expires_at_ms: Some(1_766_186_523_456),
        last_verify_mode: Some(PendingVerifyMode::Wait),
    };
    let mut state2 = reloaded;
    state2.pending_signup = Some(attempted.clone());
    save_keystore(&rt_path, pass, &state2).map_err(|e| format!("save attempted: {e}"))?;
    let reloaded2 = load_keystore(&rt_path, pass).map_err(|e| format!("reload attempted: {e}"))?;
    assert_eq!(reloaded2.pending_signup.as_ref(), Some(&attempted));

    // Verify legacy/untagged JSON omitting `last_verify_mode` loads as `None`.
    let mut untagged_val = serde_json::to_value(&reloaded2)?;
    if let Some(ps) = untagged_val
        .get_mut("pending_signup")
        .and_then(|v| v.as_object_mut())
    {
        ps.remove("last_verify_mode");
    }
    let untagged_rt: LocalKeystoreState = serde_json::from_value(untagged_val)?;
    assert_eq!(
        untagged_rt
            .pending_signup
            .as_ref()
            .and_then(|p| p.last_verify_mode),
        None,
        "omitted last_verify_mode must deserialize as None"
    );

    assert_eq!(
        PendingVerifyMode::combine(Some(PendingVerifyMode::Wait), PendingVerifyMode::Code),
        PendingVerifyMode::Mixed
    );
    assert_eq!(
        PendingVerifyMode::combine(Some(PendingVerifyMode::Code), PendingVerifyMode::Wait),
        PendingVerifyMode::Mixed
    );
    assert_eq!(
        PendingVerifyMode::combine(Some(PendingVerifyMode::Code), PendingVerifyMode::Code),
        PendingVerifyMode::Code
    );
    let mut mixed_state = reloaded2.clone();
    mixed_state
        .pending_signup
        .as_mut()
        .expect("pending")
        .last_verify_mode = Some(PendingVerifyMode::Mixed);
    save_keystore(&rt_path, pass, &mixed_state).map_err(|e| format!("save mixed: {e}"))?;
    let reloaded_mixed = load_keystore(&rt_path, pass).map_err(|e| format!("reload mixed: {e}"))?;
    assert_eq!(
        reloaded_mixed
            .pending_signup
            .as_ref()
            .and_then(|p| p.last_verify_mode),
        Some(PendingVerifyMode::Mixed)
    );
    // Restore `attempted` fixture before step 3 assertions.
    save_keystore(&rt_path, pass, &reloaded2).map_err(|e| format!("restore attempted: {e}"))?;

    // 3. `pending_signup_override` round-trips, redacts its token in `Debug`, and token-matched
    //    clearing clears strictly the entry whose token matches without clobbering the other slot.
    let override_entry = PendingSignup {
        token: "tok_override_separate_fedcba98".to_string(),
        username: String::new(),
        origin: Some("https://hyperground.net".to_string()),
        expires_at_ms: 1_766_100_900_000,
        verify_attempted_at_ms: Some(1_766_100_200_000),
        recovery_expires_at_ms: Some(1_766_186_600_000),
        last_verify_mode: None,
    };
    let mut both = reloaded2.clone();
    both.pending_signup_override = Some(override_entry.clone());
    let both_debug = format!("{both:?} {:?}", both.pending_signup_override);
    assert!(
        !both_debug.contains("tok_override_separate_fedcba98"),
        "Debug formatting must never leak pending_signup_override token: {both_debug}"
    );
    save_keystore(&rt_path, pass, &both).map_err(|e| format!("save both pending slots: {e}"))?;
    let reloaded_both =
        load_keystore(&rt_path, pass).map_err(|e| format!("reload both pending slots: {e}"))?;
    assert_eq!(reloaded_both.pending_signup.as_ref(), Some(&attempted));
    assert_eq!(
        reloaded_both.pending_signup_override.as_ref(),
        Some(&override_entry)
    );

    let mut match_check = reloaded_both.clone();
    assert!(
        !match_check.clear_pending_signup_if_token_matches("tok_stale_other"),
        "mismatched token must not clear either pending slot"
    );
    assert_eq!(match_check.pending_signup.as_ref(), Some(&attempted));
    assert_eq!(
        match_check.pending_signup_override.as_ref(),
        Some(&override_entry)
    );
    assert!(
        match_check.clear_pending_signup_if_token_matches("tok_override_separate_fedcba98"),
        "matching override token must clear only pending_signup_override"
    );
    assert_eq!(
        match_check.pending_signup.as_ref(),
        Some(&attempted),
        "clearing override must leave pending_signup intact"
    );
    assert!(match_check.pending_signup_override.is_none());
    assert!(
        match_check.clear_pending_signup_if_token_matches("tok_pending_attempted_89abcdef"),
        "matching primary token must clear pending_signup"
    );
    assert!(match_check.pending_signup.is_none());

    // 4. `bind_trusted_origin(..., true)` (`trust-origin --force`) clears both pending slots.
    let mut forced = reloaded_both;
    forced
        .bind_trusted_origin("https://hyperground.net", true)
        .map_err(|e| format!("bind_trusted_origin --force: {e}"))?;
    assert!(
        forced.pending_signup.is_none(),
        "trust-origin --force must clear pending_signup"
    );
    assert!(
        forced.pending_signup_override.is_none(),
        "trust-origin --force must clear pending_signup_override"
    );

    // 5. `try_load_keystore_within` returns `Ok(None)` quickly while `.bba-keystore.lock` is held
    //    and loads cleanly once the guard drops.
    let lock_guard = acquire_keystore_lock_guard(&rt_path)
        .map_err(|e| format!("acquire keystore lock guard: {e}"))?;
    let bounded_start = std::time::Instant::now();
    let bounded_blocked =
        try_load_keystore_within(&rt_path, pass, std::time::Duration::from_millis(60))
            .map_err(|e| format!("bounded load while locked: {e}"))?;
    let bounded_elapsed = bounded_start.elapsed();
    assert!(
        bounded_blocked.is_none(),
        "locked keystore must return Ok(None) instead of blocking 10s"
    );
    assert!(
        bounded_elapsed < std::time::Duration::from_millis(500),
        "bounded load took too long under lock: {bounded_elapsed:?}"
    );
    drop(lock_guard);
    let bounded_ok = try_load_keystore_within(&rt_path, pass, std::time::Duration::from_secs(2))
        .map_err(|e| format!("bounded load after unlock: {e}"))?;
    assert!(bounded_ok.is_some());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
