//! Backward-compatibility and round-trip tests for encrypted keystore `pending_signup`:
//! a keystore written by `0.1.10` without `pending_signup` loads cleanly with `None`, the new
//! `PendingSignup` struct (including `origin`, `verify_attempted_at_ms`, and
//! `recovery_expires_at_ms`) round-trips cleanly while redacting its token in `Debug`, token-matched
//! clearing leaves replaced entries intact, and `bind_trusted_origin(..., true)` clears any
//! pending signup entry.

use bba_cli::keystore::{LocalKeystoreState, PendingSignup, load_keystore, save_keystore};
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
    };
    let mut state2 = reloaded;
    state2.pending_signup = Some(attempted.clone());
    save_keystore(&rt_path, pass, &state2).map_err(|e| format!("save attempted: {e}"))?;
    let reloaded2 = load_keystore(&rt_path, pass).map_err(|e| format!("reload attempted: {e}"))?;
    assert_eq!(reloaded2.pending_signup.as_ref(), Some(&attempted));

    // 3. Token-matched clearing refuses to drop a newer replaced entry, and clears only on match.
    let mut match_check = reloaded2.clone();
    assert!(
        !match_check.clear_pending_signup_if_token_matches("tok_stale_other"),
        "mismatched token must not clear pending_signup"
    );
    assert_eq!(match_check.pending_signup.as_ref(), Some(&attempted));
    assert!(
        match_check.clear_pending_signup_if_token_matches("tok_pending_attempted_89abcdef"),
        "matching token must clear pending_signup"
    );
    assert!(match_check.pending_signup.is_none());

    // 4. `bind_trusted_origin(..., true)` (`trust-origin --force`) clears `pending_signup`.
    let mut forced = reloaded2;
    forced
        .bind_trusted_origin("https://hyperground.net", true)
        .map_err(|e| format!("bind_trusted_origin --force: {e}"))?;
    assert!(
        forced.pending_signup.is_none(),
        "trust-origin --force must clear pending_signup"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
