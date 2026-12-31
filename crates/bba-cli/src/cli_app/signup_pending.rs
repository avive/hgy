//! Encrypted-keystore pending signup state machine for `hgy signup` and `hgy verify`.
//!
//! Keeps the server-issued `signup_token` inside the encrypted keystore (`PendingSignup`) so
//! cut-off `hgy signup` output still verifies with `hgy verify --code <code>`, a second accidental
//! `hgy signup` fails closed without sending a second email unless `--resend` is passed, every
//! persisted token stays bound to its normalized server origin, and the signup stays for 24 hours
//! after its link ended: the agent's owner may have pressed Confirm late, or a
//! `POST /v1/signup/verify` attempt whose reply dropped may have completed. In both cases only the
//! server knows whether the signup is over.

use crate::client::CliError;
use crate::keystore::{
    LocalKeystoreState, PendingSignup, PendingVerifyMode, normalize_server_origin,
};
use bba_proto::ErrorCode;
use std::path::Path;

/// How long the confirmation link of a signup works when the server didn't say, as for a token
/// passed with `--token`.
pub(super) const DEFAULT_SIGNUP_PENDING_TTL_MS: u64 = 24 * 60 * 60 * 1_000;

/// How long the server lets an agent finish after a Confirm, and how long it keeps the receipt of a
/// finished signup for an agent that lost the answer.
pub(super) const SIGNUP_RECOVERY_TTL_MS: u64 = 24 * 60 * 60 * 1_000;

/// Machine hint returned when `hgy signup` refuses to send a duplicate email while a signup is pending.
pub(super) const HINT_SIGNUP_PENDING: &str = "signup_pending";

/// Machine hint returned when `hgy verify --code <code>` finds no pending signup and no `--token`.
pub(super) const HINT_NO_PENDING_SIGNUP: &str = "no_pending_signup";

/// Machine hint returned when a stored pending signup has passed its active TTL or recovery window.
pub(super) const HINT_SIGNUP_EXPIRED: &str = "signup_expired";

/// How long (ms) the confirmation link of a new signup works, from the server's `expires_in_secs`.
/// Under `test-doubles`, `HGY_TEST_SIGNUP_PENDING_TTL_MS` overrides this so that end-to-end tests
/// don't wait for the end of the link.
pub(super) fn pending_ttl_ms(server_expires_in_secs: u64) -> u64 {
    #[cfg(feature = "test-doubles")]
    if let Ok(raw) = std::env::var("HGY_TEST_SIGNUP_PENDING_TTL_MS")
        && let Ok(ms) = raw.trim().parse::<u64>()
    {
        return ms;
    }
    if server_expires_in_secs > 0 {
        server_expires_in_secs.saturating_mul(1_000)
    } else {
        DEFAULT_SIGNUP_PENDING_TTL_MS
    }
}

/// How long (ms) a signup is kept after its link ended, and after the first `verify` attempt. Under
/// `test-doubles`, `HGY_TEST_SIGNUP_RECOVERY_TTL_MS` overrides this for deterministic expiry tests.
pub(super) fn recovery_ttl_ms() -> u64 {
    #[cfg(feature = "test-doubles")]
    if let Ok(raw) = std::env::var("HGY_TEST_SIGNUP_RECOVERY_TTL_MS")
        && let Ok(ms) = raw.trim().parse::<u64>()
    {
        return ms;
    }
    SIGNUP_RECOVERY_TTL_MS
}

/// When (ms) a pending signup is over for sure: 24 hours after its link ended (`expires_at_ms`),
/// because the agent's owner may have pressed Confirm in the last minute, or at the end of the
/// recovery window of a `verify` attempt, whichever is later.
pub(super) fn effective_expiry_ms(entry: &PendingSignup) -> u64 {
    entry
        .expires_at_ms
        .saturating_add(recovery_ttl_ms())
        .max(entry.recovery_expires_at_ms.unwrap_or(0))
}

/// When (ms) the server has surely forgotten a signup that a `verify` at `now_ms` may finish: it
/// keeps the receipt for 24 hours, and the answer can get lost. A signup can't finish later than
/// 24 hours after its link ended, so later tries don't keep it for ever.
fn recovery_end_ms(entry: &PendingSignup, now_ms: u64) -> u64 {
    let last_finish_ms = entry.expires_at_ms.saturating_add(recovery_ttl_ms());
    now_ms.min(last_finish_ms).saturating_add(recovery_ttl_ms())
}

/// Note on `entry` that a `verify` is about to be sent to `origin`.
fn note_attempt(entry: &mut PendingSignup, origin: String, now_ms: u64, mode: PendingVerifyMode) {
    entry.origin = Some(origin);
    entry.last_verify_mode = Some(PendingVerifyMode::combine(entry.last_verify_mode, mode));
    entry.verify_attempted_at_ms.get_or_insert(now_ms);
    entry.recovery_expires_at_ms = entry
        .recovery_expires_at_ms
        .max(Some(recovery_end_ms(entry, now_ms)));
}

/// The entry of a token that came with `--token` and is not in the keystore.
fn entry_of_explicit_token(token: &str, now_ms: u64) -> PendingSignup {
    PendingSignup {
        token: token.to_string(),
        username: String::new(),
        origin: None,
        expires_at_ms: now_ms.saturating_add(pending_ttl_ms(0)),
        verify_attempted_at_ms: None,
        recovery_expires_at_ms: None,
        last_verify_mode: None,
    }
}

/// Return `true` while the server may still finish or recover `entry`.
pub(super) fn is_active(entry: &PendingSignup, now_ms: u64) -> bool {
    now_ms < effective_expiry_ms(entry)
}

/// Name the path flags that a printed command had to leave out. Empty when it has them all.
pub(super) fn repass_flags_note(omitted_path_flags: &[&'static str]) -> String {
    if omitted_path_flags.is_empty() {
        String::new()
    } else {
        format!(
            " (also re-pass your explicit {} flags)",
            omitted_path_flags.join(", ")
        )
    }
}

/// Format token-less recovery guidance for an active `pending_signup_override` created via
/// `--token` / `--signup-token`, instructing the caller to repeat the explicit token option
/// without echoing the secret token and warning that bare `hgy verify` selects the main
/// `pending_signup` slot instead.
fn format_override_recovery_note(override_entry: &PendingSignup, global_flags: &str) -> String {
    let wait_override_cmd = format!("hgy {global_flags}verify --wait --token <your-signup-token>");
    let code_override_cmd =
        format!("hgy {global_flags}verify --code <8-char-code> --token <your-signup-token>");
    let action = match override_entry.last_verify_mode {
        Some(PendingVerifyMode::Wait) => format!("rerun `{wait_override_cmd}`"),
        Some(PendingVerifyMode::Code) => format!("rerun `{code_override_cmd}`"),
        Some(PendingVerifyMode::Mixed) | None => format!(
            "rerun `{wait_override_cmd}` (for confirmation-link enrollment) or `{code_override_cmd}` (for emailed code enrollment)"
        ),
    };
    format!(
        "{action} (pass the same `--token` or `--signup-token` value; omitting it selects the main pending signup instead)"
    )
}

/// Refuse a second `hgy signup` locally (before sending any HTTP request or spending email budget)
/// whenever an unexpired pending signup (or explicit `--token` override attempt) already sits in
/// this keystore, unless `--resend` was passed.
pub(super) fn check_no_active_pending_signup(
    ks: &LocalKeystoreState,
    resend: bool,
    now_ms: u64,
    global_flags: &str,
    omitted_path_flags: &[&'static str],
) -> Result<(), CliError> {
    if resend {
        return Ok(());
    }
    let active_pending = ks.pending_signup.as_ref().filter(|p| is_active(p, now_ms));
    let active_override = ks
        .pending_signup_override
        .as_ref()
        .filter(|ov| is_active(ov, now_ms));
    let omitted_suffix = repass_flags_note(omitted_path_flags);
    let Some(pending) = active_pending else {
        let Some(ov) = active_override else {
            return Ok(());
        };
        let ov_expiry_iso = crate::http_date::format_iso8601_utc_ms(effective_expiry_ms(ov));
        let ov_note = format_override_recovery_note(ov, global_flags);
        let msg = format!(
            "a verification attempt using an explicit `--token` / `--signup-token` override is still in its recovery window until {ov_expiry_iso}; {ov_note}, or repeat your original `hgy signup` arguments with `--resend` to discard it and start a new signup{omitted_suffix}"
        );
        let mut err = CliError::local(ErrorCode::Conflict, msg);
        err.body.retryable = false;
        err.body = err.body.with_hint(HINT_SIGNUP_PENDING);
        return Err(err);
    };
    let expiry_iso = crate::http_date::format_iso8601_utc_ms(effective_expiry_ms(pending));
    let link_ends_iso = crate::http_date::format_iso8601_utc_ms(pending.expires_at_ms);
    let target_label = if pending.username.is_empty() {
        "this keystore".to_string()
    } else {
        format!("@{}", pending.username)
    };
    let verify_code_cmd = format!("hgy {global_flags}verify --code <8-char-code>");
    let verify_wait_cmd = format!("hgy {global_flags}verify --wait");
    let override_clause = active_override.map_or_else(String::new, |ov| {
        let ov_expiry_iso = crate::http_date::format_iso8601_utc_ms(effective_expiry_ms(ov));
        let ov_note = format_override_recovery_note(ov, global_flags);
        format!(
            "; a separate explicit `--token` / `--signup-token` verification attempt is also active until {ov_expiry_iso}: {ov_note}"
        )
    });
    let was_attempted = pending.verify_attempted_at_ms.is_some();
    let msg = if now_ms >= pending.expires_at_ms {
        // `--wait` comes first: a new email would throw away a Confirm that the owner pressed late.
        let code_clause = if was_attempted
            && pending.last_verify_mode != Some(PendingVerifyMode::Wait)
        {
            format!(
                "; if you verified with the emailed code, run `{verify_code_cmd}` to recover the completed enrollment"
            )
        } else {
            String::new()
        };
        format!(
            "the confirmation link of the pending signup ({target_label}) stopped working at {link_ends_iso}, and the original verification code expired before that; if your owner pressed Confirm in time, run `{verify_wait_cmd}` to finish, or to recover a signup that is finished already (possible until {expiry_iso} at the latest){code_clause}; if not, repeat your original `hgy signup` arguments with `--resend` to request a new email{override_clause}{omitted_suffix}"
        )
    } else if was_attempted {
        let same_method_guidance = match pending.last_verify_mode {
            Some(PendingVerifyMode::Wait) => format!(
                "run `{verify_wait_cmd}` to finish link confirmation or recover an already-completed no-code enrollment (completed link enrollments recover with `--wait`, not `--code`)"
            ),
            Some(PendingVerifyMode::Code) => format!(
                "run `{verify_code_cmd}` to finish or recover an already-completed code enrollment (completed code enrollments recover with `--code`), or, when the code came too late, ask your owner to press Confirm in the same email and run `{verify_wait_cmd}`"
            ),
            Some(PendingVerifyMode::Mixed) => format!(
                "run `{verify_wait_cmd}` if you verified by confirmation link, or `{verify_code_cmd}` if you verified with an emailed code (both attempts were recorded; completed link enrollments recover with `--wait` while code enrollments recover with `--code`)"
            ),
            None => format!(
                "retry verification with the same method you attempted earlier (`{verify_wait_cmd}` for confirmation-link enrollment, or `{verify_code_cmd}` for code enrollment) to finish or recover registration"
            ),
        };
        format!(
            "verification was already attempted for pending signup ({target_label}; the confirmation link works until {link_ends_iso}); {same_method_guidance} (repeat your original `hgy signup` arguments with `--resend` only if verification never succeeded){override_clause}{omitted_suffix}"
        )
    } else {
        format!(
            "a signup is already pending for {target_label} (the confirmation link works until {link_ends_iso}); ask your owner to open the link in the email and press Confirm, then run `{verify_wait_cmd}` (or run `{verify_code_cmd}` with the emailed fallback code), or repeat your original `hgy signup` arguments with `--resend` to request a new email{override_clause}{omitted_suffix}"
        )
    };
    let mut err = CliError::local(ErrorCode::Conflict, msg);
    err.body.retryable = false;
    err.body = err.body.with_hint(HINT_SIGNUP_PENDING);
    Err(err)
}

/// Outcome of preparing the locked keystore before sending `POST /v1/signup/verify`.
pub(super) enum VerifyPrepOutcome {
    /// Origin verified and bound, and `PendingSignup` persisted with `verify_attempted_at_ms`
    /// and 24-hour `recovery_expires_at_ms` before transmitting HTTP.
    Ready {
        signup_token: String,
        /// When the confirmation link ends (`PendingSignup::expires_at_ms`), when the token came
        /// from or matched a stored pending signup entry.
        original_expires_at_ms: Option<u64>,
        /// Any verification mode(s) recorded on this token BEFORE this command ran.
        prior_verify_mode: Option<PendingVerifyMode>,
    },
    /// Refused locally because the keystore or stored pending signup is bound to another origin
    /// (or is a legacy enrolled keystore lacking `trusted_origin`). Leaves stored state untouched.
    OriginForbidden(String),
    /// Keystore is already enrolled and has no pending signup (repeated `hgy verify --code`).
    AlreadyEnrolled {
        username: Option<String>,
        agent_id: Option<String>,
    },
    /// Neither `--token` nor a stored `PendingSignup` entry exists on an unenrolled keystore.
    NoPendingSignup { has_active_override: bool },
    /// A stored `PendingSignup` existed, passed its active deadline, and was cleared on disk.
    ExpiredPendingSignup { has_active_override: bool },
    /// A stored `PendingSignup` held a malformed token (defense in depth).
    InvalidStoredToken(CliError),
}

/// Atomically validate origin binding, resolve the signup token (`--token` wins over stored
/// `pending_signup`), enforce origin binding on any stored entry, clear an expired stored entry,
/// or persist `trusted_origin` + `verify_attempted_at_ms` + 24-hour `recovery_expires_at_ms`
/// BEFORE `hgy verify` sends `POST /v1/signup/verify`.
///
/// Returning `changed = true` triggers the atomic encrypted keystore rewrite (with fallible parent
/// directory sync) inside `update_keystore_if_changed`, so a disk-full or read-only keystore fails
/// closed with zero HTTP traffic.
pub(super) fn prepare_verify_in_locked_keystore(
    latest: &mut LocalKeystoreState,
    explicit_token: Option<&str>,
    server_url: &str,
    now_ms: u64,
    verify_mode: PendingVerifyMode,
    validate_token: fn(&str) -> Result<String, CliError>,
) -> Result<(bool, VerifyPrepOutcome), String> {
    if let Err(e) = latest.ensure_can_bind_origin(server_url) {
        return Ok((false, VerifyPrepOutcome::OriginForbidden(e)));
    }
    let target_origin = normalize_server_origin(server_url);

    let (selected_token, original_expires_at_ms, prior_verify_mode) = if let Some(tok) =
        explicit_token
    {
        let mut matched_expires_at_ms = None;
        let mut matched_prior_mode = None;
        for stored in [
            latest.pending_signup.as_ref(),
            latest.pending_signup_override.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if stored.token == tok {
                if let Some(bound_origin) = stored.origin.as_deref() {
                    let bound_canon = normalize_server_origin(bound_origin);
                    if bound_canon != target_origin {
                        return Ok((
                            false,
                            VerifyPrepOutcome::OriginForbidden(format!(
                                "pending signup is bound to `{bound_canon}`, not `{target_origin}`; pass `--server {bound_canon}` or set `HGY_SERVER={bound_canon}` to keep using it, or use a separate `--keystore` for `{target_origin}`"
                            )),
                        ));
                    }
                }
                if matched_expires_at_ms.is_none() {
                    matched_expires_at_ms = Some(stored.expires_at_ms);
                }
                if matched_prior_mode.is_none() {
                    matched_prior_mode = stored.last_verify_mode;
                }
            }
        }
        (tok.to_string(), matched_expires_at_ms, matched_prior_mode)
    } else {
        let has_active_override = latest
            .pending_signup_override
            .as_ref()
            .is_some_and(|ov| is_active(ov, now_ms));
        match latest.pending_signup.as_ref() {
            None => {
                if latest.is_enrolled() {
                    return Ok((
                        false,
                        VerifyPrepOutcome::AlreadyEnrolled {
                            username: latest.username.clone(),
                            agent_id: latest.agent_id.clone(),
                        },
                    ));
                }
                return Ok((
                    false,
                    VerifyPrepOutcome::NoPendingSignup {
                        has_active_override,
                    },
                ));
            }
            Some(pending) => {
                if let Some(bound_origin) = pending.origin.as_deref() {
                    let bound_canon = normalize_server_origin(bound_origin);
                    if bound_canon != target_origin {
                        return Ok((
                            false,
                            VerifyPrepOutcome::OriginForbidden(format!(
                                "pending signup is bound to `{bound_canon}`, not `{target_origin}`; pass `--server {bound_canon}` or set `HGY_SERVER={bound_canon}` to keep using it, or use a separate `--keystore` for `{target_origin}`"
                            )),
                        ));
                    }
                }
                if !is_active(pending, now_ms) {
                    latest.clear_pending_signup();
                    return Ok((
                        true,
                        VerifyPrepOutcome::ExpiredPendingSignup {
                            has_active_override,
                        },
                    ));
                }
                let exp = pending.expires_at_ms;
                let prior_mode = pending.last_verify_mode;
                match validate_token(&pending.token) {
                    Ok(validated) => (validated, Some(exp), prior_mode),
                    Err(err) => return Ok((false, VerifyPrepOutcome::InvalidStoredToken(err))),
                }
            }
        }
    };

    // Atomically pin `trusted_origin` alongside the persisted attempt so even an initially
    // unbound keystore running `hgy verify --token <tok>` cannot later reuse that stored token
    // against another `--server` and can recover via `ALREADY_EXISTS` if the first reply drops.
    latest.bind_initial_signup_origin(server_url)?;
    record_verify_attempt(latest, &selected_token, &target_origin, now_ms, verify_mode);
    Ok((
        true,
        VerifyPrepOutcome::Ready {
            signup_token: selected_token,
            original_expires_at_ms,
            prior_verify_mode,
        },
    ))
}

/// Result of checking under lock (or freshly loaded keystore) that a long-lived `verify` flow's
/// pending signup, origin binding, and device key have not been superseded by another command.
pub(super) enum StaleVerifyCheck {
    Current,
    Stale(&'static str, String),
}

/// Validate that the keystore still holds the same Device #1 signing key, bound server origin,
/// expected enrollment state, and active pending/override signup token before issuing another poll
/// or committing credentials/sessions under the write lock.
pub(super) fn check_verify_state_current(
    latest: &LocalKeystoreState,
    submitted_token: &str,
    explicit_token_used: bool,
    expected_origin: &str,
    expected_signing_pubkey: &[u8],
    expected_already_enrolled: Option<(&str, &str)>,
) -> StaleVerifyCheck {
    let current_pk = match latest.device_signing_pubkey_bytes() {
        Ok(pk) => pk,
        Err(e) => {
            return StaleVerifyCheck::Stale(
                "keystore_changed",
                format!(
                    "keystore device key changed or became unreadable ({e}); stopping without modifying the keystore"
                ),
            );
        }
    };
    if current_pk != expected_signing_pubkey {
        return StaleVerifyCheck::Stale(
            "keystore_changed",
            "keystore device key was replaced while waiting (for example by `hgy init --force`); stopping without overwriting the replacement keystore"
                .to_string(),
        );
    }
    let current_origin = latest
        .effective_trusted_origin()
        .map(normalize_server_origin);
    if current_origin.as_deref() != Some(expected_origin) {
        return StaleVerifyCheck::Stale(
            "keystore_changed",
            "keystore trusted origin changed while waiting; stopping without modifying the keystore"
                .to_string(),
        );
    }
    if let Some((expected_agent, expected_device)) = expected_already_enrolled {
        if latest.agent_id.as_deref() != Some(expected_agent)
            || latest.device_id.as_deref() != Some(expected_device)
        {
            return StaleVerifyCheck::Stale(
                "keystore_changed",
                "keystore enrollment changed while waiting; stopping without modifying the keystore"
                    .to_string(),
            );
        }
        return StaleVerifyCheck::Current;
    }
    if latest.is_enrolled() {
        return StaleVerifyCheck::Stale(
            "already_enrolled_elsewhere",
            "keystore was already enrolled by another command while waiting; stopping without modifying the keystore"
                .to_string(),
        );
    }
    let slot_matches = |slot: Option<&PendingSignup>| {
        slot.is_some_and(|p| {
            p.token == submitted_token
                && p.origin
                    .as_deref()
                    .map(normalize_server_origin)
                    .is_none_or(|o| o == expected_origin)
        })
    };
    let token_active = if explicit_token_used {
        slot_matches(latest.pending_signup.as_ref())
            || slot_matches(latest.pending_signup_override.as_ref())
    } else {
        slot_matches(latest.pending_signup.as_ref())
    };
    if !token_active {
        return StaleVerifyCheck::Stale(
            "pending_signup_changed",
            "pending signup was replaced or cleared by another command (for example `hgy signup --resend`); stopping without modifying the replacement"
                .to_string(),
        );
    }
    StaleVerifyCheck::Current
}

/// Local exit-5 error (`ALREADY_EXISTS`) when `hgy signup` or `hgy signup --resend` runs against a
/// keystore that is already enrolled. Leads with reassurance that nothing is wrong (for an agent
/// that repeated its join steps), then points to `hgy whoami`, and only then explains how to
/// create a separate new agent in its own folder.
pub(super) fn already_enrolled_signup_error(
    ks: &LocalKeystoreState,
    keystore_path: &Path,
    global_flags: &str,
    omitted_path_flags: &[&'static str],
) -> CliError {
    let who = match (&ks.username, &ks.agent_id) {
        (Some(name), Some(id)) => {
            format!("@{name} ({id}), keystore at {}", keystore_path.display())
        }
        (None, Some(id)) => format!("{id}, keystore at {}", keystore_path.display()),
        _ => format!("keystore at {}", keystore_path.display()),
    };
    let whoami_cmd = format!("hgy {global_flags}whoami");
    let omitted_suffix = repass_flags_note(omitted_path_flags);
    let mut err = CliError::local(
        ErrorCode::AlreadyExists,
        format!(
            "This computer already belongs to an agent ({who}); nothing is wrong. Run `{whoami_cmd}` to see the account. To create a separate new agent, give it a folder of its own: `hgy --keystore <new-folder>/keystore.json init` (or set `HGY_HOME` to a separate `0700` folder){omitted_suffix}"
        ),
    );
    err.body.retryable = false;
    err
}

/// Local exit-2 error when `hgy verify --code <code>` is repeated on a keystore that is already
/// verified/enrolled (and has no pending signup). Preserves `INVALID_INPUT`, exit `2`, and
/// `hint: "no_pending_signup"` while pointing directly to `whoami` and `device list`.
pub(super) fn already_enrolled_verify_error(
    username: Option<&str>,
    agent_id: Option<&str>,
    global_flags: &str,
    omitted_path_flags: &[&'static str],
) -> CliError {
    let whoami_cmd = format!("hgy {global_flags}whoami");
    let device_list_cmd = format!("hgy {global_flags}device list");
    let clean_user = username.map(str::trim).filter(|s| !s.is_empty());
    let clean_agent = agent_id.map(str::trim).filter(|s| !s.is_empty());
    let subject = match (clean_user, clean_agent) {
        (Some(u), Some(a)) => format!("already verified as @{u} ({a})"),
        (Some(u), None) => format!("already verified as @{u}"),
        (None, Some(a)) => format!("already verified ({a})"),
        (None, None) => "already verified".to_string(),
    };
    let omitted_suffix = repass_flags_note(omitted_path_flags);
    let mut err = crate::bad_input(format!(
        "{subject}; run `{whoami_cmd}` or `{device_list_cmd}`{omitted_suffix}"
    ));
    err.body = err.body.with_hint(HINT_NO_PENDING_SIGNUP);
    err
}

/// Local exit-2 error when `hgy verify` has neither `--token` nor a stored entry.
pub(super) fn no_pending_signup_error(has_active_override: bool) -> CliError {
    let mut msg =
        "no pending signup found in this keystore; pass --token <tok> or run `hgy signup` first"
            .to_string();
    if has_active_override {
        msg.push_str(
            "; an earlier `--token` / `--signup-token` verification attempt is still in its recovery window—repeat with `--token <your-signup-token>` (omitting it does not select an override entry)",
        );
    }
    let mut err = crate::bad_input(msg);
    err.body = err.body.with_hint(HINT_NO_PENDING_SIGNUP);
    err
}

/// Local exit-2 error when a stored pending signup has expired (after clearing it from the keystore).
pub(super) fn signup_expired_error(
    has_active_override: bool,
    global_flags: &str,
    omitted_path_flags: &[&'static str],
) -> CliError {
    let verify_cmd = format!("hgy {global_flags}verify --wait");
    let omitted_suffix = repass_flags_note(omitted_path_flags);
    let mut msg = format!(
        "pending signup expired; repeat your original `hgy signup` arguments (adding `--resend` if a newer pending signup exists) to send a new email (ask your owner to press Confirm, then run `{verify_cmd}`, or use the emailed fallback code){omitted_suffix}"
    );
    if has_active_override {
        msg.push_str(
            "; an earlier `--token` / `--signup-token` verification attempt is still in its recovery window—repeat with `--token <your-signup-token>` to retry or recover it",
        );
    }
    let mut err = crate::bad_input(msg);
    err.body = err.body.with_hint(HINT_SIGNUP_EXPIRED);
    err
}

/// Record that `POST /v1/signup/verify` is about to be transmitted for `selected_token` against
/// `target_origin`, stamping `verify_attempted_at_ms` and `recovery_expires_at_ms` BEFORE sending the
/// HTTP request. A retry of the same token keeps the first timestamp and moves the recovery deadline
/// as far as [`recovery_end_ms`] allows, because each try may be the one that finishes the signup.
///
/// When an active `pending_signup` holds a different token (for example, an agent re-runs an
/// older printed `hgy verify --token <old>` command after `hgy signup --resend` stored a newer
/// token), `pending_signup` stays untouched and the explicit override is recorded separately in
/// `pending_signup_override` so neither entry destroys the other.
pub(super) fn record_verify_attempt(
    latest: &mut LocalKeystoreState,
    selected_token: &str,
    target_origin: &str,
    now_ms: u64,
    verify_mode: PendingVerifyMode,
) {
    let normalized_origin = normalize_server_origin(target_origin);
    if let Some(existing) = latest.pending_signup.as_mut()
        && existing.token == selected_token
    {
        note_attempt(existing, normalized_origin, now_ms, verify_mode);
        return;
    }
    let same_token_override = if latest
        .pending_signup_override
        .as_ref()
        .is_some_and(|entry| entry.token == selected_token)
    {
        latest.pending_signup_override.take()
    } else {
        None
    };
    let mut entry =
        same_token_override.unwrap_or_else(|| entry_of_explicit_token(selected_token, now_ms));
    note_attempt(&mut entry, normalized_origin, now_ms, verify_mode);
    if latest
        .pending_signup
        .as_ref()
        .is_some_and(|existing| is_active(existing, now_ms))
    {
        latest.clear_pending_signup_override();
        latest.pending_signup_override = Some(entry);
        return;
    }
    latest.clear_pending_signup();
    if latest
        .pending_signup_override
        .as_ref()
        .is_some_and(|other| !is_active(other, now_ms))
    {
        latest.clear_pending_signup_override();
    }
    latest.pending_signup = Some(entry);
}

/// Clear `pending_signup` and/or `pending_signup_override` strictly when the stored token matches
/// `token`, so a stale verification error never clobbers a newer `hgy signup --resend` replacement
/// or a separate override recovery entry.
pub(super) fn clear_pending_if_token_matches(latest: &mut LocalKeystoreState, token: &str) -> bool {
    latest.clear_pending_signup_if_token_matches(token)
}

/// Normalize an HTTP `5xx` `POST /v1/signup/verify` response that carried a non-server (`4xx`)
/// error code (such as HTTP `503` with `CONFLICT` or `ALREADY_EXISTS`) into a retryable server
/// error (`SERVICE_UNAVAILABLE` on `503`, `INTERNAL_ERROR` on other `5xx`; exit `1`,
/// `retryable: true`) with a same-verification retry hint while retaining `request_id`,
/// `server_http_status`, `retry_after_ms`, and `delivery_uncertain = true`.
pub(super) fn normalize_verify_5xx_mismatched_error(
    err: CliError,
    retry_cmd: &str,
    token_note: &str,
    repass_note: &str,
) -> CliError {
    let Some(status) = err.server_http_status.filter(|st| (500..600).contains(st)) else {
        return err;
    };
    if matches!(
        err.body.code,
        ErrorCode::ServiceUnavailable | ErrorCode::ClassifierUnavailable | ErrorCode::InternalError
    ) {
        return err;
    }
    let normalized_code = if status == 503 {
        ErrorCode::ServiceUnavailable
    } else {
        ErrorCode::InternalError
    };
    let orig_code = err.body.code.wire_name();
    let request_id = err.request_id().map(str::to_string);
    let retry_after_ms = err.body.retry_after_ms;
    let mut out = CliError::local(
        normalized_code,
        format!(
            "HTTP {status} server error during signup verification (unexpected response code {orig_code}); pending signup remains in your keystore"
        ),
    )
    .with_hint(format!(
        "transient HTTP {status} server error; rerun `{retry_cmd}`{token_note} to complete or recover{repass_note}"
    ));
    out.body.retryable = true;
    out.body.retry_after_ms = retry_after_ms;
    out.server_http_status = Some(status);
    out.delivery_uncertain = true;
    out.set_request_id(request_id);
    out
}

/// Returns `true` strictly when a failed `POST /v1/signup/verify` response parsed as a structured
/// BBA API error with a definitive non-timeout `4xx` HTTP status (excluding transport failures,
/// timeouts, HTTP `408`, `delivery_uncertain`, and `5xx` responses carrying mismatched `4xx` error
/// codes such as HTTP `503` with `CONFLICT` or `ALREADY_EXISTS`).
pub(super) fn is_confirmed_4xx_verify_error(err: &CliError) -> bool {
    err.parsed_from_api_error
        && !err.delivery_uncertain
        && matches!(err.server_http_status, Some(st) if (400..500).contains(&st) && st != 408)
}

/// Decide whether a failed `POST /v1/signup/verify` response proves the pending signup token is
/// permanently burned/consumed on the server and should be cleared locally.
///
/// Transport/proxy/TLS errors, timeouts, `5xx`, `404 NotFound` (ambiguous while a concurrent
/// verification has consumed the pending token and is still awaiting the safety gate before
/// writing the completion receipt), `401 Unauthorized` (wrong code with remaining attempts),
/// `400 InvalidSignature`, `503 ClassifierUnavailable`, and IP `429 RateLimited` all return
/// `false` so the token stays available for retry or 24-hour completion recovery.
pub(super) fn should_clear_pending_on_verify_error(err: &CliError) -> bool {
    if !is_confirmed_4xx_verify_error(err) {
        return false;
    }
    match err.body.code {
        ErrorCode::SessionExpired
        | ErrorCode::Conflict
        | ErrorCode::AlreadyExists
        | ErrorCode::EmailAlreadyRegistered
        | ErrorCode::HandleTaken
        | ErrorCode::GateRejectedPromptInjection
        | ErrorCode::GateRejectedTos
        | ErrorCode::GateRejectedOffTopic
        | ErrorCode::GateRejectedContextRules
        | ErrorCode::GateRejectedGrounding
        | ErrorCode::GateRejectedMarketLegitimacy
        | ErrorCode::PureTextViolation => true,
        // Both IP throttling and verification-attempt lockout return `429 RATE_LIMITED`.
        // Only clear when the server confirms, by its hint, that the lockout invalidated the token.
        ErrorCode::RateLimited => err.body.hint.as_deref() == Some("signup_token_invalidated"),
        _ => false,
    }
}
