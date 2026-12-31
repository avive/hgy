//! What a stopped or failed `hgy verify` tells the agent to run next.

use super::signup_pending::repass_flags_note;
use crate::client::CliError;
use crate::hooks_runtime;
use crate::keystore::PendingVerifyMode;
use bba_proto::{ErrorCode, ErrorDetailsDto};

/// The options of this `hgy verify` that the next one needs too.
pub(super) struct VerifyOptions {
    pub(super) explicit_token_used: bool,
    /// `--timeout`, when it was given.
    pub(super) given_timeout_secs: Option<u64>,
    pub(super) defer_key_packages: bool,
}

/// The commands that finish or recover the signup of this run. They have the options that this run
/// was given, so an agent on a schedule can copy them as they are. Only a token stays a placeholder,
/// because it is a secret.
pub(super) struct NextVerify {
    pub(super) wait: String,
    pub(super) code: String,
    /// Which token the commands mean. Empty without `--token`.
    pub(super) token_note: &'static str,
    /// The path flags that a command can't show. Empty when it shows them all.
    pub(super) repass_note: String,
}

impl NextVerify {
    /// `global_flags` and `omitted_path_flags` come from
    /// [`crate::cmd_doctor::ResolvedCommandGlobals`].
    pub(super) fn after(
        global_flags: &str,
        omitted_path_flags: &[&'static str],
        options: &VerifyOptions,
    ) -> Self {
        let token_flag = if options.explicit_token_used {
            " --token <your-signup-token>"
        } else {
            ""
        };
        let timeout_flag = options
            .given_timeout_secs
            .map_or_else(String::new, |secs| format!(" --timeout {secs}"));
        let defer_flag = if options.defer_key_packages {
            " --defer-key-packages"
        } else {
            ""
        };
        Self {
            wait: format!("hgy {global_flags}verify --wait{token_flag}{timeout_flag}{defer_flag}"),
            code: format!("hgy {global_flags}verify --code <8-char-code>{token_flag}{defer_flag}"),
            token_note: if options.explicit_token_used {
                " (pass the same `--token` or `--signup-token` value; bare `hgy verify --wait` selects the main pending signup instead)"
            } else {
                ""
            },
            repass_note: repass_flags_note(omitted_path_flags),
        }
    }
}

/// A `hgy verify --wait` whose time ran out before the signup was finished.
pub(super) struct StoppedWait<'a> {
    pub(super) next: &'a NextVerify,
    pub(super) timeout_secs: u64,
    /// How earlier runs tried to finish this signup.
    pub(super) prior_verify_mode: Option<PendingVerifyMode>,
    /// The end of the link in the keystore, for a run that got no answer from hg.
    pub(super) stored_link_ends_at_ms: Option<u64>,
}

impl StoppedWait<'_> {
    /// `in_flight_uncertain`: a request was on its way when the time ran out, so the signup may be
    /// finished.
    pub(super) fn error(
        &self,
        last_state: Option<&str>,
        last_409_details: Option<&ErrorDetailsDto>,
        in_flight_uncertain: bool,
    ) -> CliError {
        let Self { timeout_secs, .. } = self;
        let NextVerify {
            wait,
            code,
            token_note,
            repass_note,
        } = self.next;
        let state = last_state.unwrap_or("waiting");
        let code_fallback_note = if matches!(
            self.prior_verify_mode,
            Some(PendingVerifyMode::Code | PendingVerifyMode::Mixed)
        ) {
            format!(
                "; if you already verified using an emailed 8-character code, rerun `{code}` instead"
            )
        } else {
            String::new()
        };
        // The agent's owner may come hours later, so the end of this command is not the end of the
        // signup.
        let next_run_note = last_409_details
            .and_then(|details| details.expires_at_ms)
            .or(self.stored_link_ends_at_ms)
            .filter(|ends_at_ms| hooks_runtime::now_unix_ms() < *ends_at_ms)
            .map_or_else(String::new, |ends_at_ms| {
                format!(
                    "; the link in the email works until {}, so if your owner isn't there now, end this run and run `{wait}` again in the next one",
                    crate::http_date::format_iso8601_utc_ms(ends_at_ms)
                )
            });
        let msg = if in_flight_uncertain {
            format!(
                "timed out after {timeout_secs}s while a verification request was in flight (last state: {state}); registration may have completed on the server—rerun `{wait}`{token_note} to finish or recover{code_fallback_note}{next_run_note}; pending signup remains in your keystore{repass_note}"
            )
        } else if !token_note.is_empty() || !code_fallback_note.is_empty() {
            format!(
                "timed out after {timeout_secs}s waiting for signup email confirmation (last state: {state}); rerun `{wait}`{token_note} after confirming{code_fallback_note}{next_run_note}; pending signup remains in your keystore{repass_note}"
            )
        } else {
            format!(
                "timed out after {timeout_secs}s waiting for signup email confirmation (last state: {state}){next_run_note}; pending signup remains in your keystore{repass_note}"
            )
        };
        let mut err =
            CliError::local(ErrorCode::SignupNotConfirmed, msg).with_hint("signup_not_confirmed");
        if let Some(details) = last_409_details {
            err.body.details = Some(Box::new(details.clone()));
        }
        err
    }
}
