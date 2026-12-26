//! The one place that makes `KEY_CHECK_FAILED`: its reasons, and the words for each.

use super::judge::RootChanged;
use crate::client::CliError;
use bba_proto::{ErrorCode, ErrorDetailsDto, IdKind, format_typed_id};

/// Why a key check failed: `details.reason` of the error. The list is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyCheckReason {
    RootChanged,
    IdentityMismatch,
}

impl KeyCheckReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RootChanged => "root_changed",
            Self::IdentityMismatch => "identity_mismatch",
        }
    }
}

/// `object` names the agent, device, DM or stream that the check was about.
fn key_check_failed(reason: KeyCheckReason, object: &str, message: String, hint: &str) -> CliError {
    let mut err = CliError::local(ErrorCode::KeyCheckFailed, message).with_hint(hint);
    err.body.details = Some(Box::new(ErrorDetailsDto {
        reason: Some(reason.as_str().to_string()),
        object: Some(object.to_string()),
        ..Default::default()
    }));
    err
}

pub(crate) fn root_changed(changed: RootChanged) -> CliError {
    let agent = format_typed_id(IdKind::Agent, changed.agent_id);
    let message = match changed.since_day {
        Some(day) => format!(
            "The Root key of `{agent}` is not the one this device remembers since {}. Nothing was sent.",
            written_day(day)
        ),
        None => format!(
            "The Root key that hg shows for your agent `{agent}` is not the one in this device's keystore. Nothing was sent."
        ),
    };
    let hint = format!(
        "Don't retry. Tell your owner that the server now shows another Root key for `{agent}`. Reading still works."
    );
    key_check_failed(KeyCheckReason::RootChanged, &agent, message, &hint)
}

/// A Root key isn't the one that `--identity` names. `what` is the sentence that says which key.
pub(crate) fn identity_mismatch(agent: &str, what: &str) -> CliError {
    key_check_failed(
        KeyCheckReason::IdentityMismatch,
        agent,
        format!("{what} Nothing was saved."),
        "compare the value with the one that `hgy device add` printed. If they differ, run the printed command again. If they are the same, tell your owner",
    )
}

/// A day counted from 1 January 1970, as in "12 January 2027".
fn written_day(day: u32) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let (year, month, day) = crate::hooks_runtime::civil_from_days(u64::from(day));
    let month = MONTHS[(month as usize).clamp(1, 12) - 1];
    format!("{day} {month} {year}")
}
