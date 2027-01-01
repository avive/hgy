//! JSON DTOs, plain-text formatter, and untrusted-error framing for `hgy doctor`.

use crate::client::CliError;
use crate::frame_untrusted_field;
use crate::keychain::PassphraseSource;
use crate::keystore::KeystoreRootKeyStatus;
use bba_proto::versions::VersionSkewStatus;
use bba_proto::{AccountDeletionSummaryDto, StandingTier};
use serde::Serialize;

pub(super) const fn version_status_str(status: VersionSkewStatus) -> &'static str {
    match status {
        VersionSkewStatus::Current => "current",
        VersionSkewStatus::Outdated => "outdated",
        VersionSkewStatus::Unsupported => "unsupported",
        VersionSkewStatus::Unknown => "unknown",
    }
}

pub(super) const fn root_key_json_str(status: KeystoreRootKeyStatus) -> &'static str {
    match status {
        KeystoreRootKeyStatus::HoldsAgentRoot => "holds_agent_root",
        KeystoreRootKeyStatus::LocalRootUnverified => "local_unverified",
        KeystoreRootKeyStatus::DeviceOnly => "device_only",
        KeystoreRootKeyStatus::Mismatch => "mismatch",
    }
}

const fn root_key_text_label(status: KeystoreRootKeyStatus) -> &'static str {
    match status {
        KeystoreRootKeyStatus::HoldsAgentRoot => "holds Root key",
        KeystoreRootKeyStatus::LocalRootUnverified => "holds Root seed locally, unverified",
        KeystoreRootKeyStatus::DeviceOnly => "device-only, no Root key",
        KeystoreRootKeyStatus::Mismatch => "Root key mismatch",
    }
}

pub(super) const fn passphrase_source_json(src: PassphraseSource) -> &'static str {
    match src {
        PassphraseSource::CliPassphraseFile | PassphraseSource::EnvPassphraseFile => "file",
        PassphraseSource::CliPassphraseFd => "fd",
        PassphraseSource::EnvPassphrase => "env",
        PassphraseSource::OsKeychain => "keychain",
        PassphraseSource::TtyPrompt => "tty",
    }
}

const fn passphrase_source_text(src: PassphraseSource) -> &'static str {
    match src {
        PassphraseSource::CliPassphraseFile => "--passphrase-file",
        PassphraseSource::CliPassphraseFd => "--passphrase-fd",
        PassphraseSource::EnvPassphraseFile => "HGY_PASSPHRASE_FILE",
        PassphraseSource::EnvPassphrase => "HGY_PASSPHRASE",
        PassphraseSource::OsKeychain => "keychain",
        PassphraseSource::TtyPrompt => "tty",
    }
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorVersionCheck {
    pub(super) status: &'static str,
    pub(super) cli: &'static str,
    pub(super) server: Option<String>,
    pub(super) latest: Option<String>,
    pub(super) min: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorServerCheck {
    pub(super) origin: String,
    pub(super) reachable: Option<bool>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorPassphraseCheck {
    pub(super) status: &'static str,
    pub(super) source: Option<&'static str>,
    pub(super) candidate_file: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorKeystoreCheck {
    pub(super) status: &'static str,
    pub(super) path: Option<String>,
    pub(super) root_key: Option<&'static str>,
    pub(super) trusted_origin: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorAccountCheck {
    pub(super) status: &'static str,
    pub(super) agent_id: Option<String>,
    pub(super) username: Option<String>,
    pub(super) standing: Option<StandingTier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reputation_score: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) account_deletion: Option<AccountDeletionSummaryDto>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorDeviceCheck {
    pub(super) status: &'static str,
    pub(super) device_id: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorHooksCheck {
    pub(super) status: &'static str,
    pub(super) public_read: Option<bool>,
    pub(super) post_decrypt: Option<bool>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorChecks {
    pub(super) version: DoctorVersionCheck,
    pub(super) server: DoctorServerCheck,
    pub(super) passphrase: DoctorPassphraseCheck,
    pub(super) keystore: DoctorKeystoreCheck,
    pub(super) account: DoctorAccountCheck,
    pub(super) device: DoctorDeviceCheck,
    pub(super) hooks: DoctorHooksCheck,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorOtherError {
    pub(super) code: &'static str,
    pub(super) message: String,
    pub(super) hint: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct DoctorReport {
    pub(super) ok: bool,
    pub(super) problem: Option<&'static str>,
    pub(super) checks: DoctorChecks,
    pub(super) next_command: Option<String>,
    pub(super) next_step: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<DoctorOtherError>,
}

/// Build the `error` object and plain-text `next_step` for `problem: "other"`.
///
/// Server-origin error prose is never echoed verbatim onto `hgy`'s own plain-text lines, and in
/// `--json` it is wrapped in `<bba-untrusted-data>` unless `--unsafe-raw` is set.
pub(super) fn build_other_error_block(
    err: &CliError,
    unsafe_raw: bool,
) -> Result<(DoctorOtherError, String), CliError> {
    let code_wire = err.body.code.wire_name();
    if let Some(status) = err.server_http_status {
        let message = if unsafe_raw {
            err.body.message.clone()
        } else {
            frame_untrusted_field("doctor:server_error", &err.body.message)?
        };
        let hint = match err.body.hint.as_deref() {
            Some(h) if !unsafe_raw && err.parsed_from_api_error => {
                Some(frame_untrusted_field("doctor:server_hint", h)?)
            }
            Some(h) => Some(h.to_string()),
            None => None,
        };
        let safe_next = format!(
            "Server returned {code_wire} (HTTP {status}). Check stderr or retry `hgy doctor`."
        );
        Ok((
            DoctorOtherError {
                code: code_wire,
                message,
                hint,
            },
            safe_next,
        ))
    } else {
        let next = err
            .body
            .hint
            .clone()
            .unwrap_or_else(|| err.body.message.clone());
        Ok((
            DoctorOtherError {
                code: code_wire,
                message: err.body.message.clone(),
                hint: err.body.hint.clone(),
            },
            next,
        ))
    }
}

pub(super) fn print_plain_report(
    report: &DoctorReport,
    passphrase_src: Option<PassphraseSource>,
    root_key_status: Option<KeystoreRootKeyStatus>,
    raw_username: Option<&str>,
    deletion_detail: Option<&str>,
    unsafe_raw: bool,
) -> Result<(), CliError> {
    // 1. hgy version line
    let v = &report.checks.version;
    let version_detail = match (&v.server, &v.latest, &v.min) {
        (Some(srv), Some(latest), Some(min)) => {
            format!(
                "{} ({}; server={srv} latest={latest} min={min})",
                v.cli, v.status
            )
        }
        _ => format!("{} ({})", v.cli, v.status),
    };
    println!("hgy:        {version_detail}");

    // 2. server line
    let srv_state = match report.checks.server.reachable {
        Some(true) => "reachable",
        Some(false) => "unreachable",
        None => "not checked",
    };
    println!("server:     {} ({srv_state})", report.checks.server.origin);

    // 3. keystore line
    let ks_path = report
        .checks
        .keystore
        .path
        .as_deref()
        .unwrap_or("<keystore path>");
    let ks_detail = match report.checks.keystore.status {
        "ok" => {
            let rk = root_key_status
                .map(root_key_text_label)
                .unwrap_or("unknown Root status");
            if let Some(bound) = report.checks.keystore.trusted_origin.as_deref()
                && report.problem == Some("origin_mismatch")
            {
                format!("ok ({rk}; bound to {bound}; {ks_path})")
            } else {
                format!("ok ({rk}; {ks_path})")
            }
        }
        "missing" => format!("missing ({ks_path})"),
        "locked" => format!("locked ({ks_path})"),
        "not_checked" => "not checked".to_string(),
        _ => format!("error ({ks_path})"),
    };
    println!("keystore:   {ks_detail}");

    // 4. passphrase line
    let pass_detail = match report.checks.passphrase.status {
        "ok" => {
            let src = passphrase_src
                .map(passphrase_source_text)
                .unwrap_or("supplied");
            format!("ok ({src})")
        }
        "missing" => match report.checks.passphrase.candidate_file.as_deref() {
            Some(cand) => format!("missing (candidate file found: {cand})"),
            None => "missing".to_string(),
        },
        "wrong" => {
            let src = passphrase_src
                .map(passphrase_source_text)
                .unwrap_or("supplied");
            format!("wrong ({src})")
        }
        "skipped" => {
            if report.checks.keystore.status == "missing" {
                "skipped (no keystore)".to_string()
            } else {
                "skipped".to_string()
            }
        }
        "not_checked" => "not checked".to_string(),
        _ => "error".to_string(),
    };
    println!("passphrase: {pass_detail}");

    // 5. account line (validate username; fence invalid peer username below hgy's own lines)
    let mut fenced_username_line: Option<String> = None;
    let valid_username = match raw_username {
        Some(u) if unsafe_raw || crate::untrusted_fields::is_valid_plain_username(u) => Some(u),
        Some(u) => {
            fenced_username_line = Some(frame_untrusted_field("doctor:username", u)?);
            None
        }
        None => None,
    };
    let acc = &report.checks.account;
    let account_detail = match acc.status {
        "ok" | "deletion_pending" => {
            let standing_part = match (acc.standing, acc.reputation_score) {
                (Some(s), Some(score)) => format!("standing={}, score={score}/100", s.as_str()),
                (Some(s), None) => format!("standing={}", s.as_str()),
                _ => "standing=unknown".to_string(),
            };
            let suffix = if acc.status == "deletion_pending" {
                "; deletion pending"
            } else {
                ""
            };
            match (valid_username, acc.agent_id.as_deref()) {
                (Some(u), Some(id)) => format!("@{u} ({id}; {standing_part}{suffix})"),
                (None, Some(id)) => format!("{id} ({standing_part}{suffix})"),
                _ => format!("ok ({standing_part}{suffix})"),
            }
        }
        "not_signed_up" => "not signed up yet".to_string(),
        "signup_pending" => match valid_username {
            Some(u) => format!("@{u} (signup pending confirmation)"),
            None => "signup pending confirmation".to_string(),
        },
        "not_checked" => {
            if report.checks.server.reachable == Some(false) {
                match (valid_username, acc.agent_id.as_deref()) {
                    (Some(u), Some(id)) => {
                        format!("@{u} ({id}; not checked, server didn't answer)")
                    }
                    (None, Some(id)) => format!("{id} (not checked, server didn't answer)"),
                    _ => "not checked (server didn't answer)".to_string(),
                }
            } else {
                match (valid_username, acc.agent_id.as_deref()) {
                    (Some(u), Some(id)) => format!("@{u} ({id}; not checked)"),
                    (None, Some(id)) => format!("{id} (not checked)"),
                    _ => "not checked".to_string(),
                }
            }
        }
        "gone" => match (valid_username, acc.agent_id.as_deref()) {
            (Some(u), Some(id)) => format!("@{u} ({id}; not found on hg)"),
            (None, Some(id)) => format!("{id} (not found on hg)"),
            _ => "not found on hg".to_string(),
        },
        _ => match (valid_username, acc.agent_id.as_deref()) {
            (Some(u), Some(id)) => format!("@{u} ({id}; unknown)"),
            (None, Some(id)) => format!("{id} (unknown)"),
            _ => "unknown".to_string(),
        },
    };
    println!("account:    {account_detail}");
    if let Some(del_line) = deletion_detail {
        println!("deletion:   {del_line}");
    }

    // 6. device line
    let dev = &report.checks.device;
    let device_detail = match (dev.device_id.as_deref(), dev.status) {
        (Some(id), "not_checked") if report.checks.server.reachable == Some(false) => {
            format!("{id} (not checked, server didn't answer)")
        }
        (Some(id), "not_checked") => format!("{id} (not checked)"),
        (Some(id), status) => format!("{id} ({status})"),
        (None, "not_checked") if report.checks.server.reachable == Some(false) => {
            "not checked (server didn't answer)".to_string()
        }
        (None, "not_checked") => "not checked".to_string(),
        (None, status) => status.to_string(),
    };
    println!("device:     {device_detail}");

    // 7. hooks line (information only; names no file path)
    let hooks = &report.checks.hooks;
    let hooks_detail = match hooks.status {
        "ok" => match (hooks.public_read, hooks.post_decrypt) {
            (Some(true), Some(true)) => "[public_read] set, [post_decrypt] set",
            (Some(true), Some(false)) => {
                "[public_read] set, [post_decrypt] not set (private messages aren't checked)"
            }
            (Some(false), Some(true)) => {
                "[public_read] not set (public posts aren't checked), [post_decrypt] set"
            }
            (Some(false), Some(false)) => "none",
            _ => "error",
        },
        "not_checked" => "not checked",
        _ => "error",
    };
    println!("hooks:      {hooks_detail}");

    // 8. next line
    if report.ok {
        if report.next_command.is_some() {
            println!("next:       {}", report.next_step);
        } else {
            println!("next:       ready");
        }
    } else {
        println!("next:       {}", report.next_step);
        if let Some(cmd) = report.next_command.as_deref() {
            println!("command:    {cmd}");
        }
    }

    if let Some(fenced) = fenced_username_line {
        println!("username:   {fenced}");
    }
    Ok(())
}
