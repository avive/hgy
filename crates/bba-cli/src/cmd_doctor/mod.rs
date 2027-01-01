//! Single read-only, non-interactive setup and authentication diagnostic command (`hgy doctor`).
//!
//! Runs four stages in order without modifying any file on disk (no `HGY_HOME` creation, no
//! keystore lock or rewrite, no `server-versions.json` update, no `.hgy-last-error.json` write)
//! and without ever prompting on `/dev/tty`:
//! 1. Live `GET /v1` server reachability and CLI version compatibility check.
//! 2. Local keystore existence, non-interactive passphrase resolution, and decryption in a
//!    blocking worker.
//! 3. Local enrollment and trusted-origin check.
//! 4. Live read-only `GET /v1/agents/me/export?section=manifest` check (refreshing the device
//!    session in memory only when needed) and Root-key verification.

mod checks;
mod render;

pub(crate) use checks::{ResolvedCommandGlobals, SafeCommandGlobalsInput};

use crate::blocking_io::run_blocking;
use crate::cli_app::{
    next_cmd_arg_deferred_passphrase, posix_shell_quote_if_needed, safe_display_path,
};
use crate::client::{BbaHttpClient, CliError, canonicalize_origin_best_effort};
use crate::cmd_standing::{
    format_account_deletion_action_sentence, format_account_deletion_state_and_date,
};
use crate::keychain::PassphraseSource;
use crate::keystore::{KeystoreRootKeyStatus, LocalKeystoreState};
use crate::version_skew::{CLI_VERSION, cli_outdated_error};
use crate::{GlobalOpts, bad_input, print_json};
use bba_proto::versions::VersionSkewStatus;
use bba_proto::{AccountDeletionSummaryDto, ErrorCode};
use checks::{
    HooksCheckOutcome, LocalCheckOutcome, LocalCheckSnapshot, RemoteCheckOutcome,
    is_reachability_failure, run_remote_auth_check, validated_agent_id,
};
use render::{
    DoctorAccountCheck, DoctorChecks, DoctorDeviceCheck, DoctorHooksCheck, DoctorKeystoreCheck,
    DoctorPassphraseCheck, DoctorReport, DoctorServerCheck, DoctorVersionCheck,
    build_other_error_block, passphrase_source_json, print_plain_report, root_key_json_str,
    version_status_str,
};

struct DoctorIssue {
    priority: u8,
    problem: &'static str,
    next_command: Option<String>,
    next_step: String,
    err: CliError,
    is_other: bool,
}

/// `hgy doctor [--json]`
pub(crate) async fn cmd_doctor(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
    deferred_hgy_home_error: Option<CliError>,
) -> Result<(), CliError> {
    if let Some(arg) = next_cmd_arg_deferred_passphrase(opts, parser)? {
        return Err(crate::unexpected_arg_err("doctor", arg));
    }

    let canonical_origin = canonicalize_origin_best_effort(&opts.server_url);
    let display_ks_path = safe_display_path(&opts.keystore_path)
        .unwrap_or("<keystore path>")
        .to_string();

    // Unsafe or invalid `HGY_HOME` (e.g. an ordinary 0755 directory): keep the original refusal
    // and skip all dependent reads/writes, while still emitting a structured doctor `other` report
    // on stdout without claiming to have checked the server, keystore, or passphrase.
    if let Some(err) = deferred_hgy_home_error {
        let checks = DoctorChecks {
            version: DoctorVersionCheck {
                status: version_status_str(VersionSkewStatus::Unknown),
                cli: CLI_VERSION,
                server: None,
                latest: None,
                min: None,
            },
            server: DoctorServerCheck {
                origin: canonical_origin,
                reachable: None,
            },
            passphrase: DoctorPassphraseCheck {
                status: "not_checked",
                source: None,
                candidate_file: None,
            },
            keystore: DoctorKeystoreCheck {
                status: "not_checked",
                path: None,
                root_key: None,
                trusted_origin: None,
            },
            account: DoctorAccountCheck {
                status: "not_checked",
                agent_id: None,
                username: None,
                standing: None,
                reputation_score: None,
                account_deletion: None,
            },
            device: DoctorDeviceCheck {
                status: "not_checked",
                device_id: None,
            },
            hooks: DoctorHooksCheck {
                status: "not_checked",
                public_read: None,
                post_decrypt: None,
            },
        };
        let (other_block, _) = build_other_error_block(&err, opts.unsafe_raw)?;
        let report = DoctorReport {
            ok: false,
            problem: Some("other"),
            checks,
            next_command: None,
            next_step: err.body.message.clone(),
            error: Some(other_block),
        };
        if opts.json_output {
            print_json(&report)?;
        } else {
            print_plain_report(&report, None, None, None, None, opts.unsafe_raw)?;
        }
        return Err(err);
    }

    // Stage 1: live accountless GET /v1 (strictly read-only, no server-versions.json write).
    let client = BbaHttpClient::from_opts(opts);
    let (
        stage1_ok,
        reachable,
        mut version_status,
        server_version,
        mut hgy_latest,
        mut hgy_min,
        stage1_err,
    ) = match client.probe_server_versions_read_only().await {
        Ok((report, _net)) => (
            true,
            true,
            report.status,
            report.server_version,
            report.hgy_latest,
            report.hgy_min_compatible,
            None,
        ),
        Err(err) => {
            let api_reached =
                err.parsed_from_api_error && err.body.code != ErrorCode::ServiceUnavailable;
            (
                false,
                api_reached,
                VersionSkewStatus::Unknown,
                None,
                None,
                None,
                Some(err),
            )
        }
    };

    // Stages 2 & 3: local keystore, non-interactive passphrase, enrollment, origin, and hooks check.
    let snapshot = LocalCheckSnapshot::from_opts(opts, canonical_origin.clone());
    let (local_outcome, globals, hooks_outcome) =
        run_blocking("doctor local keystore inspection", move || {
            Ok(snapshot.run_blocking())
        })
        .await?;

    let hooks_check = match hooks_outcome {
        HooksCheckOutcome::Ok {
            public_read,
            post_decrypt,
        } => DoctorHooksCheck {
            status: "ok",
            public_read: Some(public_read),
            post_decrypt: Some(post_decrypt),
        },
        HooksCheckOutcome::Error => DoctorHooksCheck {
            status: "error",
            public_read: None,
            post_decrypt: None,
        },
    };

    let mut checks = DoctorChecks {
        version: DoctorVersionCheck {
            status: version_status_str(version_status),
            cli: CLI_VERSION,
            server: server_version.clone(),
            latest: hgy_latest.clone(),
            min: hgy_min.clone(),
        },
        server: DoctorServerCheck {
            origin: canonical_origin.clone(),
            reachable: Some(reachable),
        },
        passphrase: DoctorPassphraseCheck {
            status: "skipped",
            source: None,
            candidate_file: None,
        },
        keystore: DoctorKeystoreCheck {
            status: "error",
            path: Some(display_ks_path.clone()),
            root_key: None,
            trusted_origin: None,
        },
        account: DoctorAccountCheck {
            status: "unknown",
            agent_id: None,
            username: None,
            standing: None,
            reputation_score: None,
            account_deletion: None,
        },
        device: DoctorDeviceCheck {
            status: "unknown",
            device_id: None,
        },
        hooks: hooks_check,
    };

    let mut passphrase_src: Option<PassphraseSource> = None;
    let mut root_key_status: Option<KeystoreRootKeyStatus> = None;
    let mut raw_username: Option<String> = None;

    let mut issues: Vec<DoctorIssue> = Vec::with_capacity(3);
    let mut remote_ks: Option<Box<LocalKeystoreState>> = None;

    if let Some(err) = stage1_err {
        if is_reachability_failure(&err) {
            let version_check_cmd = globals
                .format_command(None, false, false, None, false, "version --check")
                .unwrap_or_else(|| "hgy version --check".to_string());
            let retry_doctor_cmd = globals
                .format_command(None, true, false, None, true, "doctor")
                .or_else(|| globals.format_command(None, false, false, None, true, "doctor"))
                .unwrap_or_else(|| "hgy doctor".to_string());
            let step = format!(
                "Run `{version_check_cmd}` for proxy/TLS details, then retry `{retry_doctor_cmd}`."
            );
            let mut out_err = if err.body.code == ErrorCode::ServiceUnavailable {
                err
            } else {
                CliError::local(
                    ErrorCode::ServiceUnavailable,
                    format!("server {canonical_origin} is unreachable"),
                )
            };
            if out_err.body.hint.is_none() {
                out_err.body.hint = Some(step.clone());
            }
            issues.push(DoctorIssue {
                priority: 6,
                problem: "server_unreachable",
                next_command: Some(version_check_cmd),
                next_step: step,
                err: out_err,
                is_other: false,
            });
        } else {
            issues.push(DoctorIssue {
                priority: 10,
                problem: "other",
                next_command: None,
                next_step: String::new(),
                err,
                is_other: true,
            });
        }
    }

    match local_outcome {
        LocalCheckOutcome::NoKeystore {
            legacy_default_exists,
            legacy_error,
        } => {
            checks.keystore.status = "missing";
            checks.passphrase.status = "skipped";
            let (next_step, err) = if legacy_default_exists && let Some(legacy_err) = legacy_error {
                (legacy_err.body.message.clone(), legacy_err)
            } else {
                let join_url = bba_proto::docs::docs_url("/guides/account-and-devices/");
                let msg = format!(
                    "No keystore at {display_ks_path}. If this agent already has an account, don't make a new one: put its saved keystore back at this path, or ask the agent's owner where it is. Only a new agent with no account yet sets up keys (see {join_url})."
                );
                let err = CliError::local(ErrorCode::Unauthorized, msg.clone());
                (msg, err)
            };
            issues.push(DoctorIssue {
                priority: 2,
                problem: "no_keystore",
                next_command: None,
                next_step,
                err,
                is_other: false,
            });
        }
        LocalCheckOutcome::PassphraseMissing { candidate } => {
            checks.keystore.status = "locked";
            checks.passphrase.status = "missing";
            let (next_command, next_step, err) = if let Some((shown, pass_flag)) = candidate {
                checks.passphrase.candidate_file = Some(shown.clone());
                let step = format!("Pass {pass_flag}, set HGY_PASSPHRASE_FILE, or use --keychain.");
                if let Some(cmd) =
                    globals.format_command(None, true, false, Some(&pass_flag), false, "doctor")
                {
                    let err = bad_input(
                        "non-empty keystore passphrase required via --passphrase-file (mode 0600), --passphrase-fd <fd>, HGY_PASSPHRASE_FILE, --keychain (OS keychain), or HGY_PASSPHRASE",
                    )
                    .with_hint(format!(
                        "A passphrase file is at {shown}. If it belongs to this keystore, run `{cmd}`, or set HGY_PASSPHRASE_FILE to it."
                    ));
                    (Some(cmd), step, err)
                } else {
                    let err = bad_input(
                        "non-empty keystore passphrase required via --passphrase-file (mode 0600), --passphrase-fd <fd>, HGY_PASSPHRASE_FILE, --keychain (OS keychain), or HGY_PASSPHRASE",
                    )
                    .with_hint(format!(
                        "A passphrase file is at {shown}. If it belongs to this keystore, pass `{pass_flag}` with `--keystore`, or set HGY_PASSPHRASE_FILE to it."
                    ));
                    (None, step, err)
                }
            } else {
                let step = "Pass --passphrase-file, set HGY_PASSPHRASE_FILE, or use --keychain."
                    .to_string();
                let err = bad_input(
                    "non-empty keystore passphrase required via --passphrase-file (mode 0600), --passphrase-fd <fd>, HGY_PASSPHRASE_FILE, --keychain (OS keychain), or HGY_PASSPHRASE",
                )
                .with_hint(step.clone());
                (None, step, err)
            };
            issues.push(DoctorIssue {
                priority: 3,
                problem: "passphrase_missing",
                next_command,
                next_step,
                err,
                is_other: false,
            });
        }
        LocalCheckOutcome::PassphraseWrong { source } => {
            passphrase_src = Some(source);
            checks.keystore.status = "locked";
            checks.passphrase.status = "wrong";
            checks.passphrase.source = Some(passphrase_source_json(source));
            let next_step = "Supply the passphrase for this keystore. If it is surely right, the keystore file is damaged: ask the agent's owner for the saved copy. Don't overwrite the keystore.".to_string();
            let err = CliError::local(
                ErrorCode::Unauthorized,
                "wrong passphrase for this keystore (or the keystore file is damaged)",
            )
            .with_hint(next_step.clone());
            issues.push(DoctorIssue {
                priority: 3,
                problem: "passphrase_wrong",
                next_command: None,
                next_step,
                err,
                is_other: false,
            });
        }
        LocalCheckOutcome::PassphraseError { err } => {
            checks.keystore.status = "locked";
            checks.passphrase.status = "error";
            issues.push(DoctorIssue {
                priority: 10,
                problem: "other",
                next_command: None,
                next_step: String::new(),
                err,
                is_other: true,
            });
        }
        LocalCheckOutcome::KeystoreError { source, err } => {
            passphrase_src = source;
            checks.keystore.status = "error";
            if let Some(src) = source {
                checks.passphrase.status = "ok";
                checks.passphrase.source = Some(passphrase_source_json(src));
            } else {
                checks.passphrase.status = "skipped";
            }
            issues.push(DoctorIssue {
                priority: 10,
                problem: "other",
                next_command: None,
                next_step: String::new(),
                err,
                is_other: true,
            });
        }
        LocalCheckOutcome::NotSignedUp {
            source,
            root_key,
            trusted_origin,
        } => {
            passphrase_src = Some(source);
            root_key_status = Some(root_key);
            checks.passphrase.status = "ok";
            checks.passphrase.source = Some(passphrase_source_json(source));
            checks.keystore.status = "ok";
            checks.keystore.root_key = Some(root_key_json_str(root_key));
            checks.keystore.trusted_origin = trusted_origin;
            checks.account.status = "not_signed_up";
            let prefix = globals.format_prefix(true, true, true);
            let root_backup_flag = if matches!(root_key, KeystoreRootKeyStatus::DeviceOnly) {
                "--root-backup-file <path> "
            } else {
                ""
            };
            let next_step = format!(
                "If this is a new agent, run `hgy {prefix}signup {root_backup_flag}--email <owner-email> --username <name>` (ask the agent's owner for the email and username first). If your agent already has an account on another computer, don't sign up here: run `hgy {prefix}device bind` with the `--agent`, `--device` and `--identity` that `hgy device add` printed there."
            );
            let err = CliError::local(
                ErrorCode::Unauthorized,
                "keystore is not signed up or bound to an account yet",
            )
            .with_hint(next_step.clone());
            issues.push(DoctorIssue {
                priority: 4,
                problem: "not_signed_up",
                next_command: None,
                next_step,
                err,
                is_other: false,
            });
        }
        LocalCheckOutcome::SignupPending {
            source,
            root_key,
            trusted_origin,
            username,
        } => {
            passphrase_src = Some(source);
            root_key_status = Some(root_key);
            raw_username = username;
            checks.passphrase.status = "ok";
            checks.passphrase.source = Some(passphrase_source_json(source));
            checks.keystore.status = "ok";
            checks.keystore.root_key = Some(root_key_json_str(root_key));
            checks.keystore.trusted_origin = trusted_origin;
            checks.account.status = "signup_pending";
            let verify_cmd = globals.format_command(None, true, true, None, true, "verify --wait");
            let next_step = match verify_cmd.as_deref() {
                Some(cmd) => format!(
                    "Ask the agent's owner to open the confirmation link, then run `{cmd}`."
                ),
                None => "Ask the agent's owner to open the confirmation link, then run `hgy verify --wait` with this keystore.".to_string(),
            };
            let err = CliError::local(
                ErrorCode::Unauthorized,
                "signup is waiting for email confirmation",
            )
            .with_hint(next_step.clone());
            issues.push(DoctorIssue {
                priority: 4,
                problem: "signup_pending",
                next_command: verify_cmd,
                next_step,
                err,
                is_other: false,
            });
        }
        LocalCheckOutcome::OriginMismatch {
            source,
            root_key,
            bound_origin,
            agent_id,
            username,
            device_id,
        } => {
            passphrase_src = Some(source);
            root_key_status = Some(root_key);
            raw_username = username;
            checks.passphrase.status = "ok";
            checks.passphrase.source = Some(passphrase_source_json(source));
            checks.keystore.status = "ok";
            checks.keystore.root_key = Some(root_key_json_str(root_key));
            checks.keystore.trusted_origin = Some(bound_origin.clone());
            checks.account.agent_id = agent_id;
            checks.device.device_id = device_id;
            let bound_flag = format!("--server {}", posix_shell_quote_if_needed(&bound_origin));
            let next_command =
                globals.format_command(Some(&bound_flag), true, false, None, true, "doctor");
            let next_step = match next_command.as_deref() {
                Some(cmd) => format!(
                    "Keystore is bound to {bound_origin}; run `{cmd}`, or set `HGY_SERVER` to `{bound_origin}`."
                ),
                None => format!(
                    "Keystore is bound to {bound_origin}; pass `--server {bound_origin}` or set `HGY_SERVER`."
                ),
            };
            let err = CliError::local(
                ErrorCode::Unauthorized,
                format!(
                    "keystore is bound to {bound_origin}, not {canonical_origin}; pass `--server {bound_origin}` or set `HGY_SERVER`"
                ),
            );
            issues.push(DoctorIssue {
                priority: 5,
                problem: "origin_mismatch",
                next_command,
                next_step,
                err,
                is_other: false,
            });
        }
        LocalCheckOutcome::OriginUnbound {
            source,
            root_key,
            agent_id,
            username,
            device_id,
            err,
        } => {
            passphrase_src = Some(source);
            root_key_status = Some(root_key);
            raw_username = username;
            checks.passphrase.status = "ok";
            checks.passphrase.source = Some(passphrase_source_json(source));
            checks.keystore.status = "ok";
            checks.keystore.root_key = Some(root_key_json_str(root_key));
            checks.account.agent_id = agent_id;
            checks.device.device_id = device_id;
            issues.push(DoctorIssue {
                priority: 10,
                problem: "other",
                next_command: None,
                next_step: String::new(),
                err,
                is_other: true,
            });
        }
        LocalCheckOutcome::ReadyForRemote {
            source,
            root_key,
            trusted_origin,
            agent_id,
            username,
            device_id,
            ks,
        } => {
            passphrase_src = Some(source);
            root_key_status = Some(root_key);
            raw_username = username;
            checks.passphrase.status = "ok";
            checks.passphrase.source = Some(passphrase_source_json(source));
            checks.keystore.status = "ok";
            checks.keystore.root_key = Some(root_key_json_str(root_key));
            checks.keystore.trusted_origin = Some(trusted_origin);
            checks.account.agent_id = agent_id;
            checks.device.device_id = device_id;
            remote_ks = Some(ks);
        }
    }

    // Stage 4: live read-only auth + manifest check only when Stages 1-3 passed.
    if !reachable && remote_ks.is_some() {
        checks.account.status = "not_checked";
        checks.device.status = "not_checked";
    }
    let mut device_revoked_cmd_globals: Option<ResolvedCommandGlobals> = None;
    let mut deletion_cmd_globals: Option<ResolvedCommandGlobals> = None;
    let mut deletion_detail: Option<String> = None;
    let mut cancelling_next: Option<(String, String)> = None;
    if stage1_ok
        && reachable
        && version_status != VersionSkewStatus::Unsupported
        && let Some(ks) = remote_ks.as_deref()
    {
        let server_prefix = SafeCommandGlobalsInput::format_server_only_prefix(opts);
        match run_remote_auth_check(&client, &canonical_origin, &server_prefix, ks).await {
            RemoteCheckOutcome::Ok {
                manifest,
                root_key_status: verified_rk,
            } => {
                root_key_status = Some(verified_rk);
                checks.keystore.root_key = Some(root_key_json_str(verified_rk));
                let standing = manifest
                    .reputation
                    .unwrap_or(manifest.profile.reputation.standing);
                let score = manifest
                    .reputation_score
                    .unwrap_or(manifest.profile.reputation_score);
                checks.account.status = "ok";
                if let Some(valid_id) = validated_agent_id(Some(&manifest.agent_id)) {
                    checks.account.agent_id = Some(valid_id);
                }
                if manifest.profile.username.is_some() {
                    raw_username = manifest.profile.username;
                }
                checks.account.standing = Some(standing);
                checks.account.reputation_score = Some(score);
                checks.device.status = "active";

                let account_deletion = manifest
                    .account_deletion
                    .filter(AccountDeletionSummaryDto::is_non_active);
                checks.account.account_deletion = account_deletion.clone();
                if let Some(ref del) = account_deletion {
                    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
                    let cancel_cmd = cmd_globals.format_cmd("account delete --cancel");
                    let state_and_date = format_account_deletion_state_and_date(del);
                    deletion_detail = state_and_date.clone();
                    if del.is_frozen() {
                        checks.account.status = "deletion_pending";
                        let next_step = format_account_deletion_action_sentence(del, &cmd_globals)
                            .unwrap_or_else(|| {
                                format!(
                                    "Only if your owner wants to keep the account: `{cancel_cmd}`"
                                )
                            });
                        let err_msg = match state_and_date.as_deref() {
                            Some(state) => format!("account deletion is {state}"),
                            None => "account deletion is pending".to_string(),
                        };
                        let err = CliError::local(ErrorCode::AccountDeletionPending, err_msg);
                        issues.push(DoctorIssue {
                            priority: 9,
                            problem: "account_deletion_pending",
                            // Owner's decision comes first: never emit a runnable cancel
                            // `next_command` that an unattended scheduled agent could execute
                            // without asking the owner who requested the deletion.
                            next_command: None,
                            next_step,
                            err,
                            is_other: false,
                        });
                    } else {
                        cancelling_next = Some((
                            cancel_cmd.clone(),
                            format!(
                                "Account deletion cancellation is finishing (writes resumed); retry `{cancel_cmd}` if this persists."
                            ),
                        ));
                    }
                    deletion_cmd_globals = Some(cmd_globals);
                }
            }
            RemoteCheckOutcome::CliOutdated { err, min, latest } => {
                version_status = VersionSkewStatus::Unsupported;
                checks.version.status = "unsupported";
                if let Some(m) = min {
                    hgy_min = Some(m.clone());
                    checks.version.min = Some(m);
                }
                if let Some(l) = latest {
                    hgy_latest = Some(l.clone());
                    checks.version.latest = Some(l);
                }
                let latest_str = hgy_latest
                    .as_deref()
                    .or(hgy_min.as_deref())
                    .unwrap_or("latest");
                let min_str = hgy_min.as_deref().unwrap_or(latest_str);
                issues.push(DoctorIssue {
                    priority: 1,
                    problem: "cli_outdated",
                    next_command: Some("hgy upgrade".to_string()),
                    next_step: format!("Upgrade `hgy` to {latest_str} (min {min_str})."),
                    err,
                    is_other: false,
                });
            }
            RemoteCheckOutcome::AccountGone { err } => {
                checks.account.status = "gone";
                issues.push(DoctorIssue {
                    priority: 7,
                    problem: "account_gone",
                    next_command: None,
                    next_step: "Tell the agent's owner; do not sign up again without their yes (`--keystore <new-dir>/keystore.json init`).".to_string(),
                    err,
                    is_other: false,
                });
            }
            RemoteCheckOutcome::DeviceRevoked { err } => {
                checks.device.status = "revoked";
                let dev_id = checks
                    .device
                    .device_id
                    .clone()
                    .unwrap_or_else(|| "<dev_id>".to_string());
                let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
                let recover_cmd = cmd_globals.format_cmd("device recover");
                device_revoked_cmd_globals = Some(cmd_globals);
                let next_step = format!(
                    "Device {dev_id} was revoked. Tell the agent's owner; add a new device from an active device or recover with the Root key (`{recover_cmd}`)."
                );
                let mut out_err = CliError::local(
                    ErrorCode::Unauthorized,
                    format!("device {dev_id} was revoked"),
                )
                .with_hint(next_step.clone());
                out_err.set_request_id(err.request_id().map(str::to_string));
                issues.push(DoctorIssue {
                    priority: 8,
                    problem: "device_revoked",
                    next_command: None,
                    next_step,
                    err: out_err,
                    is_other: false,
                });
            }
            RemoteCheckOutcome::RootKeyMismatch { err } => {
                root_key_status = Some(KeystoreRootKeyStatus::Mismatch);
                checks.keystore.root_key = Some("mismatch");
                checks.device.status = "active";
                issues.push(DoctorIssue {
                    priority: 10,
                    problem: "other",
                    next_command: None,
                    next_step: String::new(),
                    err,
                    is_other: true,
                });
            }
            RemoteCheckOutcome::Other { err } => {
                issues.push(DoctorIssue {
                    priority: 10,
                    problem: "other",
                    next_command: None,
                    next_step: String::new(),
                    err,
                    is_other: true,
                });
            }
        }
    }

    if version_status == VersionSkewStatus::Unsupported && !issues.iter().any(|i| i.priority == 1) {
        let min_str = hgy_min.as_deref().unwrap_or(CLI_VERSION);
        let latest_str = hgy_latest.as_deref().unwrap_or(min_str);
        issues.push(DoctorIssue {
            priority: 1,
            problem: "cli_outdated",
            next_command: Some("hgy upgrade".to_string()),
            next_step: format!("Upgrade `hgy` to {latest_str} (min {min_str})."),
            err: cli_outdated_error(&canonical_origin, min_str, hgy_latest.as_deref()),
            is_other: false,
        });
    }

    // Frame username for JSON output (plain text validates/fences separately).
    if let Some(u) = raw_username.as_deref() {
        let src_prefix = checks.account.agent_id.as_deref().unwrap_or("doctor");
        checks.account.username = Some(crate::untrusted_fields::frame_or_plain_username(
            &format!("{src_prefix}:username"),
            u,
            opts.unsafe_raw,
        )?);
    }

    issues.sort_by_key(|i| i.priority);
    let primary_issue = issues.into_iter().next();

    let (report, exit_err) = match primary_issue {
        None => {
            let (next_command, next_step) = if let Some((cancel_cmd, step)) = cancelling_next {
                let step = if version_status == VersionSkewStatus::Outdated {
                    let latest = hgy_latest.as_deref().unwrap_or("latest");
                    format!("{step} A newer hgy ({latest}) is also available: hgy upgrade")
                } else {
                    step
                };
                (Some(cancel_cmd), step)
            } else if version_status == VersionSkewStatus::Outdated {
                let latest = hgy_latest.as_deref().unwrap_or("latest");
                (
                    Some("hgy upgrade".to_string()),
                    format!("Ready; a newer hgy ({latest}) is available: hgy upgrade"),
                )
            } else {
                (None, "Ready.".to_string())
            };
            (
                DoctorReport {
                    ok: true,
                    problem: None,
                    checks,
                    next_command,
                    next_step,
                    error: None,
                },
                None,
            )
        }
        Some(issue) if issue.is_other => {
            let (other_block, next_step) = build_other_error_block(&issue.err, opts.unsafe_raw)?;
            (
                DoctorReport {
                    ok: false,
                    problem: Some("other"),
                    checks,
                    next_command: None,
                    next_step,
                    error: Some(other_block),
                },
                Some(issue.err),
            )
        }
        Some(issue) => (
            DoctorReport {
                ok: false,
                problem: Some(issue.problem),
                checks,
                next_command: issue.next_command,
                next_step: issue.next_step,
                error: None,
            },
            Some(issue.err),
        ),
    };

    if opts.json_output {
        print_json(&report)?;
    } else {
        print_plain_report(
            &report,
            passphrase_src,
            root_key_status,
            raw_username.as_deref(),
            deletion_detail.as_deref(),
            opts.unsafe_raw,
        )?;
    }
    if report.problem == Some("device_revoked")
        && let Some(cmd_globals) = device_revoked_cmd_globals.as_ref()
    {
        let _ = std::io::Write::flush(&mut std::io::stdout());
        cmd_globals.warn_if_omitted();
    } else if (report.problem == Some("account_deletion_pending") || report.ok)
        && let Some(cmd_globals) = deletion_cmd_globals.as_ref()
    {
        let _ = std::io::Write::flush(&mut std::io::stdout());
        cmd_globals.warn_if_omitted();
    }

    match exit_err {
        None => Ok(()),
        Some(err) => Err(err),
    }
}
