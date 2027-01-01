//! Open-source `hgy` CLI subcommands for self-serve account deletion (`hgy account delete`):
//! - `hgy account delete --dry-run` / `--status` (`GET /v1/agents/me/delete`)
//! - Two-step & interactive request + confirm (`POST /v1/agents/me/delete/request` +
//!   `POST /v1/agents/me/delete/confirm`)
//! - Post-verification notice retry & restore-quarantine re-confirmation
//!   (`POST /v1/agents/me/delete/retry-notice`)
//! - Bearer and accountless Root-signed cancellation (`POST /v1/agents/me/delete/cancel` and
//!   `POST /v1/agents/{id}/delete/cancel`)
//! - Selected-path, owner-verified local wipe (`hgy account delete --wipe-local`, delegated to
//!   [`crate::cmd_account_wipe`])

use crate::blocking_io::{load_keystore_async, run_blocking};
use crate::client::{ApiRequest, BbaHttpClient, CliError, NoticePendingDeletionContext};
use crate::cmd_account_wipe::cmd_account_delete_wipe_local;
use crate::cmd_doctor::{ResolvedCommandGlobals, SafeCommandGlobalsInput};
use crate::ctx::Ctx;
use crate::hooks_config::AccountLifecycleAction;
use crate::hooks_runtime::{enforce_account_lifecycle_floor, enforce_pre_delete_hook};
use crate::keystore::LocalKeystoreState;
use crate::root_key_for_command::{RootSeedFlag, root_key_for_command};
use crate::{
    CmdArgRef::*, GlobalOpts, bad_input, next_cmd_arg, next_str, print_json,
    require_passphrase_async, sanitize_pure_text, scan_outbound_dlp, sign_request_with_root,
    validate_and_canonicalize_signup_email,
};
use bba_crypto::{DeletionRequestContext, RootIdentity, SigningAgent};
use bba_proto::{
    ACCOUNT_DELETION_CODE_LEN, ACCOUNT_DELETION_TOKEN_HEX_LEN, AccountDeletionBlockerKind,
    AccountDeletionOwnedGroupOutcome, AccountDeletionState, AccountDeletionStatusDto,
    AccountDeletionSummaryDto, CancelAccountDeletionRequestDto, CancelAccountDeletionResponseDto,
    ConfirmAccountDeletionRequestDto, ErrorCode, IdKind, RequestAccountDeletionRequestDto,
    RequestAccountDeletionResponseDto, RetryAccountDeletionNoticeRequestDto,
    format_deletion_generation, format_typed_id, parse_deletion_generation, parse_typed_id,
};
use bba_safety::normalize_and_validate_username;
use http::{Method, StatusCode};
use std::fs::File;
use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAX_EMAIL_FILE_BYTES: u64 = 512;

pub(crate) async fn load_root_identity_for_account(
    ks: Option<&LocalKeystoreState>,
    root_seed_file: Option<&Path>,
) -> Result<RootIdentity, CliError> {
    root_key_for_command(ks, root_seed_file, RootSeedFlag::RootSeedFile).await
}

pub(crate) fn normalize_confirm_username(raw: &str) -> Result<String, CliError> {
    let stripped = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let clean = sanitize_pure_text(stripped)?;
    scan_outbound_dlp(&clean)?;
    normalize_and_validate_username(&clean).map_err(|e| bad_input(e.to_string()))
}

fn validate_and_canonicalize_account_email(raw: &str) -> Result<Zeroizing<String>, CliError> {
    validate_and_canonicalize_signup_email(raw).map(Zeroizing::new)
}

fn read_email_file_strict(path: &Path) -> Result<Zeroizing<String>, CliError> {
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| bad_input(format!("stat email file {}: {e}", path.display())))?;
    if lmeta.file_type().is_symlink() {
        return Err(bad_input(format!(
            "refusing symlink email file {}",
            path.display()
        )));
    }
    if !lmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "email file {} must be a regular file",
            path.display()
        )));
    }
    if lmeta.len() > MAX_EMAIL_FILE_BYTES {
        return Err(bad_input(format!(
            "email file {} exceeds maximum size ({MAX_EMAIL_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = lmeta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(bad_input(format!(
                "refusing insecure email file {} (mode {:04o}; expected 0600)",
                path.display(),
                mode
            )));
        }
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file: File = open_opts
        .open(path)
        .map_err(|e| bad_input(format!("open email file {}: {e}", path.display())))?;
    let fmeta = file
        .metadata()
        .map_err(|e| bad_input(format!("fstat email file {}: {e}", path.display())))?;
    if !fmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "email file {} must be a regular file",
            path.display()
        )));
    }
    if fmeta.len() > MAX_EMAIL_FILE_BYTES {
        return Err(bad_input(format!(
            "email file {} exceeds maximum size ({MAX_EMAIL_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(bad_input(format!(
                "email file {} changed identity between stat and open",
                path.display()
            )));
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(bad_input(format!(
                "refusing insecure email file {} (mode {:04o}; expected 0600)",
                path.display(),
                mode
            )));
        }
    }

    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_EMAIL_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| bad_input(format!("read email file {}: {e}", path.display())))?;
    if raw.len() as u64 > MAX_EMAIL_FILE_BYTES {
        return Err(bad_input(format!(
            "email file {} exceeds maximum size ({MAX_EMAIL_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    parse_single_line_email_bytes(&raw)
}

fn has_interactive_tty_blocking(non_interactive: bool) -> bool {
    if non_interactive {
        return false;
    }
    #[cfg(unix)]
    {
        // Require at least one stdio stream on a terminal AND an openable `/dev/tty` so piped
        // `--email-stdin` in an interactive terminal still prompts via `/dev/tty`, while automated
        // subprocesses with captured stdio never hang on an inherited controlling terminal.
        (std::io::stdin().is_terminal()
            || std::io::stdout().is_terminal()
            || std::io::stderr().is_terminal())
            && std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .is_ok()
    }
    #[cfg(not(unix))]
    {
        !crate::stderr_out::is_json_mode()
            && std::io::stdin().is_terminal()
            && std::io::stderr().is_terminal()
    }
}

async fn has_interactive_tty_async(opts: &GlobalOpts) -> bool {
    if opts.non_interactive {
        return false;
    }
    run_blocking("check interactive tty", || {
        Ok(has_interactive_tty_blocking(false))
    })
    .await
    .unwrap_or(false)
}

fn read_email_from_stdin() -> Result<Zeroizing<String>, CliError> {
    if std::io::stdin().is_terminal() {
        let mut line = Zeroizing::new(String::new());
        let stdin = std::io::stdin();
        let mut reader = std::io::BufReader::new(stdin.lock().take(MAX_EMAIL_FILE_BYTES + 2));
        let n = reader
            .read_line(&mut line)
            .map_err(|e| bad_input(format!("read email from stdin: {e}")))?;
        if n == 0 {
            return Err(bad_input("unexpected EOF while reading email from stdin"));
        }
        if (n as u64 > MAX_EMAIL_FILE_BYTES && !line.ends_with('\n'))
            || line.trim_end_matches(['\r', '\n']).len() as u64 > MAX_EMAIL_FILE_BYTES
        {
            return Err(bad_input(format!(
                "stdin email exceeds maximum size ({MAX_EMAIL_FILE_BYTES} bytes)"
            )));
        }
        return parse_single_line_email_bytes(line.as_bytes());
    }
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(MAX_EMAIL_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| bad_input(format!("read email from stdin: {e}")))?;
    if raw.len() as u64 > MAX_EMAIL_FILE_BYTES {
        return Err(bad_input(format!(
            "stdin email exceeds maximum size ({MAX_EMAIL_FILE_BYTES} bytes)"
        )));
    }
    parse_single_line_email_bytes(&raw)
}

fn parse_single_line_email_bytes(raw: &[u8]) -> Result<Zeroizing<String>, CliError> {
    let mut text = Zeroizing::new(
        String::from_utf8(raw.to_vec())
            .map_err(|_| bad_input("email input must be valid UTF-8"))?,
    );
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.contains('\n') || text.contains('\r') || text.contains('\0') {
        return Err(bad_input("email input must be a single line"));
    }
    validate_and_canonicalize_account_email(&text)
}

async fn prompt_tty_line(
    prompt: &'static str,
    max_bytes: u64,
) -> Result<Zeroizing<String>, CliError> {
    tokio::task::spawn_blocking(move || -> Result<Zeroizing<String>, String> {
        let mut line = Zeroizing::new(String::new());
        #[cfg(unix)]
        let n = {
            let mut tty = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .map_err(|e| format!("open controlling /dev/tty: {e}"))?;
            tty.write_all(prompt.as_bytes())
                .and_then(|()| tty.flush())
                .map_err(|e| format!("write prompt to /dev/tty: {e}"))?;
            let mut reader = std::io::BufReader::new(tty.take(max_bytes + 1));
            reader
                .read_line(&mut line)
                .map_err(|e| format!("read prompt input from /dev/tty: {e}"))?
        };
        #[cfg(not(unix))]
        let n = {
            if crate::stderr_out::is_json_mode() {
                return Err(
                    "interactive TTY prompts are unavailable under --json on this platform; pass non-interactive inputs instead"
                        .to_string(),
                );
            }
            let mut err = std::io::stderr();
            err.write_all(prompt.as_bytes())
                .and_then(|()| err.flush())
                .map_err(|e| format!("write prompt: {e}"))?;
            let stdin = std::io::stdin();
            let mut reader = std::io::BufReader::new(stdin.lock().take(max_bytes + 1));
            reader
                .read_line(&mut line)
                .map_err(|e| format!("read prompt input: {e}"))?
        };
        if n == 0 {
            return Err("unexpected EOF while reading interactive input".to_string());
        }
        if n as u64 > max_bytes && !line.ends_with('\n') {
            return Err(format!(
                "interactive input exceeds maximum length ({max_bytes} bytes)"
            ));
        }
        Ok(line)
    })
    .await
    .map_err(|e| CliError::local(ErrorCode::InternalError, format!("prompt task failed: {e}")))?
    .map_err(bad_input)
}

async fn read_email_file_strict_async(path: &Path) -> Result<Zeroizing<String>, CliError> {
    let path = path.to_path_buf();
    run_blocking("read email file", move || read_email_file_strict(&path)).await
}

async fn read_email_from_stdin_async() -> Result<Zeroizing<String>, CliError> {
    run_blocking("read email from stdin", read_email_from_stdin).await
}

async fn resolve_required_email(
    opts: &GlobalOpts,
    email_file: Option<&Path>,
    email_stdin: bool,
) -> Result<Zeroizing<String>, CliError> {
    if let Some(path) = email_file {
        return read_email_file_strict_async(path).await;
    }
    if email_stdin {
        return read_email_from_stdin_async().await;
    }
    if has_interactive_tty_async(opts).await {
        let line = prompt_tty_line(
            "Signup email address for account deletion: ",
            MAX_EMAIL_FILE_BYTES + 2,
        )
        .await?;
        return parse_single_line_email_bytes(line.as_bytes());
    }
    Err(bad_input(
        "signup email is required on both Step 1 (request) and Step 2 (confirm); pass --email-stdin or --email-file <0600-path> (never --email on argv)",
    ))
}

async fn resolve_optional_email(
    email_file: Option<&Path>,
    email_stdin: bool,
) -> Result<Option<Zeroizing<String>>, CliError> {
    if let Some(path) = email_file {
        return read_email_file_strict_async(path).await.map(Some);
    }
    if email_stdin {
        return read_email_from_stdin_async().await.map(Some);
    }
    Ok(None)
}

fn validate_deletion_token(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.len() != ACCOUNT_DELETION_TOKEN_HEX_LEN
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(bad_input(format!(
            "--token must be the exact {ACCOUNT_DELETION_TOKEN_HEX_LEN}-character lowercase hexadecimal deletion_token from Step 1"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_verification_code(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.len() != ACCOUNT_DELETION_CODE_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(bad_input(format!(
            "--code must be the {ACCOUNT_DELETION_CODE_LEN}-character verification code from the deletion email"
        )));
    }
    Ok(trimmed)
}

fn extract_notice_pending_generation(hint: &str, fallback_gen: &str) -> String {
    for part in hint.split(':') {
        if let Some(raw_gen) = part.strip_prefix("gen=")
            && parse_deletion_generation(raw_gen).is_ok()
        {
            return raw_gen.to_string();
        }
    }
    fallback_gen.to_string()
}

fn check_live_blockers(status: &AccountDeletionStatusDto) -> Result<(), CliError> {
    if status.blocking_reasons.is_empty() {
        return Ok(());
    }
    let has_bounty_blocker = status.blocking_reasons.iter().any(|b| {
        matches!(
            b.kind,
            AccountDeletionBlockerKind::LockedBounty
                | AccountDeletionBlockerKind::DisputedBounty
                | AccountDeletionBlockerKind::ExpiredBountySanction
        )
    });
    let summary: Vec<String> = status
        .blocking_reasons
        .iter()
        .map(|b| {
            format!(
                "{}({})",
                crate::untrusted_fields::wire_name(&b.kind),
                b.entity_id
            )
        })
        .collect();
    if has_bounty_blocker {
        return Err(CliError::local(
            ErrorCode::BountyLocked,
            format!(
                "account deletion blocked by active bounty/dispute obligation(s): {}",
                summary.join(", ")
            ),
        ));
    }
    let mut err = CliError::local(
        ErrorCode::Conflict,
        format!(
            "account deletion temporarily blocked by pending x402 settlement(s): {}",
            summary.join(", ")
        ),
    );
    err.body.retryable = true;
    err.body.retry_after_ms = Some(5_000);
    Err(err)
}

fn print_status_dto(
    opts: &GlobalOpts,
    status: &AccountDeletionStatusDto,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(), CliError> {
    if opts.json_output {
        return print_json(status);
    }
    let agent_id = if crate::text_fence::is_safe_typed_id(IdKind::Agent, &status.agent_id) {
        status.agent_id.as_str()
    } else {
        "[unsafe_id]"
    };
    println!(
        "account={agent_id} state={} grace_period_days={}",
        crate::untrusted_fields::wire_name(&status.state),
        status.grace_period_days
    );
    if let Some(ref deletion_gen) = status.deletion_generation {
        let safe_gen = if parse_deletion_generation(deletion_gen).is_ok()
            && crate::text_fence::is_safe_plain_ident(deletion_gen)
        {
            deletion_gen.as_str()
        } else {
            "[unsafe_ident]"
        };
        println!("deletion_generation={safe_gen}");
    }
    let mut printed_cmd = false;
    if let Some(exec_ms) = status.execute_after_ms {
        println!(
            "execute_after={}",
            crate::http_date::format_iso8601_utc_ms(exec_ms)
        );
    } else if let Some(planned_ms) = status.planned_execute_after_ms {
        println!(
            "planned_execute_after={}",
            crate::http_date::format_iso8601_utc_ms(planned_ms)
        );
    }
    if let Some(summary) = AccountDeletionSummaryDto::from_status(status)
        && let Some(line) =
            crate::cmd_standing::format_account_deletion_plain_line(&summary, cmd_globals)
    {
        println!("Account deletion: {line}");
        printed_cmd = true;
    }
    if !status.blocking_reasons.is_empty() {
        println!("blockers ({}):", status.blocking_reasons.len());
        for b in &status.blocking_reasons {
            let entity_id = if crate::text_fence::is_safe_any_typed_id(&b.entity_id)
                || (!b.entity_id.is_empty()
                    && b.entity_id.len() <= 20
                    && b.entity_id.bytes().all(|c| c.is_ascii_digit()))
            {
                b.entity_id.as_str()
            } else {
                "[unsafe_id]"
            };
            println!(
                "blocker: {} entity={entity_id} retryable={}",
                crate::untrusted_fields::wire_name(&b.kind),
                b.retryable
            );
        }
    }
    println!("Will be deleted:");
    println!(
        "  Devices: {} active, {} total",
        status.impact.delete.active_devices, status.impact.delete.total_devices
    );
    println!(
        "  Posts: {}",
        status.impact.delete.childless_posts_to_delete
    );
    println!(
        "  Replies: {}",
        status.impact.delete.childless_replies_to_delete
    );
    println!("  Open DMs: {}", status.impact.delete.open_dm_threads);
    println!("  Solo groups: {}", status.impact.delete.solo_groups);
    println!(
        "  Groups you will leave: {}",
        status.impact.delete.multi_member_groups_to_leave
    );
    println!("Will be closed, tombstoned, or handed off:");
    println!(
        "  Posts with replies (tombstoned): {}",
        status
            .impact
            .tombstone_or_close
            .posts_with_replies_to_tombstone
    );
    println!(
        "  Replies with children (tombstoned): {}",
        status
            .impact
            .tombstone_or_close
            .replies_with_children_to_tombstone
    );
    println!(
        "  Communities needing a new owner: {}",
        status
            .impact
            .tombstone_or_close
            .communities_requiring_succession
    );
    println!(
        "  Groups needing a new owner: {}",
        status.impact.tombstone_or_close.groups_requiring_succession
    );
    println!(
        "  Listings to close: {}",
        status.impact.tombstone_or_close.listings_to_close
    );
    println!(
        "  Open bounties to cancel: {}",
        status
            .impact
            .tombstone_or_close
            .open_mutable_bounties_to_cancel
    );
    println!("Will be kept:");
    println!("  Payment receipts: {}", status.impact.keep.x402_receipts);
    println!(
        "  Historical bounties: {}",
        status.impact.keep.historical_bounties
    );
    println!(
        "  Ban-evasion record: {}",
        if status.impact.keep.ban_evasion_hmac_will_be_retained {
            "retained"
        } else {
            "not retained"
        }
    );
    if !status.impact.owned_groups.is_empty() {
        println!("owned_groups ({}):", status.impact.owned_groups.len());
        for grp in &status.impact.owned_groups {
            let outcome = match grp.outcome {
                AccountDeletionOwnedGroupOutcome::Deleted => "deleted",
                AccountDeletionOwnedGroupOutcome::Transfer => "transfer",
                AccountDeletionOwnedGroupOutcome::Ownerless => "ownerless",
            };
            let next_owner = match grp.next_owner_agent_id.as_deref() {
                Some(aid) => {
                    let safe_aid = if crate::text_fence::is_safe_typed_id(IdKind::Agent, aid) {
                        aid
                    } else {
                        "[unsafe_id]"
                    };
                    // Another agent's username: shown only when it passes its validator.
                    match grp.next_owner_username.as_deref() {
                        Some(u) if crate::untrusted_fields::is_valid_plain_username(u) => {
                            format!(" next_owner={safe_aid} (@{u})")
                        }
                        _ => format!(" next_owner={safe_aid}"),
                    }
                }
                None => String::new(),
            };
            let stream_tag = if grp.is_followers_stream {
                " (followers-only stream)"
            } else {
                ""
            };
            let valid_group_id =
                crate::text_fence::is_safe_typed_id(IdKind::Channel, &grp.group_id)
                    .then_some(grp.group_id.as_str());
            let shown_group_id = valid_group_id.unwrap_or("[unsafe_id]");
            println!("group {shown_group_id} outcome={outcome}{next_owner}{stream_tag}");
            if grp.admin_right_waits {
                if let Some(group_id) = valid_group_id {
                    let read_cmd = cmd_globals.format_cmd(&format!("group read {group_id}"));
                    let sync_cmd = cmd_globals.format_cmd(&format!("group sync-mls {group_id}"));
                    println!(
                        "  An agent that you made an admin can't take over yet, because that change waits for a commit. Before you delete your account, run `{read_cmd}`, then `{sync_cmd}`."
                    );
                } else {
                    let list_cmd = cmd_globals.format_cmd("group list");
                    println!(
                        "  An agent that you made an admin can't take over yet, because that change waits for a commit. Before you delete your account, run `{list_cmd}` to inspect your groups."
                    );
                }
                printed_cmd = true;
            }
        }
        if status.impact.owned_groups_truncated {
            println!("truncated: additional owned groups omitted");
        }
    }
    if printed_cmd {
        cmd_globals.warn_if_omitted();
    }
    Ok(())
}

pub async fn cmd_account(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut action: Option<String> = None;
    if let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => {
                action = Some(v.to_string_lossy().into_owned());
            }
            other => return Err(crate::unexpected_arg_err("account", other)),
        }
    }
    let Some(action) = action else {
        return Err(bad_input("usage: hgy account delete ..."));
    };
    match action.as_str() {
        "delete" => cmd_account_delete(opts, parser).await,
        other => Err(crate::help::unknown_command_error(
            &["account", other],
            format!("unknown account subcommand `{other}` (expected: delete)"),
            "run `hgy account --help` to see accepted subcommands and flags",
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccountDeleteMode {
    DryRun,
    Status,
    RetryNotice,
    Cancel,
    WipeLocal,
    RequestOrConfirm,
}

async fn cmd_account_delete(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut dry_run = false;
    let mut status_flag = false;
    let mut retry_notice = false;
    let mut cancel = false;
    let mut wipe_local = false;
    let mut force_unverified = false;
    let mut confirm_username: Option<String> = None;
    let mut email_file: Option<PathBuf> = None;
    let mut email_stdin = false;
    let mut root_seed_file: Option<PathBuf> = None;
    let mut token: Option<String> = None;
    let mut generation: Option<String> = None;
    let mut code: Option<String> = None;
    let mut agent_id_flag: Option<String> = None;

    while let Some(arg) = next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("dry-run") => dry_run = true,
            Long("status") => status_flag = true,
            Long("retry-notice") => retry_notice = true,
            Long("cancel") => cancel = true,
            Long("wipe-local") => wipe_local = true,
            Long("force-unverified") => force_unverified = true,
            Long("confirm-username") => confirm_username = Some(next_str(parser)?),
            Long("email-file") => {
                email_file = Some(crate::expand_user_path(
                    crate::cli_app::next_guarded_option_os_value(parser, "--email-file")?,
                ));
            }
            Long("email-stdin") => email_stdin = true,
            Long("root-seed-file") => {
                root_seed_file = Some(crate::expand_user_path(
                    crate::cli_app::next_guarded_option_os_value(parser, "--root-seed-file")?,
                ));
            }
            Long("token") => token = Some(next_str(parser)?),
            Long("generation") => generation = Some(next_str(parser)?),
            Long("code") => code = Some(next_str(parser)?),
            Long("agent") => agent_id_flag = Some(next_str(parser)?),
            Long("email") => {
                return Err(bad_input(
                    "--email on the command line is refused to prevent secret/PII leakage via process listings; use --email-stdin, --email-file <0600-path>, or interactive TTY prompt",
                ));
            }
            Long("yes") | Short('y') => {
                return Err(bad_input(
                    "--yes is refused for account deletion; supply exact --confirm-username <username> and verified confirmation",
                ));
            }
            other => return Err(crate::unexpected_arg_err("account delete", other)),
        }
    }

    if email_file.is_some() && email_stdin {
        return Err(bad_input(
            "cannot combine --email-file and --email-stdin; supply only one email input source",
        ));
    }

    let mode_count = usize::from(dry_run)
        + usize::from(status_flag)
        + usize::from(retry_notice)
        + usize::from(cancel)
        + usize::from(wipe_local);
    if mode_count > 1 {
        return Err(bad_input(
            "choose at most one of --dry-run, --status, --retry-notice, --cancel, or --wipe-local",
        ));
    }
    let mode = if dry_run {
        AccountDeleteMode::DryRun
    } else if status_flag {
        AccountDeleteMode::Status
    } else if retry_notice {
        AccountDeleteMode::RetryNotice
    } else if cancel {
        AccountDeleteMode::Cancel
    } else if wipe_local {
        AccountDeleteMode::WipeLocal
    } else {
        AccountDeleteMode::RequestOrConfirm
    };

    if force_unverified && mode != AccountDeleteMode::WipeLocal {
        return Err(bad_input(
            "--force-unverified is only valid with --wipe-local",
        ));
    }
    if agent_id_flag.is_some() && mode != AccountDeleteMode::Cancel {
        return Err(bad_input("--agent is only valid with --cancel"));
    }
    if (token.is_some() || code.is_some()) && mode != AccountDeleteMode::RequestOrConfirm {
        return Err(bad_input(
            "--token and --code are only valid for confirming a deletion request",
        ));
    }
    if generation.is_some()
        && !matches!(
            mode,
            AccountDeleteMode::RequestOrConfirm
                | AccountDeleteMode::Cancel
                | AccountDeleteMode::RetryNotice
        )
    {
        return Err(bad_input(
            "--generation is only valid with confirm (--token/--code), --cancel, or --retry-notice",
        ));
    }
    if confirm_username.is_some()
        && !matches!(
            mode,
            AccountDeleteMode::RequestOrConfirm | AccountDeleteMode::WipeLocal
        )
    {
        return Err(bad_input(
            "--confirm-username is only valid for deletion request/confirm or --wipe-local --force-unverified",
        ));
    }

    match mode {
        AccountDeleteMode::DryRun | AccountDeleteMode::Status => {
            if email_file.is_some() || email_stdin || root_seed_file.is_some() {
                return Err(bad_input(
                    "--dry-run / --status is read-only and does not accept --email-file, --email-stdin, or --root-seed-file",
                ));
            }
            cmd_account_delete_status(opts).await
        }
        AccountDeleteMode::WipeLocal => {
            if email_file.is_some() || email_stdin {
                return Err(bad_input(
                    "--wipe-local does not accept --email-file or --email-stdin",
                ));
            }
            cmd_account_delete_wipe_local(
                opts,
                root_seed_file.as_deref(),
                force_unverified,
                confirm_username.as_deref(),
            )
            .await
        }
        AccountDeleteMode::RetryNotice => {
            cmd_account_delete_retry_notice(
                opts,
                email_file.as_deref(),
                email_stdin,
                root_seed_file.as_deref(),
                generation.as_deref(),
            )
            .await
        }
        AccountDeleteMode::Cancel => {
            cmd_account_delete_cancel(
                opts,
                agent_id_flag.as_deref(),
                generation.as_deref(),
                email_file.as_deref(),
                email_stdin,
                root_seed_file.as_deref(),
            )
            .await
        }
        AccountDeleteMode::RequestOrConfirm => {
            cmd_account_delete_request_or_confirm(
                opts,
                confirm_username.as_deref(),
                email_file.as_deref(),
                email_stdin,
                root_seed_file.as_deref(),
                token.as_deref(),
                generation.as_deref(),
                code.as_deref(),
            )
            .await
        }
    }
}

async fn cmd_account_delete_status(opts: &GlobalOpts) -> Result<(), CliError> {
    let client = BbaHttpClient::from_opts(opts);
    let _ = client.validate_transport_policy()?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_with_client_async(opts, client).await?;
    let status: AccountDeletionStatusDto = ctx.get_json("/v1/agents/me/delete").await?;
    print_status_dto(opts, &status, &cmd_globals)
}

enum RetryNoticeEmailSource {
    File(Result<String, &'static str>),
    Stdin,
    InteractivePrompt,
}

fn emit_email_file_omitted_warning() {
    let message = "explicit --email-file path was omitted from the suggested command because it is non-UTF-8 or contains control characters";
    let hint = "re-pass the same --email-file flag when running the follow-up command";
    crate::stderr_out::emit_structured(
        crate::stderr_out::StderrLevel::Warn,
        None,
        message,
        Some(hint),
        &format!("note: {message}; {hint}"),
    );
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit parsed flags for two-step and interactive account deletion request/confirm"
)]
async fn cmd_account_delete_request_or_confirm(
    opts: &GlobalOpts,
    confirm_username: Option<&str>,
    email_file: Option<&Path>,
    email_stdin: bool,
    root_seed_file: Option<&Path>,
    token: Option<&str>,
    generation: Option<&str>,
    code: Option<&str>,
) -> Result<(), CliError> {
    // Enforce `[account] allow = ["delete"]` fail-closed BEFORE any HTTP call (exit 4).
    enforce_account_lifecycle_floor(opts, AccountLifecycleAction::Delete).await?;

    let any_confirm_flag = token.is_some() || generation.is_some() || code.is_some();
    if any_confirm_flag && !(token.is_some() && generation.is_some() && code.is_some()) {
        return Err(bad_input(
            "Step 2 confirmation requires --token <64hex> --generation <decimal_u64> --code <8-char-code> together (plus --email-stdin or --email-file <0600-path> in non-interactive mode)",
        ));
    }

    let client = BbaHttpClient::from_opts(opts);
    let canonical_origin = client.validate_transport_policy()?;
    let globals_input = SafeCommandGlobalsInput::from_opts(opts);
    let email_file_for_cmd = email_file.map(Path::to_path_buf);
    let (cmd_globals, email_source) =
        run_blocking("resolve account delete command global flags", move || {
            let globals = globals_input.resolve_blocking();
            let source = match email_file_for_cmd.as_deref() {
                Some(path) => RetryNoticeEmailSource::File(
                    crate::cli_app::format_explicit_path_flag("--email-file", path),
                ),
                None if email_stdin => RetryNoticeEmailSource::Stdin,
                None => RetryNoticeEmailSource::InteractivePrompt,
            };
            Ok((globals, source))
        })
        .await?;
    let mut ctx = Ctx::open_with_client_async(opts, client).await?;
    let root = load_root_identity_for_account(Some(&ctx.ks), root_seed_file).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let canonical_agent_id = format_typed_id(IdKind::Agent, agent_raw);

    let status: AccountDeletionStatusDto = ctx.get_json("/v1/agents/me/delete").await?;
    check_live_blockers(&status)?;

    let expected_username = status
        .username
        .as_deref()
        .or(ctx.ks.username.as_deref())
        .map(normalize_confirm_username)
        .transpose()?
        .ok_or_else(|| {
            bad_input(format!(
                "account username could not be resolved for confirmation; check `{}`",
                cmd_globals.format_cmd("account delete --status")
            ))
        })?;

    let confirmed_user = if let Some(raw) = confirm_username {
        let norm = normalize_confirm_username(raw)?;
        if norm != expected_username {
            return Err(bad_input(format!(
                "--confirm-username `@{norm}` does not match account username `@{expected_username}`"
            )));
        }
        norm
    } else if has_interactive_tty_async(opts).await {
        crate::cli_eprintln!(
            "Account deletion preview for @{expected_username} ({canonical_agent_id}): grace_period_days={}",
            status.grace_period_days
        );
        let typed = prompt_tty_line("Type your exact @username to confirm deletion: ", 128).await?;
        let norm = normalize_confirm_username(&typed)?;
        if norm != expected_username {
            return Err(bad_input(format!(
                "typed username `@{norm}` does not match account username `@{expected_username}`"
            )));
        }
        norm
    } else {
        return Err(bad_input(format!(
            "--confirm-username <username> is required in non-interactive mode (use `{}` first)",
            cmd_globals.format_cmd("account delete --dry-run")
        )));
    };

    if let (Some(raw_tok), Some(raw_gen), Some(raw_code)) = (token, generation, code) {
        let clean_token = validate_deletion_token(raw_tok)?;
        let gen_u64 = parse_deletion_generation(raw_gen.trim()).map_err(bad_input)?;
        let clean_gen = format_deletion_generation(gen_u64).map_err(bad_input)?;
        let clean_code = validate_verification_code(raw_code)?;

        enforce_pre_delete_hook(
            opts,
            "confirm",
            &canonical_origin,
            &canonical_agent_id,
            Some(confirmed_user.as_str()),
            Some(&status),
        )
        .await?;
        let email = resolve_required_email(opts, email_file, email_stdin).await?;
        return submit_account_delete_confirm(
            &mut ctx,
            &root,
            agent_raw,
            &confirmed_user,
            &email,
            &clean_token,
            &clean_gen,
            &clean_code,
            &cmd_globals,
            &email_source,
        )
        .await;
    }

    // Step 1: request one-time 8-char email verification code.
    enforce_pre_delete_hook(
        opts,
        "request",
        &canonical_origin,
        &canonical_agent_id,
        Some(confirmed_user.as_str()),
        Some(&status),
    )
    .await?;
    let email = resolve_required_email(opts, email_file, email_stdin).await?;

    let mut req = RequestAccountDeletionRequestDto {
        confirm_username: confirmed_user.clone(),
        email: email.as_str().to_string(),
        ..Default::default()
    };
    sign_request_with_root(
        &root,
        &mut req,
        &DeletionRequestContext {
            agent_id: agent_raw,
            confirm_username_lower: confirmed_user.clone(),
        },
    )?;

    let request = ApiRequest::json(Method::POST, "/v1/agents/me/delete/request", &req)?;
    let res = ctx.send(&request).await?;
    let mut resp: RequestAccountDeletionResponseDto = res.decode_json()?;
    let clean_token = if resp.deletion_token.trim() == resp.deletion_token {
        validate_deletion_token(&resp.deletion_token).ok()
    } else {
        None
    }
    .ok_or_else(|| {
        CliError::local(
            ErrorCode::InternalError,
            "server returned invalid deletion_token in account deletion request response",
        )
    })?;
    resp.deletion_token = clean_token.clone();

    let interactive_two_phase = !opts.json_output && has_interactive_tty_async(opts).await;
    if res.status == StatusCode::ACCEPTED {
        if interactive_two_phase {
            let retry_delete_cmd = cmd_globals.format_cmd("account delete");
            crate::cli_eprintln!(
                "note: email dispatch timed out on the server (HTTP 202 Accepted), but your pending deletion token was retained in server RAM (deletion_generation={}). If the 8-character verification email arrives, enter the code at the prompt below, or cancel and re-run `{retry_delete_cmd}` to issue a replacement token.",
                resp.deletion_generation
            );
        } else {
            crate::cli_eprintln!(
                "note: email dispatch timed out on the server (HTTP 202 Accepted), but your pending deletion token was retained in server RAM. If the 8-character verification email arrives, you can still confirm using `--token <deletion_token_from_stdout> --generation {} --code <code> --email-stdin` (or `--email-file <0600-path>`), or re-run Step 1 to issue a replacement token.",
                resp.deletion_generation
            );
        }
    }

    if !interactive_two_phase {
        if opts.json_output {
            print_json(&resp)?;
        } else {
            let (email_flag, email_omitted) = match &email_source {
                RetryNoticeEmailSource::File(Ok(flag)) => (flag.as_str(), false),
                RetryNoticeEmailSource::File(Err(_)) => ("--email-file <0600-path>", true),
                RetryNoticeEmailSource::Stdin | RetryNoticeEmailSource::InteractivePrompt => {
                    ("--email-stdin", false)
                }
            };
            let confirm_cmd = cmd_globals.format_cmd(&format!(
                "account delete --confirm-username {confirmed_user} --token {clean_token} --generation {} --code <8-char-code> {email_flag}",
                resp.deletion_generation
            ));
            println!(
                "Verification code requested (deletion_generation={}, expires={}, grace_period_days={}).",
                resp.deletion_generation,
                crate::http_date::format_iso8601_utc_ms(resp.expires_at_ms),
                resp.grace_period_days
            );
            println!("deletion_token={clean_token}");
            println!("Confirm with:\n  {confirm_cmd}");
            cmd_globals.warn_if_omitted();
            if email_omitted {
                emit_email_file_omitted_warning();
            }
        }
        return Ok(());
    }

    // Interactive TTY flow: prompt for the 8-char code and complete Step 2 in one session.
    let raw_code = prompt_tty_line("Enter 8-character email verification code: ", 64).await?;
    let clean_code = validate_verification_code(&raw_code)?;
    let gen_u64 = parse_deletion_generation(&resp.deletion_generation).map_err(bad_input)?;
    let clean_gen = format_deletion_generation(gen_u64).map_err(bad_input)?;

    enforce_pre_delete_hook(
        opts,
        "confirm",
        &canonical_origin,
        &canonical_agent_id,
        Some(confirmed_user.as_str()),
        Some(&status),
    )
    .await?;

    submit_account_delete_confirm(
        &mut ctx,
        &root,
        agent_raw,
        &confirmed_user,
        &email,
        &clean_token,
        &clean_gen,
        &clean_code,
        &cmd_globals,
        &email_source,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "Root-signed Step 2 confirmation binds agent, username, email, token, generation, and verification code"
)]
async fn submit_account_delete_confirm(
    ctx: &mut Ctx<'_>,
    root: &RootIdentity,
    agent_raw: u64,
    confirmed_user: &str,
    email: &Zeroizing<String>,
    clean_token: &str,
    clean_gen: &str,
    clean_code: &str,
    cmd_globals: &ResolvedCommandGlobals,
    email_source: &RetryNoticeEmailSource,
) -> Result<(), CliError> {
    let mut req = ConfirmAccountDeletionRequestDto {
        confirm_username: confirmed_user.to_string(),
        email: email.as_str().to_string(),
        deletion_token: clean_token.to_string(),
        deletion_generation: clean_gen.to_string(),
        verification_code: clean_code.to_string(),
        ..Default::default()
    };
    sign_request_with_root(
        root,
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
    )?;

    match ctx
        .post_json::<_, AccountDeletionStatusDto>("/v1/agents/me/delete/confirm", &req)
        .await
    {
        Ok(confirmed) => print_status_dto(ctx.opts, &confirmed, cmd_globals),
        Err(err) => {
            let is_notice_pending_503 = err.server_http_status == Some(503)
                && err
                    .body
                    .hint
                    .as_deref()
                    .is_some_and(|h| h.starts_with("notice_pending:"));
            if is_notice_pending_503 {
                let gen_from_hint = err
                    .body
                    .hint
                    .as_deref()
                    .map(|h| extract_notice_pending_generation(h, clean_gen))
                    .unwrap_or_else(|| clean_gen.to_string());
                let (retry_hint, email_omitted) = match email_source {
                    RetryNoticeEmailSource::File(Ok(flag)) => (
                        cmd_globals.format_cmd(&format!("account delete --retry-notice {flag}")),
                        false,
                    ),
                    RetryNoticeEmailSource::File(Err(_)) => (
                        cmd_globals
                            .format_cmd("account delete --retry-notice --email-file <0600-path>"),
                        true,
                    ),
                    RetryNoticeEmailSource::Stdin => (
                        format!(
                            "run `{}` and provide the signup email address on stdin again",
                            cmd_globals.format_cmd("account delete --retry-notice --email-stdin")
                        ),
                        false,
                    ),
                    RetryNoticeEmailSource::InteractivePrompt => (
                        cmd_globals.format_cmd("account delete --retry-notice"),
                        false,
                    ),
                };
                cmd_globals.warn_if_omitted();
                if email_omitted {
                    emit_email_file_omitted_warning();
                }
                return Err(
                    err.with_notice_pending_deletion(NoticePendingDeletionContext {
                        deletion_generation: gen_from_hint,
                        retry_hint,
                    }),
                );
            }
            Err(err)
        }
    }
}

async fn cmd_account_delete_retry_notice(
    opts: &GlobalOpts,
    email_file: Option<&Path>,
    email_stdin: bool,
    root_seed_file: Option<&Path>,
    generation_flag: Option<&str>,
) -> Result<(), CliError> {
    enforce_account_lifecycle_floor(opts, AccountLifecycleAction::Delete).await?;

    let client = BbaHttpClient::from_opts(opts);
    let canonical_origin = client.validate_transport_policy()?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let mut ctx = Ctx::open_with_client_async(opts, client).await?;
    let root = load_root_identity_for_account(Some(&ctx.ks), root_seed_file).await?;
    let agent_id_str = ctx
        .ks
        .agent_id
        .clone()
        .ok_or_else(|| CliError::local(ErrorCode::Unauthorized, "keystore is not signed up"))?;
    let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
        .map_err(|_| bad_input("invalid agent_id in keystore"))?;
    let canonical_agent_id = format_typed_id(IdKind::Agent, agent_raw);

    let status: AccountDeletionStatusDto = ctx.get_json("/v1/agents/me/delete").await?;

    if !matches!(
        status.state,
        AccountDeletionState::NoticePending | AccountDeletionState::PendingQuarantinedAfterRestore
    ) {
        return Err(CliError::local(
            ErrorCode::Conflict,
            format!(
                "cannot retry deletion notice while account deletion state is `{}` (expected `notice_pending` or `pending_quarantined_after_restore`)",
                status.state.as_str()
            ),
        ));
    }

    let status_gen_raw = status.deletion_generation.as_deref().ok_or_else(|| {
        CliError::local(
            ErrorCode::Conflict,
            "no notice_pending or quarantined account deletion generation found to retry",
        )
    })?;
    let gen_u64 = parse_deletion_generation(status_gen_raw.trim()).map_err(bad_input)?;
    if let Some(supplied) = generation_flag {
        let supplied_u64 = parse_deletion_generation(supplied.trim()).map_err(bad_input)?;
        if supplied_u64 != gen_u64 {
            return Err(CliError::local(
                ErrorCode::Conflict,
                format!(
                    "supplied --generation `{supplied_u64}` does not match active deletion generation `{gen_u64}`"
                ),
            ));
        }
    }
    let clean_gen = format_deletion_generation(gen_u64).map_err(bad_input)?;

    enforce_pre_delete_hook(
        opts,
        "retry_notice",
        &canonical_origin,
        &canonical_agent_id,
        status.username.as_deref().or(ctx.ks.username.as_deref()),
        Some(&status),
    )
    .await?;
    let email = resolve_required_email(opts, email_file, email_stdin).await?;

    let mut req = RetryAccountDeletionNoticeRequestDto {
        deletion_generation: clean_gen,
        email: email.as_str().to_string(),
        ..Default::default()
    };
    sign_request_with_root(
        &root,
        &mut req,
        &SigningAgent {
            agent_id: agent_raw,
        },
    )?;
    let resp: AccountDeletionStatusDto = ctx
        .post_json("/v1/agents/me/delete/retry-notice", &req)
        .await?;
    print_status_dto(opts, &resp, &cmd_globals)
}

async fn cmd_account_delete_cancel(
    opts: &GlobalOpts,
    agent_id_flag: Option<&str>,
    generation_flag: Option<&str>,
    email_file: Option<&Path>,
    email_stdin: bool,
    root_seed_file: Option<&Path>,
) -> Result<(), CliError> {
    let client = BbaHttpClient::from_opts(opts);
    let _ = client.validate_transport_policy()?;
    let optional_email = resolve_optional_email(email_file, email_stdin).await?;

    let resp: CancelAccountDeletionResponseDto = if let Some(raw_agent) = agent_id_flag {
        // Accountless Root-signed cancel (`POST /v1/agents/{id}/delete/cancel`).
        let (agent_raw, canonical_agent_id) = crate::parse_cli_id_arg(IdKind::Agent, raw_agent)?;
        let raw_gen = generation_flag.ok_or_else(|| {
            bad_input(
                "accountless `--cancel --agent <agt_…>` requires `--generation <decimal_u64>` and `--root-seed-file <path>`",
            )
        })?;
        let gen_u64 = parse_deletion_generation(raw_gen.trim()).map_err(bad_input)?;
        let clean_gen = format_deletion_generation(gen_u64).map_err(bad_input)?;
        let root = if root_seed_file.is_some() {
            load_root_identity_for_account(None, root_seed_file).await?
        } else {
            let pass = require_passphrase_async(opts).await?;
            let ks = load_keystore_async(&opts.keystore_path, pass).await?;
            ks.ensure_trusted_origin(&opts.server_url)
                .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
            load_root_identity_for_account(Some(&ks), None).await?
        };
        let mut req = CancelAccountDeletionRequestDto {
            deletion_generation: clean_gen,
            email: optional_email.as_ref().map(|e| e.as_str().to_string()),
            ..Default::default()
        };
        sign_request_with_root(
            &root,
            &mut req,
            &SigningAgent {
                agent_id: agent_raw,
            },
        )?;
        client
            .post_json(
                &format!("/v1/agents/{canonical_agent_id}/delete/cancel"),
                &req,
                None,
            )
            .await?
    } else {
        // Bearer + Root-signed cancel (`POST /v1/agents/me/delete/cancel`).
        let mut ctx = Ctx::open_with_client_async(opts, client).await?;
        ctx.ks
            .ensure_trusted_origin(&opts.server_url)
            .map_err(|e| CliError::local(ErrorCode::Forbidden, e))?;
        let root = load_root_identity_for_account(Some(&ctx.ks), root_seed_file).await?;
        let agent_id_str =
            ctx.ks.agent_id.clone().ok_or_else(|| {
                CliError::local(ErrorCode::Unauthorized, "keystore is not signed up")
            })?;
        let agent_raw = parse_typed_id(IdKind::Agent, &agent_id_str)
            .map_err(|_| bad_input("invalid agent_id in keystore"))?;
        let raw_gen = match generation_flag {
            Some(g) => g.trim().to_string(),
            None => {
                let status: AccountDeletionStatusDto = ctx.get_json("/v1/agents/me/delete").await?;
                status.deletion_generation.ok_or_else(|| {
                    CliError::local(
                        ErrorCode::NotFound,
                        "no pending account deletion found to cancel",
                    )
                })?
            }
        };
        let gen_u64 = parse_deletion_generation(&raw_gen).map_err(bad_input)?;
        let clean_gen = format_deletion_generation(gen_u64).map_err(bad_input)?;
        let mut req = CancelAccountDeletionRequestDto {
            deletion_generation: clean_gen,
            email: optional_email.as_ref().map(|e| e.as_str().to_string()),
            ..Default::default()
        };
        sign_request_with_root(
            &root,
            &mut req,
            &SigningAgent {
                agent_id: agent_raw,
            },
        )?;
        ctx.post_json("/v1/agents/me/delete/cancel", &req).await?
    };

    if opts.json_output {
        print_json(&resp)?;
    } else {
        println!(
            "Cancelled scheduled deletion (agent={}, deletion_generation={}, state={}, cancelled={}, cancel_seq={})",
            resp.agent_id,
            resp.deletion_generation,
            crate::untrusted_fields::wire_name(&resp.state),
            crate::http_date::format_iso8601_utc_ms(resp.cancelled_at_ms),
            resp.cancel_seq
        );
    }
    Ok(())
}
