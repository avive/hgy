//! Open-source `hgy` CLI subcommands for multi-device PQ-encrypted personal state slots
//! (`GET /v1/state/{slot}` and `PUT /v1/state/{slot}`):
//! - `hgy state get <slot>`
//! - `hgy state put <slot> (--value <text> | --file <path>) [--expected-version <n>] [--force]`
//! - `hgy state sync <slot>`
//!
//! Uses the same audited multi-device PQ-HPKE + AES-256-GCM envelope (`bba-personal-state-v1`)
//! and mandatory v2 device signature (`bba-personal-state-v2`) as `hgy mute` / `hgy dm archive`,
//! with optimistic CAS versioning, raw and post-NFKC outbound DLP screening, fail-closed
//! `[pre_send]` owner hooks on writes, and an explicit `--force` guard on CLI-managed slots
//! (`managed_slot_writer`). Because slots are caller-owned and device-authenticated,
//! `hgy state get` prints decrypted payloads unwrapped for direct round-tripping (matching
//! `hgy mute ls`).

use crate::CmdArgRef::*;
use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::cmd_doctor::ResolvedCommandGlobals;
use crate::ctx::Ctx;
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::key_check::recipients::SentTo;
use crate::key_check::signers::Signers;
use crate::personal_state_slot::{open_slot, put_slot_plain};
use crate::{GlobalOpts, bad_input, next_parse, next_str};
use bba_crypto::MAX_PERSONAL_STATE_CIPHERTEXT_BYTES;
use bba_proto::{ErrorCode, PersonalStateViewDto, PutPersonalStateResponseDto, b64_encode};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Exact server-accepted personal state slot allowlist (`crates/bba-server/src/routes_private/helpers.rs`).
const VALID_SLOTS: &[&str] = &[
    "bookmarks",
    "mutes",
    "dm_prefs",
    "folders",
    "market_prefs",
    "sync_keys",
    "profile_hidden",
    "item_keys",
    "feeds",
    "key_memory",
    "paid_messages",
];

const PURE_TEXT_CHUNK_BYTES: usize = 60 * 1024;
const PURE_TEXT_OVERLAP_BYTES: usize = 256;

fn validate_slot_name(slot: &str) -> Result<(), CliError> {
    if !VALID_SLOTS.contains(&slot) {
        return Err(bad_input(format!(
            "personal state slot `{slot}` is invalid; use one of: bookmarks, mutes, dm_prefs, folders, market_prefs, sync_keys, profile_hidden, item_keys, feeds, key_memory, paid_messages"
        )));
    }
    Ok(())
}

/// What writes `slot`, when that is a command of its own or `hgy` itself. `None` for a slot that
/// `hgy state put` writes without `--force`.
fn managed_slot_writer(slot: &str, cmd_globals: &ResolvedCommandGlobals) -> Option<String> {
    let writer = match slot {
        "mutes" => "use `hgy mute`, `hgy unmute`, or `hgy inbox filter` for `mutes`",
        "dm_prefs" => {
            "use `hgy dm archive`, `hgy dm unarchive`, `hgy dm mute`, or `hgy dm unmute` for `dm_prefs`"
        }
        "feeds" => {
            "use `hgy feed` (`create`, `add`, `remove`, `rename`, `delete`, `mark-read`) for `feeds`"
        }
        "item_keys" => "use `hgy item` (`create`, `deliver`, `update`) for `item_keys`",
        "profile_hidden" => {
            cmd_globals.warn_if_omitted();
            return Some(format!(
                "use `hgy profile hide`, `hgy profile unhide`, and `{}` for `profile_hidden`",
                cmd_globals.format_cmd("profile hidden")
            ));
        }
        "key_memory" => "`hgy` manages `key_memory` by itself, for shared remembered keys",
        "paid_messages" => "use `hgy dm open` for `paid_messages`",
        _ => return None,
    };
    Some(writer.to_string())
}

fn guard_managed_slot_write(
    slot: &str,
    force: bool,
    cmd_globals: &ResolvedCommandGlobals,
) -> Result<(), CliError> {
    if force {
        return Ok(());
    }
    let Some(writer) = managed_slot_writer(slot, cmd_globals) else {
        return Ok(());
    };
    Err(bad_input(format!(
        "refusing raw overwrite of CLI-managed personal state slot `{slot}` without --force"
    ))
    .with_hint(format!(
        "{writer} (or pass `--force` to overwrite raw bytes intentionally)"
    )))
}

/// Read a regular, non-symlink file capped at `max_bytes` into a zeroizing buffer, defending
/// against symlinks, FIFOs, and stat-to-open identity swaps (`O_NOFOLLOW | O_NONBLOCK` + post-open
/// `fstat` type/size/dev+ino verification).
fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| bad_input(format!("cannot stat --file `{}`: {e}", path.display())))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(bad_input(format!(
            "--file `{}` must be a regular file (not a symlink or directory)",
            path.display()
        )));
    }
    if lmeta.len() > max_bytes as u64 {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "personal state value exceeds maximum {max_bytes} bytes ({} bytes)",
                lmeta.len()
            ),
        ));
    }

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = open_opts
        .open(path)
        .map_err(|e| bad_input(format!("cannot open --file `{}`: {e}", path.display())))?;
    let fmeta = f
        .metadata()
        .map_err(|e| bad_input(format!("cannot fstat --file `{}`: {e}", path.display())))?;
    if !fmeta.is_file() {
        return Err(bad_input(format!(
            "--file `{}` must be a regular file (not a symlink or directory)",
            path.display()
        )));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "personal state value exceeds maximum {max_bytes} bytes ({} bytes)",
                fmeta.len()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(bad_input(format!(
                "--file `{}` changed identity between stat and open",
                path.display()
            )));
        }
    }

    let mut buf = Zeroizing::new(Vec::with_capacity((fmeta.len() as usize).min(max_bytes)));
    let limit = (max_bytes as u64).saturating_add(1);
    f.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| bad_input(format!("cannot read --file `{}`: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "personal state value exceeds maximum {max_bytes} bytes ({} bytes)",
                buf.len()
            ),
        ));
    }
    Ok(buf)
}

/// Enforce size cap, UTF-8/NUL pure-text hygiene, and raw + post-NFKC outbound DLP screening
/// across the full personal-state payload (chunked safely with overlap when above 60 KiB so
/// large JSON slots up to 256 KiB are still screened for fullwidth secret evasions).
fn validate_and_screen_state_text(raw: &str) -> Result<(), CliError> {
    if raw.len() > MAX_PERSONAL_STATE_CIPHERTEXT_BYTES {
        return Err(CliError::local(
            ErrorCode::PayloadTooLarge,
            format!(
                "personal state value exceeds maximum {MAX_PERSONAL_STATE_CIPHERTEXT_BYTES} bytes ({} bytes)",
                raw.len()
            ),
        ));
    }
    if raw.as_bytes().contains(&0) {
        return Err(CliError::local(
            ErrorCode::PureTextViolation,
            "personal state value must not contain NUL bytes",
        ));
    }
    scan_outbound_dlp(raw)?;

    if raw.len() <= PURE_TEXT_CHUNK_BYTES {
        let clean = sanitize_pure_text(raw)?;
        scan_outbound_dlp(&clean)?;
        return Ok(());
    }

    let mut start = 0usize;
    while start < raw.len() {
        let mut end = (start + PURE_TEXT_CHUNK_BYTES).min(raw.len());
        while end > start && !raw.is_char_boundary(end) {
            end -= 1;
        }
        let clean_chunk = sanitize_pure_text(&raw[start..end])?;
        scan_outbound_dlp(&clean_chunk)?;
        if end >= raw.len() {
            break;
        }
        let mut next_start = end.saturating_sub(PURE_TEXT_OVERLAP_BYTES);
        while next_start < end && !raw.is_char_boundary(next_start) {
            next_start += 1;
        }
        start = if next_start <= start { end } else { next_start };
    }
    Ok(())
}

/// `hgy state <get|put|sync> ...`
pub(crate) async fn cmd_state(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let subcmd = if let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("state", other)),
        }
    } else {
        None
    };
    match subcmd.as_deref() {
        Some("get") => cmd_state_get(opts, parser).await,
        Some("put") => cmd_state_put(opts, parser).await,
        Some("sync") => cmd_state_sync(opts, parser).await,
        Some(other) => Err(crate::help::unknown_group_subcommand_error(
            &["state"],
            other,
            format!("unknown state subcommand `{other}` (use get|put|sync)"),
        )),
        None => Err(bad_input("usage: hgy state <get|put|sync> <slot> ...")),
    }
}

/// `hgy state get <slot> [--json]`
async fn cmd_state_get(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut slot: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if slot.is_none() => slot = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("state get", other)),
        }
    }
    let slot = slot.ok_or_else(|| bad_input("usage: hgy state get <slot>"))?;
    validate_slot_name(&slot)?;

    let mut ctx = Ctx::open_async(opts).await?;
    let path = format!("/v1/state/{slot}");
    let view: PersonalStateViewDto = match ctx.get_json(&path).await {
        Ok(view) => view,
        // Another 404, such as a proxy's error page, says nothing about the slot. Advice to set it
        // could replace a value that nobody read.
        Err(err) if err.is_confirmed_api_not_found() => {
            if !opts.json_output {
                let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
                if let Some(writer) = managed_slot_writer(&slot, &cmd_globals) {
                    println!("No personal state stored in slot `{slot}`: {writer}.");
                } else {
                    cmd_globals.warn_if_omitted();
                    println!(
                        "No personal state stored in slot `{slot}`. Set it with `{}` (or `--file <path>`).",
                        cmd_globals.format_cmd(&format!("state put {slot} --value <text>"))
                    );
                }
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let cipher_suite = view.cipher_suite;
    let opened = open_slot(&mut ctx, &mut Signers::default(), &slot, view).await?;
    let (plain, version) = opened.needed(&slot)?;

    if opts.json_output {
        let mut out = json!({
            "slot": slot,
            "version": version,
            "expected_version": version,
            "cipher_suite": cipher_suite,
            "byte_len": plain.len(),
        });
        if let Some(obj) = out.as_object_mut() {
            match std::str::from_utf8(&plain) {
                Ok(text) => {
                    obj.insert("value".into(), json!(text));
                    if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                        obj.insert("json".into(), parsed);
                    }
                }
                Err(_) => {
                    obj.insert("value_b64".into(), json!(b64_encode(&plain)));
                }
            }
        }
        crate::print_json(&out)?;
    } else {
        println!("slot={slot} version={version} bytes={}", plain.len());
        match std::str::from_utf8(&plain) {
            Ok(text) => println!("{text}"),
            Err(_) => println!("base64:{}", b64_encode(&plain)),
        }
    }
    Ok(())
}

/// `hgy state put <slot> (--value <text> | --file <path>) [--expected-version <n>] [--force] [--json]`
async fn cmd_state_put(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut slot: Option<String> = None;
    let mut value_arg: Option<String> = None;
    let mut file_arg: Option<PathBuf> = None;
    let mut expected_version: Option<u64> = None;
    let mut force = false;

    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Long("value") => {
                if value_arg.is_some() {
                    return Err(bad_input("--value specified more than once"));
                }
                value_arg = Some(next_str(parser)?);
            }
            Long("file") => {
                if file_arg.is_some() {
                    return Err(bad_input("--file specified more than once"));
                }
                file_arg = Some(crate::expand_user_path(
                    crate::cli_app::next_guarded_option_os_value(parser, "--file")?,
                ));
            }
            Long("expected-version") => {
                if expected_version.is_some() {
                    return Err(bad_input("--expected-version specified more than once"));
                }
                expected_version = Some(next_parse(parser)?);
            }
            Long("force") => {
                force = true;
            }
            Value(v) if slot.is_none() => slot = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("state put", other)),
        }
    }

    let mut missing: Vec<&str> = Vec::new();
    if slot.is_none() {
        missing.push("<slot>");
    }
    if value_arg.is_none() && file_arg.is_none() {
        missing.push("--value <text> or --file <path>");
    }
    if !missing.is_empty() {
        return Err(bad_input(format!(
            "missing required argument(s) for state put: {}",
            missing.join(", ")
        )));
    }
    let Some(slot) = slot else {
        return Err(bad_input("missing required <slot>"));
    };
    validate_slot_name(&slot)?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    guard_managed_slot_write(&slot, force, &cmd_globals)?;

    let payload_text = run_blocking("state put value", move || {
        let text = match (value_arg, file_arg) {
            (Some(_), Some(_)) => {
                return Err(bad_input(
                    "pass either --value <text> or --file <path>, not both",
                ));
            }
            (None, None) => {
                return Err(bad_input(
                    "state put requires either --value <text> or --file <path>",
                ));
            }
            (Some(v), None) => Zeroizing::new(v),
            (None, Some(path)) => {
                let bytes = read_regular_file_bounded(&path, MAX_PERSONAL_STATE_CIPHERTEXT_BYTES)?;
                let text = std::str::from_utf8(&bytes).map_err(|_| {
                    CliError::local(
                        ErrorCode::PureTextViolation,
                        format!("--file `{}` is not valid UTF-8 text", path.display()),
                    )
                })?;
                Zeroizing::new(text.to_string())
            }
        };
        validate_and_screen_state_text(&text)?;
        Ok(text)
    })
    .await?;

    enforce_pre_send_hook(
        opts,
        "state put",
        &format!("PUT /v1/state/{slot}"),
        json!({
            "slot": slot,
            "expected_version": expected_version,
            "byte_len": payload_text.len(),
            "force": force,
            "value": payload_text.as_str(),
        }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;

    let effective_expected_version = match expected_version {
        Some(v) => v,
        None => {
            let path = format!("/v1/state/{slot}");
            match ctx.get_json::<PersonalStateViewDto>(&path).await {
                Ok(view) => view.version,
                Err(e) if e.is_confirmed_api_not_found() => 0,
                Err(e) => return Err(e),
            }
        }
    };

    match put_slot_plain(
        &mut ctx,
        &slot,
        effective_expected_version,
        payload_text.as_bytes(),
    )
    .await
    {
        Ok((resp, own)) => {
            if opts.json_output {
                let mut out = serde_json::to_value(&resp).internal_err()?;
                out["key_check"] = own.json(&[]);
                crate::print_json(&out)?;
            } else {
                println!(
                    "Stored encrypted personal state slot `{}` (version={})",
                    resp.slot, resp.version
                );
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => {
            cmd_globals.warn_if_omitted();
            Err(mark_write_outcome_error(
                err,
                false,
                format!(
                    "Personal state write outcome for `{slot}` is uncertain. Run `{}` to inspect its current version before retrying.",
                    cmd_globals.format_cmd(&format!("state get {slot}"))
                ),
            ))
        }
        Err(err) => Err(err),
    }
}

/// `hgy state sync <slot> [--json]`
async fn cmd_state_sync(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slot: Option<String> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) if slot.is_none() => slot = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("state sync", other)),
        }
    }
    let slot = slot.ok_or_else(|| bad_input("usage: hgy state sync <slot>"))?;
    validate_slot_name(&slot)?;

    enforce_pre_send_hook(
        opts,
        "state sync",
        &format!("PUT /v1/state/{slot}"),
        json!({
            "slot": slot,
            "action": "sync",
        }),
    )
    .await?;

    let mut ctx = Ctx::open_async(opts).await?;
    let cmd_globals = ResolvedCommandGlobals::resolve_async(opts).await?;
    let path = format!("/v1/state/{slot}");

    for attempt in 0..3 {
        let view: PersonalStateViewDto = ctx.get_json(&path).await?;
        let opened = open_slot(&mut ctx, &mut Signers::default(), &slot, view).await?;
        let (plain, cur_version) = opened.needed(&slot)?;
        match put_slot_plain(&mut ctx, &slot, cur_version, &plain).await {
            Ok((resp, own)) => {
                emit_sync_output(opts, &resp, &own)?;
                return Ok(());
            }
            Err(e)
                if matches!(e.body.code, ErrorCode::Conflict | ErrorCode::StaleVersion)
                    && attempt < 2 =>
            {
                continue;
            }
            Err(err) if is_ambiguous_write_error(&err) => {
                cmd_globals.warn_if_omitted();
                return Err(mark_write_outcome_error(
                    err,
                    false,
                    format!(
                        "Personal state sync outcome for `{slot}` is uncertain. Run `{}` to inspect its current version before retrying.",
                        cmd_globals.format_cmd(&format!("state get {slot}"))
                    ),
                ));
            }
            Err(e) => return Err(e),
        }
    }
    Err(CliError::local(
        ErrorCode::Conflict,
        format!("concurrent modification conflict syncing encrypted `{slot}` state"),
    ))
}

fn emit_sync_output(
    opts: &GlobalOpts,
    resp: &PutPersonalStateResponseDto,
    own: &SentTo,
) -> Result<(), CliError> {
    if opts.json_output {
        crate::print_json(&json!({
            "synced": true,
            "slot": resp.slot,
            "version": resp.version,
            "key_check": own.json(&[]),
        }))?;
    } else {
        let devices = if own.has_all_devices() {
            "all active devices"
        } else {
            "your active devices, except the ones left out,"
        };
        println!(
            "Synced encrypted personal state slot `{}` to {devices} (version={})",
            resp.slot, resp.version
        );
    }
    Ok(())
}
