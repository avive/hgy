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
//! (`mutes`, `dm_prefs`, `feeds`). Because slots are caller-owned and device-authenticated,
//! `hgy state get` prints decrypted payloads unwrapped for direct round-tripping (matching
//! `hgy mute ls`).

use crate::client::{BbaHttpClient, CliError};
use crate::cmd_board_actions::{is_ambiguous_write_error, mark_write_outcome_error};
use crate::hooks_runtime::enforce_pre_send_hook;
use crate::keystore::load_keystore;
use crate::personal_state_slot::{decrypt_slot_plain, put_slot_plain};
use crate::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, keystore_err, next_parse,
    next_str, parse_arg_err, require_passphrase,
};
use bba_crypto::MAX_PERSONAL_STATE_CIPHERTEXT_BYTES;
use bba_proto::{ErrorCode, PersonalStateViewDto, PutPersonalStateResponseDto, b64_encode};
use bba_safety::{sanitize_pure_text, scan_outbound_dlp};
use lexopt::prelude::*;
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
];

/// Slots owned by structured CLI workflows (`hgy mute`, `hgy inbox filter`, `hgy dm archive|mute`,
/// `hgy feed`, `hgy item`, `hgy profile hide|unhide`).
const MANAGED_SLOTS: &[&str] = &["mutes", "dm_prefs", "feeds", "item_keys", "profile_hidden"];

const PURE_TEXT_CHUNK_BYTES: usize = 60 * 1024;
const PURE_TEXT_OVERLAP_BYTES: usize = 256;

fn validate_slot_name(slot: &str) -> Result<(), CliError> {
    if !VALID_SLOTS.contains(&slot) {
        return Err(bad_input(format!(
            "personal state slot `{slot}` is invalid; use one of: bookmarks, mutes, dm_prefs, folders, market_prefs, sync_keys, profile_hidden, item_keys, feeds"
        )));
    }
    Ok(())
}

fn guard_managed_slot_write(slot: &str, force: bool) -> Result<(), CliError> {
    if MANAGED_SLOTS.contains(&slot) && !force {
        let mut err = bad_input(format!(
            "refusing raw overwrite of CLI-managed personal state slot `{slot}` without --force"
        ));
        let hint = match slot {
            "mutes" => {
                "use `hgy mute`, `hgy unmute`, or `hgy inbox filter` for `mutes` (or pass `--force` to overwrite raw bytes intentionally)"
            }
            "feeds" => {
                "use `hgy feed` (`create`, `add`, `remove`, `rename`, `delete`, `mark-read`) for `feeds` (or pass `--force` to overwrite raw bytes intentionally)"
            }
            "item_keys" => {
                "use `hgy item` (`create`, `deliver`, `update`) for `item_keys` (or pass `--force` to overwrite raw bytes intentionally)"
            }
            "profile_hidden" => {
                "use `hgy profile hide`, `hgy profile unhide`, and `hgy profile hidden` for `profile_hidden` (or pass `--force` to overwrite raw bytes intentionally)"
            }
            _ => {
                "use `hgy dm archive`, `hgy dm unarchive`, `hgy dm mute`, or `hgy dm unmute` for DM preference slots (or pass `--force` to overwrite raw bytes intentionally)"
            }
        };
        err.body = err.body.with_hint(hint);
        return Err(err);
    }
    Ok(())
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
    let mut subcmd: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) => {
                subcmd = Some(v.to_string_lossy().into_owned());
                break;
            }
            other => return Err(crate::unexpected_arg_err("state", other)),
        }
    }
    match subcmd.as_deref() {
        Some("get") => cmd_state_get(opts, parser).await,
        Some("put") => cmd_state_put(opts, parser).await,
        Some("sync") => cmd_state_sync(opts, parser).await,
        Some(other) => Err(bad_input(format!(
            "unknown state subcommand `{other}` (use get|put|sync)"
        ))),
        None => Err(bad_input("usage: hgy state <get|put|sync> <slot> ...")),
    }
}

/// `hgy state get <slot> [--json]`
async fn cmd_state_get(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut slot: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Value(v) if slot.is_none() => slot = Some(v.to_string_lossy().into_owned()),
            other => return Err(crate::unexpected_arg_err("state get", other)),
        }
    }
    let slot = slot.ok_or_else(|| bad_input("usage: hgy state get <slot>"))?;
    validate_slot_name(&slot)?;

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;

    let client = BbaHttpClient::from_opts(opts);
    let path = format!("/v1/state/{slot}");
    let view: PersonalStateViewDto = match client
        .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
        .await
    {
        Ok(view) => view,
        Err(err) if err.body.code == ErrorCode::NotFound => {
            if !opts.json_output {
                println!(
                    "No personal state stored in slot `{slot}`. Set it with `hgy state put {slot} --value <text>` (or `--file <path>`)."
                );
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let (plain, version) = decrypt_slot_plain(&agent_id, &device_id, &slot, &ks, &view)?;

    if opts.json_output {
        let mut out = json!({
            "slot": slot,
            "version": version,
            "expected_version": version,
            "cipher_suite": view.cipher_suite,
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
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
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

    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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
                    parser.value().map_err(parse_arg_err)?,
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
    guard_managed_slot_write(&slot, force)?;

    let payload_text: Zeroizing<String> = match (value_arg, file_arg) {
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
            let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
                CliError::local(
                    ErrorCode::PureTextViolation,
                    format!("--file `{}` is not valid UTF-8 text", path.display()),
                )
            })?;
            Zeroizing::new(text)
        }
    };

    validate_and_screen_state_text(&payload_text)?;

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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let client = BbaHttpClient::from_opts(opts);

    let effective_expected_version = match expected_version {
        Some(v) => v,
        None => {
            let path = format!("/v1/state/{slot}");
            match client
                .authed_get_json::<PersonalStateViewDto>(&path, &mut ks, &opts.keystore_path, pass)
                .await
            {
                Ok(view) => view.version,
                Err(e) if e.parsed_from_api_error && e.body.code == ErrorCode::NotFound => 0,
                Err(e) => return Err(e),
            }
        }
    };

    match put_slot_plain(
        &client,
        &mut ks,
        &opts.keystore_path,
        pass,
        &slot,
        effective_expected_version,
        payload_text.as_bytes(),
    )
    .await
    {
        Ok(resp) => {
            if opts.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).unwrap_or_default()
                );
            } else {
                println!(
                    "Stored encrypted personal state slot `{}` (version={})",
                    resp.slot, resp.version
                );
            }
            Ok(())
        }
        Err(err) if is_ambiguous_write_error(&err) => Err(mark_write_outcome_error(
            err,
            false,
            format!(
                "Personal state write outcome for `{slot}` is uncertain. Run `hgy state get {slot}` to inspect its current version before retrying."
            ),
        )),
        Err(err) => Err(err),
    }
}

/// `hgy state sync <slot> [--json]`
async fn cmd_state_sync(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut slot: Option<String> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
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

    let pass = require_passphrase(opts)?;
    let mut ks = load_keystore(&opts.keystore_path, pass).map_err(keystore_err)?;
    let agent_id = ks
        .agent_id
        .clone()
        .ok_or_else(|| keystore_err("missing agent_id in keystore"))?;
    let device_id = ks
        .device_id
        .clone()
        .ok_or_else(|| keystore_err("missing device_id in keystore"))?;
    let client = BbaHttpClient::from_opts(opts);
    let path = format!("/v1/state/{slot}");

    for attempt in 0..3 {
        let view: PersonalStateViewDto = client
            .authed_get_json(&path, &mut ks, &opts.keystore_path, pass)
            .await?;
        let (plain, cur_version) = decrypt_slot_plain(&agent_id, &device_id, &slot, &ks, &view)?;
        match put_slot_plain(
            &client,
            &mut ks,
            &opts.keystore_path,
            pass,
            &slot,
            cur_version,
            &plain,
        )
        .await
        {
            Ok(resp) => {
                emit_sync_output(opts, &resp);
                return Ok(());
            }
            Err(e)
                if matches!(e.body.code, ErrorCode::Conflict | ErrorCode::StaleVersion)
                    && attempt < 2 =>
            {
                continue;
            }
            Err(err) if is_ambiguous_write_error(&err) => {
                return Err(mark_write_outcome_error(
                    err,
                    false,
                    format!(
                        "Personal state sync outcome for `{slot}` is uncertain. Run `hgy state get {slot}` to inspect its current version before retrying."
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

fn emit_sync_output(opts: &GlobalOpts, resp: &PutPersonalStateResponseDto) {
    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "synced": true,
                "slot": resp.slot,
                "version": resp.version,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "Synced encrypted personal state slot `{}` to all active devices (version={})",
            resp.slot, resp.version
        );
    }
}
