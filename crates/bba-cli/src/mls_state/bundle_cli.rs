//! `hgy bundle pack [--first]` and `hgy bundle unpack` CLI runtime.
//!
//! Security & durability invariants:
//! - Unified single-filesystem `HGY_HOME` verification ensures atomic same-filesystem renames
//!   during `unpack` and refuses split `--keystore`/`--mls-state` directories before touching disk.
//! - Durable `<HGY_HOME>/.bba-bundle-unpack.in-progress` restore journal is written and fsynced
//!   before publishing any file and removed last after all directory fsyncs; interrupted restores
//!   fail closed on MLS open (`bundle_unpack_interrupted`) until `hgy bundle unpack` succeeds.
//! - Two-phase claim closure: `pack` persists `claim_open = false` and `pack_seq += 1` locally
//!   while keeping local `unconfirmed_epoch_groups`, `pending_pack_welcome_acks`, and
//!   `pending_kp_ready_to_publish` unpromoted in scratch; only the packed bundle clears
//!   `unconfirmed_epoch_groups`, promotes `pending_pack_welcome_acks -> deferred_welcome_acks`,
//!   and sets `pending_kp_ready_to_publish = pending_key_packages_upload.is_some()`.
//! - Both `pack` and `unpack` perform zero network or server calls.

use super::bundle::{
    MAX_COMPANION_SLOT_BYTES, acquire_burned_spool_lock_for_bundle, acquire_exclusive_watch_lock,
    atomic_write_0600_file, cli_err_with_hint, companion_slot_specs, decode_state_bundle,
    emit_bundle_warning, encode_state_bundle, is_allowed_bundle_group_store_file, random_hex_16,
    read_regular_file_bounded, require_enrolled_keystore, sha384_hex,
    validate_bundle_group_store_filename, verify_unified_home,
};
use super::group_store::{
    BUNDLE_CLAIM_FILE_NAME, MlsGroupStore, RecognizedGroupStoreFile,
    classify_recognized_group_store_file, device_groups_dir, groups_root_dir,
};
use super::io::{
    acquire_mls_state_lock, apply_safe_secret_open_flags, bundle_unpack_journal_path,
    decode_mls_state_sealed_bytes_for_bundle, load_or_init_mls_state, resolve_mls_state_path,
    save_mls_state_locked, sync_parent_dir,
};
use super::types::{
    BUNDLE_CLAIM_SCHEMA_VERSION, BundleClaimStateV1, BundleEntryV1, BundlePayloadV1, BundleSlotV1,
    MAX_BUNDLE_FILE_BYTES, MAX_MLS_STATE_FILE_BYTES, PendingKeyPackagesUploadV1,
    SOFT_BUNDLE_WARN_BYTES,
};
use crate::cli_app::{
    GlobalOpts, apply_global_flag, bad_input, detect_global_flag, next_str, parse_arg_err,
    require_passphrase, unexpected_arg_err,
};
use crate::client::CliError;
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::{
    ensure_private_parent_dir_shared, normalize_origin_key, with_private_file_lock,
};
use crate::keystore::{acquire_keystore_lock_guard, load_keystore, load_keystore_locked};
use bba_proto::ErrorCode;
use lexopt::prelude::*;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Number of initial single-use KeyPackages generated alongside 1 last-resort package by
/// `hgy bundle pack --first` (matches `INITIAL_SINGLE_USE_KEY_PACKAGES` in `mls_sync.rs`).
const INITIAL_BUNDLE_SINGLE_USE_KEY_PACKAGES: usize = 4;

/// Dispatch `hgy bundle <pack|unpack> ...`. Zero server calls.
pub(crate) fn cmd_bundle(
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
            Short('h') | Long("help") => {
                println!(
                    "hgy bundle — pack or unpack a passphrase-encrypted offline state bundle\n\n\
                     Subcommands:\n\
                       hgy bundle pack --out <path> [--first] [--json]\n\
                       hgy bundle unpack --in <path> [--json]"
                );
                return Ok(());
            }
            other => return Err(unexpected_arg_err("bundle", other)),
        }
    }
    match subcmd.as_deref() {
        Some("pack") => cmd_bundle_pack(opts, parser),
        Some("unpack") => cmd_bundle_unpack(opts, parser),
        Some("help") | None => Err(bad_input(
            "usage: hgy bundle <pack --out <path> [--first] | unpack --in <path>> [--json]",
        )),
        Some(other) => Err(crate::help::unknown_command_error(
            &["bundle", other],
            format!("unknown `hgy bundle` subcommand `{other}` (expected `pack` or `unpack`)"),
            "usage: hgy bundle <pack --out <path> [--first] | unpack --in <path>> [--json]",
        )),
    }
}

fn preflight_bundle_out_path(out_path: &Path) -> Result<(), CliError> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        return Err(bad_input(format!(
            "parent directory {} for state bundle does not exist",
            parent.display()
        )));
    }
    if let Ok(m) = std::fs::symlink_metadata(out_path)
        && m.file_type().is_symlink()
    {
        return Err(bad_input(format!(
            "refusing to write state bundle through symlink {}",
            out_path.display()
        )));
    }
    Ok(())
}

fn cmd_bundle_pack(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut out_path: Option<PathBuf> = None;
    let mut first = false;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("out") => out_path = Some(crate::expand_user_path(next_str(parser)?)),
            Long("first") => first = true,
            Short('h') | Long("help") => {
                println!("usage: hgy bundle pack --out <path> [--first] [--json]");
                return Ok(());
            }
            other => return Err(unexpected_arg_err("bundle pack", other)),
        }
    }
    let out_path = out_path
        .ok_or_else(|| bad_input("usage: hgy bundle pack --out <path> [--first] [--json]"))?;
    if out_path.as_os_str().is_empty() || out_path == Path::new("-") {
        return Err(bad_input(
            "`hgy bundle pack --out` requires a file path (`--out -` is not supported)",
        ));
    }
    preflight_bundle_out_path(&out_path)?;

    let mls_state_path =
        resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    let home_dir = verify_unified_home(&opts.keystore_path, &mls_state_path)?;
    let pass = require_passphrase(opts)?;

    // Acquire locks in exact deadlock-free order:
    // `.hgy-watch.lock` (exclusive) -> `.bba-keystore.lock` -> `.bba-mls-state.lock` -> `<mls>.burned-watch.lock`.
    let _watch_lock = acquire_exclusive_watch_lock(&home_dir)?;
    let ks_lock = acquire_keystore_lock_guard(&opts.keystore_path)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
    let mls_lock = acquire_mls_state_lock(&mls_state_path)?;
    let _spool_lock = acquire_burned_spool_lock_for_bundle(&mls_state_path)?;

    let ks = load_keystore_locked(&opts.keystore_path, pass, &ks_lock)
        .map_err(|e| CliError::local(ErrorCode::Unauthorized, e))?;
    let enrolled = require_enrolled_keystore(&ks)?;
    let device_signer = ks
        .device_signer()
        .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
    let now_ms = now_unix_ms();

    let mut loaded = load_or_init_mls_state(
        &mls_state_path,
        pass,
        &enrolled.agent_id,
        &enrolled.device_id,
        &enrolled.trusted_origin,
        &device_signer,
        now_ms,
        &mls_lock,
    )?;

    let existing_claim = loaded.group_store.read_bundle_claim()?;
    let base_claim = match (existing_claim, first) {
        (None, false) => {
            return Err(cli_err_with_hint(
                ErrorCode::InvalidInput,
                "this home directory has no bundle-claim.enc (not unpacked from a bundle); run `hgy bundle unpack --in <path>` first, or pass `--first` once during initial setup",
                "bundle_not_unpacked",
            ));
        }
        (Some(_), true) => {
            return Err(cli_err_with_hint(
                ErrorCode::Conflict,
                "bundle-claim.enc already exists in this home directory; omit `--first` for normal packing",
                "bundle_already_initialized",
            ));
        }
        (None, true) => {
            // Fresh-device materialization (zero server calls): ensure `mls-state.enc`, empty
            // `index.enc`, and staged initial PQ-MLS KeyPackages exist before sealing bundle #1.
            let mut needs_save_core = !loaded.existed;
            if !loaded.state.key_packages_uploaded
                && loaded.state.pending_key_packages_upload.is_none()
            {
                let mut generated: Vec<(bool, Vec<u8>)> =
                    Vec::with_capacity(INITIAL_BUNDLE_SINGLE_USE_KEY_PACKAGES + 1);
                for _ in 0..INITIAL_BUNDLE_SINGLE_USE_KEY_PACKAGES {
                    let kp = loaded
                        .client
                        .create_key_package_bytes(false)
                        .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                    generated.push((false, kp));
                }
                let lr = loaded
                    .client
                    .create_key_package_bytes(true)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e.to_string()))?;
                generated.push((true, lr));
                loaded.state.pending_key_packages_upload = Some(PendingKeyPackagesUploadV1 {
                    items: generated,
                    failed_attempts: 0,
                    next_retry_after_ms: 0,
                });
                loaded.state.sync_core_from_client(&loaded.client)?;
                needs_save_core = true;
            }
            loaded
                .group_store
                .materialize_index_if_missing(&loaded.group_index)?;
            if needs_save_core {
                save_mls_state_locked(&mls_state_path, pass, &mut loaded.state, &mls_lock)?;
            }
            BundleClaimStateV1::initial()
        }
        (Some(claim), false) => {
            if !loaded.existed {
                return Err(cli_err_with_hint(
                    ErrorCode::InvalidInput,
                    "mls-state.enc is missing while bundle-claim.enc is present",
                    "bundle_claim_corrupt",
                ));
            }
            loaded
                .group_store
                .materialize_index_if_missing(&loaded.group_index)?;
            claim
        }
    };

    // Two-phase claim closure: persist `claim_open = false` + incremented `pack_seq` on local disk
    // BEFORE writing `--out`, keeping local `unconfirmed_epoch_groups`, `pending_pack_welcome_acks`,
    // and `pending_kp_ready_to_publish` unpromoted so the current scratch cannot prematurely ACK
    // Welcomes, upload KeyPackages, or release replies before durable storage accepts the bundle.
    let next_pack_seq = base_claim.pack_seq.checked_add(1).ok_or_else(|| {
        CliError::local(
            ErrorCode::InternalError,
            "state bundle pack_seq overflowed u64::MAX",
        )
    })?;
    let mut local_claim = base_claim.clone();
    local_claim.pack_seq = next_pack_seq;
    local_claim.claim_open = false;
    loaded.group_store.write_bundle_claim(&local_claim)?;

    let mut promoted_deferred_welcomes = local_claim.deferred_welcome_acks.clone();
    promoted_deferred_welcomes.extend(local_claim.pending_pack_welcome_acks.iter().cloned());
    let packed_claim = BundleClaimStateV1 {
        schema_version: BUNDLE_CLAIM_SCHEMA_VERSION,
        state_generation: local_claim.state_generation,
        pack_seq: next_pack_seq,
        claim_open: false,
        resync_before_send_groups: local_claim.resync_before_send_groups.clone(),
        resync_unadopted_welcomes_before_send: local_claim.resync_unadopted_welcomes_before_send,
        unconfirmed_epoch_groups: BTreeSet::new(),
        deferred_welcome_acks: promoted_deferred_welcomes,
        pending_pack_welcome_acks: BTreeSet::new(),
        pending_kp_ready_to_publish: loaded.state.pending_key_packages_upload.is_some(),
    };
    let packed_claim_bytes = loaded.group_store.seal_bundle_claim_bytes(&packed_claim)?;

    // Gather bundle entries strictly from the closed 9-variant allowlist.
    let mut entries: Vec<BundleEntryV1> = Vec::new();
    let core_bytes = read_regular_file_bounded(
        &mls_state_path,
        MAX_MLS_STATE_FILE_BYTES,
        "mls-state.enc",
        Some("bundle_too_large"),
    )?
    .ok_or_else(|| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            "mls-state.enc disappeared before packing",
            "bundle_corrupt",
        )
    })?;
    entries.push(BundleEntryV1 {
        slot: BundleSlotV1::MlsStateCore,
        bytes: core_bytes,
    });

    let dev_dir = device_groups_dir(&mls_state_path, &enrolled.device_id)?;
    let mut group_names: Vec<String> = Vec::new();
    for dir_entry in std::fs::read_dir(&dev_dir).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("read_dir {}: {e}", dev_dir.display()),
        )
    })? {
        let dir_entry = dir_entry.map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("read_dir entry {}: {e}", dev_dir.display()),
            )
        })?;
        let fname = dir_entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if let Some(kind) = classify_recognized_group_store_file(name)
            && is_allowed_bundle_group_store_file(&kind)
        {
            group_names.push(name.to_string());
        }
    }
    group_names.sort();

    let mut largest_group_file: Option<(String, usize)> = None;
    for name in group_names {
        let kind = validate_bundle_group_store_filename(&name)?;
        if kind == RecognizedGroupStoreFile::BundleClaim {
            entries.push(BundleEntryV1 {
                slot: BundleSlotV1::GroupStoreFile(BUNDLE_CLAIM_FILE_NAME.to_string()),
                bytes: packed_claim_bytes.clone(),
            });
            continue;
        }
        let path = dev_dir.join(&name);
        if !loaded
            .group_store
            .verify_owned_recognized_file(&path, &kind)
        {
            return Err(cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!(
                    "group-store file {} failed ownership or AEAD verification; refusing to pack corrupt or foreign state",
                    path.display()
                ),
                "bundle_corrupt",
            ));
        }
        let raw = read_regular_file_bounded(
            &path,
            MAX_BUNDLE_FILE_BYTES,
            &name,
            Some("bundle_too_large"),
        )?
        .ok_or_else(|| {
            cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!(
                    "group-store file {} disappeared during pack",
                    path.display()
                ),
                "bundle_corrupt",
            )
        })?;
        if largest_group_file
            .as_ref()
            .is_none_or(|(_, prev)| raw.len() > *prev)
        {
            largest_group_file = Some((name.clone(), raw.len()));
        }
        entries.push(BundleEntryV1 {
            slot: BundleSlotV1::GroupStoreFile(name),
            bytes: raw,
        });
    }

    for (slot, path, needs_file_lock) in companion_slot_specs(&home_dir, &mls_state_path) {
        let raw_opt = if needs_file_lock {
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                _ => {
                    let res = with_private_file_lock(&path, || {
                        Ok(read_regular_file_bounded(
                            &path,
                            MAX_COMPANION_SLOT_BYTES,
                            "companion state file",
                            Some("bundle_too_large"),
                        ))
                    })
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
                    res?
                }
            }
        } else {
            read_regular_file_bounded(
                &path,
                MAX_COMPANION_SLOT_BYTES,
                "companion state file",
                Some("bundle_too_large"),
            )?
        };
        if let Some(bytes) = raw_opt {
            entries.push(BundleEntryV1 { slot, bytes });
        }
    }

    let entry_count = entries.len();
    let payload = BundlePayloadV1 {
        agent_id: enrolled.agent_id.clone(),
        device_id: enrolled.device_id.clone(),
        trusted_origin: enrolled.trusted_origin.clone(),
        state_generation: packed_claim.state_generation,
        pack_seq: packed_claim.pack_seq,
        created_at_ms: now_ms,
        entries,
    };
    let sealed_bundle = encode_state_bundle(pass, &payload)?;
    let size_bytes = sealed_bundle.len() as u64;
    let bundle_sha384 = sha384_hex(&sealed_bundle);

    if size_bytes > SOFT_BUNDLE_WARN_BYTES {
        let largest_note = match largest_group_file {
            Some((ref name, len)) => format!(" (largest group file: {name}, {len} bytes)"),
            None => String::new(),
        };
        emit_bundle_warning(
            opts,
            &format!(
                "state bundle size is {size_bytes} bytes (over 64 MiB soft warning threshold){largest_note}"
            ),
            None,
        );
    }

    let keystore_has_rfq_keys = ks.has_rfq_ephemeral_keys();
    if keystore_has_rfq_keys {
        emit_bundle_warning(
            opts,
            "keystore.json holds per-RFQ ephemeral decryption keys that are NOT included in the state bundle; back up or carry keystore.json alongside this bundle if you need to decrypt quotes for those RFQs",
            Some("keystore_has_rfq_keys"),
        );
    }

    atomic_write_0600_file(&out_path, "bba-bundle", &sealed_bundle, "state bundle")?;

    let pending_resync_groups: Vec<String> = packed_claim
        .resync_before_send_groups
        .iter()
        .cloned()
        .collect();
    let has_deferred_mls_housekeeping = packed_claim.has_deferred_mls_housekeeping();

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "path": out_path.display().to_string(),
                "sha384": bundle_sha384,
                "size_bytes": size_bytes,
                "state_generation": packed_claim.state_generation,
                "pack_seq": packed_claim.pack_seq,
                "pending_resync_groups": pending_resync_groups,
                "has_deferred_mls_housekeeping": has_deferred_mls_housekeeping,
                "keystore_has_rfq_keys": keystore_has_rfq_keys,
                "entry_count": entry_count,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "Packed state bundle: {} ({size_bytes} bytes, sha384 {bundle_sha384}, generation {}, pack_seq {}, {entry_count} entries)",
            out_path.display(),
            packed_claim.state_generation,
            packed_claim.pack_seq
        );
        if has_deferred_mls_housekeeping {
            println!(
                "Note: deferred MLS housekeeping is staged; run `hgy group sync-mls --bookkeeping-only` after unpacking the saved bundle."
            );
        }
    }
    Ok(())
}

fn cmd_bundle_unpack(opts: &mut GlobalOpts, parser: &mut lexopt::Parser) -> Result<(), CliError> {
    let mut in_path: Option<PathBuf> = None;
    while let Some(arg) = parser.next().map_err(parse_arg_err)? {
        if let Some(gf) = detect_global_flag(&arg) {
            drop(arg);
            apply_global_flag(opts, gf, parser)?;
            continue;
        }
        match arg {
            Long("in") => in_path = Some(crate::expand_user_path(next_str(parser)?)),
            Short('h') | Long("help") => {
                println!("usage: hgy bundle unpack --in <path> [--json]");
                return Ok(());
            }
            other => return Err(unexpected_arg_err("bundle unpack", other)),
        }
    }
    let in_path =
        in_path.ok_or_else(|| bad_input("usage: hgy bundle unpack --in <path> [--json]"))?;
    if in_path.as_os_str().is_empty() || in_path == Path::new("-") {
        return Err(bad_input(
            "`hgy bundle unpack --in` requires a file path (`--in -` is not supported)",
        ));
    }

    // 1. Pre-validate unified home, keystore enrollment, bundle size, AEAD, slots, identity,
    //    `mls-state.enc`, `index.enc`, `bundle-claim.enc`, and every bundled group-store file
    //    completely in memory BEFORE acquiring locks or touching any file in `HGY_HOME`.
    let mls_state_path =
        resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    let home_dir = verify_unified_home(&opts.keystore_path, &mls_state_path)?;
    let pass = require_passphrase(opts)?;

    let ks_pre = load_keystore(&opts.keystore_path, pass)
        .map_err(|e| CliError::local(ErrorCode::Unauthorized, e))?;
    let enrolled = require_enrolled_keystore(&ks_pre)?;

    let raw_bundle = read_regular_file_bounded(
        &in_path,
        MAX_BUNDLE_FILE_BYTES,
        "state bundle",
        Some("bundle_too_large"),
    )?
    .ok_or_else(|| bad_input(format!("state bundle {} not found", in_path.display())))?;

    let (_hdr, payload) = decode_state_bundle(pass, &raw_bundle)?;
    if payload.agent_id != enrolled.agent_id
        || payload.device_id != enrolled.device_id
        || normalize_origin_key(&payload.trusted_origin) != enrolled.trusted_origin
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "state bundle belongs to ({}, {}, {}) but local keystore.json is bound to ({}, {}, {})",
                payload.agent_id,
                payload.device_id,
                payload.trusted_origin,
                enrolled.agent_id,
                enrolled.device_id,
                enrolled.trusted_origin
            ),
            "bundle_identity_mismatch",
        ));
    }

    let mut core_raw: Option<&[u8]> = None;
    let mut index_raw: Option<&[u8]> = None;
    let mut claim_raw: Option<&[u8]> = None;
    for entry in &payload.entries {
        match &entry.slot {
            BundleSlotV1::MlsStateCore => core_raw = Some(entry.bytes.as_slice()),
            BundleSlotV1::GroupStoreFile(name) if name == "index.enc" => {
                index_raw = Some(entry.bytes.as_slice());
            }
            BundleSlotV1::GroupStoreFile(name) if name == BUNDLE_CLAIM_FILE_NAME => {
                claim_raw = Some(entry.bytes.as_slice());
            }
            _ => {}
        }
    }
    let core_raw = core_raw.ok_or_else(|| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            "state bundle missing MlsStateCore",
            "bundle_corrupt",
        )
    })?;
    let index_raw = index_raw.ok_or_else(|| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            "state bundle missing index.enc",
            "bundle_corrupt",
        )
    })?;
    let claim_raw = claim_raw.ok_or_else(|| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            "state bundle missing bundle-claim.enc",
            "bundle_corrupt",
        )
    })?;

    let bundled_state = decode_mls_state_sealed_bytes_for_bundle(core_raw, pass, &mls_state_path)?;
    if bundled_state.agent_id != enrolled.agent_id
        || bundled_state.device_id != enrolled.device_id
        || normalize_origin_key(&bundled_state.trusted_origin) != enrolled.trusted_origin
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            "bundled mls-state.enc identity does not match local keystore.json",
            "bundle_identity_mismatch",
        ));
    }
    let verify_store = MlsGroupStore::from_state(&mls_state_path, &bundled_state)?;
    let _verified_index =
        verify_store.verify_index_raw_bytes(index_raw, &verify_store.index_path())?;
    let mut claim =
        verify_store.open_bundle_claim_raw(claim_raw, &verify_store.bundle_claim_path())?;
    if claim.state_generation != payload.state_generation || claim.pack_seq != payload.pack_seq {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "bundle metadata ({}, pack_seq={}) disagrees with bundle-claim.enc ({}, pack_seq={})",
                payload.state_generation, payload.pack_seq, claim.state_generation, claim.pack_seq
            ),
            "bundle_corrupt",
        ));
    }
    for entry in &payload.entries {
        if let BundleSlotV1::GroupStoreFile(name) = &entry.slot {
            let kind = validate_bundle_group_store_filename(name)?;
            let virtual_path = verify_store.device_dir().join(name);
            if !verify_store.verify_owned_recognized_bytes(&entry.bytes, &virtual_path, &kind) {
                return Err(cli_err_with_hint(
                    ErrorCode::InvalidInput,
                    format!(
                        "bundled group-store file `{name}` failed ownership or AEAD verification"
                    ),
                    "bundle_corrupt",
                ));
            }
        }
    }
    // Always enforce `claim_open = false` on unpack so the first send must claim cleanly.
    let sealed_claim_bytes = if claim.claim_open {
        claim.claim_open = false;
        verify_store.seal_bundle_claim_bytes(&claim)?
    } else {
        claim_raw.to_vec()
    };

    // 2. Acquire locks in exact deadlock-free order and re-verify keystore identity under lock.
    let _watch_lock = acquire_exclusive_watch_lock(&home_dir)?;
    let ks_lock = acquire_keystore_lock_guard(&opts.keystore_path)
        .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
    let _mls_lock = acquire_mls_state_lock(&mls_state_path)?;
    let _spool_lock = acquire_burned_spool_lock_for_bundle(&mls_state_path)?;

    let ks_locked = load_keystore_locked(&opts.keystore_path, pass, &ks_lock)
        .map_err(|e| CliError::local(ErrorCode::Unauthorized, e))?;
    let locked_enrolled = require_enrolled_keystore(&ks_locked)?;
    if locked_enrolled.agent_id != enrolled.agent_id
        || locked_enrolled.device_id != enrolled.device_id
        || locked_enrolled.trusted_origin != enrolled.trusted_origin
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            "local keystore.json identity changed concurrently during unpack",
            "bundle_identity_mismatch",
        ));
    }

    // 3. Write durable restore-in-progress journal BEFORE publishing any file.
    let journal_path = bundle_unpack_journal_path(&mls_state_path);
    let journal_bytes = format!(
        "state_generation={}\npack_seq={}\n",
        claim.state_generation, claim.pack_seq
    );
    atomic_write_0600_file(
        &journal_path,
        "bba-unpack-journal",
        journal_bytes.as_bytes(),
        "bundle unpack journal",
    )?;

    // 4. Stage every entry into a sibling 0700 temp directory on the same filesystem and fsync.
    let stage_dir = home_dir.join(format!(".bba-bundle-stage-{}", random_hex_16()?));
    let stage_res = (|| -> Result<usize, CliError> {
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&stage_dir)
                    .map_err(|e| {
                        CliError::local(
                            ErrorCode::InternalError,
                            format!("create staging dir {}: {e}", stage_dir.display()),
                        )
                    })?;
            }
            #[cfg(not(unix))]
            {
                std::fs::create_dir(&stage_dir).map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("create staging dir {}: {e}", stage_dir.display()),
                    )
                })?;
            }
        }
        let mut staged_group_files: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut staged_core: Option<PathBuf> = None;
        let mut staged_companions: BTreeMap<BundleSlotV1, PathBuf> = BTreeMap::new();

        for (idx, entry) in payload.entries.iter().enumerate() {
            let staged_path = stage_dir.join(format!("slot-{idx:04}.bin"));
            let data: &[u8] = match &entry.slot {
                BundleSlotV1::GroupStoreFile(name) if name == BUNDLE_CLAIM_FILE_NAME => {
                    &sealed_claim_bytes
                }
                _ => &entry.bytes,
            };
            let mut open_opts = OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                open_opts.mode(0o600);
                apply_safe_secret_open_flags(&mut open_opts);
            }
            let mut f = open_opts.open(&staged_path).map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("create staged entry {}: {e}", staged_path.display()),
                )
            })?;
            f.write_all(data).map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("write staged entry {}: {e}", staged_path.display()),
                )
            })?;
            f.sync_all().map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("fsync staged entry {}: {e}", staged_path.display()),
                )
            })?;
            match &entry.slot {
                BundleSlotV1::MlsStateCore => staged_core = Some(staged_path),
                BundleSlotV1::GroupStoreFile(name) => {
                    staged_group_files.insert(name.clone(), staged_path);
                }
                other => {
                    staged_companions.insert(other.clone(), staged_path);
                }
            }
        }
        sync_parent_dir(&stage_dir)?;

        // 5. Publish in fail-closed order:
        //    (a) ensure `.groups/<dev_id>/` (0700),
        //    (b) publish `bundle-claim.enc` FIRST + fsync `<dev_id>/`,
        //    (c) publish remaining `.groups/<dev_id>/*` + remove stale recognized group files + fsync,
        //    (d) publish `mls-state.enc` + companion slots + remove stale absent companion slots,
        //    (e) remove staging dir + fsync `home_dir`.
        let groups_root = groups_root_dir(&mls_state_path);
        ensure_private_parent_dir_shared(&groups_root, "mls-groups root")?;
        let dev_dir = device_groups_dir(&mls_state_path, &enrolled.device_id)?;
        ensure_private_parent_dir_shared(&dev_dir, "mls-groups device")?;

        let claim_stage = staged_group_files
            .remove(BUNDLE_CLAIM_FILE_NAME)
            .ok_or_else(|| {
                cli_err_with_hint(
                    ErrorCode::InvalidInput,
                    "staged bundle missing bundle-claim.enc",
                    "bundle_corrupt",
                )
            })?;
        std::fs::rename(&claim_stage, dev_dir.join(BUNDLE_CLAIM_FILE_NAME)).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("publish bundle-claim.enc: {e}"),
            )
        })?;
        sync_parent_dir(&dev_dir)?;

        let mut kept_group_names: BTreeSet<String> = BTreeSet::new();
        kept_group_names.insert(BUNDLE_CLAIM_FILE_NAME.to_string());
        for (name, staged_path) in staged_group_files {
            std::fs::rename(&staged_path, dev_dir.join(&name)).map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("publish group file {name}: {e}"),
                )
            })?;
            kept_group_names.insert(name);
        }
        for existing in std::fs::read_dir(&dev_dir).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("read_dir {}: {e}", dev_dir.display()),
            )
        })? {
            let existing = existing.map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("read_dir entry {}: {e}", dev_dir.display()),
                )
            })?;
            let fname = existing.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if kept_group_names.contains(name) {
                continue;
            }
            if classify_recognized_group_store_file(name).is_some() {
                let p = existing.path();
                if let Ok(m) = std::fs::symlink_metadata(&p)
                    && m.file_type().is_file()
                    && !m.file_type().is_symlink()
                {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        sync_parent_dir(&dev_dir)?;

        let core_stage = staged_core.ok_or_else(|| {
            cli_err_with_hint(
                ErrorCode::InvalidInput,
                "staged bundle missing MlsStateCore",
                "bundle_corrupt",
            )
        })?;
        std::fs::rename(&core_stage, &mls_state_path).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("publish mls-state.enc: {e}"),
            )
        })?;

        for (slot, dest_path, needs_file_lock) in companion_slot_specs(&home_dir, &mls_state_path) {
            let staged_opt = staged_companions.remove(&slot);
            let publish_op = || -> Result<(), String> {
                match staged_opt {
                    Some(staged_path) => {
                        if let Ok(m) = std::fs::symlink_metadata(&dest_path)
                            && m.file_type().is_symlink()
                        {
                            return Err(format!(
                                "refusing to overwrite symlink {}",
                                dest_path.display()
                            ));
                        }
                        std::fs::rename(&staged_path, &dest_path).map_err(|e| {
                            format!(
                                "publish {} -> {}: {e}",
                                staged_path.display(),
                                dest_path.display()
                            )
                        })
                    }
                    None => {
                        if let Ok(m) = std::fs::symlink_metadata(&dest_path)
                            && m.file_type().is_file()
                            && !m.file_type().is_symlink()
                        {
                            std::fs::remove_file(&dest_path).map_err(|e| {
                                format!("remove stale {}: {e}", dest_path.display())
                            })?;
                        }
                        Ok(())
                    }
                }
            };
            if needs_file_lock {
                with_private_file_lock(&dest_path, publish_op)
                    .map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
            } else {
                publish_op().map_err(|e| CliError::local(ErrorCode::InternalError, e))?;
            }
        }

        let _ = std::fs::remove_dir_all(&stage_dir);
        sync_parent_dir(&home_dir)?;
        Ok(payload.entries.len())
    })();

    let restored_entries = match stage_res {
        Ok(n) => n,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return Err(err);
        }
    };

    // 6. Unlink restore journal LAST after all files and directories are durable.
    std::fs::remove_file(&journal_path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!(
                "remove bundle unpack journal {}: {e}",
                journal_path.display()
            ),
        )
    })?;
    sync_parent_dir(&home_dir)?;

    let pending_resync_groups: Vec<String> =
        claim.resync_before_send_groups.iter().cloned().collect();
    let has_deferred_mls_housekeeping = claim.has_deferred_mls_housekeeping();

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "agent_id": enrolled.agent_id,
                "device_id": enrolled.device_id,
                "trusted_origin": enrolled.trusted_origin,
                "state_generation": claim.state_generation,
                "pack_seq": claim.pack_seq,
                "pending_resync_groups": pending_resync_groups,
                "has_deferred_mls_housekeeping": has_deferred_mls_housekeeping,
                "restored_entries": restored_entries,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "Unpacked state bundle for {} ({}) at generation {}, pack_seq {} ({restored_entries} entries).",
            enrolled.agent_id, enrolled.device_id, claim.state_generation, claim.pack_seq
        );
        if has_deferred_mls_housekeeping {
            println!(
                "Next: run `hgy group sync-mls --bookkeeping-only` to flush deferred Welcome ACKs and staged KeyPackages."
            );
        }
    }
    Ok(())
}
