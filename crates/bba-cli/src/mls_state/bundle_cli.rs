//! `hgy bundle pack [--first]` and `hgy bundle unpack` CLI runtime.
//!
//! Security & durability invariants:
//! - Unified single-filesystem `HGY_HOME` verification ensures atomic same-filesystem renames
//!   during `unpack`, validates effective watch/item cursor paths, rejects path collisions with
//!   protected host files, and verifies destination ownership before touching disk.
//! - Complete in-memory snapshot integrity validation against `mls-state.enc`, `index.enc`,
//!   `<grp>.enc`, and required `<grp>.secrets.enc` overlays runs BEFORE closing/bumping the local
//!   claim on `pack` and BEFORE writing the restore journal or publishing any file on `unpack`.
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
    acquire_burned_spool_lock_for_bundle, acquire_exclusive_watch_lock, atomic_write_0600_file,
    cli_err_with_hint, decode_state_bundle_with_skipped, emit_bundle_warning, encode_state_bundle,
    is_allowed_bundle_group_store_file, max_companion_slot_bytes, random_hex_16,
    read_regular_file_bounded, require_enrolled_keystore, sha384_hex,
    validate_bundle_group_store_filename,
};
use super::bundle_guard::{
    CompanionVerifySource, format_unpack_journal, preflight_existing_home_ownership_for_unpack,
    verify_companion_bytes_owned, verify_pack_out_path_safe, verify_unified_home_layout,
};
use super::group_log_outbox::{HINT_GROUP_LOG_OUTBOX_CORRUPT, HINT_GROUP_LOG_OUTBOX_FULL};
use super::group_store::{
    BUNDLE_CLAIM_FILE_NAME, MlsGroupStore, RecognizedGroupStoreFile,
    classify_recognized_group_store_file, device_groups_dir,
};
use super::io::{
    StateOwner, StateRecoveryGlobals, acquire_mls_state_lock,
    decode_mls_state_sealed_bytes_for_bundle, load_or_init_mls_state_with_globals,
    resolve_mls_state_path, save_mls_state_locked_with_globals, sync_parent_dir,
};
use super::remembered_keys::REMEMBERED_KEYS_FILE_NAME;
use super::types::{
    BUNDLE_CLAIM_SCHEMA_VERSION, BundleClaimStateV1, BundleEntryV1, BundlePayloadV1, BundleSlotV1,
    GroupLogOutboxEntry, LocalMlsStateV2, MAX_BUNDLE_ENTRIES, MAX_BUNDLE_FILE_BYTES,
    MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES, MAX_MLS_STATE_FILE_BYTES, PendingKeyPackagesUploadV1,
    SOFT_BUNDLE_WARN_BYTES,
};
use crate::CliResultExt as _;
use crate::CmdArgRef::{Long, Short, Value};
use crate::cli_app::{GlobalOpts, bad_input, next_str, require_passphrase, unexpected_arg_err};
use crate::client::CliError;
use crate::cmd_inbox_unread::join_epochs::read_group_join_epochs_bytes_for_pack;
use crate::cmd_inbox_unread::state::UnreadStateIdentity;
use crate::hooks_runtime::now_unix_ms;
use crate::hooks_state::{normalize_origin_key, with_private_file_lock};
use crate::keystore::{acquire_keystore_lock_guard, load_keystore, load_keystore_locked};
use crate::private_file::write_new;
use bba_proto::{ErrorCode, IdKind};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Number of initial single-use KeyPackages generated alongside 1 last-resort package by
/// `hgy bundle pack --first` (matches `INITIAL_SINGLE_USE_KEY_PACKAGES` in `mls_sync.rs`).
const INITIAL_BUNDLE_SINGLE_USE_KEY_PACKAGES: usize = 4;

/// Dispatch `hgy bundle <pack|unpack> ...`. Zero server calls.
pub(crate) async fn cmd_bundle(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let subcmd = if let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
            Value(v) => Some(v.to_string_lossy().into_owned()),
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
    } else {
        None
    };
    match subcmd.as_deref() {
        Some("pack") => cmd_bundle_pack(opts, parser).await,
        Some("unpack") => cmd_bundle_unpack(opts, parser).await,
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

/// Enforce running entry-count and aggregate byte budgets BEFORE reading each file into memory so
/// over-limit homes fail fast with `bundle_too_many_entries` / `bundle_too_large` without
/// exhausting memory.
fn reserve_pack_budget(
    running_entries: &mut usize,
    running_bytes: &mut u64,
    next_bytes: u64,
    label: &str,
) -> Result<(), CliError> {
    let next_count = running_entries.saturating_add(1);
    if next_count > MAX_BUNDLE_ENTRIES {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "state bundle would exceed maximum {MAX_BUNDLE_ENTRIES} entries while gathering {label}"
            ),
            "bundle_too_many_entries",
        ));
    }
    let next_total = running_bytes.saturating_add(next_bytes);
    if next_total > MAX_BUNDLE_FILE_BYTES {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "state bundle aggregate size ({next_total} bytes) exceeds maximum {MAX_BUNDLE_FILE_BYTES} bytes (256 MiB) while gathering {label}"
            ),
            "bundle_too_large",
        ));
    }
    *running_entries = next_count;
    *running_bytes = next_total;
    Ok(())
}

fn stat_regular_file_len(path: &Path, label: &str) -> Result<Option<u64>, CliError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat {label} {}: {e}", path.display()),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(bad_input(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        )));
    }
    Ok(Some(meta.len()))
}

async fn cmd_bundle_pack(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut out_path: Option<PathBuf> = None;
    let mut first = false;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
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

    let worker_opts = opts.clone_for_blocking_cmd();
    let (pack_res, worker_opts) =
        crate::blocking_io::run_blocking("pack state bundle", move || {
            let res = run_bundle_pack_blocking(&worker_opts, &out_path, first);
            Ok((res, worker_opts))
        })
        .await?;
    opts.merge_blocking_cmd_state(worker_opts);
    pack_res
}

fn run_bundle_pack_blocking(
    opts: &GlobalOpts,
    out_path: &Path,
    first: bool,
) -> Result<(), CliError> {
    let recovery_globals = StateRecoveryGlobals::resolve_blocking(opts);
    let mls_state_path =
        resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    let layout = verify_unified_home_layout(opts, &mls_state_path)?;
    verify_pack_out_path_safe(out_path, &layout)?;
    let pass = require_passphrase(opts)?;

    // Acquire locks in exact deadlock-free order:
    // `.hgy-watch.lock` (exclusive) -> `.bba-keystore.lock` -> `.bba-mls-state.lock` -> `<mls>.burned-watch.lock`.
    let _watch_lock = acquire_exclusive_watch_lock(&layout.home_dir)?;
    let ks_lock = acquire_keystore_lock_guard(&layout.keystore_path).internal_err()?;
    let mls_lock = acquire_mls_state_lock(&mls_state_path)?;
    let _spool_lock = acquire_burned_spool_lock_for_bundle(&mls_state_path)?;

    let ks = load_keystore_locked(&layout.keystore_path, pass, &ks_lock)
        .map_err(|e| CliError::local(ErrorCode::Unauthorized, e))?;
    let enrolled = require_enrolled_keystore(&ks)?;
    let device_signer = ks.device_signer().internal_err()?;
    let now_ms = now_unix_ms();

    // Gather and ownership-verify companion slots BEFORE any `--first` initialization or claim
    // mutation so foreign profile companions are never copied into a bundle and fail closed before
    // writing anything to disk.
    let mut running_entries = 1usize; // reserve slot for `bundle-claim.enc`
    let mut running_bytes = 0u64;
    let mut companion_entries: Vec<BundleEntryV1> = Vec::new();
    for spec in &layout.companions {
        let slot = &spec.slot;
        let path = &spec.path;
        if matches!(slot, BundleSlotV1::GroupJoinEpochs) {
            // `group-join-epochs.json` only improves unread counts and pre-join folding, so a
            // corrupt, oversized, foreign, unsafe, or contended file must never stop `pack` from
            // saving the rest of an ephemeral device's state.
            let expected_id = UnreadStateIdentity {
                server_url: enrolled.trusted_origin.clone(),
                agent_id: enrolled.agent_id.clone(),
                device_id: enrolled.device_id.clone(),
            };
            match read_group_join_epochs_bytes_for_pack(path, &expected_id) {
                Ok(Some(bytes)) => {
                    reserve_pack_budget(
                        &mut running_entries,
                        &mut running_bytes,
                        bytes.len() as u64,
                        &path.display().to_string(),
                    )?;
                    companion_entries.push(BundleEntryV1 {
                        slot: slot.clone(),
                        bytes,
                    });
                }
                Ok(None) => {}
                Err((hint, reason)) => {
                    emit_bundle_warning(
                        opts,
                        &format!(
                            "skipping group-join-epochs.json during bundle pack ({reason}); packing the rest of the state"
                        ),
                        Some(hint),
                    );
                }
            }
            continue;
        }
        let Some(approx_len) = stat_regular_file_len(path, "companion state file")? else {
            continue;
        };
        let max_slot_bytes = max_companion_slot_bytes(slot);
        if approx_len > max_slot_bytes {
            return Err(cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!(
                    "companion state file {} is {approx_len} bytes (exceeds maximum {max_slot_bytes} bytes)",
                    path.display()
                ),
                "bundle_too_large",
            ));
        }
        reserve_pack_budget(
            &mut running_entries,
            &mut running_bytes,
            approx_len,
            &path.display().to_string(),
        )?;
        let raw_opt = if spec.needs_file_lock {
            let res = with_private_file_lock(path, || {
                Ok(read_regular_file_bounded(
                    path,
                    max_slot_bytes,
                    "companion state file",
                    Some("bundle_too_large"),
                ))
            })
            .internal_err()?;
            res?
        } else {
            read_regular_file_bounded(
                path,
                max_slot_bytes,
                "companion state file",
                Some("bundle_too_large"),
            )?
        };
        if let Some(bytes) = raw_opt {
            if bytes.len() as u64 > approx_len {
                let extra = (bytes.len() as u64).saturating_sub(approx_len);
                running_bytes = running_bytes.saturating_add(extra);
                if running_bytes > MAX_BUNDLE_FILE_BYTES {
                    return Err(cli_err_with_hint(
                        ErrorCode::InvalidInput,
                        format!(
                            "state bundle aggregate size exceeds maximum {MAX_BUNDLE_FILE_BYTES} bytes (256 MiB)"
                        ),
                        "bundle_too_large",
                    ));
                }
            }
            verify_companion_bytes_owned(
                slot,
                &bytes,
                pass,
                &enrolled,
                CompanionVerifySource::ExistingDisk,
                &format!("companion {}", path.display()),
            )?;
            companion_entries.push(BundleEntryV1 {
                slot: slot.clone(),
                bytes,
            });
        }
    }

    let mut loaded = load_or_init_mls_state_with_globals(
        &mls_state_path,
        pass,
        &enrolled.agent_id,
        &enrolled.device_id,
        &enrolled.trusted_origin,
        &device_signer,
        now_ms,
        &mls_lock,
        Some(&recovery_globals),
    )
    .map_err(|err| {
        StateOwner {
            explicit_path: opts.mls_state_path.as_deref(),
            keystore_path: &opts.keystore_path,
            passphrase: pass,
            agent_id: &enrolled.agent_id,
            device_id: &enrolled.device_id,
            origin: &enrolled.trusted_origin,
            recovery_globals: Some(&recovery_globals),
        }
        .explain(err)
    })?;

    let existing_claim = loaded.group_store.read_bundle_claim()?;
    let base_claim = match (existing_claim, first) {
        (None, false) => {
            recovery_globals.warn_if_omitted(&mls_state_path);
            let unpack_cmd =
                recovery_globals.format_cmd(&mls_state_path, "bundle unpack --in <path>");
            return Err(cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!(
                    "this home directory has no bundle-claim.enc (not unpacked from a bundle); run `{unpack_cmd}` first, or pass `--first` once during initial setup"
                ),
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
                        .internal_err()?;
                    generated.push((false, kp));
                }
                let lr = loaded
                    .client
                    .create_key_package_bytes(true)
                    .internal_err()?;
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
                save_mls_state_locked_with_globals(
                    &mls_state_path,
                    pass,
                    &mut loaded.state,
                    &mls_lock,
                    Some(&recovery_globals),
                )?;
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

    // The bundle carries the file of remembered keys, so it has to be on disk.
    crate::key_check::memory::open(&loaded, &ks, now_ms)?;

    // Gather `mls-state.enc` and every live allowlisted group-store file (except `bundle-claim.enc`)
    // BEFORE closing/bumping the local claim so any missing `<grp>.enc`, missing/stale required
    // `.secrets.enc`, corrupt file, or over-limit home fails closed with zero local claim or `--out`
    // mutation.
    let core_len = stat_regular_file_len(&mls_state_path, "mls-state.enc")?.ok_or_else(|| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            "mls-state.enc disappeared before packing",
            "bundle_corrupt",
        )
    })?;
    reserve_pack_budget(
        &mut running_entries,
        &mut running_bytes,
        core_len,
        "mls-state.enc",
    )?;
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
            && kind != RecognizedGroupStoreFile::BundleClaim
        {
            if let RecognizedGroupStoreFile::GroupLogCache(ref canon_grp) = kind {
                // Carry `<grp>.log-cache.enc` only while resealing is outstanding for an active
                // indexed group; steady-state bundles omit it completely.
                let Some(idx_entry) = loaded
                    .group_index
                    .groups
                    .get(canon_grp)
                    .filter(|e| !e.forgetting)
                else {
                    continue;
                };
                let Some(cache) =
                    loaded
                        .group_store
                        .read_group_log_cache(canon_grp)
                        .map_err(|err| {
                            cli_err_with_hint(
                                ErrorCode::InvalidInput,
                                format!("group log cache `{name}` is invalid: {}", err.message),
                                "bundle_corrupt",
                            )
                        })?
                else {
                    continue;
                };
                if !cache.has_outstanding_reseal(idx_entry.mls_epoch) {
                    continue;
                }
            }
            group_names.push(name.to_string());
        }
    }
    group_names.sort();

    let mut largest_group_file: Option<(String, usize)> = None;
    let mut gathered_group_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(group_names.len());
    for name in group_names {
        let _kind = validate_bundle_group_store_filename(&name)?;
        let path = dev_dir.join(&name);
        let file_len = stat_regular_file_len(&path, &name)?.ok_or_else(|| {
            cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!(
                    "group-store file {} disappeared during pack",
                    path.display()
                ),
                "bundle_corrupt",
            )
        })?;
        reserve_pack_budget(&mut running_entries, &mut running_bytes, file_len, &name)?;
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
        gathered_group_files.push((name, raw));
    }

    // Validate the exact collected bytes against `loaded.state` and EVERY non-forgetting entry in
    // `index.enc` (checking group ID, epoch, generation, and required `.secrets.enc` overlays)
    // BEFORE persisting `local_claim` or writing `--out`.
    let collected_index_raw = gathered_group_files
        .iter()
        .find(|(name, _)| name == "index.enc")
        .map(|(_, bytes)| bytes.as_slice())
        .ok_or_else(|| {
            cli_err_with_hint(
                ErrorCode::InvalidInput,
                "index.enc missing from collected group-store snapshot",
                "bundle_corrupt",
            )
        })?;
    let collected_index = loaded
        .group_store
        .verify_index_raw_bytes(collected_index_raw, &loaded.group_store.index_path())?;
    let collected_group_map: BTreeMap<String, &[u8]> = gathered_group_files
        .iter()
        .map(|(name, bytes)| (name.clone(), bytes.as_slice()))
        .collect();
    loaded.group_store.validate_bundle_group_files(
        &loaded.state,
        &collected_index,
        &collected_group_map,
    )?;

    // Two-phase claim closure: prepare the sealed `HGSTBN01` bytes BEFORE persisting `local_claim`
    // so an over-256-MiB final envelope still fails closed before mutating `bundle-claim.enc`,
    // then persist `local_claim` (`claim_open = false`, `pack_seq += 1`, local sets unpromoted)
    // strictly BEFORE atomically writing `--out`.
    let next_pack_seq = base_claim.pack_seq.checked_add(1).ok_or_else(|| {
        CliError::local(
            ErrorCode::InternalError,
            "state bundle pack_seq overflowed u64::MAX",
        )
    })?;
    let mut local_claim = base_claim.clone();
    local_claim.pack_seq = next_pack_seq;
    local_claim.claim_open = false;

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

    let mut entries: Vec<BundleEntryV1> =
        Vec::with_capacity(2 + gathered_group_files.len() + companion_entries.len());
    entries.push(BundleEntryV1 {
        slot: BundleSlotV1::MlsStateCore,
        bytes: core_bytes,
    });
    entries.push(BundleEntryV1 {
        slot: BundleSlotV1::GroupStoreFile(BUNDLE_CLAIM_FILE_NAME.to_string()),
        bytes: packed_claim_bytes,
    });
    for (name, bytes) in gathered_group_files {
        entries.push(BundleEntryV1 {
            slot: BundleSlotV1::GroupStoreFile(name),
            bytes,
        });
    }
    entries.extend(companion_entries);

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

    // Persist local `claim_open = false` + `pack_seq` strictly BEFORE writing `--out`.
    loaded.group_store.write_bundle_claim(&local_claim)?;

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

    let live_paid_dm_drafts = crate::paid_dm_drafts::count_live_paid_dm_drafts_for_pack_notice(
        &mls_state_path,
        pass,
        &enrolled.agent_id,
        &enrolled.device_id,
        &enrolled.trusted_origin,
        now_ms,
    );
    if live_paid_dm_drafts > 0 {
        let msg = if live_paid_dm_drafts == 1 {
            "1 paid-message draft stays on this computer and is not included in the state bundle"
                .to_string()
        } else {
            format!(
                "{live_paid_dm_drafts} paid-message drafts stay on this computer and are not included in the state bundle"
            )
        };
        emit_bundle_warning(opts, &msg, Some("paid_dm_drafts_not_in_bundle"));
    }

    atomic_write_0600_file(out_path, "bba-bundle", &sealed_bundle, "state bundle")?;

    let pending_resync_groups: Vec<String> = packed_claim
        .resync_before_send_groups
        .iter()
        .cloned()
        .collect();
    let has_deferred_mls_housekeeping = packed_claim.has_deferred_mls_housekeeping();

    if opts.json_output {
        crate::print_json(&json!({
            "path": out_path.display().to_string(),
            "sha384": bundle_sha384,
            "size_bytes": size_bytes,
            "state_generation": packed_claim.state_generation,
            "pack_seq": packed_claim.pack_seq,
            "pending_resync_groups": pending_resync_groups,
            "has_deferred_mls_housekeeping": has_deferred_mls_housekeeping,
            "keystore_has_rfq_keys": keystore_has_rfq_keys,
            "entry_count": entry_count,
        }))?;
    } else {
        println!(
            "Packed state bundle: {} ({size_bytes} bytes, sha384 {bundle_sha384}, generation {}, pack_seq {}, {entry_count} entries)",
            out_path.display(),
            packed_claim.state_generation,
            packed_claim.pack_seq
        );
        if has_deferred_mls_housekeeping {
            // Keep bare: the packed bundle may be unpacked on another machine with different paths.
            println!(
                "Note: deferred MLS housekeeping is staged; run `hgy group sync-mls --bookkeeping-only` after unpacking the saved bundle."
            );
        }
    }
    Ok(())
}

async fn cmd_bundle_unpack(
    opts: &mut GlobalOpts,
    parser: &mut lexopt::Parser,
) -> Result<(), CliError> {
    let mut in_path: Option<PathBuf> = None;
    while let Some(arg) = crate::next_cmd_arg(opts, parser)? {
        match arg.as_arg() {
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

    let worker_opts = opts.clone_for_blocking_cmd();
    let (unpack_res, worker_opts) =
        crate::blocking_io::run_blocking("unpack state bundle", move || {
            let res = run_bundle_unpack_blocking(&worker_opts, &in_path);
            Ok((res, worker_opts))
        })
        .await?;
    opts.merge_blocking_cmd_state(worker_opts);
    unpack_res
}

fn run_bundle_unpack_blocking(opts: &GlobalOpts, in_path: &Path) -> Result<(), CliError> {
    // 1. Pre-validate unified home, path collisions, keystore enrollment, bundle size, AEAD,
    //    slots, identity, `mls-state.enc`, `index.enc`, `bundle-claim.enc`, complete group/overlay
    //    integrity for every non-forgetting index entry, and companion slot ownership completely in
    //    memory BEFORE acquiring locks or touching any file in `HGY_HOME`.
    let recovery_globals = StateRecoveryGlobals::resolve_blocking(opts);
    let mls_state_path =
        resolve_mls_state_path(opts.mls_state_path.as_deref(), &opts.keystore_path);
    let layout = verify_unified_home_layout(opts, &mls_state_path)?;
    let pass = require_passphrase(opts)?;

    let ks_pre = load_keystore(&layout.keystore_path, pass)
        .map_err(|e| CliError::local(ErrorCode::Unauthorized, e))?;
    let enrolled = require_enrolled_keystore(&ks_pre)?;

    let raw_bundle = read_regular_file_bounded(
        in_path,
        MAX_BUNDLE_FILE_BYTES,
        "state bundle",
        Some("bundle_too_large"),
    )?
    .ok_or_else(|| bad_input(format!("state bundle {} not found", in_path.display())))?;

    let decoded = decode_state_bundle_with_skipped(pass, &raw_bundle)?;
    let payload = decoded.payload;
    let skipped_optional_tags = decoded.skipped_optional_tags;
    if payload.agent_id != enrolled.agent_id
        || payload.device_id != enrolled.device_id
        || normalize_origin_key(&payload.trusted_origin) != enrolled.trusted_origin
    {
        // Every bundle of a release before 0.1.21 lacks this file. So does one that a new device
        // packs before it has met another agent, which is why the text says "if".
        let old_account = if payload.entries.iter().any(|e| {
            matches!(&e.slot, BundleSlotV1::GroupStoreFile(name) if name == REMEMBERED_KEYS_FILE_NAME)
        }) {
            String::new()
        } else {
            recovery_globals.warn_if_omitted(&mls_state_path);
            let pack_first_cmd =
                recovery_globals.format_cmd(&mls_state_path, "bundle pack --first --out <path>");
            format!(
                ". If the bundle is of an account from before hg 0.1.21, that account is gone. Pack a new one with `{pack_first_cmd}`"
            )
        };
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "state bundle belongs to ({}, {}, {}) but local keystore.json is bound to ({}, {}, {}){old_account}",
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
    let mut bundled_group_files: BTreeMap<String, &[u8]> = BTreeMap::new();
    for entry in &payload.entries {
        match &entry.slot {
            BundleSlotV1::MlsStateCore => core_raw = Some(entry.bytes.as_slice()),
            BundleSlotV1::GroupStoreFile(name) => {
                if name == "index.enc" {
                    index_raw = Some(entry.bytes.as_slice());
                } else if name == BUNDLE_CLAIM_FILE_NAME {
                    claim_raw = Some(entry.bytes.as_slice());
                }
                bundled_group_files.insert(name.clone(), entry.bytes.as_slice());
            }
            companion_slot => {
                verify_companion_bytes_owned(
                    companion_slot,
                    &entry.bytes,
                    pass,
                    &enrolled,
                    CompanionVerifySource::Bundled,
                    &format!("bundled {companion_slot:?}"),
                )?;
            }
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
    let verified_index =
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
    verify_store.validate_bundle_group_files(
        &bundled_state,
        &verified_index,
        &bundled_group_files,
    )?;

    // Always enforce `claim_open = false` on unpack so the first send must claim cleanly.
    let sealed_claim_bytes = if claim.claim_open {
        claim.claim_open = false;
        verify_store.seal_bundle_claim_bytes(&claim)?
    } else {
        claim_raw.to_vec()
    };

    // 2. Acquire locks in exact deadlock-free order, re-verify keystore identity, and preflight
    //    existing destination files for foreign ownership BEFORE writing the restore journal.
    let _watch_lock = acquire_exclusive_watch_lock(&layout.home_dir)?;
    let ks_lock = acquire_keystore_lock_guard(&layout.keystore_path).internal_err()?;
    let _mls_lock = acquire_mls_state_lock(&mls_state_path)?;
    let _spool_lock = acquire_burned_spool_lock_for_bundle(&mls_state_path)?;
    let _remembered_keys_lock = verify_store.remembered_keys().lock()?;

    let ks_locked = load_keystore_locked(&layout.keystore_path, pass, &ks_lock)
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
    let incoming_slots: BTreeSet<&BundleSlotV1> =
        payload.entries.iter().map(|entry| &entry.slot).collect();
    let existing_state =
        preflight_existing_home_ownership_for_unpack(&layout, pass, &enrolled, &incoming_slots)?;
    let merged_log_outboxes = merge_group_log_outboxes_for_unpack(
        opts,
        &recovery_globals,
        &mls_state_path,
        &bundled_state,
        &verify_store,
        &bundled_group_files,
        existing_state.as_ref(),
    )?;

    // 3. Write durable restore-in-progress journal BEFORE publishing any file.
    let journal_bytes = format_unpack_journal(&enrolled, claim.state_generation, claim.pack_seq);
    atomic_write_0600_file(
        &layout.journal_path,
        "bba-unpack-journal",
        journal_bytes.as_bytes(),
        "bundle unpack journal",
    )?;

    // 4. Stage every entry into a sibling 0700 temp directory on the same filesystem and fsync.
    let stage_dir = layout
        .home_dir
        .join(format!(".bba-bundle-stage-{}", random_hex_16()?));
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
        let mut staged_merged_outboxes: BTreeSet<String> = BTreeSet::new();

        for (idx, entry) in payload.entries.iter().enumerate() {
            let staged_path = stage_dir.join(format!("slot-{idx:04}.bin"));
            let data: &[u8] = match &entry.slot {
                BundleSlotV1::GroupStoreFile(name) if name == BUNDLE_CLAIM_FILE_NAME => {
                    &sealed_claim_bytes
                }
                BundleSlotV1::GroupStoreFile(name)
                    if matches!(
                        classify_recognized_group_store_file(name),
                        Some(RecognizedGroupStoreFile::GroupLogOutbox(_))
                    ) =>
                {
                    let Some(merged) = merged_log_outboxes.get(name) else {
                        continue;
                    };
                    staged_merged_outboxes.insert(name.clone());
                    merged.as_slice()
                }
                _ => &entry.bytes,
            };
            write_new(&staged_path, data).map_err(|e| {
                CliError::local(ErrorCode::InternalError, format!("stage bundle entry: {e}"))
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
        // Also stage local-only waiting group log outboxes (groups present locally or in the
        // bundle whose bundle had no `.log-outbox.enc` slot) so Step 5 publishes them atomically
        // and never treats them as stale files.
        for (extra_idx, (name, merged_bytes)) in merged_log_outboxes
            .iter()
            .filter(|(name, _)| !staged_merged_outboxes.contains(*name))
            .enumerate()
        {
            let staged_path = stage_dir.join(format!("merged-outbox-{extra_idx:04}.bin"));
            write_new(&staged_path, merged_bytes).map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("stage merged group log outbox {name}: {e}"),
                )
            })?;
            staged_group_files.insert(name.clone(), staged_path);
        }
        sync_parent_dir(&stage_dir)?;

        // 5. Publish in fail-closed order using strict non-symlink `0o700` directory creation:
        //    (a) ensure `.groups/<dev_id>/` (0700, no symlinks, parent fsynced),
        //    (b) publish `bundle-claim.enc` FIRST + fsync `<dev_id>/`,
        //    (c) publish remaining `.groups/<dev_id>/*` + remove stale recognized group files
        //        (propagating unlink errors with journal intact) + fsync,
        //    (d) publish `mls-state.enc` + companion slots + remove stale absent companion slots,
        //    (e) remove staging dir + fsync `home_dir`.
        verify_store.ensure_device_dirs()?;
        let dev_dir = verify_store.device_dir().to_path_buf();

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
                let meta = std::fs::symlink_metadata(&p).map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("stat stale group file {}: {e}", p.display()),
                    )
                })?;
                if meta.file_type().is_file() && !meta.file_type().is_symlink() {
                    std::fs::remove_file(&p).map_err(|e| {
                        CliError::local(
                            ErrorCode::InternalError,
                            format!("remove stale group file {}: {e}", p.display()),
                        )
                    })?;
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

        for spec in &layout.companions {
            let staged_opt = staged_companions.remove(&spec.slot);
            if staged_opt.is_none() && spec.preserve_on_absent_unpack {
                continue;
            }
            let dest_path = &spec.path;
            let publish_op = || -> Result<(), String> {
                match staged_opt {
                    Some(staged_path) => {
                        if let Ok(m) = std::fs::symlink_metadata(dest_path)
                            && m.file_type().is_symlink()
                        {
                            return Err(format!(
                                "refusing to overwrite symlink {}",
                                dest_path.display()
                            ));
                        }
                        std::fs::rename(&staged_path, dest_path).map_err(|e| {
                            format!(
                                "publish {} -> {}: {e}",
                                staged_path.display(),
                                dest_path.display()
                            )
                        })
                    }
                    None => {
                        if let Ok(m) = std::fs::symlink_metadata(dest_path)
                            && m.file_type().is_file()
                            && !m.file_type().is_symlink()
                        {
                            std::fs::remove_file(dest_path).map_err(|e| {
                                format!("remove stale {}: {e}", dest_path.display())
                            })?;
                        }
                        Ok(())
                    }
                }
            };
            if spec.needs_file_lock {
                with_private_file_lock(dest_path, publish_op).internal_err()?;
            } else {
                publish_op().internal_err()?;
            }
        }

        let _ = std::fs::remove_dir_all(&stage_dir);
        sync_parent_dir(&layout.home_dir)?;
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
    std::fs::remove_file(&layout.journal_path).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!(
                "remove bundle unpack journal {}: {e}",
                layout.journal_path.display()
            ),
        )
    })?;
    sync_parent_dir(&layout.home_dir)?;

    let pending_resync_groups: Vec<String> =
        claim.resync_before_send_groups.iter().cloned().collect();
    let has_deferred_mls_housekeeping = claim.has_deferred_mls_housekeeping();

    if !skipped_optional_tags.is_empty() {
        let tag_list = skipped_optional_tags
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let noun = if skipped_optional_tags.len() == 1 {
            "slot"
        } else {
            "slots"
        };
        emit_bundle_warning(
            opts,
            &format!(
                "skipped {} unknown optional state bundle {noun} (tag {tag_list}); upgrade hgy to restore them",
                skipped_optional_tags.len()
            ),
            Some("bundle_skipped_optional_slots"),
        );
    }

    if opts.json_output {
        crate::print_json(&json!({
            "agent_id": enrolled.agent_id,
            "device_id": enrolled.device_id,
            "trusted_origin": enrolled.trusted_origin,
            "state_generation": claim.state_generation,
            "pack_seq": claim.pack_seq,
            "pending_resync_groups": pending_resync_groups,
            "has_deferred_mls_housekeeping": has_deferred_mls_housekeeping,
            "restored_entries": restored_entries,
        }))?;
    } else {
        println!(
            "Unpacked state bundle for {} ({}) at generation {}, pack_seq {} ({restored_entries} entries).",
            enrolled.agent_id, enrolled.device_id, claim.state_generation, claim.pack_seq
        );
        if has_deferred_mls_housekeeping {
            recovery_globals.warn_if_omitted(&mls_state_path);
            let sync_cmd =
                recovery_globals.format_cmd(&mls_state_path, "group sync-mls --bookkeeping-only");
            println!(
                "Next: run `{sync_cmd}` to flush deferred Welcome ACKs and staged KeyPackages."
            );
        }
    }
    Ok(())
}

/// Merge locally queued group-log outbox entries into the incoming bundle's outboxes under the
/// existing unpack locks, strictly BEFORE writing `.bba-bundle-unpack.in-progress`.
///
/// Order: the bundle's entries first, followed by local entries whose `entry_nonce` is absent
/// from the bundle, preserving each queue's FIFO order. Every verified non-empty local outbox
/// sealed under this device's key is preserved regardless of whether its group appears in either
/// `index.enc` (so repeated unpacks of a bundle older than a newly joined group, resumed unpacks
/// after `index.enc` publish, and recovered unindexed queues never lose entries; only `leave`,
/// `forget_group`, and `--wipe-local` remove a non-empty outbox). Merged queues up to
/// `MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES` (200) are sealed under `verify_store` (the bundle's key)
/// so Step 4–5 stage and publish them atomically. If a merged queue would exceed 200 entries,
/// unpack refuses before writing the journal and changes nothing on disk. An unreadable local
/// outbox emits a warning naming the group and never blocks unpack (and is still cleaned up as
/// stale if absent from the bundle).
fn merge_group_log_outboxes_for_unpack(
    opts: &GlobalOpts,
    recovery_globals: &StateRecoveryGlobals,
    mls_state_path: &Path,
    bundled_state: &LocalMlsStateV2,
    verify_store: &MlsGroupStore,
    bundled_group_files: &BTreeMap<String, &[u8]>,
    existing_state: Option<&LocalMlsStateV2>,
) -> Result<BTreeMap<String, Vec<u8>>, CliError> {
    let existing_store = existing_state
        .map(|state| MlsGroupStore::from_state(mls_state_path, state))
        .transpose()?;
    let keys_differ = existing_state
        .is_some_and(|state| state.external_store_key != bundled_state.external_store_key);

    let verify_outbox = verify_store.group_log_outbox();
    let existing_outbox = existing_store.as_ref().map(MlsGroupStore::group_log_outbox);

    let mut candidate_groups: BTreeSet<String> = BTreeSet::new();
    for name in bundled_group_files.keys() {
        if let Some(RecognizedGroupStoreFile::GroupLogOutbox(canon_grp)) =
            classify_recognized_group_store_file(name)
        {
            candidate_groups.insert(canon_grp);
        }
    }
    for canon_grp in verify_outbox.list_group_ids()? {
        candidate_groups.insert(canon_grp);
    }

    let mut merged_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for canon_grp in candidate_groups {
        let file_name = format!("{canon_grp}.log-outbox.enc");
        let bundled_entries: Vec<GroupLogOutboxEntry> =
            if let Some(raw) = bundled_group_files.get(&file_name) {
                let virtual_path = verify_store.device_dir().join(&file_name);
                verify_outbox
                    .open_raw(raw, &virtual_path, &canon_grp)
                    .map_err(|err| {
                        cli_err_with_hint(
                            ErrorCode::InvalidInput,
                            format!(
                                "bundled group log outbox `{file_name}` is invalid: {}",
                                err.message
                            ),
                            "bundle_corrupt",
                        )
                    })?
                    .entries
            } else {
                Vec::new()
            };

        let local_path = verify_store.device_dir().join(&file_name);
        let local_entries: Vec<GroupLogOutboxEntry> = if std::fs::symlink_metadata(&local_path)
            .is_err()
        {
            Vec::new()
        } else {
            let read_res = match existing_outbox.as_ref() {
                Some(local_store) => match local_store.read(&canon_grp) {
                    Ok(opt) => Ok(opt),
                    Err(first_err) if keys_differ => {
                        // After an interrupted unpack that already published group files under
                        // the bundle's key before publishing `mls-state.enc`, the on-disk
                        // outbox is already sealed under `verify_store`.
                        match verify_outbox.read(&canon_grp) {
                            Ok(opt) => Ok(opt),
                            Err(_) => Err(first_err),
                        }
                    }
                    Err(first_err) => Err(first_err),
                },
                None => verify_outbox.read(&canon_grp),
            };
            match read_res {
                Ok(Some(file)) => file.entries,
                Ok(None) => Vec::new(),
                Err(err) => {
                    emit_bundle_warning(
                        opts,
                        &format!(
                            "could not read local group log outbox for {canon_grp} during bundle unpack ({}); keeping only the bundle's entries",
                            err.message
                        ),
                        Some(HINT_GROUP_LOG_OUTBOX_CORRUPT),
                    );
                    Vec::new()
                }
            }
        };

        let mut merged = bundled_entries;
        let mut seen: BTreeSet<[u8; 16]> = merged.iter().map(|e| e.entry_nonce).collect();
        for entry in local_entries {
            if seen.insert(entry.entry_nonce) {
                merged.push(entry);
            }
        }
        if merged.len() > MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES {
            recovery_globals.warn_if_omitted(mls_state_path);
            let inbox_cmd = recovery_globals.format_cmd(mls_state_path, "inbox");
            let read_cmd = if crate::text_fence::is_safe_typed_id(IdKind::Channel, &canon_grp) {
                recovery_globals
                    .format_cmd(mls_state_path, &format!("group read {canon_grp} --unread"))
            } else {
                recovery_globals.format_cmd(mls_state_path, "group list")
            };
            let display_grp = crate::text_fence::plain_typed_id(IdKind::Channel, &canon_grp);
            return Err(cli_err_with_hint(
                ErrorCode::Conflict,
                format!(
                    "refusing unpack: merging local and bundled group log outboxes for {display_grp} would hold {} entries (maximum {MAX_GROUP_LOG_OUTBOX_MERGED_ENTRIES}); send waiting entries first with `{inbox_cmd}` or `{read_cmd}` before unpacking",
                    merged.len()
                ),
                HINT_GROUP_LOG_OUTBOX_FULL,
            ));
        }
        if !merged.is_empty() {
            let sealed = verify_outbox.seal_entries_bytes(&canon_grp, &merged)?;
            merged_files.insert(file_name, sealed);
        }
    }
    Ok(merged_files)
}
