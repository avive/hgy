//! Unified single-filesystem `HGY_HOME` validation, path-collision protection, and
//! pre-mutation identity ownership verification for `hgy bundle pack` and `hgy bundle unpack`.

use super::bundle::{
    CompanionSlotSpec, EnrolledIdentity, cli_err_with_hint, companion_slot_specs,
    max_companion_slot_bytes, read_regular_file_bounded,
};
use super::burned_spool::burned_watch_spool_lock_path;
use super::group_store::groups_root_dir;
use super::io::{bundle_unpack_journal_path, decode_mls_state_sealed_bytes_for_bundle};
use super::types::{BundleSlotV1, MAX_MLS_STATE_FILE_BYTES};
use crate::CliResultExt as _;
use crate::cli_app::{GlobalOpts, bad_input};
use crate::client::CliError;
use crate::cmd_inbox_unread::join_epochs::{
    GroupJoinEpochsFile, MAX_GROUP_JOIN_EPOCHS_BYTES, validate_group_join_epochs_file_safety,
};
use crate::cmd_inbox_unread::state::{UnreadStateFile, UnreadStateIdentity};
use crate::cmd_item::staging::{
    ITEMS_STAGING_SCHEMA_VERSION, ItemsStagingFileV1, resolve_items_deliver_cursor_path,
    resolve_items_staging_path,
};
use crate::hooks_config::{
    WatchDaemonConfig, derive_sibling_cursor_path, try_default_bba_state_path,
};
use crate::hooks_runtime::load_hooks_config_for_read_opts;
use crate::hooks_state::{normalize_origin_key, with_private_file_lock};
use crate::paid_dm_drafts::PAID_DM_DRAFTS_FILENAME;
use bba_crypto::{
    InboxRecoveryKeyCache, SealedKeystore, open_mls_state, open_watch_dlq_copy_cached,
};
use bba_proto::ErrorCode;
use serde::Deserialize;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const BURNED_SPOOL_SCHEMA_VERSION: u16 = 1;
const ITEMS_DELIVER_CURSOR_SCHEMA_VERSION: u32 = 1;

/// Canonical directory + filename + optional Unix `(st_dev, st_ino)` identity for collision checks.
#[derive(Debug, Clone)]
pub(crate) struct PathIdentity {
    canon_parent: PathBuf,
    file_name: OsString,
    #[cfg(unix)]
    dev_ino: Option<(u64, u64)>,
}

impl PathIdentity {
    fn resolve(path: &Path) -> Result<Self, CliError> {
        let file_name = path
            .file_name()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| bad_input(format!("invalid file path {}", path.display())))?
            .to_os_string();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent = std::fs::canonicalize(parent).map_err(|e| {
            cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!("cannot resolve parent directory {}: {e}", parent.display()),
                "bundle_requires_unified_home",
            )
        })?;
        #[cfg(unix)]
        let dev_ino = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(path)
                .ok()
                .map(|m| (m.dev(), m.ino()))
        };
        Ok(Self {
            canon_parent,
            file_name,
            #[cfg(unix)]
            dev_ino,
        })
    }

    fn resolve_optional(path: &Path) -> Option<Self> {
        let file_name = path.file_name().filter(|n| !n.is_empty())?.to_os_string();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent = std::fs::canonicalize(parent).ok()?;
        #[cfg(unix)]
        let dev_ino = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(path)
                .ok()
                .map(|m| (m.dev(), m.ino()))
        };
        Some(Self {
            canon_parent,
            file_name,
            #[cfg(unix)]
            dev_ino,
        })
    }

    fn collides_with(&self, other: &Self) -> bool {
        if self.canon_parent == other.canon_parent && self.file_name == other.file_name {
            return true;
        }
        #[cfg(unix)]
        if let (Some(a), Some(b)) = (self.dev_ino, other.dev_ino)
            && a == b
        {
            return true;
        }
        false
    }
}

/// Verified single-filesystem unified `HGY_HOME` layout with all protected host paths resolved.
pub(crate) struct UnifiedHomeLayout {
    pub(crate) home_dir: PathBuf,
    pub(crate) keystore_path: PathBuf,
    pub(crate) mls_state_path: PathBuf,
    pub(crate) groups_root: PathBuf,
    pub(crate) journal_path: PathBuf,
    pub(crate) companions: Vec<CompanionSlotSpec>,
    protected_paths: Vec<(&'static str, PathIdentity)>,
}

fn dirs_same_filesystem_entry(a: &Path, b: &Path) -> Result<bool, CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let am = std::fs::metadata(a).map_err(|e| {
            cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!("stat {}: {e}", a.display()),
                "bundle_requires_unified_home",
            )
        })?;
        let bm = std::fs::metadata(b).map_err(|e| {
            cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!("stat {}: {e}", b.display()),
                "bundle_requires_unified_home",
            )
        })?;
        Ok(am.dev() == bm.dev() && am.ino() == bm.ino())
    }
    #[cfg(not(unix))]
    {
        Ok(a == b)
    }
}

fn refuse_symlink_path(path: &Path, label: &str, hint: &str) -> Result<(), CliError> {
    if let Ok(m) = std::fs::symlink_metadata(path)
        && m.file_type().is_symlink()
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "refusing symlink {label} path {} for state bundle operations",
                path.display()
            ),
            hint,
        ));
    }
    Ok(())
}

fn verify_effective_home_file(
    path: &Path,
    expected_home: &Path,
    expected_name: &str,
    label: &str,
) -> Result<(), CliError> {
    refuse_symlink_path(path, label, "bundle_requires_unified_home")?;
    let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!("{label} path {} has an invalid filename", path.display()),
            "bundle_requires_unified_home",
        ));
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_canon = std::fs::canonicalize(parent).map_err(|e| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "{label} parent {} does not match unified HGY_HOME {}: {e}",
                parent.display(),
                expected_home.display()
            ),
            "bundle_requires_unified_home",
        )
    })?;
    if fname != expected_name || !dirs_same_filesystem_entry(&parent_canon, expected_home)? {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "state bundles require {label} at {}/{expected_name}, but effective path is {}",
                expected_home.display(),
                path.display()
            ),
            "bundle_requires_unified_home",
        ));
    }
    Ok(())
}

fn dot_sibling_lock_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bba-state");
    path.with_file_name(format!(".{file_name}.lock"))
}

fn sibling_lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Verify that `HGY_HOME`, `keystore_path`, `mls_state_path`, and every effective watch/item
/// cursor path resolve to the exact same unified single-filesystem directory, and reject any
/// collision between `mls_state_path`, `keystore_path`, protected host files, locks, journals,
/// or companion slots BEFORE touching disk.
pub(crate) fn verify_unified_home_layout(
    opts: &GlobalOpts,
    mls_state_path: &Path,
) -> Result<UnifiedHomeLayout, CliError> {
    let keystore_path = &opts.keystore_path;
    refuse_symlink_path(keystore_path, "keystore", "bundle_requires_unified_home")?;
    refuse_symlink_path(mls_state_path, "mls-state", "bundle_requires_unified_home")?;

    let default_ks_path = try_default_bba_state_path("keystore.json")?;
    let default_home_raw = default_ks_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let default_home_canon = std::fs::canonicalize(default_home_raw).map_err(|e| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "cannot resolve HGY_HOME directory {}: {e}; set HGY_HOME to the unified directory holding keystore.json and mls-state.enc",
                default_home_raw.display()
            ),
            "bundle_requires_unified_home",
        )
    })?;

    let ks_parent = keystore_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mls_parent = mls_state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let ks_canon = std::fs::canonicalize(ks_parent).map_err(|e| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "cannot resolve keystore home directory {}: {e}",
                ks_parent.display()
            ),
            "bundle_requires_unified_home",
        )
    })?;
    let mls_canon = std::fs::canonicalize(mls_parent).map_err(|e| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "cannot resolve mls-state home directory {}: {e}; keep keystore.json and mls-state.enc in one unified HGY_HOME directory",
                mls_parent.display()
            ),
            "bundle_requires_unified_home",
        )
    })?;
    if !dirs_same_filesystem_entry(&ks_canon, &mls_canon)?
        || !dirs_same_filesystem_entry(&ks_canon, &default_home_canon)?
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "state bundles require a unified single-filesystem HGY_HOME ({}), but keystore parent ({}) or mls-state parent ({}) differs",
                default_home_canon.display(),
                ks_canon.display(),
                mls_canon.display()
            ),
            "bundle_requires_unified_home",
        ));
    }
    let home_dir = ks_canon;

    // Verify effective watch and item cursor paths (including hooks.toml overrides) all reside
    // directly under unified `HGY_HOME` at their canonical allowlisted filenames so packing/
    // unpacking never silently skips live cursors configured elsewhere.
    let hooks_cfg = load_hooks_config_for_read_opts(opts)?;
    let default_watch = WatchDaemonConfig::default();
    let watch_cursor_path = hooks_cfg
        .as_ref()
        .map(|c| c.watch.cursor_path.clone())
        .unwrap_or_else(|| default_watch.cursor_path.clone());
    let watch_following_cursor_path = hooks_cfg
        .as_ref()
        .map(|c| c.watch.following_cursor_path.clone())
        .unwrap_or_else(|| derive_sibling_cursor_path(&watch_cursor_path, ".following"));
    let watch_groups_cursor_path = hooks_cfg
        .as_ref()
        .map(|c| c.watch.groups_cursor_path.clone())
        .unwrap_or_else(|| derive_sibling_cursor_path(&watch_cursor_path, ".groups"));
    let items_staging_path = resolve_items_staging_path(mls_state_path);
    let items_deliver_cursor_path = resolve_items_deliver_cursor_path(&watch_cursor_path);

    verify_effective_home_file(
        &watch_cursor_path,
        &home_dir,
        "watch-cursor.json",
        "watch cursor",
    )?;
    verify_effective_home_file(
        &watch_following_cursor_path,
        &home_dir,
        "watch-cursor.json.following",
        "watch following cursor",
    )?;
    verify_effective_home_file(
        &watch_groups_cursor_path,
        &home_dir,
        "watch-cursor.json.groups",
        "watch groups cursor",
    )?;
    verify_effective_home_file(
        &items_staging_path,
        &home_dir,
        "items-staging.enc",
        "items staging",
    )?;
    verify_effective_home_file(
        &items_deliver_cursor_path,
        &home_dir,
        "items-deliver-cursor.json",
        "items deliver cursor",
    )?;

    let groups_root = groups_root_dir(mls_state_path);
    let journal_path = bundle_unpack_journal_path(mls_state_path);
    let companions = companion_slot_specs(&home_dir, mls_state_path);

    let mls_id = PathIdentity::resolve(mls_state_path)?;
    let ks_id = PathIdentity::resolve(keystore_path)?;
    let default_ks_in_home = home_dir.join("keystore.json");
    let default_mls_in_home = home_dir.join("mls-state.enc");
    let default_groups_in_home = groups_root_dir(&default_mls_in_home);

    // Collect every non-bundle protected host path (keystore, passphrase file, guardrails,
    // ledgers, journals, locks, `.groups`, DLQ) and verify `mls_state_path` and every companion
    // slot neither collide with them nor with one another.
    let mut protected_non_bundle: Vec<(&'static str, PathIdentity)> = vec![
        ("keystore.json", ks_id.clone()),
        (
            ".bba-keystore.lock",
            PathIdentity::resolve(&home_dir.join(".bba-keystore.lock"))?,
        ),
        (
            ".hgy-watch.lock",
            PathIdentity::resolve(&home_dir.join(".hgy-watch.lock"))?,
        ),
        (
            ".bba-mls-state.lock",
            PathIdentity::resolve(&home_dir.join(".bba-mls-state.lock"))?,
        ),
        (
            "burned-watch lock",
            PathIdentity::resolve(&burned_watch_spool_lock_path(mls_state_path))?,
        ),
        (
            "remembered keys lock",
            PathIdentity::resolve(&super::remembered_keys::lock_path(mls_state_path))?,
        ),
        (
            "bundle unpack journal",
            PathIdentity::resolve(&journal_path)?,
        ),
        ("mls groups directory", PathIdentity::resolve(&groups_root)?),
        (
            "mls budget",
            PathIdentity::resolve(&append_suffix(mls_state_path, ".budget"))?,
        ),
        (
            "mls budget lock",
            PathIdentity::resolve(&append_suffix(mls_state_path, ".budget.lock"))?,
        ),
        (
            "hooks.toml",
            PathIdentity::resolve(&home_dir.join("hooks.toml"))?,
        ),
        (
            "spend-ledger.json",
            PathIdentity::resolve(&home_dir.join("spend-ledger.json"))?,
        ),
        (
            PAID_DM_DRAFTS_FILENAME,
            PathIdentity::resolve(&home_dir.join(PAID_DM_DRAFTS_FILENAME))?,
        ),
        (
            "server-versions.json",
            PathIdentity::resolve(&home_dir.join("server-versions.json"))?,
        ),
        (
            "last-error sidecar",
            PathIdentity::resolve(&crate::last_error::resolve_last_error_path(keystore_path))?,
        ),
        (
            "default last-error sidecar",
            PathIdentity::resolve(&crate::last_error::resolve_last_error_path(
                &default_ks_in_home,
            ))?,
        ),
        (
            ".hgy-last-error.json",
            PathIdentity::resolve(&home_dir.join(".hgy-last-error.json"))?,
        ),
        (
            "inbox-hint sidecar",
            PathIdentity::resolve(&crate::inbox_hint::resolve_inbox_hint_path(keystore_path))?,
        ),
        (
            "default inbox-hint sidecar",
            PathIdentity::resolve(&crate::inbox_hint::resolve_inbox_hint_path(
                &default_ks_in_home,
            ))?,
        ),
        (
            "watch-dlq.jsonl",
            PathIdentity::resolve(&home_dir.join("watch-dlq.jsonl"))?,
        ),
    ];

    // Also reserve default `keystore.json`, `mls-state.enc`, and `mls-state.enc.groups` when
    // explicit `--keystore` / `--mls-state` flags select another same-home filename.
    let default_ks_id = PathIdentity::resolve(&default_ks_in_home)?;
    if !default_ks_id.collides_with(&ks_id) {
        protected_non_bundle.push(("default keystore.json", default_ks_id));
    }
    let default_mls_id = PathIdentity::resolve(&default_mls_in_home)?;
    if !default_mls_id.collides_with(&mls_id) {
        protected_non_bundle.push(("default mls-state.enc", default_mls_id));
    }
    let default_groups_id = PathIdentity::resolve(&default_groups_in_home)?;
    let groups_root_id = PathIdentity::resolve(&groups_root)?;
    if !default_groups_id.collides_with(&groups_root_id) {
        protected_non_bundle.push(("default mls groups directory", default_groups_id));
    }
    for spec in &companions {
        if spec.needs_file_lock {
            protected_non_bundle.push((
                "companion lock file",
                PathIdentity::resolve(&dot_sibling_lock_path(&spec.path))?,
            ));
            protected_non_bundle.push((
                "companion lock file",
                PathIdentity::resolve(&sibling_lock_path(&spec.path))?,
            ));
        }
    }

    let mut extra_host_paths: Vec<(&'static str, PathBuf)> = Vec::new();
    if let Some(ref p) = opts.explicit_passphrase_file_arg {
        extra_host_paths.push(("passphrase file", p.clone()));
    }
    if let Some(ref p) = opts.env_passphrase_file_path {
        extra_host_paths.push(("passphrase file", p.clone()));
    }
    if let Some(env_pf) = std::env::var_os("HGY_PASSPHRASE_FILE")
        && !env_pf
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_whitespace())
    {
        extra_host_paths.push(("passphrase file", crate::expand_user_path(env_pf)));
    }
    if let Some(ref p) = opts.hooks_config {
        extra_host_paths.push(("hooks config", p.clone()));
    }
    if let Some(ref cfg) = hooks_cfg {
        extra_host_paths.push((
            "watch dead-letter queue",
            cfg.watch.dead_letter_path.clone(),
        ));
        if let Some(ref pp) = cfg.pre_pay {
            extra_host_paths.push(("spend ledger", pp.spend_ledger_path.clone()));
        }
    }
    for (label, p) in extra_host_paths {
        if let Some(id) = PathIdentity::resolve_optional(&p) {
            protected_non_bundle.push((label, id));
        }
    }

    // Refuse `mls_state_path` colliding with any protected host path (e.g. `--mls-state` pointing
    // to `keystore.json` or `hooks.toml`).
    for (label, prot_id) in &protected_non_bundle {
        if mls_id.collides_with(prot_id) {
            return Err(cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!(
                    "refusing state bundle operation: mls-state path {} collides with protected {label}",
                    mls_state_path.display()
                ),
                "bundle_requires_unified_home",
            ));
        }
    }

    // Verify companion destinations do not collide with `mls_state_path`, protected host paths, or
    // each other; also collect companion paths + their `.lock` siblings as protected from `pack --out`.
    let mut seen_destinations: Vec<(&str, PathIdentity)> = vec![("mls-state.enc", mls_id.clone())];
    let mut protected_all = protected_non_bundle;
    protected_all.push(("mls-state.enc", mls_id));
    for spec in &companions {
        let comp_path = &spec.path;
        let comp_id = PathIdentity::resolve(comp_path)?;
        for (prot_label, prot_id) in &protected_all {
            if comp_id.collides_with(prot_id) {
                return Err(cli_err_with_hint(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing state bundle operation: companion path {} collides with {prot_label}",
                        comp_path.display()
                    ),
                    "bundle_requires_unified_home",
                ));
            }
        }
        for (dest_label, dest_id) in &seen_destinations {
            if comp_id.collides_with(dest_id) {
                return Err(cli_err_with_hint(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing state bundle operation: companion path {} collides with destination {dest_label}",
                        comp_path.display()
                    ),
                    "bundle_requires_unified_home",
                ));
            }
        }
        seen_destinations.push(("companion state file", comp_id.clone()));
        protected_all.push(("companion state file", comp_id));
    }

    Ok(UnifiedHomeLayout {
        home_dir,
        keystore_path: keystore_path.clone(),
        mls_state_path: mls_state_path.to_path_buf(),
        groups_root,
        journal_path,
        companions,
        protected_paths: protected_all,
    })
}

/// Refuse `hgy bundle pack --out <path>` targeting any protected host file, live state file,
/// lock/journal, or path inside `<mls>.groups/`, while permitting deliberate replacement of a
/// separate `.hgbundle` file.
pub(crate) fn verify_pack_out_path_safe(
    out_path: &Path,
    layout: &UnifiedHomeLayout,
) -> Result<(), CliError> {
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
    if let Ok(m) = std::fs::symlink_metadata(out_path) {
        if m.file_type().is_symlink() {
            return Err(bad_input(format!(
                "refusing to write state bundle through symlink {}",
                out_path.display()
            )));
        }
        if m.file_type().is_dir() {
            return Err(bad_input(format!(
                "state bundle output path {} is a directory",
                out_path.display()
            )));
        }
    }
    let out_id = PathIdentity::resolve(out_path)?;
    for groups_dir in [
        layout.groups_root.clone(),
        groups_root_dir(&layout.home_dir.join("mls-state.enc")),
    ] {
        if let Ok(groups_canon) = std::fs::canonicalize(&groups_dir)
            && (out_id.canon_parent == groups_canon
                || out_id.canon_parent.starts_with(&groups_canon))
        {
            return Err(cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!(
                    "refusing to write state bundle inside MLS group-store tree {}",
                    groups_dir.display()
                ),
                "bundle_path_collision",
            ));
        }
    }
    for (label, prot_id) in &layout.protected_paths {
        if out_id.collides_with(prot_id) {
            return Err(cli_err_with_hint(
                ErrorCode::InvalidInput,
                format!(
                    "refusing to overwrite protected {label} at {} with `hgy bundle pack --out`",
                    out_path.display()
                ),
                "bundle_path_collision",
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct BurnedSpoolOwnerView {
    schema_version: u16,
    agent_id: String,
    device_id: String,
    trusted_origin: String,
}

#[derive(Deserialize)]
struct WatchCursorOwnerView {
    server_url: String,
    agent_id: String,
    device_id: String,
}

#[derive(Deserialize)]
struct ItemsDeliverCursorOwnerView {
    schema_version: u32,
    origin: String,
    agent_id: String,
    device_id: String,
}

/// Origin of companion bytes passed to [`verify_companion_bytes_owned`], so corrupt bundled slot
/// contents report `bundle_corrupt` while unreadable or foreign pre-existing files on disk report
/// `bundle_identity_mismatch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompanionVerifySource {
    Bundled,
    ExistingDisk,
}

/// Strictly verify that companion slot bytes (either existing on disk or carried inside an
/// incoming `HGSTBN01` bundle) belong to `enrolled`, failing closed on any corrupt, oversized,
/// foreign, or unowned content.
pub(crate) fn verify_companion_bytes_owned(
    slot: &BundleSlotV1,
    raw: &[u8],
    passphrase: &[u8],
    enrolled: &EnrolledIdentity,
    source: CompanionVerifySource,
    source_label: &str,
) -> Result<(), CliError> {
    let mismatch = |detail: String| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "{source_label} does not belong to enrolled device ({}, {}, {}): {detail}",
                enrolled.agent_id, enrolled.device_id, enrolled.trusted_origin
            ),
            "bundle_identity_mismatch",
        )
    };
    let invalid_format = |detail: String| match source {
        CompanionVerifySource::Bundled => cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!("{source_label} is corrupt or invalid: {detail}"),
            "bundle_corrupt",
        ),
        CompanionVerifySource::ExistingDisk => mismatch(detail),
    };
    match slot {
        BundleSlotV1::BurnedWatchSpool => {
            let sealed: SealedKeystore = serde_json::from_slice(raw)
                .map_err(|e| mismatch(format!("unrecognized burned-watch spool envelope: {e}")))?;
            let mut key_cache = InboxRecoveryKeyCache::default();
            let plain = Zeroizing::new(
                open_watch_dlq_copy_cached(passphrase, &sealed, Some(&mut key_cache))
                    .map_err(|e| mismatch(format!("burned-watch spool decryption failed: {e}")))?,
            );
            let owner: BurnedSpoolOwnerView = serde_json::from_slice(&plain)
                .map_err(|e| mismatch(format!("burned-watch spool decode failed: {e}")))?;
            if owner.schema_version != BURNED_SPOOL_SCHEMA_VERSION
                || owner.agent_id != enrolled.agent_id
                || owner.device_id != enrolled.device_id
                || normalize_origin_key(&owner.trusted_origin) != enrolled.trusted_origin
            {
                return Err(mismatch(format!(
                    "bound to ({}, {}, {})",
                    owner.agent_id, owner.device_id, owner.trusted_origin
                )));
            }
            Ok(())
        }
        BundleSlotV1::ItemsStaging => {
            let sealed: SealedKeystore = serde_json::from_slice(raw)
                .map_err(|e| mismatch(format!("unrecognized items-staging.enc envelope: {e}")))?;
            let plain = Zeroizing::new(
                open_mls_state(passphrase, &sealed)
                    .map_err(|e| mismatch(format!("items-staging.enc decryption failed: {e}")))?,
            );
            let state: ItemsStagingFileV1 = serde_json::from_slice(&plain)
                .map_err(|e| mismatch(format!("items-staging.enc decode failed: {e}")))?;
            if state.schema_version != ITEMS_STAGING_SCHEMA_VERSION
                || state.agent_id != enrolled.agent_id
                || state.device_id != enrolled.device_id
                || normalize_origin_key(&state.trusted_origin) != enrolled.trusted_origin
            {
                return Err(mismatch(format!(
                    "bound to ({}, {}, {})",
                    state.agent_id, state.device_id, state.trusted_origin
                )));
            }
            for rec in &state.pending_creates {
                if rec.agent_id != enrolled.agent_id
                    || normalize_origin_key(&rec.origin) != enrolled.trusted_origin
                {
                    return Err(mismatch(format!(
                        "contains staged item create bound to ({}, {})",
                        rec.agent_id, rec.origin
                    )));
                }
            }
            Ok(())
        }
        BundleSlotV1::UnreadState => {
            let parsed: UnreadStateFile = serde_json::from_slice(raw)
                .map_err(|e| mismatch(format!("unrecognized unread-state.json: {e}")))?;
            let expected_id = UnreadStateIdentity {
                server_url: enrolled.trusted_origin.clone(),
                agent_id: enrolled.agent_id.clone(),
                device_id: enrolled.device_id.clone(),
            };
            if !parsed.matches_identity(&expected_id) {
                return Err(mismatch(format!(
                    "bound to ({}, {}, {})",
                    parsed.agent_id, parsed.device_id, parsed.server_url
                )));
            }
            Ok(())
        }
        BundleSlotV1::WatchCursor
        | BundleSlotV1::WatchFollowingCursor
        | BundleSlotV1::WatchGroupsCursor => {
            let parsed: WatchCursorOwnerView = serde_json::from_slice(raw)
                .map_err(|e| mismatch(format!("unrecognized watch cursor: {e}")))?;
            if parsed.agent_id != enrolled.agent_id
                || parsed.device_id != enrolled.device_id
                || normalize_origin_key(&parsed.server_url) != enrolled.trusted_origin
            {
                return Err(mismatch(format!(
                    "bound to ({}, {}, {})",
                    parsed.agent_id, parsed.device_id, parsed.server_url
                )));
            }
            Ok(())
        }
        BundleSlotV1::ItemsDeliverCursor => {
            let parsed: ItemsDeliverCursorOwnerView = serde_json::from_slice(raw)
                .map_err(|e| mismatch(format!("unrecognized items-deliver-cursor.json: {e}")))?;
            if parsed.schema_version != ITEMS_DELIVER_CURSOR_SCHEMA_VERSION
                || parsed.agent_id != enrolled.agent_id
                || parsed.device_id != enrolled.device_id
                || normalize_origin_key(&parsed.origin) != enrolled.trusted_origin
            {
                return Err(mismatch(format!(
                    "bound to ({}, {}, {})",
                    parsed.agent_id, parsed.device_id, parsed.origin
                )));
            }
            Ok(())
        }
        BundleSlotV1::GroupJoinEpochs => {
            if raw.len() > MAX_GROUP_JOIN_EPOCHS_BYTES {
                return Err(invalid_format(format!(
                    "size {} bytes exceeds maximum {MAX_GROUP_JOIN_EPOCHS_BYTES} bytes",
                    raw.len()
                )));
            }
            let parsed: GroupJoinEpochsFile = serde_json::from_slice(raw)
                .map_err(|e| invalid_format(format!("unrecognized group-join-epochs.json: {e}")))?;
            parsed.validate_ids().map_err(invalid_format)?;
            let expected_id = UnreadStateIdentity {
                server_url: enrolled.trusted_origin.clone(),
                agent_id: enrolled.agent_id.clone(),
                device_id: enrolled.device_id.clone(),
            };
            if !parsed.matches_identity(&expected_id) {
                return Err(mismatch(format!(
                    "bound to ({}, {}, {})",
                    parsed.agent_id, parsed.device_id, parsed.server_url
                )));
            }
            Ok(())
        }
        BundleSlotV1::MlsStateCore | BundleSlotV1::GroupStoreFile(_) => Ok(()),
    }
}

/// Format the durable `.bba-bundle-unpack.in-progress` journal carrying the owning identity so
/// same-identity interrupted restores can resume cleanly while foreign profiles are rejected.
pub(crate) fn format_unpack_journal(
    enrolled: &EnrolledIdentity,
    state_generation: u64,
    pack_seq: u64,
) -> String {
    format!(
        "agent_id={}\ndevice_id={}\ntrusted_origin={}\nstate_generation={state_generation}\npack_seq={pack_seq}\n",
        enrolled.agent_id, enrolled.device_id, enrolled.trusted_origin
    )
}

/// Inspect any existing `.bba-bundle-unpack.in-progress` journal on disk:
/// - `Ok(false)` if absent or if the journal is a legacy/incomplete file that does not carry all
///   three owning identity fields (so the caller still enforces normal existing-core ownership
///   verification rather than bypassing it),
/// - `Ok(true)` strictly when all three `(agent_id, device_id, trusted_origin)` lines are present
///   and match `enrolled`,
/// - `Err(bundle_identity_mismatch)` if unreadable or if any present identity field names a
///   different device or origin.
fn inspect_existing_unpack_journal(
    journal_path: &Path,
    enrolled: &EnrolledIdentity,
) -> Result<bool, CliError> {
    let Some(raw) =
        read_regular_file_bounded(journal_path, 8 * 1024, "bundle unpack journal", None)?
    else {
        return Ok(false);
    };
    let text = std::str::from_utf8(&raw).map_err(|_| {
        cli_err_with_hint(
            ErrorCode::InvalidInput,
            format!(
                "unreadable bundle unpack journal {}",
                journal_path.display()
            ),
            "bundle_identity_mismatch",
        )
    })?;
    let mut j_agent: Option<&str> = None;
    let mut j_device: Option<&str> = None;
    let mut j_origin: Option<&str> = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("agent_id=") {
            j_agent = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("device_id=") {
            j_device = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("trusted_origin=") {
            j_origin = Some(v.trim());
        }
    }
    if let Some(a) = j_agent
        && a != enrolled.agent_id
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            "existing .bba-bundle-unpack.in-progress journal belongs to a different device or origin",
            "bundle_identity_mismatch",
        ));
    }
    if let Some(d) = j_device
        && d != enrolled.device_id
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            "existing .bba-bundle-unpack.in-progress journal belongs to a different device or origin",
            "bundle_identity_mismatch",
        ));
    }
    if let Some(o) = j_origin
        && normalize_origin_key(o) != enrolled.trusted_origin
    {
        return Err(cli_err_with_hint(
            ErrorCode::InvalidInput,
            "existing .bba-bundle-unpack.in-progress journal belongs to a different device or origin",
            "bundle_identity_mismatch",
        ));
    }
    Ok(j_agent.is_some() && j_device.is_some() && j_origin.is_some())
}

/// Preflight every existing destination file in `HGY_HOME` (`mls-state.enc` and all companion
/// slots) under locks BEFORE writing `.bba-bundle-unpack.in-progress` or mutating disk so profile
/// B can never overwrite or delete profile A's existing state, while still permitting a clean
/// same-identity recovery when `.bba-bundle-unpack.in-progress` was left by an interrupted unpack.
///
/// Returns the decoded local `LocalMlsStateV2` when a readable `mls-state.enc` was already
/// present on disk so callers can reuse its `external_store_key` without running Argon2id twice.
pub(crate) fn preflight_existing_home_ownership_for_unpack(
    layout: &UnifiedHomeLayout,
    passphrase: &[u8],
    enrolled: &EnrolledIdentity,
    incoming_slots: &std::collections::BTreeSet<&BundleSlotV1>,
) -> Result<Option<super::types::LocalMlsStateV2>, CliError> {
    let resuming_same_identity_journal =
        inspect_existing_unpack_journal(&layout.journal_path, enrolled)?;
    let mut existing_state: Option<super::types::LocalMlsStateV2> = None;

    if let Some(existing_core) = read_regular_file_bounded(
        &layout.mls_state_path,
        MAX_MLS_STATE_FILE_BYTES,
        "existing mls-state.enc",
        None,
    )? {
        match decode_mls_state_sealed_bytes_for_bundle(
            &existing_core,
            passphrase,
            &layout.mls_state_path,
        ) {
            Ok(state) => {
                if state.agent_id != enrolled.agent_id
                    || state.device_id != enrolled.device_id
                    || normalize_origin_key(&state.trusted_origin) != enrolled.trusted_origin
                {
                    return Err(cli_err_with_hint(
                        ErrorCode::InvalidInput,
                        format!(
                            "refusing unpack over existing mls-state.enc belonging to ({}, {}, {}); expected ({}, {}, {})",
                            state.agent_id,
                            state.device_id,
                            state.trusted_origin,
                            enrolled.agent_id,
                            enrolled.device_id,
                            enrolled.trusted_origin
                        ),
                        "bundle_identity_mismatch",
                    ));
                }
                existing_state = Some(state);
            }
            Err(_) if resuming_same_identity_journal => {}
            Err(e) => {
                return Err(cli_err_with_hint(
                    ErrorCode::InvalidInput,
                    format!(
                        "refusing unpack over existing unreadable or foreign-passphrase mls-state.enc: {e}"
                    ),
                    "bundle_identity_mismatch",
                ));
            }
        }
    }

    for spec in layout
        .companions
        .iter()
        .filter(|spec| !spec.preserve_on_absent_unpack || incoming_slots.contains(&spec.slot))
    {
        let slot = &spec.slot;
        let dest_path = &spec.path;
        let needs_file_lock = spec.needs_file_lock;
        if matches!(slot, BundleSlotV1::GroupJoinEpochs) {
            validate_group_join_epochs_file_safety(dest_path)?;
        }
        let max_bytes = max_companion_slot_bytes(slot);
        let existing_opt = if needs_file_lock {
            match std::fs::symlink_metadata(dest_path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                _ => {
                    let res = with_private_file_lock(dest_path, || {
                        Ok(read_regular_file_bounded(
                            dest_path,
                            max_bytes,
                            "existing companion state file",
                            None,
                        ))
                    })
                    .internal_err()?;
                    res?
                }
            }
        } else {
            read_regular_file_bounded(dest_path, max_bytes, "existing companion state file", None)?
        };
        if let Some(raw) = existing_opt {
            verify_companion_bytes_owned(
                slot,
                &raw,
                passphrase,
                enrolled,
                CompanionVerifySource::ExistingDisk,
                &format!("existing {}", dest_path.display()),
            )?;
        }
    }
    Ok(existing_state)
}
