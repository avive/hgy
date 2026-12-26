//! What `hgy init` does with an account from before hg 0.1.21: it moves the account's local files
//! into `before-0.1.21/` in the keystore's folder, and deletes nothing.
//!
//! hg 0.1.21 started with an empty store, so the server knows no such account, and its local state
//! fits no new one. The hooks file, the passphrase file and the spend ledger stay where they are,
//! because they belong to the agent's owner.

use crate::client::CliError;
use crate::cmd_account_wipe::AccountStatePaths;
use crate::cmd_inbox_unread::join_epochs::resolve_group_join_epochs_path;
use crate::cmd_inbox_unread::state::resolve_unread_state_path;
use crate::cmd_item::staging::{resolve_items_deliver_cursor_path, resolve_items_staging_path};
use crate::hooks_state::{ensure_private_parent_dir_shared, watch_dlq_seal_state_path};
use crate::keystore::{
    account_from_before_0121, acquire_keystore_lock_guard, folder_for_files_from_before_0121,
};
use crate::mls_state::{burned_watch_spool_path, groups_root_dir};
use crate::private_file::sync_dir;
use crate::{GlobalOpts, keystore_err};
use std::path::{Path, PathBuf};

/// The names that the docs give a Root backup beside the keystore.
const ROOT_BACKUP_NAMES: [&str; 2] = ["root-backup.hex", "root-backup.p7"];

/// What `hgy init` moved aside.
#[derive(Debug)]
pub(crate) struct MovedAside {
    /// The old account, as `@name (agt_…)`.
    pub(crate) account: String,
    pub(crate) folder: PathBuf,
    /// Where the Root backups of the old account are now.
    pub(crate) root_backups: Vec<PathBuf>,
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Every file and folder with local state of the account in this run's keystore, without the
/// keystore itself.
fn state_paths(opts: &GlobalOpts) -> Result<Vec<PathBuf>, CliError> {
    let keystore = &opts.keystore_path;
    let state = AccountStatePaths::of(opts)?;
    let (inbox_recovery, _) = crate::inbox_recovery::resolve_inbox_recovery_paths(keystore);
    Ok(vec![
        groups_root_dir(&state.mls_state),
        burned_watch_spool_path(&state.mls_state),
        crate::mls_read_budget::budget_ledger_path(&state.mls_state),
        resolve_items_staging_path(&state.mls_state),
        state.mls_state,
        inbox_recovery,
        crate::pay_quotes::resolve_pay_quotes_path(keystore),
        crate::last_error::resolve_last_error_path(keystore),
        resolve_unread_state_path(keystore)?,
        resolve_group_join_epochs_path(keystore)?,
        resolve_items_deliver_cursor_path(&state.watch_cursor),
        state.watch_cursor,
        state.watch_following_cursor,
        state.watch_groups_cursor,
        state.watch_wake_cursor,
        watch_dlq_seal_state_path(&state.watch_dlq),
        state.watch_dlq,
    ])
}

/// Make the folder for the old files, readable by its owner alone. The owner may have made it before,
/// as the docs say for a Root backup that lies elsewhere, and `mkdir` gives it a wider mode.
fn prepare_folder(folder: &Path) -> Result<(), CliError> {
    let made_before = std::fs::symlink_metadata(folder).is_ok_and(|meta| meta.is_dir());
    if made_before {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| keystore_err(format!("make {} private: {e}", folder.display())))?;
        }
    }
    ensure_private_parent_dir_shared(folder, "old account")
}

/// Move `from`, when it exists, into `folder`: under its own name, or under the first free one
/// (`keystore.json.2`) when an earlier move left a file there.
fn move_into(folder: &Path, from: &Path) -> Result<Option<PathBuf>, CliError> {
    let Some(name) = from.file_name().filter(|_| exists(from)) else {
        return Ok(None);
    };
    let mut to = folder.join(name);
    let mut n = 1u32;
    while exists(&to) {
        n += 1;
        let mut numbered = name.to_os_string();
        numbered.push(format!(".{n}"));
        to = folder.join(numbered);
    }
    std::fs::rename(from, &to).map_err(|e| {
        keystore_err(format!(
            "hgy could not move {} to {}: {e}. Nothing was deleted. When this is solved, run `hgy init` again: it moves the rest",
            from.display(),
            to.display()
        ))
    })?;
    Ok(Some(to))
}

/// Move the files of an account from before hg 0.1.21 aside, when this run's keystore is of one and
/// `passphrase` opens it. Any other keystore, or none, is left as it is, for `hgy init` to judge.
///
/// `new_root_backup` is the path where this `hgy init` will write the new account's Root backup. A
/// file that is there and isn't moved stops the command before anything has moved, because `hgy`
/// never writes over a Root backup.
///
/// The keystore moves last. While it is in place, the next `hgy init` finishes a move that stopped.
pub(crate) fn move_aside(
    opts: &GlobalOpts,
    passphrase: &[u8],
    new_root_backup: Option<&Path>,
) -> Result<Option<MovedAside>, CliError> {
    let keystore = &opts.keystore_path;
    if !exists(keystore) {
        return Ok(None);
    }
    let lock = acquire_keystore_lock_guard(keystore).map_err(keystore_err)?;
    let Some(account) = account_from_before_0121(keystore, passphrase, &lock) else {
        return Ok(None);
    };
    let old_root_backups = ROOT_BACKUP_NAMES.map(|name| keystore.with_file_name(name));
    if let Some(backup) = new_root_backup.filter(|b| exists(b))
        && !old_root_backups.iter().any(|old| old == backup)
    {
        return Err(keystore_err(format!(
            "a file already exists at {}, and hgy never writes over a Root backup. Move that file away or give `--root-backup-file` another path, then run this again. Nothing was moved yet",
            backup.display()
        )));
    }
    let state = state_paths(opts)?;
    let folder = folder_for_files_from_before_0121(keystore);
    prepare_folder(&folder)?;
    for path in &state {
        move_into(&folder, path)?;
    }
    let mut root_backups = Vec::new();
    for backup in &old_root_backups {
        root_backups.extend(move_into(&folder, backup)?);
    }
    move_into(&folder, keystore)?;
    sync_dir(&folder).map_err(|e| keystore_err(e.to_string()))?;
    Ok(Some(MovedAside {
        account,
        folder,
        root_backups,
    }))
}
