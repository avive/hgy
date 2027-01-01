//! What `hgy init` does with an account from before hg 0.1.21: it moves the account's local files
//! into `before-0.1.21/` in the keystore's folder, and deletes nothing.
//!
//! hg 0.1.21 started with an empty store, so the server knows no such account, and its local state
//! fits no new one. The hooks file, the passphrase file and the spend ledger stay where they are,
//! because they belong to the agent's owner.
//!
//! Two agents can share a folder. Then the group state, the Root backup or the watch files that lie
//! there can be the other agent's, which may have started again already. So `hgy` first tells whose
//! each file is, and moves only what belongs to the account of this keystore.

use crate::client::CliError;
use crate::cmd_account_wipe::AccountStatePaths;
use crate::cmd_inbox_unread::join_epochs::resolve_group_join_epochs_path;
use crate::cmd_inbox_unread::state::resolve_unread_state_path;
use crate::cmd_item::staging::{resolve_items_deliver_cursor_path, resolve_items_staging_path};
use crate::hooks_state::{
    ensure_private_parent_dir_shared, normalize_origin_key, read_private_regular_file,
    watch_dlq_owners, watch_dlq_seal_state_path,
};
use crate::keystore::{
    LocalKeystoreState, MAX_KEYSTORE_FILE_BYTES, account_from_before_0121,
    acquire_keystore_lock_guard, folder_for_files_from_before_0121, read_root_backup_hex_file,
};
use crate::mls_state::{
    MAX_MLS_STATE_FILE_BYTES, burned_watch_spool_path, decode_mls_state_plain, groups_root_dir,
};
use crate::paid_dm_drafts::resolve_paid_dm_drafts_path;
use crate::private_file::sync_dir;
use crate::{GlobalOpts, keystore_err};
use bba_crypto::{RootIdentity, SealedKeystore, open_mls_state};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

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
    /// Files that stay where they are, because they are another agent's or can be.
    pub(crate) left_in_place: Vec<PathBuf>,
}

/// Whose a file is. When a file names several owners, the last one in this order counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    OldAccount,
    Unknown,
    Another,
}

/// The owner as the JSON of a state file names it.
#[derive(Deserialize)]
struct NamedOwner {
    #[serde(alias = "origin", alias = "trusted_origin")]
    server_url: String,
    agent_id: String,
    device_id: String,
}

/// The account that `hgy init` moves aside, and the passphrase that opens its sealed files.
struct OldAccount<'a> {
    keystore: &'a LocalKeystoreState,
    passphrase: &'a [u8],
}

impl OldAccount<'_> {
    /// Rows of the callback queue belong to an agent, so they have no `device_id` here.
    fn is(&self, server_url: &str, agent_id: &str, device_id: Option<&str>) -> Owner {
        let same_server = self
            .keystore
            .trusted_origin_str()
            .is_none_or(|own| normalize_origin_key(own) == normalize_origin_key(server_url));
        let same_agent = self.keystore.agent_id.as_deref() == Some(agent_id);
        let same_device =
            device_id.is_none_or(|device| self.keystore.device_id.as_deref() == Some(device));
        if same_server && same_agent && same_device {
            Owner::OldAccount
        } else {
            Owner::Another
        }
    }

    fn of_json(&self, bytes: &[u8]) -> Owner {
        serde_json::from_slice::<NamedOwner>(bytes).map_or(Owner::Unknown, |named| {
            self.is(&named.server_url, &named.agent_id, Some(&named.device_id))
        })
    }

    fn of_json_file(&self, path: &Path) -> Owner {
        read_state_file(path).map_or(Owner::Unknown, |raw| self.of_json(&raw))
    }

    fn of_sealed_file(&self, path: &Path, owner_in: impl FnOnce(&[u8]) -> Owner) -> Owner {
        read_state_file(path)
            .and_then(|raw| serde_json::from_slice::<SealedKeystore>(&raw).ok())
            .and_then(|sealed| open_mls_state(self.passphrase, &sealed).ok())
            .map(Zeroizing::new)
            .map_or(Owner::Unknown, |plain| owner_in(&plain))
    }

    /// A Root backup is this account's when it has the seed of the keystore's Root key. An encrypted
    /// backup can't be compared, and a keystore of `--device-only` holds nothing to compare it with.
    fn of_root_backup(&self, path: &Path) -> Owner {
        let own = self.keystore.root_pubkey().or_else(|| {
            let root = self.keystore.root_identity().ok()?;
            Some(root.public_key_bytes().to_vec())
        });
        let in_file = read_root_backup_hex_file(path, "Root backup")
            .ok()
            .and_then(|seed| RootIdentity::from_seed(*seed).ok());
        match (own, in_file) {
            (Some(own), Some(root)) if root.public_key_bytes() == own => Owner::OldAccount,
            (Some(_), Some(_)) => Owner::Another,
            _ => Owner::Unknown,
        }
    }

    fn of_mls_state(&self, path: &Path) -> Owner {
        self.of_sealed_file(path, |plain| {
            decode_mls_state_plain(path, plain).map_or(Owner::Unknown, |state| {
                self.is(
                    &state.trusted_origin,
                    &state.agent_id,
                    Some(&state.device_id),
                )
            })
        })
    }

    fn of_callback_queue(&self, path: &Path) -> Owner {
        watch_dlq_owners(path)
            .into_iter()
            .map(|named| {
                named.map_or(Owner::Unknown, |(server, agent)| {
                    self.is(&server, &agent, None)
                })
            })
            .max()
            .unwrap_or(Owner::Unknown)
    }
}

fn read_state_file(path: &Path) -> Option<Vec<u8>> {
    let max = usize::try_from(MAX_MLS_STATE_FILE_BYTES).ok()?;
    read_private_regular_file(path, "state file", max)
        .ok()
        .flatten()
}

/// The real folder of `path`, so that two spellings of one folder are equal.
fn folder_of(path: &Path) -> Option<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::canonicalize(parent).ok()
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Whether the keystore of another agent lies beside `keystore`. A keystore that `hgy init --force`
/// replaced doesn't count: it has this one's name and a suffix.
fn shares_its_folder(keystore: &Path) -> bool {
    let (Some(folder), Some(own_name)) = (folder_of(keystore), keystore.file_name()) else {
        return false;
    };
    let max = usize::try_from(MAX_KEYSTORE_FILE_BYTES).unwrap_or(usize::MAX);
    std::fs::read_dir(folder).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let path = entry.path();
            let own = entry
                .file_name()
                .as_encoded_bytes()
                .strip_prefix(own_name.as_encoded_bytes())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"."));
            // Sealed state files have the same form as a keystore, and all end in `.enc`.
            !own && path.extension().is_none_or(|kind| kind != "enc")
                && read_private_regular_file(&path, "keystore", max)
                    .ok()
                    .flatten()
                    .is_some_and(|raw| serde_json::from_slice::<SealedKeystore>(&raw).is_ok())
        })
    })
}

/// Files that work only together, and whose they are.
struct Files {
    owner: Owner,
    paths: Vec<PathBuf>,
    /// An agent whose group state or Root backup goes missing loses its groups or its account, so
    /// `hgy` never guesses whose these are.
    never_guessed: bool,
}

/// The files that this run's keystore works with, apart from the keystore itself, as far as they
/// exist.
fn files_of_this_run(opts: &GlobalOpts, account: &OldAccount<'_>) -> Result<Vec<Files>, CliError> {
    let keystore = &opts.keystore_path;
    let state = AccountStatePaths::of(opts)?;
    let (inbox_recovery, _) = crate::inbox_recovery::resolve_inbox_recovery_paths(keystore);
    let mut all = vec![
        Files {
            owner: account.of_mls_state(&state.mls_state),
            paths: vec![
                groups_root_dir(&state.mls_state),
                burned_watch_spool_path(&state.mls_state),
                crate::mls_read_budget::budget_ledger_path(&state.mls_state),
                state.mls_state.clone(),
            ],
            never_guessed: true,
        },
        Files {
            owner: account.of_callback_queue(&state.watch_dlq),
            paths: vec![watch_dlq_seal_state_path(&state.watch_dlq), state.watch_dlq],
            never_guessed: false,
        },
        // Their names come from the keystore's, so no other agent has them.
        Files {
            owner: Owner::OldAccount,
            paths: vec![
                inbox_recovery,
                crate::pay_quotes::resolve_pay_quotes_path(keystore),
                crate::join_commitments::resolve_join_commitments_path(keystore),
                crate::last_error::resolve_last_error_path(keystore),
            ],
            never_guessed: false,
        },
    ];
    let staging = resolve_items_staging_path(&state.mls_state);
    all.push(Files {
        owner: account.of_sealed_file(&staging, |plain| account.of_json(plain)),
        paths: vec![staging],
        never_guessed: false,
    });
    let paid_drafts = resolve_paid_dm_drafts_path(&state.mls_state);
    all.push(Files {
        owner: account.of_sealed_file(&paid_drafts, |plain| account.of_json(plain)),
        paths: vec![paid_drafts],
        never_guessed: false,
    });
    for path in [
        resolve_unread_state_path(keystore)?,
        resolve_group_join_epochs_path(keystore)?,
        resolve_items_deliver_cursor_path(&state.watch_cursor),
        state.watch_cursor,
        state.watch_following_cursor,
        state.watch_groups_cursor,
        state.watch_wake_cursor,
    ] {
        all.push(Files {
            owner: account.of_json_file(&path),
            paths: vec![path],
            never_guessed: false,
        });
    }
    for path in root_backups_beside(keystore) {
        all.push(Files {
            owner: account.of_root_backup(&path),
            paths: vec![path],
            never_guessed: true,
        });
    }
    for files in &mut all {
        files.paths.retain(|path| exists(path));
    }
    all.retain(|files| !files.paths.is_empty());
    Ok(all)
}

fn root_backups_beside(keystore: &Path) -> [PathBuf; 2] {
    ROOT_BACKUP_NAMES.map(|name| keystore.with_file_name(name))
}

/// A folder for this agent alone, beside the one that it shares: `~/.hgy-name` for `~/.hgy`.
fn folder_of_its_own(keystore: &Path, old: &LocalKeystoreState) -> PathBuf {
    let shared = folder_of(keystore).unwrap_or_default();
    let agent = old.username.as_ref().or(old.agent_id.as_ref());
    let mut name = shared.file_name().unwrap_or_default().to_os_string();
    name.push("-");
    name.push(agent.map_or("agent", String::as_str));
    shared.with_file_name(name)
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
fn move_into(opts: &GlobalOpts, folder: &Path, from: &Path) -> Result<Option<PathBuf>, CliError> {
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
        let cmd_globals =
            crate::cmd_doctor::SafeCommandGlobalsInput::from_opts(opts).resolve_blocking();
        cmd_globals.warn_if_omitted();
        let init_cmd = cmd_globals.format_cmd("init");
        keystore_err(format!(
            "hgy could not move {} to {}: {e}. Nothing was deleted. When this is solved, run `{init_cmd}` again: it moves the rest",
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
/// What is another agent's stays. A file that doesn't say whose it is belongs to this account when it
/// lies in the keystore's folder and no other keystore does. Otherwise it stays too, and the command
/// stops when it is the group state or a Root backup. `init_in` writes the command that starts this
/// agent in a folder of its own.
///
/// The keystore moves last. While it is in place, the next `hgy init` finishes a move that stopped.
pub(crate) fn move_aside(
    opts: &GlobalOpts,
    passphrase: &[u8],
    new_root_backup: Option<&Path>,
    init_in: impl FnOnce(&Path) -> String,
) -> Result<Option<MovedAside>, CliError> {
    let keystore = &opts.keystore_path;
    if !exists(keystore) {
        return Ok(None);
    }
    let lock = acquire_keystore_lock_guard(keystore).map_err(keystore_err)?;
    let Some(old) = account_from_before_0121(keystore, passphrase, &lock) else {
        return Ok(None);
    };
    let account = OldAccount {
        keystore: &old,
        passphrase,
    };
    let own_folder = folder_of(keystore);
    let is_shared = shares_its_folder(keystore);
    let mut moving = Vec::new();
    let mut left_in_place = Vec::new();
    for files in files_of_this_run(opts, &account)? {
        let moves = match files.owner {
            Owner::OldAccount => true,
            Owner::Another => false,
            Owner::Unknown => !is_shared && files.paths.iter().all(|p| folder_of(p) == own_folder),
        };
        if moves {
            moving.extend(files.paths);
        } else if files.owner == Owner::Unknown && files.never_guessed {
            return Err(keystore_err(format!(
                "hgy can't tell whether {} belongs to this agent, {}, or to another one, so it moved nothing. Start this agent in a folder of its own: `{}`. Each later command of this agent needs the same settings",
                files.paths.last().unwrap_or(keystore).display(),
                old.account_text(),
                init_in(&folder_of_its_own(keystore, &old))
            )));
        } else {
            left_in_place.extend(files.paths);
        }
    }
    if let Some(backup) = new_root_backup.filter(|b| exists(b))
        && !moving.iter().any(|old| old == backup)
    {
        let way_out = if left_in_place.iter().any(|path| path == backup) {
            "It belongs to another agent. Give"
        } else {
            "Move that file away or give"
        };
        return Err(keystore_err(format!(
            "a file already exists at {}, and hgy never writes over a Root backup. {way_out} `--root-backup-file` another path, then run this again. Nothing was moved yet",
            backup.display()
        )));
    }
    let folder = folder_for_files_from_before_0121(keystore);
    prepare_folder(&folder)?;
    let old_root_backups = root_backups_beside(keystore);
    let mut root_backups = Vec::new();
    for path in &moving {
        let moved = move_into(opts, &folder, path)?;
        if old_root_backups.contains(path) {
            root_backups.extend(moved);
        }
    }
    move_into(opts, &folder, keystore)?;
    sync_dir(&folder).map_err(|e| keystore_err(e.to_string()))?;
    Ok(Some(MovedAside {
        account: old.account_text(),
        folder,
        root_backups,
        left_in_place,
    }))
}
