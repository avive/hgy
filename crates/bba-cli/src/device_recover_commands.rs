//! The commands that `hgy device recover` prints for the computer that it runs on: the retry after
//! an answer that was lost, `hgy device bind` for the keys that it saved first, and what to run with
//! the recovered keystore.
//!
//! With `--out-keystore` there are two keystores, each with its own passphrase. The retry signs with
//! the Root key of the old one, and every other command opens the new one. A recovery in place saves
//! the new keys in a file beside the keystore, with the same passphrase.

use crate::GlobalOpts;
use crate::blocking_io::run_blocking;
use crate::cli_app::path_flag_or_placeholder;
use crate::client::CliError;
use crate::cmd_doctor::{ResolvedCommandGlobals, SafeCommandGlobalsInput};
use std::path::{Path, PathBuf};

/// The files and choices of one `hgy device recover`.
#[derive(Default)]
pub(crate) struct RecoverChoices {
    pub(crate) agent_id: String,
    /// `--keystore` names a keystore that was there before.
    pub(crate) had_keystore: bool,
    pub(crate) out_keystore: Option<PathBuf>,
    pub(crate) out_passphrase_file: Option<PathBuf>,
    pub(crate) out_passphrase_fd: Option<i32>,
    pub(crate) keep_old_device: bool,
    pub(crate) root_backup_file: Option<PathBuf>,
    /// The file that holds the new keys before the request is sent.
    pub(crate) staged_keystore: PathBuf,
}

/// The printed commands of one recovery. They are made before the request is sent, so nothing can
/// stop them once the server has answered.
pub(crate) struct RecoverCommands {
    retry_globals: ResolvedCommandGlobals,
    retry: String,
    root_backup: String,
    bind: String,
    staged_keystore: String,
    passphrase_note: String,
    /// The options for any command with the recovered keystore.
    pub(crate) recovered: ResolvedCommandGlobals,
}

impl RecoverCommands {
    pub(crate) async fn resolve(
        opts: &GlobalOpts,
        choices: RecoverChoices,
    ) -> Result<Self, CliError> {
        let caller = SafeCommandGlobalsInput::from_opts(opts);
        let staged = SafeCommandGlobalsInput::from_opts(opts);
        let old_keystore = opts.keystore_path.clone();
        run_blocking("make the commands of a recovery", move || {
            Ok(Self::make(&caller, staged, &old_keystore, choices))
        })
        .await
    }

    fn make(
        caller: &SafeCommandGlobalsInput,
        staged: SafeCommandGlobalsInput,
        old_keystore: &Path,
        choices: RecoverChoices,
    ) -> Self {
        let staged_keystore = path_flag_or_placeholder("--keystore", &choices.staged_keystore);
        let with_out_passphrase =
            choices.out_passphrase_file.is_some() || choices.out_passphrase_fd.is_some();
        let same_path = choices.staged_keystore == old_keystore;
        let passphrase_note =
            if same_path || with_out_passphrase || !caller.passphrase_belongs_to_path() {
                String::new()
            } else {
                passphrase_note(&choices.staged_keystore, old_keystore)
            };
        let staged = if same_path {
            staged
        } else {
            staged.for_keystore(
                choices.staged_keystore.clone(),
                choices.out_passphrase_file.clone(),
                choices.out_passphrase_fd,
            )
        };
        let caller = caller.resolve_blocking();
        let (retry_globals, retry_files, staged) = match &choices.out_keystore {
            Some(out) if choices.had_keystore => {
                let mut files = vec![
                    path_flag_or_placeholder("--keystore", old_keystore),
                    path_flag_or_placeholder("--out-keystore", out),
                ];
                if let Some(path) = &choices.out_passphrase_file {
                    files.push(path_flag_or_placeholder("--out-passphrase-file", path));
                } else if let Some(fd) = choices.out_passphrase_fd {
                    files.push(format!("--out-passphrase-fd {fd}"));
                }
                if choices.keep_old_device {
                    files.push("--keep-old-device".to_string());
                }
                // The caller's group state is that of the device in the old keystore.
                let staged = staged.without_mls_state().resolve_blocking();
                (caller.clone(), files.join(" "), staged)
            }
            _ => {
                let staged = staged.resolve_blocking();
                (staged.clone(), staged_keystore.clone(), staged)
            }
        };
        Self {
            retry: format!(
                "hgy {}device recover --keep-device-key {retry_files}",
                retry_globals.prefix_without_keystore()
            ),
            retry_globals,
            root_backup: choices
                .root_backup_file
                .map(|path| format!(" {}", path_flag_or_placeholder("--root-backup-file", &path)))
                .unwrap_or_default(),
            bind: format!(
                "hgy {}device bind --agent {}",
                staged.prefix_without_keystore(),
                choices.agent_id
            ),
            staged_keystore,
            passphrase_note,
            recovered: if choices.out_keystore.is_some() {
                staged
            } else {
                caller
            },
        }
    }

    /// The same recovery again with the keys that were saved, which enrolls no second device.
    pub(crate) fn retry(&self, revoke_device: Option<&str>) -> String {
        let revoke = revoke_device
            .map(|id| format!(" --revoke-device {id}"))
            .unwrap_or_default();
        format!("{}{revoke}{}", self.retry, self.root_backup)
    }

    /// `hgy device bind` for the keys that were saved. `None` leaves a place for the device's ID.
    pub(crate) fn bind(&self, device_id: Option<&str>) -> String {
        format!(
            "{} --device {} {}",
            self.bind,
            device_id.unwrap_or("<dev_id>"),
            self.staged_keystore
        )
    }

    /// The end of a hint with [`Self::retry`] or [`Self::bind`]: how to give the passphrase, when these
    /// commands can't name where it comes from. Empty when they can.
    pub(crate) fn passphrase_note(&self) -> &str {
        &self.passphrase_note
    }

    /// Say on `stderr` which of the caller's paths the retry can't name.
    pub(crate) fn warn_if_omitted(&self) {
        self.retry_globals.warn_if_omitted();
    }
}

/// Only the sources that count before the OS keychain, which `HGY_USE_KEYCHAIN` may still name.
fn passphrase_note(staged: &Path, old_keystore: &Path) -> String {
    format!(
        ". {} has the passphrase that you use for {}, and the OS keychain has no entry for this path. Give that passphrase with `--passphrase-file <0600-path>`, `--passphrase-fd <fd>`, or `HGY_PASSPHRASE_FILE`",
        staged.display(),
        old_keystore.display()
    )
}

/// `--root-backup-file` with the caller's path, for a command that signs with the Root key again.
pub(crate) async fn root_backup_flag(path: Option<PathBuf>) -> Result<Option<String>, CliError> {
    let Some(path) = path else {
        return Ok(None);
    };
    run_blocking("make the flag of the Root backup", move || {
        Ok(Some(path_flag_or_placeholder("--root-backup-file", &path)))
    })
    .await
}

/// What an agent can do after it revoked the device of this keystore. A recovery needs to know where
/// the new keys go, and that is the owner's choice.
pub(crate) fn after_own_revocation(
    cmd_globals: &ResolvedCommandGlobals,
    root_backup_flag: Option<&str>,
) -> String {
    let root_backup = root_backup_flag
        .map(|flag| format!(" {flag}"))
        .unwrap_or_default();
    let recover =
        |choice: &str| cmd_globals.format_cmd(&format!("device recover {choice}{root_backup}"));
    format!(
        "To get a new device, choose one of two commands. `{}` writes a new keystore and keeps this one. `{}` replaces this one.",
        recover("--out-keystore <new-path> --out-passphrase-file <0600-path>"),
        recover("--overwrite-keystore")
    )
}
