//! Which Root key a command signs with: the one in the file that the agent's owner gave, or the one
//! that the keystore may sign with.

use crate::blocking_io::run_blocking;
use crate::client::{CliError, CliResultExt as _};
use crate::keystore::{LocalKeystoreState, read_key_hex_file};
use crate::{bad_input, keystore_err};
use bba_crypto::RootIdentity;
use std::path::Path;
use zeroize::Zeroize as _;

/// The flag by which a command takes the file with the agent's Root seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootSeedFlag {
    /// Of `hgy device add`, `revoke` and `recover`.
    RootBackupFile,
    /// Of `hgy account delete`.
    RootSeedFile,
}

impl RootSeedFlag {
    const fn name(self) -> &'static str {
        match self {
            Self::RootBackupFile => "--root-backup-file",
            Self::RootSeedFile => "--root-seed-file",
        }
    }

    /// What an error calls the file when it can't be read.
    const fn file_label(self) -> &'static str {
        match self {
            Self::RootBackupFile => "offline root backup file",
            Self::RootSeedFile => "root seed file",
        }
    }
}

/// The Root key that a command signs with.
///
/// A file that the agent's owner gave always counts. Without one, the keystore decides
/// ([`LocalKeystoreState::root_identity_for_commands`]): a seed that isn't the agent's never signs
/// for it. The error then names `flag`, which is the command's own flag for that file.
///
/// The file is read and the key derived in a `spawn_blocking` leaf worker. The keystore is copied for
/// it only when no file is given, and the copy zeroizes its secrets when the worker ends.
pub(crate) async fn root_key_for_command(
    ks: Option<&LocalKeystoreState>,
    seed_file: Option<&Path>,
    flag: RootSeedFlag,
) -> Result<RootIdentity, CliError> {
    let ks = ks.filter(|_| seed_file.is_none()).cloned();
    let seed_file = seed_file.map(Path::to_path_buf);
    run_blocking("load Root key", move || {
        load_root_key(ks.as_ref(), seed_file.as_deref(), flag)
    })
    .await
}

fn load_root_key(
    ks: Option<&LocalKeystoreState>,
    seed_file: Option<&Path>,
    flag: RootSeedFlag,
) -> Result<RootIdentity, CliError> {
    let name = flag.name();
    if let Some(path) = seed_file {
        let seed = read_key_hex_file(path, flag.file_label()).map_err(bad_input)?;
        let mut raw_seed = *seed;
        let res = RootIdentity::from_seed(raw_seed);
        raw_seed.zeroize();
        return res.internal_err();
    }
    let Some(ks) = ks else {
        return Err(bad_input(format!(
            "{name} <0600-path> is required when no local keystore holds the Root seed"
        )));
    };
    ks.root_identity_for_commands().ok_or_else(|| {
        match (ks.root_seed.is_some(), ks.agent_id.as_deref()) {
            (true, Some(agent)) => keystore_err(format!(
                "the Root seed in this keystore is not the Root key of {agent}: `hgy init` made it on this computer, and no account uses it. Pass {name} <0600-path> with the Root backup of {agent}"
            )),
            _ => keystore_err(format!(
                "Root seed is stored offline and not present in this device keystore; pass {name} <0600-path>"
            )),
        }
    })
}
