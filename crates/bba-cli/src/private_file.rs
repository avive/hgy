//! Writes `hgy`'s own private files, so that a crash or a power cut leaves the old file or the new
//! one, never a part of one.
//!
//! The store that owns a file checks its directory, its target and its size before it writes: those
//! rules differ from store to store. It also gives an error its own code and text, and checks its
//! lock file before it waits for the lock.

use crate::secret_file::apply_safe_secret_open_flags;
use bba_crypto::random_bytes;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The step of a write that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteStep {
    NameTemp,
    Create,
    Write,
    Rename,
    SyncDir,
}

#[derive(Debug)]
pub(crate) struct PrivateFileError {
    pub(crate) step: WriteStep,
    pub(crate) path: PathBuf,
    pub(crate) source: std::io::Error,
}

impl PrivateFileError {
    fn at(step: WriteStep, path: &Path, source: std::io::Error) -> Self {
        Self {
            step,
            path: path.to_path_buf(),
            source,
        }
    }
}

impl std::fmt::Display for PrivateFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let step = match self.step {
            WriteStep::NameTemp => "name a temporary file in",
            WriteStep::Create => "create",
            WriteStep::Write => "write",
            WriteStep::Rename => "rename into",
            WriteStep::SyncDir => "fsync directory",
        };
        write!(f, "{step} {}: {}", self.path.display(), self.source)
    }
}

/// A new, unpredictable name in `dir`: `<prefix><16 hex>.tmp`. A store that cleans up after a crash
/// finds its own temporary files by `prefix`.
pub(crate) fn temp_path(dir: &Path, prefix: &str) -> Result<PathBuf, PrivateFileError> {
    use std::fmt::Write as _;
    let random = random_bytes::<8>().map_err(|e| {
        PrivateFileError::at(
            WriteStep::NameTemp,
            dir,
            std::io::Error::other(e.to_string()),
        )
    })?;
    let mut name = String::with_capacity(prefix.len() + 20);
    name.push_str(prefix);
    for byte in random {
        let _ = write!(&mut name, "{byte:02x}");
    }
    name.push_str(".tmp");
    Ok(dir.join(name))
}

/// Create `path` with mode `0600`, write `bytes` and sync them to disk. It never opens a file that
/// is already there, and removes its own when the write fails.
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), PrivateFileError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
        apply_safe_secret_open_flags(&mut opts);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| PrivateFileError::at(WriteStep::Create, path, e))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    written.map_err(|e| {
        let _ = std::fs::remove_file(path);
        PrivateFileError::at(WriteStep::Write, path, e)
    })
}

/// Put `bytes` at `target` in one step: a temporary file beside it, then a rename. Until its
/// directory is synced, a power cut can bring the older file back.
pub(crate) fn rename_into_place(
    target: &Path,
    temp_prefix: &str,
    bytes: &[u8],
) -> Result<(), PrivateFileError> {
    let temp = temp_path(dir_of(target), temp_prefix)?;
    write_new(&temp, bytes)?;
    std::fs::rename(&temp, target).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        PrivateFileError::at(WriteStep::Rename, target, e)
    })
}

/// [`rename_into_place`], then a sync of the directory, so that a power cut can't undo the rename.
///
/// After an error at [`WriteStep::SyncDir`] the new file is already in place.
pub(crate) fn replace(
    target: &Path,
    temp_prefix: &str,
    bytes: &[u8],
) -> Result<(), PrivateFileError> {
    rename_into_place(target, temp_prefix, bytes)?;
    sync_dir(dir_of(target))
}

pub(crate) fn dir_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(crate) fn sync_dir(dir: &Path) -> Result<(), PrivateFileError> {
    #[cfg(unix)]
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| PrivateFileError::at(WriteStep::SyncDir, dir, e))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// How often a waiting command tries a lock.
const LOCK_TRY_EVERY: Duration = Duration::from_millis(5);
/// The same for work that lets waiting commands go first: they try ten times in this time.
const LOCK_TRY_EVERY_AFTER_OTHERS: Duration = Duration::from_millis(50);

/// Tries to lock the open `file` every 5 ms until `max_wait` is over. `false` means that another
/// process still holds the lock.
pub(crate) fn wait_for_lock(file: &File, max_wait: Duration) -> std::io::Result<bool> {
    try_lock_every(file, max_wait, LOCK_TRY_EVERY)
}

/// [`wait_for_lock`] for work that follows a finished command. A process that gives a lock back and
/// takes it again at once is faster than any process that waits for it. So this lets a moment pass
/// before the first try, and tries less often than the commands that wait.
pub(crate) fn wait_for_lock_after_others(file: &File, max_wait: Duration) -> std::io::Result<bool> {
    std::thread::park_timeout(LOCK_TRY_EVERY_AFTER_OTHERS);
    try_lock_every(file, max_wait, LOCK_TRY_EVERY_AFTER_OTHERS)
}

fn try_lock_every(file: &File, max_wait: Duration, every: Duration) -> std::io::Result<bool> {
    let deadline = Instant::now() + max_wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Ok(false);
                }
                std::thread::park_timeout(every.min(remaining));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}
