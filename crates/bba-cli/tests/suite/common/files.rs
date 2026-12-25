//! Small filesystem and clock helpers shared by `hgy` integration suites.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// A test's temporary directory, used as its path. It is removed when the test ends, a failed test
/// included.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    /// Takes over the directory at `path`.
    pub fn new(path: PathBuf) -> Self {
        Self(path)
    }

    fn remove(&self) -> std::io::Result<()> {
        match fs::remove_dir_all(&self.0) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    /// Undoes what a test that stopped halfway can leave on a folder inside: the immutable flag,
    /// an ACL that denies deletion, or a read-only mode.
    #[cfg(unix)]
    fn unlock(&self) {
        let run = |program: &str, args: &[&str]| {
            let _ = std::process::Command::new(program)
                .args(args)
                .arg(&self.0)
                .stderr(std::process::Stdio::null())
                .status();
        };
        #[cfg(target_os = "macos")]
        {
            run("/usr/bin/chflags", &["-R", "nouchg"]);
            run("/bin/chmod", &["-R", "-N"]);
        }
        run("/bin/chmod", &["-R", "u+rwX"]);
    }
}

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<std::ffi::OsStr> for TempDir {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.0.as_os_str()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if self.remove().is_ok() {
            return;
        }
        #[cfg(unix)]
        self.unlock();
        if let Err(e) = self.remove() {
            eprintln!("could not remove {}: {e}", self.0.display());
        }
    }
}

/// Create a unique, private (`0o700` on Unix) temporary directory and return its canonical path.
///
/// Suites that specifically test home-directory permission or symlink handling create their own
/// fixture paths rather than calling this helper.
pub fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "hgy-test-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::canonicalize(&dir)
}

/// Write `contents` to `path` (creating missing parent directories) and set its permission bits
/// to `mode` on Unix, such as `0o600` for keystores or passphrase files and `0o700` for scripts.
pub fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Current Unix wall-clock timestamp in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
