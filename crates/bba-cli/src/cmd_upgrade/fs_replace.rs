//! Install target trust verification, package-manager refusal, quiescence & lock probing,
//! scoped orphan cleanup, atomic binary replacement, and durable rollback for `hgy upgrade`.

use crate::CliResultExt as _;
use crate::client::CliError;
use bba_crypto::random_bytes;
use bba_proto::ErrorCode;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncReadExt as _;

const SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SELF_CHECK_OUTPUT_BYTES: usize = 64 * 1024;
const PREVIOUS_BINARY_NAME: &str = "hgy.previous";
const UPGRADE_LOCK_NAME: &str = ".hgy-upgrade.lock";
const WATCH_LOCK_NAME: &str = ".hgy-watch.lock";
const KEYSTORE_LOCK_NAME: &str = ".bba-keystore.lock";
const MLS_STATE_LOCK_NAME: &str = ".bba-mls-state.lock";

fn forbidden_hint(hint: &str, msg: impl Into<String>) -> CliError {
    CliError::local(ErrorCode::Forbidden, msg).with_hint(hint)
}

fn conflict_retryable_hint(hint: &str, msg: impl Into<String>) -> CliError {
    let mut err = CliError::local(ErrorCode::Conflict, msg).with_hint(hint);
    err.body.retryable = true;
    err
}

fn internal_hint(hint: &str, msg: impl Into<String>) -> CliError {
    CliError::local(ErrorCode::InternalError, msg).with_hint(hint)
}

fn is_disk_full_io(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if let Some(raw) = err.raw_os_error() {
        return raw == libc::ENOSPC || raw == libc::EDQUOT;
    }
    false
}

fn is_readonly_or_perm_io(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || err.kind() == std::io::ErrorKind::ReadOnlyFilesystem
}

#[cfg(feature = "test-doubles")]
fn active_test_fault() -> Option<String> {
    std::env::var("HGY_TEST_UPGRADE_FAIL_AT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(feature = "test-doubles")]
fn test_fault_matches(stage: &str) -> bool {
    active_test_fault().is_some_and(|raw| raw.split(',').any(|tok| tok.trim() == stage))
}

#[derive(Debug, Clone)]
pub(crate) struct QuiescenceLockPaths {
    pub(crate) watch_lock: PathBuf,
    pub(crate) keystore_lock: PathBuf,
    pub(crate) mls_state_lock: PathBuf,
}

impl QuiescenceLockPaths {
    pub(crate) fn from_opts(opts: &crate::GlobalOpts) -> Self {
        let ks_parent = opts
            .keystore_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mls_path = crate::mls_state::resolve_mls_state_path(
            opts.mls_state_path.as_deref(),
            &opts.keystore_path,
        );
        let mls_parent = mls_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self {
            watch_lock: ks_parent.join(WATCH_LOCK_NAME),
            keystore_lock: ks_parent.join(KEYSTORE_LOCK_NAME),
            mls_state_lock: mls_parent.join(MLS_STATE_LOCK_NAME),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct UpgradeInstallTarget {
    pub(crate) live_exe: PathBuf,
    pub(crate) parent_dir: PathBuf,
    pub(crate) previous_path: PathBuf,
    pub(crate) upgrade_lock_path: PathBuf,
    #[cfg(unix)]
    pub(crate) preflight_dev: u64,
    #[cfg(unix)]
    pub(crate) preflight_ino: u64,
    #[cfg(unix)]
    pub(crate) preflight_dir_dev: u64,
    #[cfg(unix)]
    pub(crate) preflight_dir_ino: u64,
    #[cfg(unix)]
    pub(crate) euid: u32,
}

fn path_normal_components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

fn has_window(parts: &[String], pattern: &[&str]) -> bool {
    if parts.len() < pattern.len() {
        return false;
    }
    parts
        .windows(pattern.len())
        .any(|w| w.iter().zip(pattern).all(|(a, b)| a == b))
}

#[derive(Clone, Copy)]
enum PackageManager {
    Homebrew,
    Cargo,
}

fn detect_package_manager(path: &Path) -> Option<PackageManager> {
    let parts = path_normal_components(path);
    if path.starts_with("/opt/homebrew")
        || path.starts_with("/usr/local/Cellar")
        || path.starts_with("/home/linuxbrew/.linuxbrew")
        || has_window(&parts, &["opt", "homebrew"])
        || has_window(&parts, &["usr", "local", "Cellar"])
        || has_window(&parts, &["home", "linuxbrew", ".linuxbrew"])
        || has_window(&parts, &["Cellar", "hgy"])
    {
        return Some(PackageManager::Homebrew);
    }
    if has_window(&parts, &[".cargo", "bin"]) {
        return Some(PackageManager::Cargo);
    }
    None
}

fn managed_install_error(manager: PackageManager, exe_path: &Path) -> CliError {
    match manager {
        PackageManager::Homebrew => forbidden_hint(
            "managed_install",
            format!(
                "hgy at {} is managed by Homebrew; upgrade it with `brew upgrade avive/tap/hgy` instead of `hgy upgrade`",
                exe_path.display()
            ),
        ),
        PackageManager::Cargo => forbidden_hint(
            "managed_install",
            format!(
                "hgy at {} was installed with Cargo; upgrade it with `cargo install --locked --git https://github.com/avive/hgy --tag <version> hgy` instead of `hgy upgrade`",
                exe_path.display()
            ),
        ),
    }
}

fn contains_path_separator(os: &OsStr) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        os.as_bytes().contains(&b'/')
    }
    #[cfg(not(unix))]
    {
        os.to_string_lossy().contains(['/', '\\'])
    }
}

fn check_single_ancestor_not_world_writable_unsticky(dir: &Path) -> Result<(), CliError> {
    let meta = std::fs::metadata(dir).map_err(|e| {
        forbidden_hint(
            "install_dir_untrusted",
            format!(
                "cannot stat ancestor directory {}: {e}; reinstall into ~/.local/bin or a private folder",
                dir.display()
            ),
        )
    })?;
    if !meta.is_dir() {
        return Err(forbidden_hint(
            "install_dir_untrusted",
            format!(
                "ancestor path {} is not a directory; reinstall into ~/.local/bin or a private folder",
                dir.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o002) != 0 && (mode & 0o1000) == 0 {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "refusing install directory with world-writable non-sticky ancestor {} (mode {:04o}); reinstall into ~/.local/bin or a private folder",
                    dir.display(),
                    mode
                ),
            ));
        }
    }
    Ok(())
}

fn check_ancestors_not_world_writable_unsticky(install_dir: &Path) -> Result<(), CliError> {
    let mut cursor = install_dir.parent();
    while let Some(anc) = cursor {
        if anc.as_os_str().is_empty() {
            break;
        }
        check_single_ancestor_not_world_writable_unsticky(anc)?;
        cursor = anc.parent();
    }
    if let Ok(physical) = std::fs::canonicalize(install_dir) {
        let mut pcursor = physical.parent();
        while let Some(anc) = pcursor {
            if anc.as_os_str().is_empty() {
                break;
            }
            check_single_ancestor_not_world_writable_unsticky(anc)?;
            pcursor = anc.parent();
        }
    }
    Ok(())
}

fn verify_optional_side_file(
    path: &Path,
    label: &str,
    require_0600: bool,
    euid: u32,
) -> Result<(), CliError> {
    #[cfg(not(unix))]
    let _ = (require_0600, euid);
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!("cannot stat {label} {}: {e}", path.display()),
            ));
        }
    };
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(forbidden_hint(
            "install_dir_untrusted",
            format!(
                "refusing symlink or non-regular {label} {}; remove it or reinstall into ~/.local/bin",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if lmeta.uid() != euid {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "refusing {label} {} owned by uid {} (expected {euid})",
                    path.display(),
                    lmeta.uid()
                ),
            ));
        }
        if require_0600 {
            let mode = lmeta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(forbidden_hint(
                    "install_dir_untrusted",
                    format!(
                        "refusing group/world-accessible {label} {} (mode {:04o}; expected 0600)",
                        path.display(),
                        mode
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn probe_or_acquire_existing_lock(
    path: &Path,
    busy_hint: &str,
    busy_msg: &str,
    untrusted_on_bad_file: bool,
    require_0600: bool,
    euid: u32,
) -> Result<Option<File>, CliError> {
    #[cfg(not(unix))]
    let _ = (require_0600, euid);
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat lock file {}: {e}", path.display()),
            ));
        }
    };
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return if untrusted_on_bad_file {
            Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "refusing symlink or non-regular lock file {}",
                    path.display()
                ),
            ))
        } else {
            Err(CliError::local(
                ErrorCode::InvalidInput,
                format!(
                    "refusing symlink or non-regular lock file {}",
                    path.display()
                ),
            ))
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if lmeta.uid() != euid {
            return if untrusted_on_bad_file {
                Err(forbidden_hint(
                    "install_dir_untrusted",
                    format!(
                        "refusing lock file {} owned by uid {} (expected {euid})",
                        path.display(),
                        lmeta.uid()
                    ),
                ))
            } else {
                Err(CliError::local(
                    ErrorCode::Forbidden,
                    format!(
                        "refusing lock file {} owned by uid {} (expected {euid})",
                        path.display(),
                        lmeta.uid()
                    ),
                ))
            };
        }
        if require_0600 {
            let mode = lmeta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return if untrusted_on_bad_file {
                    Err(forbidden_hint(
                        "install_dir_untrusted",
                        format!(
                            "refusing group/world-accessible lock file {} (mode {:04o}; expected 0600)",
                            path.display(),
                            mode
                        ),
                    ))
                } else {
                    Err(CliError::local(
                        ErrorCode::Forbidden,
                        format!(
                            "refusing group/world-accessible lock file {} (mode {:04o}; expected 0600)",
                            path.display(),
                            mode
                        ),
                    ))
                };
            }
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::local(
                ErrorCode::InternalError,
                format!("open lock file {}: {e}", path.display()),
            ));
        }
    };
    let fmeta = file.metadata().map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("fstat lock file {}: {e}", path.display()),
        )
    })?;
    if !fmeta.file_type().is_file() {
        return Err(CliError::local(
            ErrorCode::InvalidInput,
            format!("lock file {} is not a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) || fmeta.uid() != euid {
            return Err(CliError::local(
                ErrorCode::InvalidInput,
                format!("lock file {} changed identity during open", path.display()),
            ));
        }
    }
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err(conflict_retryable_hint(busy_hint, busy_msg.to_string()))
        }
        Err(std::fs::TryLockError::Error(e)) => Err(CliError::local(
            ErrorCode::InternalError,
            format!("probe lock {}: {e}", path.display()),
        )),
    }
}

fn probe_existing_lock_nonblocking(
    path: &Path,
    busy_hint: &str,
    busy_msg: &str,
    untrusted_on_bad_file: bool,
    require_0600: bool,
    euid: u32,
) -> Result<(), CliError> {
    let _ = probe_or_acquire_existing_lock(
        path,
        busy_hint,
        busy_msg,
        untrusted_on_bad_file,
        require_0600,
        euid,
    )?;
    Ok(())
}

struct QuiescenceGuards {
    _files: Vec<File>,
}

fn quiescence_candidates(quiescence: &QuiescenceLockPaths) -> [(&Path, &'static str); 3] {
    [
        (
            &quiescence.watch_lock,
            "an active `hgy watch` process is still running; stop `hgy watch` and retry `hgy upgrade`",
        ),
        (
            &quiescence.keystore_lock,
            "another `hgy` command is accessing the keystore; wait for it to finish and retry `hgy upgrade`",
        ),
        (
            &quiescence.mls_state_lock,
            "another `hgy` process holds the MLS state lock; wait for it to finish and retry `hgy upgrade`",
        ),
    ]
}

pub(crate) fn probe_quiescence_locks_read_only(
    quiescence: &QuiescenceLockPaths,
    euid: u32,
) -> Result<(), CliError> {
    for (path, msg) in quiescence_candidates(quiescence) {
        probe_existing_lock_nonblocking(path, "hgy_running", msg, false, true, euid)?;
    }
    Ok(())
}

/// Acquire and hold exclusive advisory locks on all existing watch, keystore, and MLS state lock
/// files for the duration of staged self-checks, replacement, post-check, and rollback, without
/// creating missing lock files or `HGY_HOME`.
fn acquire_quiescence_locks_held(
    quiescence: &QuiescenceLockPaths,
    euid: u32,
) -> Result<QuiescenceGuards, CliError> {
    let mut held = Vec::new();
    for (path, msg) in quiescence_candidates(quiescence) {
        if let Some(file) =
            probe_or_acquire_existing_lock(path, "hgy_running", msg, false, true, euid)?
        {
            held.push(file);
        }
    }
    Ok(QuiescenceGuards { _files: held })
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| matches!(b, b'0'..=b'7'))
        {
            let oct = &raw[i + 1..i + 4];
            if let Ok(val) = u8::from_str_radix(oct, 8) {
                out.push(char::from(val));
                i += 4;
                continue;
            }
        }
        out.push(char::from(bytes[i]));
        i += 1;
    }
    out
}

#[cfg(target_os = "linux")]
fn check_linux_mountinfo_writable(dir: &Path) -> Result<(), CliError> {
    let canonical = std::fs::canonicalize(dir).map_err(|e| {
        forbidden_hint(
            "install_dir_not_writable",
            format!(
                "cannot resolve install directory {} writability: {e}",
                dir.display()
            ),
        )
    })?;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| {
        forbidden_hint(
            "install_dir_not_writable",
            format!("cannot verify mount writability for {}: {e}", dir.display()),
        )
    })?;
    let mut best_match_len = 0usize;
    let mut best_is_ro = false;
    for line in mountinfo.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = pre.split(' ').collect();
        if fields.len() < 6 {
            continue;
        }
        let mount_point = PathBuf::from(unescape_mountinfo_field(fields[4]));
        if !canonical.starts_with(&mount_point) {
            continue;
        }
        let mp_len = mount_point.as_os_str().len();
        if mp_len >= best_match_len {
            best_match_len = mp_len;
            let vfs_ro = fields[5].split(',').any(|opt| opt == "ro");
            let sb_opts = post.split(' ').nth(2).unwrap_or("");
            let sb_ro = sb_opts.split(',').any(|opt| opt == "ro");
            best_is_ro = vfs_ro || sb_ro;
        }
    }
    if best_match_len == 0 || best_is_ro {
        return Err(forbidden_hint(
            "install_dir_not_writable",
            format!(
                "install directory {} is on a read-only filesystem; rerun the first install into ~/.local/bin or your private persistent folder",
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Perform a read-only effective writability and filesystem check without creating or modifying
/// any files in `parent_dir` (catching read-only mounts and ACL denials before download).
fn check_install_dir_effectively_writable(
    parent_dir: &Path,
    #[cfg(unix)] expected_dev: u64,
    #[cfg(unix)] expected_ino: u64,
) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        use std::process::{Command, Stdio};

        let mut probed = false;
        for bin in ["/bin/test", "/usr/bin/test"] {
            match Command::new(bin)
                .arg("-w")
                .arg(parent_dir)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                Ok(status) => {
                    probed = true;
                    if !status.success() {
                        return Err(forbidden_hint(
                            "install_dir_not_writable",
                            format!(
                                "install directory {} is not writable (read-only filesystem or ACL denied); rerun the first install into ~/.local/bin or your private persistent folder",
                                parent_dir.display()
                            ),
                        ));
                    }
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => break,
            }
        }
        if !probed {
            match Command::new("/bin/sh")
                .arg("-c")
                .arg("test -w \"$1\"")
                .arg("hgy-write-check")
                .arg(parent_dir)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                Ok(status) => {
                    probed = true;
                    if !status.success() {
                        return Err(forbidden_hint(
                            "install_dir_not_writable",
                            format!(
                                "install directory {} is not writable (read-only filesystem or ACL denied); rerun the first install into ~/.local/bin or your private persistent folder",
                                parent_dir.display()
                            ),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {}
            }
        }
        if !probed {
            #[cfg(target_os = "linux")]
            {
                check_linux_mountinfo_writable(parent_dir)?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(forbidden_hint(
                    "install_dir_not_writable",
                    format!(
                        "install directory {} effective writability check is unavailable; rerun the first install into ~/.local/bin or your private persistent folder",
                        parent_dir.display()
                    ),
                ));
            }
        }
        let post_meta = std::fs::symlink_metadata(parent_dir).map_err(|e| {
            forbidden_hint(
                "install_dir_untrusted",
                format!("stat install directory {}: {e}", parent_dir.display()),
            )
        })?;
        if post_meta.file_type().is_symlink()
            || !post_meta.file_type().is_dir()
            || (post_meta.dev(), post_meta.ino()) != (expected_dev, expected_ino)
        {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "install directory {} changed identity during preflight",
                    parent_dir.display()
                ),
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::metadata(parent_dir).map_err(|e| {
            forbidden_hint(
                "install_dir_not_writable",
                format!(
                    "cannot inspect install directory {} writability: {e}",
                    parent_dir.display()
                ),
            )
        })?;
        if meta.permissions().readonly() {
            return Err(forbidden_hint(
                "install_dir_not_writable",
                format!(
                    "install directory {} is read-only; reinstall into a writable private directory",
                    parent_dir.display()
                ),
            ));
        }
    }
    Ok(())
}

fn verify_install_dir_trust_and_identity(
    parent_dir: &Path,
    expected_dev_ino: Option<(u64, u64)>,
    euid: u32,
) -> Result<(u64, u64), CliError> {
    #[cfg(not(unix))]
    let _ = (expected_dev_ino, euid);
    let dir_lmeta = std::fs::symlink_metadata(parent_dir).map_err(|e| {
        forbidden_hint(
            "install_dir_untrusted",
            format!(
                "cannot stat install directory {}: {e}; reinstall into ~/.local/bin",
                parent_dir.display()
            ),
        )
    })?;
    if dir_lmeta.file_type().is_symlink() || !dir_lmeta.file_type().is_dir() {
        return Err(forbidden_hint(
            "install_dir_untrusted",
            format!(
                "refusing symlink or non-directory install path {}; reinstall into ~/.local/bin or a private persistent directory",
                parent_dir.display()
            ),
        ));
    }

    #[cfg(unix)]
    let (dir_dev, dir_ino) = {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir_handle = crate::hooks_config::open_dir_nofollow(parent_dir).map_err(|e| {
            if is_readonly_or_perm_io(&e) {
                forbidden_hint(
                    "install_dir_not_writable",
                    format!(
                        "install directory {} is not writable ({e}); rerun the first install into ~/.local/bin or your private persistent folder",
                        parent_dir.display()
                    ),
                )
            } else {
                forbidden_hint(
                    "install_dir_untrusted",
                    format!(
                        "open install directory {} without following symlinks: {e}",
                        parent_dir.display()
                    ),
                )
            }
        })?;
        let dir_fmeta = dir_handle.metadata().map_err(|e| {
            forbidden_hint(
                "install_dir_untrusted",
                format!("stat install directory {}: {e}", parent_dir.display()),
            )
        })?;
        if !dir_fmeta.file_type().is_dir()
            || (dir_lmeta.dev(), dir_lmeta.ino()) != (dir_fmeta.dev(), dir_fmeta.ino())
        {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "install directory {} changed or is not a valid directory; reinstall into ~/.local/bin",
                    parent_dir.display()
                ),
            ));
        }
        if let Some((exp_dev, exp_ino)) = expected_dev_ino
            && (dir_fmeta.dev(), dir_fmeta.ino()) != (exp_dev, exp_ino)
        {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "install directory {} changed identity since preflight; aborting upgrade",
                    parent_dir.display()
                ),
            ));
        }
        let dir_mode = dir_fmeta.permissions().mode() & 0o777;
        if dir_fmeta.uid() != euid || (dir_mode & 0o022) != 0 {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "refusing untrusted install directory {} (uid={}, mode={dir_mode:04o}; expected owner uid {euid} with no group/world write bits); reinstall into ~/.local/bin or a private persistent directory",
                    parent_dir.display(),
                    dir_fmeta.uid()
                ),
            ));
        }
        check_ancestors_not_world_writable_unsticky(parent_dir)?;
        if (dir_mode & 0o200) == 0 {
            return Err(forbidden_hint(
                "install_dir_not_writable",
                format!(
                    "install directory {} is not writable (mode {dir_mode:04o}); rerun the first install into ~/.local/bin or your private persistent folder",
                    parent_dir.display()
                ),
            ));
        }
        check_install_dir_effectively_writable(parent_dir, dir_fmeta.dev(), dir_fmeta.ino())?;
        (dir_fmeta.dev(), dir_fmeta.ino())
    };
    #[cfg(not(unix))]
    let (dir_dev, dir_ino) = {
        check_ancestors_not_world_writable_unsticky(parent_dir)?;
        check_install_dir_effectively_writable(parent_dir)?;
        (0u64, 0u64)
    };
    Ok((dir_dev, dir_ino))
}

/// Read-only preflight verifying executable trust, package-manager status, parent directory
/// ownership/permissions, ancestry safety, writability, existing side files, and (for real
/// mutating upgrades, when `dry_run` is false) read-only lock quiescence BEFORE downloading
/// release artifacts or touching disk.
pub(crate) fn preflight_upgrade_target(
    quiescence: &QuiescenceLockPaths,
    dry_run: bool,
) -> Result<UpgradeInstallTarget, CliError> {
    #[cfg(unix)]
    let euid = crate::hooks_config::current_effective_uid().internal_err()?;
    #[cfg(not(unix))]
    let euid = 0u32;

    if let Some(argv0) = std::env::args_os().next()
        && contains_path_separator(&argv0)
    {
        let argv_path = PathBuf::from(&argv0);
        if let Some(mgr) = detect_package_manager(&argv_path) {
            return Err(managed_install_error(mgr, &argv_path));
        }
        // Check literal `argv[0]` before `current_exe()` dereferences symlinks (e.g. Linux
        // `/proc/self/exe`), trimming trailing path separators carefully.
        let clean_argv: PathBuf = argv_path.components().collect();
        if let Ok(meta) = std::fs::symlink_metadata(&clean_argv)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            if meta.file_type().is_symlink() {
                if let Ok(canonical) = std::fs::canonicalize(&clean_argv)
                    && let Some(mgr) = detect_package_manager(&canonical)
                {
                    return Err(managed_install_error(mgr, &canonical));
                }
                if let Ok(live) = std::env::current_exe()
                    && let Some(mgr) = detect_package_manager(&live)
                {
                    return Err(managed_install_error(mgr, &live));
                }
            }
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "refusing symlink or non-regular executable {}; run the real installed `hgy` binary or reinstall into ~/.local/bin",
                    clean_argv.display()
                ),
            ));
        }
        if let Some(argv_parent) = clean_argv.parent()
            && !argv_parent.as_os_str().is_empty()
            && let Ok(pmeta) = std::fs::symlink_metadata(argv_parent)
            && pmeta.file_type().is_symlink()
        {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "refusing symlink install directory {}; reinstall into ~/.local/bin or a private persistent directory",
                    argv_parent.display()
                ),
            ));
        }
    }

    let live_exe = std::env::current_exe().map_err(|e| {
        forbidden_hint(
            "install_dir_untrusted",
            format!("cannot resolve running `hgy` executable path: {e}"),
        )
    })?;
    if let Some(mgr) = detect_package_manager(&live_exe) {
        return Err(managed_install_error(mgr, &live_exe));
    }

    let clean_exe: PathBuf = live_exe.components().collect();
    let exe_lmeta = std::fs::symlink_metadata(&clean_exe).map_err(|e| {
        forbidden_hint(
            "install_dir_untrusted",
            format!(
                "cannot stat running `hgy` executable {}: {e}; reinstall into ~/.local/bin",
                clean_exe.display()
            ),
        )
    })?;
    if exe_lmeta.file_type().is_symlink() || !exe_lmeta.file_type().is_file() {
        return Err(forbidden_hint(
            "install_dir_untrusted",
            format!(
                "refusing symlink or non-regular executable {}; reinstall into ~/.local/bin or a private folder",
                clean_exe.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if exe_lmeta.uid() != euid {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "refusing executable {} owned by uid {} (expected {euid}); reinstall into ~/.local/bin",
                    clean_exe.display(),
                    exe_lmeta.uid()
                ),
            ));
        }
    }

    let mut exe_open_opts = OpenOptions::new();
    exe_open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        exe_open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let exe_file = exe_open_opts.open(&clean_exe).map_err(|e| {
        forbidden_hint(
            "install_dir_untrusted",
            format!(
                "open running `hgy` executable {} without following symlinks: {e}",
                clean_exe.display()
            ),
        )
    })?;
    let exe_fmeta = exe_file.metadata().map_err(|e| {
        forbidden_hint(
            "install_dir_untrusted",
            format!(
                "fstat running `hgy` executable {}: {e}",
                clean_exe.display()
            ),
        )
    })?;
    if !exe_fmeta.file_type().is_file() {
        return Err(forbidden_hint(
            "install_dir_untrusted",
            format!(
                "running `hgy` path {} is not a regular file",
                clean_exe.display()
            ),
        ));
    }
    #[cfg(unix)]
    let (preflight_dev, preflight_ino) = {
        use std::os::unix::fs::MetadataExt as _;
        if exe_fmeta.uid() != euid
            || (exe_lmeta.dev(), exe_lmeta.ino()) != (exe_fmeta.dev(), exe_fmeta.ino())
        {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "running `hgy` executable {} failed identity/ownership verification",
                    clean_exe.display()
                ),
            ));
        }
        (exe_fmeta.dev(), exe_fmeta.ino())
    };
    drop(exe_file);

    let parent_dir = clean_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "cannot determine parent directory for {}",
                    clean_exe.display()
                ),
            )
        })?
        .to_path_buf();

    let (preflight_dir_dev, preflight_dir_ino) =
        verify_install_dir_trust_and_identity(&parent_dir, None, euid)?;

    let previous_path = parent_dir.join(PREVIOUS_BINARY_NAME);
    let upgrade_lock_path = parent_dir.join(UPGRADE_LOCK_NAME);

    verify_optional_side_file(&previous_path, "rollback backup", false, euid)?;
    probe_existing_lock_nonblocking(
        &upgrade_lock_path,
        "upgrade_in_progress",
        "another `hgy upgrade` or installer is already modifying this install directory",
        true,
        true,
        euid,
    )?;
    // A `--dry-run` only reads and verifies release artifacts without modifying files or binary
    // paths, so allow it beside an active `hgy watch` or other `hgy` commands while keeping the
    // `hgy_running` refusal for real mutating upgrades.
    if !dry_run {
        probe_quiescence_locks_read_only(quiescence, euid)?;
    }

    Ok(UpgradeInstallTarget {
        live_exe: clean_exe,
        parent_dir,
        previous_path,
        upgrade_lock_path,
        #[cfg(unix)]
        preflight_dev,
        #[cfg(unix)]
        preflight_ino,
        #[cfg(unix)]
        preflight_dir_dev,
        #[cfg(unix)]
        preflight_dir_ino,
        #[cfg(unix)]
        euid,
    })
}

fn acquire_upgrade_dir_lock(target: &UpgradeInstallTarget) -> Result<File, CliError> {
    verify_optional_side_file(
        &target.upgrade_lock_path,
        "upgrade lock",
        true,
        #[cfg(unix)]
        target.euid,
        #[cfg(not(unix))]
        0,
    )?;

    let mut open_opts = OpenOptions::new();
    open_opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts.open(&target.upgrade_lock_path).map_err(|e| {
        if is_readonly_or_perm_io(&e) {
            forbidden_hint(
                "install_dir_not_writable",
                format!(
                    "install directory {} is not writable ({e}); rerun the first install into ~/.local/bin or your private persistent folder",
                    target.parent_dir.display()
                ),
            )
        } else {
            CliError::local(
                ErrorCode::InternalError,
                format!(
                    "open upgrade lock {}: {e}",
                    target.upgrade_lock_path.display()
                ),
            )
        }
    })?;
    verify_optional_side_file(
        &target.upgrade_lock_path,
        "upgrade lock",
        true,
        #[cfg(unix)]
        target.euid,
        #[cfg(not(unix))]
        0,
    )?;

    let fmeta = file.metadata().map_err(|e| {
        forbidden_hint(
            "install_dir_untrusted",
            format!(
                "fstat upgrade lock {}: {e}",
                target.upgrade_lock_path.display()
            ),
        )
    })?;
    if !fmeta.file_type().is_file() {
        return Err(forbidden_hint(
            "install_dir_untrusted",
            format!(
                "upgrade lock {} is not a regular file",
                target.upgrade_lock_path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if fmeta.uid() != target.euid || (fmeta.permissions().mode() & 0o077) != 0 {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "refusing untrusted upgrade lock {} (uid={}, mode={:04o})",
                    target.upgrade_lock_path.display(),
                    fmeta.uid(),
                    fmeta.permissions().mode() & 0o777
                ),
            ));
        }
    }

    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(conflict_retryable_hint(
            "upgrade_in_progress",
            format!(
                "another `hgy upgrade` or installer already holds {}",
                target.upgrade_lock_path.display()
            ),
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(CliError::local(
            ErrorCode::InternalError,
            format!(
                "acquire exclusive upgrade lock {}: {e}",
                target.upgrade_lock_path.display()
            ),
        )),
    }
}

fn verify_live_exe_unchanged_under_lock(target: &UpgradeInstallTarget) -> Result<(), CliError> {
    let lmeta = std::fs::symlink_metadata(&target.live_exe).map_err(|e| {
        forbidden_hint(
            "install_dir_untrusted",
            format!(
                "cannot verify target executable {} under upgrade lock: {e}",
                target.live_exe.display()
            ),
        )
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(forbidden_hint(
            "install_dir_untrusted",
            format!(
                "target executable {} changed into a symlink or non-regular file",
                target.live_exe.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if lmeta.uid() != target.euid
            || lmeta.dev() != target.preflight_dev
            || lmeta.ino() != target.preflight_ino
        {
            return Err(forbidden_hint(
                "install_dir_untrusted",
                format!(
                    "target executable {} changed identity since preflight; aborting upgrade",
                    target.live_exe.display()
                ),
            ));
        }
    }
    verify_optional_side_file(
        &target.previous_path,
        "rollback backup",
        false,
        #[cfg(unix)]
        target.euid,
        #[cfg(not(unix))]
        0,
    )
}

fn is_scoped_temp_filename(name: &str) -> bool {
    let hex_suffix = name
        .strip_prefix(".hgy-upgrade-")
        .or_else(|| name.strip_prefix(".hgy-prev-"));
    let Some(rest) = hex_suffix else {
        return false;
    };
    let Some(hex) = rest.strip_suffix(".tmp") else {
        return false;
    };
    hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn cleanup_scoped_leftover_temps(parent_dir: &Path, euid: u32) -> Result<(), CliError> {
    #[cfg(not(unix))]
    let _ = euid;
    let entries = std::fs::read_dir(parent_dir).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!(
                "scan install directory {} for stale upgrade temps: {e}",
                parent_dir.display()
            ),
        )
    })?;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !is_scoped_temp_filename(name_str) {
            continue;
        }
        let path = entry.path();
        let Ok(lmeta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if lmeta.uid() != euid {
                continue;
            }
        }
        let _ = std::fs::remove_file(&path);
    }
    Ok(())
}

fn random_scoped_temp_path(parent_dir: &Path, prefix: &str) -> Result<PathBuf, CliError> {
    let bytes = random_bytes::<8>().map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("generate random temporary filename suffix: {e}"),
        )
    })?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(parent_dir.join(format!("{prefix}{hex}.tmp")))
}

struct TempPathGuard {
    path: Option<PathBuf>,
}

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().unwrap_or_else(|| Path::new(""))
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn sync_parent_dir(parent_dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = crate::hooks_config::open_dir_nofollow(parent_dir)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = parent_dir;
    Ok(())
}

#[cfg(unix)]
fn set_executable_mode_0755(file: &File, label: &str, path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt as _;
    // `open(2)` masks `OpenOptionsExt::mode(0o755)` by the process umask, leaving newly created
    // binaries `0o700` under `umask 077`. Apply `fchmod(0o755)` on the open fd so staged binaries
    // and rollback copies keep `0o755` (matching `install.sh`) without a path-based chmod race.
    file.set_permissions(std::fs::Permissions::from_mode(0o755))
        .map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("set mode 0755 on {label} {}: {e}", path.display()),
            )
        })
}

fn stage_new_binary_temp(
    parent_dir: &Path,
    binary_bytes: &[u8],
) -> Result<TempPathGuard, CliError> {
    let staged_path = random_scoped_temp_path(parent_dir, ".hgy-upgrade-")?;
    let guard = TempPathGuard::new(staged_path.clone());

    #[cfg(feature = "test-doubles")]
    if test_fault_matches("stage_disk_full") {
        drop(guard);
        return Err(internal_hint(
            "disk_full",
            format!(
                "insufficient disk space staging new binary in {}",
                parent_dir.display()
            ),
        ));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o755);
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = open_opts.open(&staged_path).map_err(|e| {
        if is_disk_full_io(&e) {
            internal_hint(
                "disk_full",
                format!(
                    "disk full creating staged binary {}: {e}",
                    staged_path.display()
                ),
            )
        } else if is_readonly_or_perm_io(&e) {
            forbidden_hint(
                "install_dir_not_writable",
                format!(
                    "install directory {} is not writable ({e})",
                    parent_dir.display()
                ),
            )
        } else {
            CliError::local(
                ErrorCode::InternalError,
                format!("create staged binary {}: {e}", staged_path.display()),
            )
        }
    })?;
    #[cfg(unix)]
    set_executable_mode_0755(&file, "staged binary", &staged_path)?;
    if let Err(e) = file.write_all(binary_bytes) {
        return Err(if is_disk_full_io(&e) {
            internal_hint(
                "disk_full",
                format!(
                    "disk full writing staged binary {}: {e}",
                    staged_path.display()
                ),
            )
        } else {
            CliError::local(
                ErrorCode::InternalError,
                format!("write staged binary {}: {e}", staged_path.display()),
            )
        });
    }
    if let Err(e) = file.sync_all() {
        return Err(if is_disk_full_io(&e) {
            internal_hint(
                "disk_full",
                format!(
                    "disk full syncing staged binary {}: {e}",
                    staged_path.display()
                ),
            )
        } else {
            CliError::local(
                ErrorCode::InternalError,
                format!("sync staged binary {}: {e}", staged_path.display()),
            )
        });
    }
    Ok(guard)
}

fn copy_live_to_backup_temp(live_exe: &Path, backup_path: &Path) -> Result<(), CliError> {
    #[cfg(feature = "test-doubles")]
    if test_fault_matches("copy_disk_full") {
        return Err(internal_hint(
            "disk_full",
            format!(
                "disk full copying rollback backup {}",
                backup_path.display()
            ),
        ));
    }
    #[cfg(feature = "test-doubles")]
    if test_fault_matches("copy_fallback") {
        return Err(CliError::local(
            ErrorCode::InternalError,
            format!(
                "simulated copy fallback failure staging rollback backup {}",
                backup_path.display()
            ),
        ));
    }

    let mut src_opts = OpenOptions::new();
    src_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        src_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut src = src_opts.open(live_exe).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!("open running binary {} for backup: {e}", live_exe.display()),
        )
    })?;

    let mut dst_opts = OpenOptions::new();
    dst_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        dst_opts.mode(0o755);
        dst_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut dst = dst_opts.open(backup_path).map_err(|e| {
        if is_disk_full_io(&e) {
            internal_hint(
                "disk_full",
                format!(
                    "disk full creating rollback backup {}: {e}",
                    backup_path.display()
                ),
            )
        } else {
            CliError::local(
                ErrorCode::InternalError,
                format!("create rollback backup {}: {e}", backup_path.display()),
            )
        }
    })?;
    #[cfg(unix)]
    set_executable_mode_0755(&dst, "rollback backup", backup_path)?;

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf).map_err(|e| {
            CliError::local(
                ErrorCode::InternalError,
                format!("read running binary {}: {e}", live_exe.display()),
            )
        })?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).map_err(|e| {
            if is_disk_full_io(&e) {
                internal_hint(
                    "disk_full",
                    format!(
                        "disk full writing rollback backup {}: {e}",
                        backup_path.display()
                    ),
                )
            } else {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("write rollback backup {}: {e}", backup_path.display()),
                )
            }
        })?;
    }
    dst.sync_all().map_err(|e| {
        if is_disk_full_io(&e) {
            internal_hint(
                "disk_full",
                format!(
                    "disk full syncing rollback backup {}: {e}",
                    backup_path.display()
                ),
            )
        } else {
            CliError::local(
                ErrorCode::InternalError,
                format!("sync rollback backup {}: {e}", backup_path.display()),
            )
        }
    })?;
    Ok(())
}

fn stage_rollback_temp(parent_dir: &Path, live_exe: &Path) -> Result<TempPathGuard, CliError> {
    let backup_path = random_scoped_temp_path(parent_dir, ".hgy-prev-")?;
    let guard = TempPathGuard::new(backup_path.clone());

    #[cfg(feature = "test-doubles")]
    let force_copy = test_fault_matches("copy_fallback_succeed")
        || test_fault_matches("copy_fallback")
        || test_fault_matches("copy_disk_full");
    #[cfg(not(feature = "test-doubles"))]
    let force_copy = false;

    if force_copy || std::fs::hard_link(live_exe, &backup_path).is_err() {
        // Guard might still exist if hard_link succeeded? Only runs if hard_link errored or skipped.
        copy_live_to_backup_temp(live_exe, &backup_path)?;
    }

    Ok(guard)
}

async fn read_pipe_bounded<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    cap: usize,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let Some(mut reader) = pipe else {
        return Ok((Vec::new(), false));
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let remaining = cap.saturating_sub(buf.len());
        if n > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok((buf, truncated))
}

async fn verify_binary_version_self_check(
    bin_path: &Path,
    expected_semver: &str,
    phase_label: &str,
) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new(bin_path);
    cmd.arg("version")
        .arg("--json")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    // Pass only safe non-secret process context (`PATH`, `HOME`) so sandboxed binaries/helpers run
    // reliably without exposing `HGY_*` passphrases or proxy credentials.
    if let Some(path_var) = std::env::var_os("PATH") {
        cmd.env("PATH", path_var);
    }
    if let Some(home_var) = std::env::var_os("HOME") {
        cmd.env("HOME", home_var);
    }

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "{phase_label} self-check failed to spawn `{}`: {e}",
            bin_path.display()
        )
    })?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let res = tokio::time::timeout(SELF_CHECK_TIMEOUT, async {
        let (out_res, err_res, status_res) = tokio::join!(
            read_pipe_bounded(stdout_pipe, MAX_SELF_CHECK_OUTPUT_BYTES),
            read_pipe_bounded(stderr_pipe, MAX_SELF_CHECK_OUTPUT_BYTES),
            child.wait()
        );
        (out_res, err_res, status_res)
    })
    .await;

    let (out_res, err_res, status_res) = match res {
        Ok(tuple) => tuple,
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(format!(
                "{phase_label} self-check `{}` version --json timed out after {}s",
                bin_path.display(),
                SELF_CHECK_TIMEOUT.as_secs()
            ));
        }
    };

    let (stdout_bytes, out_trunc) = out_res.map_err(|e| {
        format!(
            "{phase_label} self-check read stdout error for `{}`: {e}",
            bin_path.display()
        )
    })?;
    let (_stderr_bytes, err_trunc) = err_res.map_err(|e| {
        format!(
            "{phase_label} self-check read stderr error for `{}`: {e}",
            bin_path.display()
        )
    })?;
    if out_trunc || err_trunc || stdout_bytes.len() > MAX_SELF_CHECK_OUTPUT_BYTES {
        return Err(format!(
            "{phase_label} self-check output from `{}` exceeded 64 KiB cap",
            bin_path.display()
        ));
    }

    let status = status_res.map_err(|e| {
        format!(
            "{phase_label} self-check wait failed for `{}`: {e}",
            bin_path.display()
        )
    })?;
    if !status.success() {
        return Err(format!(
            "{phase_label} self-check `{}` version --json exited with status {status}",
            bin_path.display()
        ));
    }

    let parsed: serde_json::Value = serde_json::from_slice(&stdout_bytes).map_err(|_| {
        format!(
            "{phase_label} self-check `{}` did not emit valid JSON",
            bin_path.display()
        )
    })?;
    let reported = parsed
        .get("cli_version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .ok_or_else(|| {
            format!(
                "{phase_label} self-check `{}` JSON omitted `cli_version`",
                bin_path.display()
            )
        })?;
    if reported != expected_semver {
        return Err(format!(
            "{phase_label} self-check version mismatch: expected `{expected_semver}`, got `{reported}`"
        ));
    }
    Ok(())
}

fn attempt_rollback_to_previous(target: &UpgradeInstallTarget, cause: String) -> CliError {
    #[cfg(feature = "test-doubles")]
    if test_fault_matches("rollback_restore") {
        return internal_hint(
            "upgrade_rollback_failed",
            format!(
                "{cause}; automatic rollback failed for {} from rollback backup {} (restore manually by moving {} back onto {})",
                target.live_exe.display(),
                target.previous_path.display(),
                target.previous_path.display(),
                target.live_exe.display()
            ),
        );
    }

    if let Err(e) = std::fs::rename(&target.previous_path, &target.live_exe) {
        return internal_hint(
            "upgrade_rollback_failed",
            format!(
                "{cause}; automatic rollback rename failed ({e}) restoring {} from {}; manually restore {} onto {}",
                target.live_exe.display(),
                target.previous_path.display(),
                target.previous_path.display(),
                target.live_exe.display()
            ),
        );
    }
    if let Err(e) = sync_parent_dir(&target.parent_dir) {
        return internal_hint(
            "upgrade_rollback_failed",
            format!(
                "{cause}; automatic rollback directory fsync failed ({e}) between {} and {}; verify {} before re-running",
                target.previous_path.display(),
                target.live_exe.display(),
                target.live_exe.display()
            ),
        );
    }
    internal_hint(
        "upgrade_rolled_back",
        format!(
            "{cause}; rolled back {} to previous binary",
            target.live_exe.display()
        ),
    )
}

/// Atomically replace `target.live_exe` with `binary_bytes` under `<dir>/.hgy-upgrade.lock`,
/// holding exclusive quiescence guards across existing lock files throughout staged self-check,
/// `hgy.previous` backup, replacement, parent-directory `fsync`, post-replace self-check, and any
/// automatic rollback.
pub(crate) async fn execute_atomic_upgrade(
    target: &UpgradeInstallTarget,
    quiescence: &QuiescenceLockPaths,
    binary_bytes: Vec<u8>,
    expected_semver: &str,
) -> Result<(), CliError> {
    let _dir_lock = acquire_upgrade_dir_lock(target)?;
    #[cfg(unix)]
    let euid = target.euid;
    #[cfg(not(unix))]
    let euid = 0u32;

    let _quiescence_guards = acquire_quiescence_locks_held(quiescence, euid)?;
    #[cfg(unix)]
    let expected_dir_dev_ino = Some((target.preflight_dir_dev, target.preflight_dir_ino));
    #[cfg(not(unix))]
    let expected_dir_dev_ino = None;
    let _ = verify_install_dir_trust_and_identity(&target.parent_dir, expected_dir_dev_ino, euid)?;
    verify_live_exe_unchanged_under_lock(target)?;
    cleanup_scoped_leftover_temps(&target.parent_dir, euid)?;

    let parent_for_stage = target.parent_dir.clone();
    let mut staged_guard = crate::blocking_io::run_blocking("stage upgraded binary", move || {
        stage_new_binary_temp(&parent_for_stage, &binary_bytes)
    })
    .await?;
    verify_binary_version_self_check(staged_guard.path(), expected_semver, "pre-replace")
        .await
        .map_err(|msg| CliError::local(ErrorCode::InternalError, msg))?;

    let parent_for_backup = target.parent_dir.clone();
    let live_exe_for_backup = target.live_exe.clone();
    let mut backup_guard = crate::blocking_io::run_blocking("stage rollback backup", move || {
        stage_rollback_temp(&parent_for_backup, &live_exe_for_backup)
    })
    .await?;
    #[cfg(feature = "test-doubles")]
    if test_fault_matches("backup_rename") {
        return Err(CliError::local(
            ErrorCode::InternalError,
            format!(
                "simulated backup rename failure before writing {}",
                target.previous_path.display()
            ),
        ));
    }
    std::fs::rename(backup_guard.path(), &target.previous_path).map_err(|e| {
        if is_disk_full_io(&e) {
            internal_hint(
                "disk_full",
                format!(
                    "disk full committing rollback backup {}: {e}",
                    target.previous_path.display()
                ),
            )
        } else {
            CliError::local(
                ErrorCode::InternalError,
                format!(
                    "commit rollback backup {}: {e}",
                    target.previous_path.display()
                ),
            )
        }
    })?;
    backup_guard.disarm();

    #[cfg(feature = "test-doubles")]
    if test_fault_matches("backup_fsync") {
        return Err(CliError::local(
            ErrorCode::InternalError,
            format!(
                "simulated parent directory fsync failure after writing {}",
                target.previous_path.display()
            ),
        ));
    }
    sync_parent_dir(&target.parent_dir).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!(
                "fsync install directory {} after writing {}: {e}",
                target.parent_dir.display(),
                target.previous_path.display()
            ),
        )
    })?;

    #[cfg(feature = "test-doubles")]
    if test_fault_matches("live_rename") {
        return Err(CliError::local(
            ErrorCode::InternalError,
            format!(
                "simulated live rename failure before replacing {}",
                target.live_exe.display()
            ),
        ));
    }
    std::fs::rename(staged_guard.path(), &target.live_exe).map_err(|e| {
        CliError::local(
            ErrorCode::InternalError,
            format!(
                "atomically replace executable {}: {e}",
                target.live_exe.display()
            ),
        )
    })?;
    staged_guard.disarm();

    #[cfg(feature = "test-doubles")]
    if test_fault_matches("live_fsync") {
        return Err(attempt_rollback_to_previous(
            target,
            format!(
                "simulated parent directory fsync failure after replacing {}",
                target.live_exe.display()
            ),
        ));
    }
    if let Err(e) = sync_parent_dir(&target.parent_dir) {
        return Err(attempt_rollback_to_previous(
            target,
            format!(
                "fsync install directory {} after replacing {}: {e}",
                target.parent_dir.display(),
                target.live_exe.display()
            ),
        ));
    }

    #[cfg(feature = "test-doubles")]
    if test_fault_matches("post_self_check") {
        return Err(attempt_rollback_to_previous(
            target,
            format!(
                "simulated post-replace self-check failure for {}",
                target.live_exe.display()
            ),
        ));
    }
    if let Err(msg) =
        verify_binary_version_self_check(&target.live_exe, expected_semver, "post-replace").await
    {
        return Err(attempt_rollback_to_previous(target, msg));
    }

    Ok(())
}
