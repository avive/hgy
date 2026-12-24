//! Shared bounded, zeroizing secret-file opening (`O_NOFOLLOW | O_NONBLOCK`) and wake
//! credential tier enforcement (`0o640` under Layer 1 `/etc/hgy/hooks.toml`, exact `0o600`
//! otherwise).

use crate::bad_input;
use crate::client::CliError;
#[cfg(unix)]
use crate::hooks_path_guard::validate_root_owned_ancestors;
use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use zeroize::{Zeroize as _, Zeroizing};

pub const MAX_WAKE_SECRET_FILE_BYTES: u64 = 1024;
pub const MAX_WAKE_SECRET_VALUE_BYTES: usize = 256;

/// Platform-accurate `O_NOFOLLOW | O_NONBLOCK` open flags via `libc` constants,
/// closing symlink and FIFO open races across macOS, Linux (`x86_64` and `aarch64`),
/// and BSD without unsafe code.
#[cfg(unix)]
pub(crate) fn apply_safe_secret_open_flags(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
}

pub(crate) struct ReadSecretError {
    pub(crate) not_found: bool,
    pub(crate) message: String,
}

impl ReadSecretError {
    fn other(message: String) -> Self {
        Self {
            not_found: false,
            message,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretModeConstraint {
    OwnerOnly0600Mask,
    Exact0600,
    Exact0600Or0640,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpectedSecretOwner {
    Root,
    CurrentUser(u32),
    #[cfg_attr(
        not(feature = "test-doubles"),
        allow(
            dead_code,
            reason = "only used in test-doubles synthetic floor fixtures"
        )
    )]
    RootOrCurrentUser(u32),
}

/// Trust tier governing permission and ownership verification on wake credential files.
///
/// Mode `0o640` (for a dedicated read-only watch group, with no hard-coded group name) is
/// permitted strictly when both the wake route target and the secret file path come from a
/// validated Layer 1 system floor (`/etc/hgy/hooks.toml`) and the file is owned by `uid == 0`.
/// User-owned setups outside Layer 1 require owner UID and exact `0o600`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeSecretFileTier {
    SystemFloor { require_root_owned: bool },
    UserOwned,
}

impl WakeSecretFileTier {
    #[cfg(unix)]
    fn effective_require_root_owned(self) -> bool {
        match self {
            Self::SystemFloor { require_root_owned } => {
                #[cfg(not(feature = "test-doubles"))]
                let _ = require_root_owned;
                #[cfg(not(feature = "test-doubles"))]
                {
                    true
                }
                #[cfg(feature = "test-doubles")]
                {
                    require_root_owned
                }
            }
            Self::UserOwned => false,
        }
    }
}

#[cfg(unix)]
fn check_secret_mode(
    path: &Path,
    mode: u32,
    constraint: SecretModeConstraint,
    label: &str,
) -> Result<(), String> {
    match constraint {
        SecretModeConstraint::OwnerOnly0600Mask => {
            if mode & 0o177 != 0 {
                return Err(format!(
                    "refusing insecure {label} {} (mode {:04o}; expected 0600)",
                    path.display(),
                    mode
                ));
            }
        }
        SecretModeConstraint::Exact0600 => {
            if mode != 0o600 {
                return Err(format!(
                    "refusing insecure {label} {} (mode {:04o}; expected exact 0600)",
                    path.display(),
                    mode
                ));
            }
        }
        SecretModeConstraint::Exact0600Or0640 => {
            if !matches!(mode, 0o600 | 0o640) {
                return Err(format!(
                    "refusing insecure {label} {} (mode {:04o}; expected exact 0600 or 0640)",
                    path.display(),
                    mode
                ));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_secret_uid(
    path: &Path,
    uid: u32,
    expected: ExpectedSecretOwner,
    label: &str,
) -> Result<(), String> {
    match expected {
        ExpectedSecretOwner::Root => {
            if uid != 0 {
                return Err(format!(
                    "refusing {label} {} not owned by root (uid={uid})",
                    path.display()
                ));
            }
        }
        ExpectedSecretOwner::CurrentUser(euid) => {
            if uid != euid {
                return Err(format!(
                    "refusing {label} {} owned by uid {uid} (expected {euid})",
                    path.display()
                ));
            }
        }
        ExpectedSecretOwner::RootOrCurrentUser(euid) => {
            if uid != 0 && uid != euid {
                return Err(format!(
                    "refusing {label} {} owned by uid {uid} (expected root or {euid})",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

/// Shared bounded, zeroizing regular-file reader opening with `O_NOFOLLOW | O_NONBLOCK` and
/// re-verifying `(dev, ino)`, `nlink`, owner UID, and mode bits on the opened file descriptor.
pub(crate) fn read_regular_secret_bytes_with_policy(
    path: &Path,
    max_bytes: u64,
    label: &str,
    mode_constraint: SecretModeConstraint,
    require_single_link: bool,
    expected_uid: Option<ExpectedSecretOwner>,
) -> Result<Zeroizing<Vec<u8>>, ReadSecretError> {
    let link_meta = std::fs::symlink_metadata(path).map_err(|e| ReadSecretError {
        not_found: e.kind() == std::io::ErrorKind::NotFound,
        message: format!("stat {label} {}: {e}", path.display()),
    })?;
    if link_meta.file_type().is_symlink() {
        return Err(ReadSecretError::other(format!(
            "refusing symlink {label} {}",
            path.display()
        )));
    }
    if !link_meta.file_type().is_file() {
        return Err(ReadSecretError::other(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if require_single_link && link_meta.nlink() != 1 {
            return Err(ReadSecretError::other(format!(
                "refusing hardlinked {label} {} (nlink={}; expected 1)",
                path.display(),
                link_meta.nlink()
            )));
        }
        if let Some(expected) = expected_uid {
            check_secret_uid(path, link_meta.uid(), expected, label)
                .map_err(ReadSecretError::other)?;
        }
        let lmode = link_meta.permissions().mode() & 0o777;
        check_secret_mode(path, lmode, mode_constraint, label).map_err(ReadSecretError::other)?;
    }
    #[cfg(not(unix))]
    let _ = (require_single_link, expected_uid);
    if link_meta.len() > max_bytes {
        return Err(ReadSecretError::other(format!(
            "{label} {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    apply_safe_secret_open_flags(&mut open_opts);
    let file = open_opts.open(path).map_err(|e| ReadSecretError {
        not_found: e.kind() == std::io::ErrorKind::NotFound,
        message: format!("open {label} {}: {e}", path.display()),
    })?;
    let meta = file
        .metadata()
        .map_err(|e| ReadSecretError::other(format!("fstat {label} {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(ReadSecretError::other(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if meta.dev() != link_meta.dev() || meta.ino() != link_meta.ino() {
            return Err(ReadSecretError::other(format!(
                "{label} {} changed during open",
                path.display()
            )));
        }
        if require_single_link && meta.nlink() != 1 {
            return Err(ReadSecretError::other(format!(
                "refusing hardlinked {label} {} (nlink={}; expected 1)",
                path.display(),
                meta.nlink()
            )));
        }
        if let Some(expected) = expected_uid {
            check_secret_uid(path, meta.uid(), expected, label).map_err(ReadSecretError::other)?;
        }
        let mode = meta.permissions().mode() & 0o777;
        check_secret_mode(path, mode, mode_constraint, label).map_err(ReadSecretError::other)?;
    }
    if meta.len() > max_bytes {
        return Err(ReadSecretError::other(format!(
            "{label} {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| ReadSecretError::other(format!("read {label} {}: {e}", path.display())))?;
    if buf.len() as u64 > max_bytes {
        return Err(ReadSecretError::other(format!(
            "{label} {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Strictly validate the string syntax of a wake credential file path (`bearer_token_file` or
/// `hmac_secret_file`) without accessing the filesystem.
pub fn validate_wake_secret_file_path_syntax(raw: &str, label: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.len() > 1024 {
        return Err(format!("{label} path must be 1..=1024 bytes"));
    }
    if raw.trim().len() != raw.len() || raw.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(format!(
            "{label} path must not contain control characters or leading/trailing whitespace"
        ));
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "{label} path must be an absolute path without `..` components"
        ));
    }
    Ok(path)
}

#[cfg(unix)]
fn validate_user_owned_dir_meta(
    dir: &Path,
    meta: &std::fs::Metadata,
    label: &str,
    euid: u32,
    allow_sticky_root_writable: bool,
) -> Result<(), CliError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    if !meta.file_type().is_dir() {
        return Err(bad_input(format!(
            "{label} parent {} must be a directory",
            dir.display()
        )));
    }
    let uid = meta.uid();
    if uid != euid && uid != 0 {
        return Err(bad_input(format!(
            "refusing {label} parent directory {} owned by uid {uid} (expected {euid} or root)",
            dir.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    let writable_by_others = (mode & 0o022) != 0;
    let sticky_root = allow_sticky_root_writable && uid == 0 && (mode & 0o1000) != 0;
    if writable_by_others && !sticky_root {
        return Err(bad_input(format!(
            "refusing group- or world-writable {label} parent directory {} (mode {:04o})",
            dir.display(),
            mode
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_user_or_root_ancestors(target: &Path, label: &str, euid: u32) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt as _;
    let Some(immediate_parent) = target.parent() else {
        return Ok(());
    };
    let mut chain: Vec<PathBuf> = immediate_parent
        .ancestors()
        .map(Path::to_path_buf)
        .collect();
    chain.reverse();
    for dir in chain {
        let is_immediate = dir == immediate_parent;
        let lmeta = std::fs::symlink_metadata(&dir).map_err(|e| {
            bad_input(format!(
                "cannot stat {label} parent directory {}: {e}",
                dir.display()
            ))
        })?;
        if lmeta.file_type().is_symlink() {
            if is_immediate {
                return Err(bad_input(format!(
                    "refusing symlink {label} parent directory {}",
                    dir.display()
                )));
            }
            if lmeta.uid() != 0 {
                return Err(bad_input(format!(
                    "refusing unsafe symlink {label} parent directory {} not owned by root (uid={})",
                    dir.display(),
                    lmeta.uid()
                )));
            }
            let resolved = std::fs::canonicalize(&dir).map_err(|e| {
                bad_input(format!(
                    "cannot resolve symlink {label} parent directory {}: {e}",
                    dir.display()
                ))
            })?;
            let mut canon_chain: Vec<PathBuf> =
                resolved.ancestors().map(Path::to_path_buf).collect();
            canon_chain.reverse();
            for cdir in canon_chain {
                let cmeta = std::fs::symlink_metadata(&cdir).map_err(|e| {
                    bad_input(format!(
                        "cannot stat resolved {label} parent directory {}: {e}",
                        cdir.display()
                    ))
                })?;
                validate_user_owned_dir_meta(&cdir, &cmeta, label, euid, true)?;
            }
        } else {
            validate_user_owned_dir_meta(&dir, &lmeta, label, euid, !is_immediate)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_wake_secret_ancestors(
    path: &Path,
    tier: WakeSecretFileTier,
    label: &str,
) -> Result<ExpectedSecretOwner, CliError> {
    match tier {
        WakeSecretFileTier::SystemFloor { .. } => {
            if tier.effective_require_root_owned() {
                validate_root_owned_ancestors(path, label, true)?;
                Ok(ExpectedSecretOwner::Root)
            } else {
                let euid = crate::hooks_config::current_effective_uid().map_err(bad_input)?;
                validate_user_or_root_ancestors(path, label, euid)?;
                Ok(ExpectedSecretOwner::RootOrCurrentUser(euid))
            }
        }
        WakeSecretFileTier::UserOwned => {
            let euid = crate::hooks_config::current_effective_uid().map_err(bad_input)?;
            validate_user_or_root_ancestors(path, label, euid)?;
            Ok(ExpectedSecretOwner::CurrentUser(euid))
        }
    }
}

fn wake_secret_mode_constraint(tier: WakeSecretFileTier) -> SecretModeConstraint {
    match tier {
        WakeSecretFileTier::SystemFloor { .. } => SecretModeConstraint::Exact0600Or0640,
        WakeSecretFileTier::UserOwned => SecretModeConstraint::Exact0600,
    }
}

/// Validate wake secret file metadata (`lstat` + ancestor checks) WITHOUT calling `open()`.
///
/// Enforces regular file (no leaf symlink), `nlink == 1`, expected owner UID, exact permissions
/// (`0o600`, or `0o600`/`0o640` strictly under validated Layer 1), safe non-symlink ancestors,
/// and `<= MAX_WAKE_SECRET_FILE_BYTES`.
pub fn validate_wake_secret_file_metadata(
    path: &Path,
    tier: WakeSecretFileTier,
    label: &str,
) -> Result<(), CliError> {
    let raw = path.to_str().ok_or_else(|| {
        bad_input(format!(
            "{label} path {} must be valid UTF-8",
            path.display()
        ))
    })?;
    let _ = validate_wake_secret_file_path_syntax(raw, label).map_err(bad_input)?;
    #[cfg(unix)]
    let expected_uid = validate_wake_secret_ancestors(path, tier, label)?;
    let link_meta = std::fs::symlink_metadata(path)
        .map_err(|e| bad_input(format!("stat {label} {}: {e}", path.display())))?;
    if link_meta.file_type().is_symlink() {
        return Err(bad_input(format!(
            "refusing symlink {label} {}",
            path.display()
        )));
    }
    if !link_meta.file_type().is_file() {
        return Err(bad_input(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if link_meta.nlink() != 1 {
            return Err(bad_input(format!(
                "refusing hardlinked {label} {} (nlink={}; expected 1)",
                path.display(),
                link_meta.nlink()
            )));
        }
        check_secret_uid(path, link_meta.uid(), expected_uid, label).map_err(bad_input)?;
        let mode = link_meta.permissions().mode() & 0o777;
        check_secret_mode(path, mode, wake_secret_mode_constraint(tier), label)
            .map_err(bad_input)?;
    }
    #[cfg(not(unix))]
    let _ = tier;
    if link_meta.len() > MAX_WAKE_SECRET_FILE_BYTES {
        return Err(bad_input(format!(
            "{label} {} exceeds maximum size ({MAX_WAKE_SECRET_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(())
}

/// Open, verify, and read a wake credential file (`bearer_token_file` or `hmac_secret_file`)
/// into a zeroizing buffer. Must be invoked ONLY by the wake runner (never during shared
/// `hooks.toml` config loading).
pub fn open_and_read_wake_secret_file(
    path: &Path,
    tier: WakeSecretFileTier,
    label: &str,
) -> Result<Zeroizing<String>, CliError> {
    let raw = path.to_str().ok_or_else(|| {
        bad_input(format!(
            "{label} path {} must be valid UTF-8",
            path.display()
        ))
    })?;
    let _ = validate_wake_secret_file_path_syntax(raw, label).map_err(bad_input)?;
    #[cfg(unix)]
    let expected_uid = Some(validate_wake_secret_ancestors(path, tier, label)?);
    #[cfg(not(unix))]
    let expected_uid = None;

    let mut bytes = read_regular_secret_bytes_with_policy(
        path,
        MAX_WAKE_SECRET_FILE_BYTES,
        label,
        wake_secret_mode_constraint(tier),
        true,
        expected_uid,
    )
    .map_err(|e| bad_input(e.message))?;

    let owned_vec = std::mem::take(&mut *bytes);
    let text = Zeroizing::new(String::from_utf8(owned_vec).map_err(|e| {
        let mut bad = e.into_bytes();
        bad.zeroize();
        bad_input(format!(
            "{label} {} must contain valid UTF-8",
            path.display()
        ))
    })?);
    let trimmed = Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_string());
    if trimmed.is_empty() {
        return Err(bad_input(format!(
            "{label} {} must not be empty",
            path.display()
        )));
    }
    if trimmed.len() > MAX_WAKE_SECRET_VALUE_BYTES {
        return Err(bad_input(format!(
            "{label} {} exceeds maximum secret length ({MAX_WAKE_SECRET_VALUE_BYTES} bytes)",
            path.display()
        )));
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(bad_input(format!(
            "{label} {} must contain printable ASCII characters (0x21..=0x7E) on a single line",
            path.display()
        )));
    }
    Ok(trimmed)
}
