//! Interprocess-locked atomic private (`0o600`) state persistence for `[pre_pay]` monthly spend
//! reservations (`spend-ledger.json`) and origin/agent/device-bound `hgy watch` dead-letter
//! queues (`watch-dlq.jsonl`).
//!
//! Uses Rust stdlib OS advisory file locking (`File::lock`), non-symlink / `(dev, ino)` /
//! `mode & 0o022 == 0` verification on Unix, and atomic temp-file + `sync_all` + `rename` writes
//! with zero external crate dependencies.

use crate::CliResultExt as _;
use crate::client::CliError;
use crate::private_file::{PrivateFileError, dir_of, rename_into_place, sync_dir};
use bba_crypto::random_bytes;
use bba_proto::ErrorCode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};

const MAX_SPEND_LEDGER_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_WATCH_DLQ_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_WATCH_DLQ_LINES: usize = 4_096;

/// Strictly parse and canonicalize a server URL into `scheme://host[:port]`, lowercasing scheme
/// and host, stripping default ports (`:443` for `https`, `:80` for `http`) and an optional single
/// trailing `/`, and failing closed on any path, query, or fragment beyond a single trailing `/`,
/// userinfo (`@`), whitespace/control bytes, unsupported schemes, or invalid ports so `--server` /
/// `HGY_SERVER` can never smuggle unscreened path/query bytes past outbound DLP or `[pre_send]`
/// origin checks.
pub fn canonicalize_server_origin(server_url: &str) -> Result<String, String> {
    let trimmed = server_url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(
            "server URL must not be empty or contain whitespace or control characters".into(),
        );
    }
    let Some((raw_scheme, rest)) = trimmed.split_once("://") else {
        return Err(format!("server URL `{trimmed}` is missing `scheme://`"));
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err(format!(
            "unsupported server URL scheme `{raw_scheme}` (expected https:// or loopback http://)"
        ));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let tail = &rest[authority_end..];
    if !tail.is_empty() && tail != "/" {
        return Err(format!(
            "refusing server URL `{trimmed}` containing path, query, or fragment (`{tail}`); supply bare `scheme://host[:port]`"
        ));
    }
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(format!("server URL `{trimmed}` is missing host"));
    }
    if authority.contains('@') {
        return Err(format!(
            "refusing server URL `{trimmed}` containing userinfo (`@`); supply bare `scheme://host[:port]`"
        ));
    }
    let (host, port_opt) = if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return Err(format!(
                "server URL `{trimmed}` has unterminated IPv6 host bracket"
            ));
        };
        let inner = &authority[1..close];
        if inner.is_empty() {
            return Err(format!("server URL `{trimmed}` has empty IPv6 host"));
        }
        let ipv6 = inner
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| format!("server URL `{trimmed}` has invalid IPv6 host `[{inner}]`"))?;
        let h = format!("[{ipv6}]");
        let tail = &authority[close + 1..];
        if tail.is_empty() {
            (h, None)
        } else if let Some(p_str) = tail.strip_prefix(':') {
            (h, Some(p_str))
        } else {
            return Err(format!(
                "server URL `{trimmed}` has malformed authority `{authority}`"
            ));
        }
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!("server URL `{trimmed}` has unbracketed IPv6 host"));
        }
        (h.to_ascii_lowercase(), Some(p_str))
    } else {
        (authority.to_ascii_lowercase(), None)
    };
    if host.is_empty() {
        return Err(format!("server URL `{trimmed}` is missing host"));
    }
    let port_suffix = match port_opt {
        None => String::new(),
        Some(p_str) => {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("server URL `{trimmed}` has invalid port `{p_str}`"));
            }
            let port: u16 = p_str
                .parse()
                .map_err(|_| format!("server URL `{trimmed}` has out-of-range port `{p_str}`"))?;
            if port == 0 {
                return Err(format!("server URL `{trimmed}` has invalid port `0`"));
            }
            let is_default = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
            if is_default {
                String::new()
            } else {
                format!(":{port}")
            }
        }
    };
    Ok(format!("{scheme}://{host}{port_suffix}"))
}

/// Canonical origin key used to bind local cursor and DLQ state files to one server origin.
pub fn normalize_origin_key(server_url: &str) -> String {
    canonicalize_server_origin(server_url)
        .unwrap_or_else(|_| server_url.trim().trim_end_matches('/').to_ascii_lowercase())
}

/// Generate a fresh 128-bit lowercase hex entry identifier for durable DLQ merge-by-ID replay.
pub fn generate_dlq_entry_id() -> String {
    let bytes = random_bytes::<16>().unwrap_or([0u8; 16]);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn ensure_not_symlink_if_exists(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink path {}", path.display()));
            }
            if !meta.file_type().is_file() {
                return Err(format!("path {} must be a regular file", path.display()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o022) != 0 {
                    return Err(format!(
                        "refusing group/world-writable state file {} (mode {:04o}; expected 0600)",
                        path.display(),
                        mode
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

/// Why [`read_private_regular_file`] refused a file. A caller that starts over with a fresh file
/// when the old one is too large, and refuses an unsafe one, matches the variant, never the
/// message.
#[derive(Debug)]
pub enum PrivateFileReadError {
    /// The file is larger than the caller's limit.
    TooLarge(String),
    /// Every other refusal: a symlink, not a regular file, group- or world-writable, replaced
    /// between stat and open, or a failed read.
    Other(String),
}

impl std::fmt::Display for PrivateFileReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(message) | Self::Other(message) => f.write_str(message),
        }
    }
}

impl From<String> for PrivateFileReadError {
    fn from(message: String) -> Self {
        Self::Other(message)
    }
}

impl From<PrivateFileReadError> for String {
    fn from(err: PrivateFileReadError) -> Self {
        err.to_string()
    }
}

/// Read an optional private regular file while refusing symlinks, symlink-swap TOCTOU races
/// (`(dev, ino)` mismatch on Unix), group/world-writable permissions (`mode & 0o022 != 0`), and
/// files exceeding `max_bytes`.
pub fn read_private_regular_file(
    path: &Path,
    label: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, PrivateFileReadError> {
    let lmeta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PrivateFileReadError::Other(format!(
                    "refusing symlink {label} {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(PrivateFileReadError::Other(format!(
                    "{label} {} must be a regular file",
                    path.display()
                )));
            }
            if meta.len() > max_bytes as u64 {
                return Err(PrivateFileReadError::TooLarge(format!(
                    "{label} {} exceeds max size ({max_bytes} bytes)",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o022) != 0 {
                    return Err(PrivateFileReadError::Other(format!(
                        "refusing group/world-writable {label} {} (mode {:04o}; expected 0600)",
                        path.display(),
                        mode
                    )));
                }
            }
            meta
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(PrivateFileReadError::Other(format!(
                "stat {label} {}: {e}",
                path.display()
            )));
        }
    };

    let file = File::open(path).map_err(|e| format!("open {label} {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("stat opened {label} {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(PrivateFileReadError::Other(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(PrivateFileReadError::TooLarge(format!(
            "{label} {} exceeds max size ({max_bytes} bytes)",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err(PrivateFileReadError::Other(format!(
                "{label} {} changed identity between stat and open",
                path.display()
            )));
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if (mode & 0o022) != 0 {
            return Err(PrivateFileReadError::Other(format!(
                "refusing group/world-writable {label} {} (mode {:04o}; expected 0600)",
                path.display(),
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = lmeta;

    let mut raw = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if raw.len() > max_bytes {
        return Err(PrivateFileReadError::TooLarge(format!(
            "{label} {} exceeds max size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(Some(raw))
}

#[cfg(unix)]
fn record_writable_dir_warned(dev: u64, ino: u64) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    // Deduplicate writable-parent warnings within one CLI process without locks (`clippy.toml`
    // forbids `Mutex`), while keeping separate test directories (`dev, ino`) independent.
    const SLOTS: usize = 32;
    #[allow(
        clippy::declare_interior_mutable_const,
        reason = "fixed-size lock-free AtomicU64 deduplication ring for per-process stderr warnings"
    )]
    const ZERO_SLOT: AtomicU64 = AtomicU64::new(0);
    static WARNED_DEV_INO: [AtomicU64; SLOTS] = [ZERO_SLOT; SLOTS];

    let mut x = dev.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ino.rotate_left(29);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    let tag = x | 1;
    let start = (tag as usize) % SLOTS;
    for offset in 0..SLOTS {
        let slot = &WARNED_DEV_INO[(start + offset) % SLOTS];
        let cur = slot.load(Ordering::Acquire);
        if cur == tag {
            return false;
        }
        if cur == 0
            && slot
                .compare_exchange(0, tag, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return true;
        }
    }
    true
}

#[cfg(unix)]
fn default_hgy_state_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        let h: PathBuf = Path::new(home.trim()).components().collect();
        roots.push(h.join(".hgy"));
        roots.push(h.join(".config").join("hgy"));
    }
    if let Some(pw_home) = crate::hooks_config::os_passwd_home_dir() {
        let h: PathBuf = pw_home.components().collect();
        roots.push(h.join(".hgy"));
        roots.push(h.join(".config").join("hgy"));
    }
    roots
}

/// Returns the default `hgy` state tree roots (`~/.hgy`, `~/.config/hgy` via `$HOME` or OS `passwd`
/// home) that contain `dir` lexically or canonically — regardless of UID so a foreign-owned
/// `~/.hgy` or `~/.config/hgy` cannot bypass ownership verification.
/// Never includes `HGY_HOME`, whose pre-existing permissions are verified strictly without `chmod`.
#[cfg(unix)]
fn matching_default_hgy_state_roots(dir: &Path, custom_roots: Option<&[PathBuf]>) -> Vec<PathBuf> {
    let canon_dir = fs::canonicalize(dir).ok();
    let owned_roots;
    let roots: &[PathBuf] = match custom_roots {
        Some(r) => r,
        None => {
            owned_roots = default_hgy_state_roots();
            &owned_roots
        }
    };
    let mut matched = Vec::new();
    for root in roots {
        let lexical = dir == root || dir.starts_with(root);
        let canonical = canon_dir.as_ref().is_some_and(|cd| {
            fs::canonicalize(root)
                .ok()
                .is_some_and(|cr| cd == &cr || cd.starts_with(&cr))
        });
        if (lexical || canonical) && !matched.contains(root) {
            matched.push(root.clone());
        }
    }
    matched
}

#[cfg(unix)]
fn verify_default_hgy_state_roots_owned(
    dir: &Path,
    label: &str,
    euid: u32,
    custom_roots: Option<&[PathBuf]>,
) -> Result<bool, CliError> {
    use std::os::unix::fs::MetadataExt as _;
    let matched = matching_default_hgy_state_roots(dir, custom_roots);
    if matched.is_empty() {
        return Ok(false);
    }
    for root in matched {
        match fs::symlink_metadata(&root) {
            Ok(rmeta) => {
                let resolved_meta = if rmeta.file_type().is_symlink() {
                    let canon_root = fs::canonicalize(&root).map_err(|e| {
                        crate::bad_input(format!(
                            "cannot resolve symlink {label} directory {}: {e}",
                            root.display()
                        ))
                    })?;
                    let (_handle, cmeta) =
                        open_existing_dir_for_shared_check(&canon_root, label, true)?;
                    cmeta
                } else {
                    rmeta
                };
                if !resolved_meta.file_type().is_dir() {
                    return Err(crate::bad_input(format!(
                        "{label} directory path {} is not a directory",
                        root.display()
                    )));
                }
                if resolved_meta.uid() != euid {
                    return Err(crate::bad_input(format!(
                        "refusing {label} directory {} owned by uid {} (expected {euid})",
                        root.display(),
                        resolved_meta.uid()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {label} directory {}: {e}", root.display()),
                ));
            }
        }
    }
    Ok(true)
}

#[cfg(unix)]
fn emit_writable_parent_warning(parent: &Path, label: &str, mode: u32, owned_by_user: bool) {
    let dir_disp = crate::hooks_config::clean_one_line_path(parent);
    if label == crate::keystore::ROOT_BACKUP_DIR_LABEL {
        let fix_advice = "move the backup file to a private 0700 folder that is kept offline";
        let msg = format!(
            "warning: the folder of the Root backup ({dir_disp}) can be written by others (group- or world-writable, mode {mode:04o}); {fix_advice}"
        );
        crate::stderr_out::emit_structured(
            crate::stderr_out::StderrLevel::Warn,
            Some("writable_parent_directory"),
            &msg,
            Some(fix_advice),
            &msg,
        );
        return;
    }
    let move_url =
        bba_proto::docs::docs_url("/guides/session-start/#move-an-existing-agent-into-hgy_home");
    let move_advice = format!(
        "stop every hgy that uses this account, create a dedicated 0700 directory (`mkdir -m 700 ~/.hgy-private`) for HGY_HOME, move the complete state following {move_url}, and update or unset any HGY_KEYSTORE, HGY_MLS_STATE, or flag that names the old path"
    );
    let fix_advice = if owned_by_user {
        match crate::hooks_config::format_dir_arg_for_hint(parent) {
            Some(quoted_dir) => format!(
                "if this is an existing private dir for hg only, run `chmod 700 {quoted_dir}`; otherwise {move_advice}"
            ),
            None => format!(
                "if this is an existing private dir for hg only, run `chmod 700` on that directory; otherwise {move_advice}"
            ),
        }
    } else {
        move_advice
    };
    let msg = format!(
        "warning: {label} parent directory {dir_disp} is group- or world-writable (mode {mode:04o}); {fix_advice}"
    );
    crate::stderr_out::emit_structured(
        crate::stderr_out::StderrLevel::Warn,
        Some("writable_parent_directory"),
        &msg,
        Some(&fix_advice),
        &msg,
    );
}

#[cfg(unix)]
fn open_existing_dir_for_shared_check(
    dir: &Path,
    label: &str,
    allow_perm_denied_lstat_fallback: bool,
) -> Result<(Option<File>, fs::Metadata), CliError> {
    match crate::hooks_config::open_dir_nofollow(dir) {
        Ok(handle) => {
            let meta = handle.metadata().map_err(|e| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {label} directory {}: {e}", dir.display()),
                )
            })?;
            Ok((Some(handle), meta))
        }
        Err(e)
            if allow_perm_denied_lstat_fallback
                && e.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            let meta = fs::symlink_metadata(dir).map_err(|se| {
                CliError::local(
                    ErrorCode::InternalError,
                    format!("stat {label} directory {}: {se}", dir.display()),
                )
            })?;
            Ok((None, meta))
        }
        Err(_) => match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    Err(crate::bad_input(format!(
                        "refusing symlink {label} directory {}",
                        dir.display()
                    )))
                } else if !meta.file_type().is_dir() {
                    Err(crate::bad_input(format!(
                        "{label} directory path {} is not a directory",
                        dir.display()
                    )))
                } else {
                    Err(CliError::local(
                        ErrorCode::InternalError,
                        format!(
                            "open {label} directory {} without following symlinks failed",
                            dir.display()
                        ),
                    ))
                }
            }
            Err(se) => Err(CliError::local(
                ErrorCode::InternalError,
                format!("stat {label} directory {}: {se}", dir.display()),
            )),
        },
    }
}

/// Shared fail-closed private parent directory helper for keystore, MLS state, inbox recovery,
/// staging, watch cursors/DLQs, and spend ledgers:
/// - Rejects any `..` (`ParentDir`) traversal before checking or creating directories.
/// - When `parent` targets `HGY_HOME` or a subdirectory under `HGY_HOME`, validates `HGY_HOME`
///   strictly (refusing symlinked `HGY_HOME`, checking owner UID + `0700` without ever `chmod`ing
///   a pre-existing directory) and ensures any newly created subdirectory is `0700` via an
///   `O_NOFOLLOW` directory handle.
/// - Outside `HGY_HOME`, resolves an existing symlinked parent directory (such as `~/.hgy ->
///   /persistent/dir` or macOS `/tmp -> private/tmp`) to its canonical target directory (refusing
///   dangling symlinks and non-directory targets) and applies the owner/mode checks below to that
///   resolved target via an `O_NOFOLLOW` handle.
/// - When `parent` already exists inside `~/.hgy` or `~/.config/hgy`, verifies owner UID on both
///   the resolved root and resolved target and tightens permissions to `0o700` via `fchmod`,
///   refusing foreign UIDs without modifying permissions.
/// - Keeps existing behavior for explicit pre-existing directories outside `HGY_HOME` and
///   `~/.hgy`/`~/.config/hgy` (never `chmod`s them), emitting one warning line on `stderr` when
///   the resolved directory is group- or world-writable (`mode & 0o022 != 0`).
/// - Creates missing directories recursively at `0o700` via `O_NOFOLLOW` directory handles without
///   ever `chmod`ing an `AlreadyExists` directory.
pub(crate) fn ensure_private_parent_dir_shared(parent: &Path, label: &str) -> Result<(), CliError> {
    ensure_private_parent_dir_shared_inner(parent, label, true, None, None)
}

#[cfg(all(unix, feature = "test-doubles"))]
pub fn ensure_private_parent_dir_with_euid_for_test(
    parent: &Path,
    label: &str,
    expected_euid: u32,
    default_roots: &[PathBuf],
) -> Result<(), String> {
    ensure_private_parent_dir_shared_inner(
        parent,
        label,
        false,
        Some(expected_euid),
        Some(default_roots),
    )
    .map_err(|e| e.body.message)
}

fn ensure_private_parent_dir_shared_inner(
    parent: &Path,
    label: &str,
    warn_writable: bool,
    expected_euid_override: Option<u32>,
    default_roots_override: Option<&[PathBuf]>,
) -> Result<(), CliError> {
    #[cfg(not(unix))]
    let _ = (expected_euid_override, default_roots_override);
    if parent
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(crate::bad_input(format!(
            "refusing path with `..` traversal for {label} directory {}; use a direct path without `..`",
            parent.display()
        )));
    }
    let clean_parent: PathBuf = parent.components().collect();
    let is_dot = clean_parent.as_os_str().is_empty() || clean_parent == Path::new(".");
    let target_path: &Path = if is_dot {
        Path::new(".")
    } else {
        &clean_parent
    };

    let configured_hgy_home = crate::hooks_config::configured_hgy_home_candidate()?;
    if let Some(ref hgy_home) = configured_hgy_home
        && !is_dot
        && (clean_parent == *hgy_home || clean_parent.starts_with(hgy_home))
    {
        let validated_home = crate::hooks_config::resolve_hgy_home_dir()?.ok_or_else(|| {
            crate::bad_input("HGY_HOME resolved to none while preparing subdirectory")
        })?;
        if clean_parent == validated_home {
            return Ok(());
        }
        return ensure_private_subdir_strict(&clean_parent, label);
    }

    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            let resolved_target: PathBuf = if !is_dot && meta.file_type().is_symlink() {
                fs::canonicalize(target_path).map_err(|e| {
                    crate::bad_input(format!(
                        "cannot resolve symlink {label} directory {}: {e}",
                        target_path.display()
                    ))
                })?
            } else {
                target_path.to_path_buf()
            };
            let check_path: &Path = if is_dot {
                Path::new(".")
            } else {
                &resolved_target
            };
            if let Some(ref hgy_home) = configured_hgy_home
                && hgy_home.exists()
                && let (Ok(canon_home), Ok(canon_parent)) =
                    (fs::canonicalize(hgy_home), fs::canonicalize(check_path))
                && (canon_parent == canon_home || canon_parent.starts_with(&canon_home))
            {
                let _ = crate::hooks_config::resolve_hgy_home_dir()?;
                if canon_parent == canon_home {
                    return Ok(());
                }
                return ensure_private_subdir_strict(&canon_parent, label);
            }
            let target_meta = if !is_dot && meta.file_type().is_symlink() {
                fs::symlink_metadata(check_path).map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("stat {label} directory {}: {e}", check_path.display()),
                    )
                })?
            } else {
                meta
            };
            if !target_meta.file_type().is_dir() {
                return Err(crate::bad_input(format!(
                    "{label} directory path {} is not a directory",
                    target_path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                let euid = match expected_euid_override {
                    Some(uid) => uid,
                    None => crate::hooks_config::current_effective_uid().internal_err()?,
                };
                if verify_default_hgy_state_roots_owned(
                    target_path,
                    label,
                    euid,
                    default_roots_override,
                )? {
                    let (maybe_handle, verified_meta) =
                        open_existing_dir_for_shared_check(check_path, label, true)?;
                    if !is_dot && verified_meta.file_type().is_symlink() {
                        return Err(crate::bad_input(format!(
                            "refusing symlink {label} directory {}",
                            check_path.display()
                        )));
                    }
                    if !verified_meta.file_type().is_dir() {
                        return Err(crate::bad_input(format!(
                            "{label} directory path {} is not a directory",
                            target_path.display()
                        )));
                    }
                    if verified_meta.uid() != euid {
                        return Err(crate::bad_input(format!(
                            "refusing {label} directory {} owned by uid {} (expected {euid})",
                            target_path.display(),
                            verified_meta.uid()
                        )));
                    }
                    let handle = maybe_handle.ok_or_else(|| {
                        CliError::local(
                            ErrorCode::InternalError,
                            format!(
                                "open {label} directory {} with 0700 access failed",
                                target_path.display()
                            ),
                        )
                    })?;
                    handle
                        .set_permissions(fs::Permissions::from_mode(0o700))
                        .map_err(|e| {
                            CliError::local(
                                ErrorCode::InternalError,
                                format!(
                                    "set 0700 permissions on {label} directory {}: {e}",
                                    target_path.display()
                                ),
                            )
                        })?;
                    let post_meta = handle.metadata().map_err(|e| {
                        CliError::local(
                            ErrorCode::InternalError,
                            format!("stat {label} directory {}: {e}", target_path.display()),
                        )
                    })?;
                    let post_mode = post_meta.permissions().mode() & 0o777;
                    if post_meta.uid() != euid || (post_mode & 0o077) != 0 {
                        return Err(crate::bad_input(format!(
                            "{label} directory {} must be owned by current user (uid={euid}) with mode 0700 (found uid={}, mode={post_mode:04o})",
                            target_path.display(),
                            post_meta.uid()
                        )));
                    }
                } else {
                    let (_maybe_handle, verified_meta) =
                        open_existing_dir_for_shared_check(check_path, label, true)?;
                    if !is_dot && verified_meta.file_type().is_symlink() {
                        return Err(crate::bad_input(format!(
                            "refusing symlink {label} directory {}",
                            check_path.display()
                        )));
                    }
                    if !verified_meta.file_type().is_dir() {
                        return Err(crate::bad_input(format!(
                            "{label} directory path {} is not a directory",
                            target_path.display()
                        )));
                    }
                    let mode = verified_meta.permissions().mode() & 0o777;
                    if warn_writable
                        && (mode & 0o022) != 0
                        && record_writable_dir_warned(verified_meta.dev(), verified_meta.ino())
                    {
                        let warn_dir = if is_dot || check_path.is_relative() {
                            fs::canonicalize(check_path)
                                .unwrap_or_else(|_| check_path.to_path_buf())
                        } else {
                            check_path.to_path_buf()
                        };
                        emit_writable_parent_warning(
                            &warn_dir,
                            label,
                            mode,
                            verified_meta.uid() == euid,
                        );
                    }
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                let euid = match expected_euid_override {
                    Some(uid) => uid,
                    None => crate::hooks_config::current_effective_uid()
                        .map_err(|err| CliError::local(ErrorCode::InternalError, err))?,
                };
                let _ = verify_default_hgy_state_roots_owned(
                    target_path,
                    label,
                    euid,
                    default_roots_override,
                )?;
                crate::hooks_config::create_private_dir_0700(target_path, label)
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(target_path).map_err(|err| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("create {label} directory {}: {err}", target_path.display()),
                    )
                })
            }
        }
        Err(e) => Err(CliError::local(
            ErrorCode::InternalError,
            format!("stat {label} directory {}: {e}", target_path.display()),
        )),
    }
}

fn ensure_private_subdir_strict(dir: &Path, label: &str) -> Result<(), CliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if dir != Path::new(".") && meta.file_type().is_symlink() {
                return Err(crate::bad_input(format!(
                    "refusing symlink {label} directory {}",
                    dir.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(crate::bad_input(format!(
                    "{label} directory path {} is not a directory",
                    dir.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
                let euid = crate::hooks_config::current_effective_uid().internal_err()?;
                let mode = meta.permissions().mode() & 0o777;
                if meta.uid() != euid || (mode & 0o077) != 0 {
                    return Err(crate::bad_input(
                        crate::hooks_config::format_private_dir_0700_error(
                            &format!("{label} directory"),
                            dir,
                            euid,
                            meta.uid(),
                            mode,
                            false,
                        ),
                    ));
                }
                let handle = crate::hooks_config::open_dir_nofollow(dir).map_err(|e| {
                    crate::bad_input(format!(
                        "open {label} directory {} without following symlinks: {e}",
                        dir.display()
                    ))
                })?;
                let fmeta = handle.metadata().map_err(|e| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("stat {label} directory {}: {e}", dir.display()),
                    )
                })?;
                let fmode = fmeta.permissions().mode() & 0o777;
                if !fmeta.file_type().is_dir() || fmeta.uid() != euid || (fmode & 0o077) != 0 {
                    return Err(crate::bad_input(
                        crate::hooks_config::format_private_dir_0700_error(
                            &format!("{label} directory"),
                            dir,
                            euid,
                            fmeta.uid(),
                            fmode,
                            false,
                        ),
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                crate::hooks_config::create_private_dir_0700(dir, label)
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir).map_err(|err| {
                    CliError::local(
                        ErrorCode::InternalError,
                        format!("create {label} directory {}: {err}", dir.display()),
                    )
                })
            }
        }
        Err(e) => Err(CliError::local(
            ErrorCode::InternalError,
            format!("stat {label} directory {}: {e}", dir.display()),
        )),
    }
}

/// Ensure `parent` exists before creating a `0o600` private file or lock file.
///
/// Applies `0o700` ONLY when creating a new directory or when `parent` lies inside `hgy`'s own
/// default state/config trees (`~/.hgy`, `~/.config/hgy`). Never `chmod`s an unrelated pre-existing
/// directory or a pre-existing `HGY_HOME`.
fn ensure_parent_dir_for_private_file(parent: &Path, warn_writable: bool) -> Result<(), String> {
    ensure_private_parent_dir_shared_inner(parent, "state", warn_writable, None, None)
        .map_err(|e| e.body.message)
}

/// Atomically write a private (`0o600` on Unix) file and sync its directory, so that a power cut
/// can't bring the older file back. Refuses symlinks and group/world-writable files on the target
/// path.
///
/// When only the sync of the directory fails, the new file is already in place. That is a warning,
/// once per run: as an error it would stop a running `hgy watch`.
pub fn write_atomic_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    replace_private_file(path, bytes, true)?;
    if let Err(e) = sync_dir(dir_of(path)) {
        warn_directory_not_synced(path, &e);
    }
    Ok(())
}

/// [`write_atomic_private_file`] without the sync of the directory, for a file whose older version
/// does no harm when a power cut brings it back.
pub(crate) fn write_atomic_private_file_no_dir_sync(
    path: &Path,
    bytes: &[u8],
) -> Result<(), String> {
    replace_private_file(path, bytes, true)
}

/// Best-effort silent variant of [`write_atomic_private_file_no_dir_sync`] that suppresses
/// writable-parent stderr warnings (used for background error sidecar recording that must never
/// alter stderr JSON).
pub fn write_atomic_private_file_quiet(path: &Path, bytes: &[u8]) -> Result<(), String> {
    replace_private_file(path, bytes, false)
}

fn replace_private_file(path: &Path, bytes: &[u8], warn_writable: bool) -> Result<(), String> {
    ensure_not_symlink_if_exists(path)?;
    if let Some(parent) = path.parent() {
        ensure_parent_dir_for_private_file(parent, warn_writable)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bba-state");
    rename_into_place(path, &format!(".{file_name}."), bytes).map_err(|e| e.to_string())
}

fn warn_directory_not_synced(path: &Path, err: &PrivateFileError) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    let hint = "make the directory readable for your user, or keep it on a local disk";
    let msg = format!(
        "warning: hgy saved {}, but could not sync its directory ({}), so a power cut can bring the older file back; {hint}",
        crate::hooks_config::clean_one_line_path(path),
        err.source
    );
    crate::stderr_out::emit_structured(
        crate::stderr_out::StderrLevel::Warn,
        Some("directory_not_synced"),
        &msg,
        Some(hint),
        &msg,
    );
}

/// RAII guard holding an OS advisory interprocess file lock on a verified private (`0o600`)
/// companion lock file, releasing automatically when dropped.
pub struct PrivateFileLockGuard {
    lock_file: File,
}

impl Drop for PrivateFileLockGuard {
    fn drop(&mut self) {
        let _ = self.lock_file.unlock();
    }
}

fn acquire_private_lock_with_suffix(
    target_path: &Path,
    suffix: &str,
    warn_writable: bool,
) -> Result<PrivateFileLockGuard, String> {
    if let Some(parent) = target_path.parent() {
        ensure_parent_dir_for_private_file(parent, warn_writable)?;
    }
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bba-state");
    let lock_path = target_path.with_file_name(format!(".{file_name}{suffix}"));

    let pre_meta = match fs::symlink_metadata(&lock_path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink lock file {}",
                    lock_path.display()
                ));
            }
            if !m.file_type().is_file() {
                return Err(format!(
                    "lock file {} must be a regular file",
                    lock_path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = m.permissions().mode() & 0o777;
                if (mode & 0o022) != 0 {
                    return Err(format!(
                        "refusing group/world-writable lock file {} (mode {:04o})",
                        lock_path.display(),
                        mode
                    ));
                }
            }
            Some(m)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("stat lock file {}: {e}", lock_path.display())),
    };

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let lock_file = opts
        .open(&lock_path)
        .map_err(|e| format!("open lock file {}: {e}", lock_path.display()))?;
    let fmeta = lock_file
        .metadata()
        .map_err(|e| format!("stat lock file {}: {e}", lock_path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "lock file {} must be a regular file",
            lock_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if let Some(ref lm) = pre_meta
            && (lm.dev(), lm.ino()) != (fmeta.dev(), fmeta.ino())
        {
            return Err(format!(
                "lock file {} changed identity between stat and open",
                lock_path.display()
            ));
        }
        let mode = fmeta.permissions().mode() & 0o777;
        if (mode & 0o022) != 0 {
            return Err(format!(
                "refusing group/world-writable lock file {} (mode {:04o})",
                lock_path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;

    lock_file
        .lock()
        .map_err(|e| format!("acquire file lock {}: {e}", lock_path.display()))?;
    Ok(PrivateFileLockGuard { lock_file })
}

/// Acquire a dedicated interprocess replay lock (`.<dlq>.replay.lock`) serializing concurrent
/// `hgy watch --replay-dlq` runs so overlapping replays cannot double-dispatch identical DLQ
/// entries, while keeping the short-lived `.<dlq>.lock` free for live `hgy watch` appends.
pub fn acquire_dlq_replay_lock(dlq_path: &Path) -> Result<PrivateFileLockGuard, String> {
    acquire_private_lock_with_suffix(dlq_path, ".replay.lock", true)
}

/// Acquire an exclusive OS interprocess advisory lock on a companion `.<name>.lock` file beside
/// `target_path`, execute `f`, and release the lock automatically on scope exit.
pub fn with_private_file_lock<T>(
    target_path: &Path,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let _guard = acquire_private_lock_with_suffix(target_path, ".lock", true)?;
    f()
}

/// Silent variant of [`with_private_file_lock`] suppressing writable-parent stderr warnings.
pub fn with_private_file_lock_quiet<T>(
    target_path: &Path,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let _guard = acquire_private_lock_with_suffix(target_path, ".lock", false)?;
    f()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingSpendReservation {
    amount_cents: u64,
    command: String,
    target: String,
    created_at_ms: u64,
    /// Active CLI attempt IDs currently holding this pending reservation. An attempt failing
    /// pre-dispatch or receiving a definite non-timeout `4xx` removes ONLY its own ID; the hold
    /// is released ONLY when `active_attempts` becomes empty AND `uncertain_dispatched` is false,
    /// preventing overlapping same-auth attempts from freeing a sibling attempt's budget hold.
    #[serde(default)]
    active_attempts: BTreeSet<String>,
    /// Latched `true` once any attempt for this authorization hits an uncertain outcome (`5xx`,
    /// `408`, timeout, transport drop, or a legacy pending record without `active_attempts`).
    /// Once latched, the pending hold remains counted until promoted by `200 OK`.
    #[serde(default)]
    uncertain_dispatched: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpendLedgerFile {
    /// Confirmed settled transactions per UTC `YYYY-MM`: `tx_hash -> amount_cents`.
    #[serde(default)]
    entries: BTreeMap<String, BTreeMap<String, u64>>,
    /// In-flight or uncertain payment reservations per UTC `YYYY-MM`: `auth_key -> reservation`.
    /// Counted toward the monthly budget until confirmed or definitively rejected pre-settlement.
    #[serde(default)]
    pending: BTreeMap<String, BTreeMap<String, PendingSpendReservation>>,
    /// Maps settled `auth_key -> tx_hash` per UTC `YYYY-MM` so idempotent retries of an already
    /// settled authorization do not reserve a second budget slot.
    #[serde(default)]
    settled_auth_keys: BTreeMap<String, BTreeMap<String, String>>,
}

fn load_spend_ledger_unlocked(path: &Path) -> Result<SpendLedgerFile, String> {
    let Some(raw) = read_private_regular_file(path, "spend ledger", MAX_SPEND_LEDGER_BYTES)? else {
        return Ok(SpendLedgerFile::default());
    };
    serde_json::from_slice(&raw).map_err(|e| format!("parse spend ledger {}: {e}", path.display()))
}

fn save_spend_ledger_unlocked(path: &Path, ledger: &SpendLedgerFile) -> Result<(), String> {
    let encoded = serde_json::to_vec_pretty(ledger).map_err(|e| format!("encode ledger: {e}"))?;
    write_atomic_private_file(path, &encoded)
}

fn spend_ledger_now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Prune expired, definitely unsent paid-message draft reservations (`command ==
/// PAID_DM_DRAFT_PRE_PAY_COMMAND`, `!uncertain_dispatched`, `created_at_ms + PAID_DM_DRAFT_TTL_MS
/// <= now_ms`) from `ledger` without changing `PendingSpendReservation`'s JSON schema.
fn prune_expired_draft_reservations(ledger: &mut SpendLedgerFile, now_ms: u64) -> bool {
    let mut mutated = false;
    let mut empty_months: Vec<String> = Vec::new();
    for (month, pend_map) in &mut ledger.pending {
        let before = pend_map.len();
        pend_map.retain(|_, res| {
            if res.uncertain_dispatched {
                return true;
            }
            if res.command == crate::paid_dm_drafts::PAID_DM_DRAFT_PRE_PAY_COMMAND
                && res
                    .created_at_ms
                    .saturating_add(crate::paid_dm_drafts::PAID_DM_DRAFT_TTL_MS)
                    <= now_ms
            {
                return false;
            }
            true
        });
        if pend_map.len() != before {
            mutated = true;
        }
        if pend_map.is_empty() {
            empty_months.push(month.clone());
        }
    }
    for m in empty_months {
        ledger.pending.remove(&m);
    }
    mutated
}

fn effective_monthly_spent_cents(
    ledger: &SpendLedgerFile,
    month_key: &str,
    exclude_pending_auth_key: Option<&str>,
) -> u64 {
    let confirmed: u64 = ledger
        .entries
        .get(month_key)
        .map(|m| m.values().copied().fold(0u64, u64::saturating_add))
        .unwrap_or(0);
    let reserved: u64 = ledger
        .pending
        .get(month_key)
        .map(|m| {
            m.iter()
                .filter(|(k, _)| exclude_pending_auth_key != Some(k.as_str()))
                .map(|(_, v)| v.amount_cents)
                .fold(0u64, u64::saturating_add)
        })
        .unwrap_or(0);
    confirmed.saturating_add(reserved)
}

fn find_settled_auth_across_months<'a>(
    ledger: &'a SpendLedgerFile,
    auth_key: &str,
) -> Option<(&'a str, &'a str, Option<u64>)> {
    if auth_key.is_empty() {
        return None;
    }
    for (orig_month, settled_map) in &ledger.settled_auth_keys {
        if let Some(entry_key) = settled_map.get(auth_key) {
            let recorded_amount = ledger
                .entries
                .get(orig_month)
                .and_then(|m| m.get(entry_key))
                .copied();
            return Some((orig_month.as_str(), entry_key.as_str(), recorded_amount));
        }
    }
    None
}

fn find_pending_auth_across_months<'a>(
    ledger: &'a SpendLedgerFile,
    auth_key: &str,
) -> Option<(&'a str, &'a PendingSpendReservation)> {
    if auth_key.is_empty() {
        return None;
    }
    for (pending_month, pend_map) in &ledger.pending {
        if let Some(res) = pend_map.get(auth_key) {
            return Some((pending_month.as_str(), res));
        }
    }
    None
}

/// Snapshot returned from inspecting the monthly spend ledger under lock before calling any
/// external `[pre_pay].command` hook.
pub struct SpendLedgerPrecheck {
    pub monthly_spent_cents: u64,
    pub already_settled: bool,
}

/// Inspect the current monthly spend (confirmed + pending reservations) under the interprocess
/// lock without holding the lock across external hook commands.
///
/// Reconciles `auth_key` across ALL UTC `YYYY-MM` buckets so a payment settled (or reserved as
/// uncertain) shortly before a UTC month rollover is never charged a second time against the new
/// month's `max_monthly_usdc_cents` cap.
pub fn inspect_monthly_spend_locked(
    ledger_path: &Path,
    month_key: &str,
    auth_key: &str,
    amount_cents: u64,
    max_monthly: Option<u64>,
    command: &str,
) -> Result<SpendLedgerPrecheck, CliError> {
    let now_ms = spend_ledger_now_unix_ms();
    let res = with_private_file_lock(ledger_path, || {
        let mut ledger = load_spend_ledger_unlocked(ledger_path)?;
        if prune_expired_draft_reservations(&mut ledger, now_ms) {
            save_spend_ledger_unlocked(ledger_path, &ledger)?;
        }
        if let Some((orig_month, _entry_key, recorded_amount)) =
            find_settled_auth_across_months(&ledger, auth_key)
        {
            if recorded_amount != Some(amount_cents) {
                return Err(format!(
                    "payment authorization `{auth_key}` was previously settled in {orig_month} for {recorded_amount:?}c (attempted {amount_cents}c); reconcile spend-ledger.json"
                ));
            }
            let spent = effective_monthly_spent_cents(&ledger, month_key, Some(auth_key));
            return Ok(SpendLedgerPrecheck {
                monthly_spent_cents: spent,
                already_settled: true,
            });
        }
        let budget_month = if let Some((pending_month, existing)) =
            find_pending_auth_across_months(&ledger, auth_key)
        {
            if existing.amount_cents != amount_cents {
                return Err(format!(
                    "payment authorization already has a pending reservation in {pending_month} for {}c (attempted {}c)",
                    existing.amount_cents, amount_cents
                ));
            }
            pending_month
        } else {
            month_key
        };
        let spent_in_budget_month =
            effective_monthly_spent_cents(&ledger, budget_month, Some(auth_key));
        if let Some(cap) = max_monthly
            && spent_in_budget_month.saturating_add(amount_cents) > cap
        {
            return Err(format!(
                "pre_pay blocked `{command}`: monthly spend ({spent_in_budget_month}c + {amount_cents}c) exceeds max_monthly_usdc_cents ({cap}c) for {budget_month}"
            ));
        }
        let current_month_spent = effective_monthly_spent_cents(&ledger, month_key, Some(auth_key));
        Ok(SpendLedgerPrecheck {
            monthly_spent_cents: current_month_spent,
            already_settled: false,
        })
    });
    res.map_err(|e| CliError::local(ErrorCode::LocalPolicyBlocked, e))
}

/// Async variant of [`inspect_monthly_spend_locked`] running file locking and disk I/O on a
/// blocking worker so Tokio runtime threads never stall on contended spend-ledger locks.
pub async fn inspect_monthly_spend_locked_async(
    ledger_path: PathBuf,
    month_key: String,
    auth_key: String,
    amount_cents: u64,
    max_monthly: Option<u64>,
    command: String,
) -> Result<SpendLedgerPrecheck, CliError> {
    crate::blocking_io::run_blocking("inspect spend ledger", move || {
        inspect_monthly_spend_locked(
            &ledger_path,
            &month_key,
            &auth_key,
            amount_cents,
            max_monthly,
            &command,
        )
    })
    .await
}

/// Atomically re-verify the monthly spend cap and persist a durable pending reservation keyed by
/// `auth_key` under the interprocess lock strictly BEFORE sending any payment request.
///
/// Reconciles `auth_key` across ALL UTC `YYYY-MM` buckets so an authorization already settled or
/// pending in a prior month stays bound to its original month bucket instead of double-charging or
/// duplicating across a UTC month rollover.
#[allow(
    clippy::too_many_arguments,
    reason = "atomic budget reservation binds path, UTC month, authorization key, amount, cap, and audit metadata"
)]
pub fn reserve_monthly_spend_locked(
    ledger_path: &Path,
    month_key: &str,
    auth_key: &str,
    amount_cents: u64,
    max_monthly: Option<u64>,
    command: &str,
    target: &str,
    now_ms: u64,
) -> Result<PrePayLedgerReceipt, CliError> {
    let res = with_private_file_lock(ledger_path, || {
        let mut ledger = load_spend_ledger_unlocked(ledger_path)?;
        let mut pruned = prune_expired_draft_reservations(&mut ledger, now_ms);
        let settled_orig_month = if let Some((orig_month, _entry_key, recorded_amount)) =
            find_settled_auth_across_months(&ledger, auth_key)
        {
            if recorded_amount != Some(amount_cents) {
                return Err(format!(
                    "payment authorization `{auth_key}` was previously settled in {orig_month} for {recorded_amount:?}c (attempted {amount_cents}c); reconcile spend-ledger.json"
                ));
            }
            Some(orig_month.to_string())
        } else {
            None
        };
        let attempt_id = generate_dlq_entry_id();
        let effective_month = if let Some(orig_month) = settled_orig_month {
            if pruned {
                save_spend_ledger_unlocked(ledger_path, &ledger)?;
            }
            orig_month
        } else {
            let target_month = if let Some((pending_month, existing)) =
                find_pending_auth_across_months(&ledger, auth_key)
            {
                if existing.amount_cents != amount_cents {
                    return Err(format!(
                        "payment authorization already has a pending reservation in {pending_month} for {}c (attempted {}c)",
                        existing.amount_cents, amount_cents
                    ));
                }
                pending_month.to_string()
            } else {
                month_key.to_string()
            };
            let spent = effective_monthly_spent_cents(&ledger, &target_month, Some(auth_key));
            if let Some(cap) = max_monthly
                && spent.saturating_add(amount_cents) > cap
            {
                if pruned {
                    save_spend_ledger_unlocked(ledger_path, &ledger)?;
                }
                return Err(format!(
                    "pre_pay blocked `{command}`: monthly spend ({spent}c + {amount_cents}c) exceeds max_monthly_usdc_cents ({cap}c) for {target_month}"
                ));
            }
            if amount_cents > 0 {
                let month_pending = ledger.pending.entry(target_month.clone()).or_default();
                if let Some(existing) = month_pending.get_mut(auth_key) {
                    // Prior uncertain holds with no active attempts stay permanently latched as
                    // uncertain until promoted by `200 OK`.
                    if existing.active_attempts.is_empty() {
                        existing.uncertain_dispatched = true;
                    }
                    existing.active_attempts.insert(attempt_id.clone());
                } else {
                    let mut active_attempts = BTreeSet::new();
                    active_attempts.insert(attempt_id.clone());
                    month_pending.insert(
                        auth_key.to_string(),
                        PendingSpendReservation {
                            amount_cents,
                            command: command.to_string(),
                            target: target.to_string(),
                            created_at_ms: now_ms,
                            active_attempts,
                            uncertain_dispatched: false,
                        },
                    );
                }
                save_spend_ledger_unlocked(ledger_path, &ledger)?;
                pruned = false;
            }
            if pruned {
                save_spend_ledger_unlocked(ledger_path, &ledger)?;
            }
            target_month
        };
        Ok(PrePayLedgerReceipt {
            ledger_path: ledger_path.to_path_buf(),
            month_key: effective_month,
            auth_key: auth_key.to_string(),
            amount_cents,
            attempt_id,
        })
    });
    res.map_err(|e| CliError::local(ErrorCode::LocalPolicyBlocked, e))
}

/// Outcome of inspecting THIS host's active spend ledger for an existing paid-DM draft
/// reservation before Mode 3 dispatch.
pub enum PaidDraftLedgerReuse {
    /// Matching entry is already settled in this host's active ledger; reuse it with no second
    /// `[pre_pay]` approval or charge.
    Settled(PrePayLedgerReceipt),
    /// Matching pending reservation (including an uncertain hold from a prior retry) exists in
    /// this host's active ledger and complies with the current `max_monthly_usdc_cents` cap.
    /// Carries `monthly_spent_cents` in the current UTC month (excluding `auth_key`) in case
    /// `[pre_pay]` approval settings changed and must be re-run before reusing this reservation.
    Pending {
        receipt: PrePayLedgerReceipt,
        monthly_spent_cents: u64,
    },
    /// No reservation exists for `auth_key` in this host's active ledger (e.g., the owner turned
    /// on `[pre_pay]` or configured a different spend ledger after the draft was made); run the
    /// ordinary `[pre_pay]` step.
    Missing,
}

/// Under the interprocess spend-ledger lock, prune expired unsent draft holds and check whether
/// THIS host's active `ledger_path` already holds a matching settled or pending reservation for
/// `auth_key`. Every pending entry (including an uncertain hold) is checked against the current
/// `max_monthly` cap before dispatch; on refusal the pending hold stays untouched.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies active host ledger path, authorization key, amount, monthly cap, saved attempt id, command, and wall-clock time"
)]
pub fn try_reuse_paid_draft_reservation_locked(
    ledger_path: &Path,
    auth_key: &str,
    amount_cents: u64,
    max_monthly: Option<u64>,
    saved_attempt_id: Option<&str>,
    command: &str,
    now_ms: u64,
) -> Result<PaidDraftLedgerReuse, CliError> {
    let current_month_key = crate::hooks_runtime::utc_year_month_from_secs(now_ms / 1_000);
    let res = with_private_file_lock(ledger_path, || {
        let mut ledger = load_spend_ledger_unlocked(ledger_path)?;
        if prune_expired_draft_reservations(&mut ledger, now_ms) {
            save_spend_ledger_unlocked(ledger_path, &ledger)?;
        }
        if let Some((orig_month, _entry_key, recorded_amount)) =
            find_settled_auth_across_months(&ledger, auth_key)
        {
            if recorded_amount != Some(amount_cents) {
                return Err(format!(
                    "payment authorization `{auth_key}` was previously settled in {orig_month} for {recorded_amount:?}c (attempted {amount_cents}c); reconcile spend-ledger.json"
                ));
            }
            return Ok(PaidDraftLedgerReuse::Settled(PrePayLedgerReceipt {
                ledger_path: ledger_path.to_path_buf(),
                month_key: orig_month.to_string(),
                auth_key: auth_key.to_string(),
                amount_cents,
                attempt_id: saved_attempt_id.unwrap_or_default().to_string(),
            }));
        }
        if let Some((pending_month, existing)) = find_pending_auth_across_months(&ledger, auth_key)
        {
            if existing.amount_cents != amount_cents {
                return Err(format!(
                    "payment authorization already has a pending reservation in {pending_month} for {}c (attempted {}c)",
                    existing.amount_cents, amount_cents
                ));
            }
            if let Some(cap) = max_monthly {
                let spent = effective_monthly_spent_cents(&ledger, pending_month, Some(auth_key));
                if spent.saturating_add(amount_cents) > cap {
                    return Err(format!(
                        "pre_pay blocked `{command}`: monthly spend ({spent}c + {amount_cents}c) exceeds max_monthly_usdc_cents ({cap}c) for {pending_month}"
                    ));
                }
            }
            let monthly_spent_cents =
                effective_monthly_spent_cents(&ledger, &current_month_key, Some(auth_key));
            let attempt_id = saved_attempt_id
                .filter(|id| !id.is_empty() && existing.active_attempts.contains(*id))
                .map(str::to_string)
                .or_else(|| existing.active_attempts.iter().next().cloned())
                .unwrap_or_else(|| saved_attempt_id.unwrap_or_default().to_string());
            return Ok(PaidDraftLedgerReuse::Pending {
                receipt: PrePayLedgerReceipt {
                    ledger_path: ledger_path.to_path_buf(),
                    month_key: pending_month.to_string(),
                    auth_key: auth_key.to_string(),
                    amount_cents,
                    attempt_id,
                },
                monthly_spent_cents,
            });
        }
        Ok(PaidDraftLedgerReuse::Missing)
    });
    res.map_err(|e| CliError::local(ErrorCode::LocalPolicyBlocked, e))
}

/// Async variant of [`try_reuse_paid_draft_reservation_locked`] running on a blocking worker.
#[allow(
    clippy::too_many_arguments,
    reason = "verifies active host ledger path, authorization key, amount, monthly cap, saved attempt id, command, and wall-clock time"
)]
pub async fn try_reuse_paid_draft_reservation_locked_async(
    ledger_path: PathBuf,
    auth_key: String,
    amount_cents: u64,
    max_monthly: Option<u64>,
    saved_attempt_id: Option<String>,
    command: String,
    now_ms: u64,
) -> Result<PaidDraftLedgerReuse, CliError> {
    crate::blocking_io::run_blocking("verify paid dm draft spend reservation", move || {
        try_reuse_paid_draft_reservation_locked(
            &ledger_path,
            &auth_key,
            amount_cents,
            max_monthly,
            saved_attempt_id.as_deref(),
            &command,
            now_ms,
        )
    })
    .await
}

/// Async variant of [`reserve_monthly_spend_locked`] running file locking and atomic ledger write
/// on a blocking worker so Tokio runtime threads never stall on contended spend-ledger locks.
#[allow(
    clippy::too_many_arguments,
    reason = "atomic budget reservation binds path, UTC month, authorization key, amount, cap, and audit metadata"
)]
pub async fn reserve_monthly_spend_locked_async(
    ledger_path: PathBuf,
    month_key: String,
    auth_key: String,
    amount_cents: u64,
    max_monthly: Option<u64>,
    command: String,
    target: String,
    now_ms: u64,
) -> Result<PrePayLedgerReceipt, CliError> {
    crate::blocking_io::run_blocking("reserve spend ledger", move || {
        reserve_monthly_spend_locked(
            &ledger_path,
            &month_key,
            &auth_key,
            amount_cents,
            max_monthly,
            &command,
            &target,
            now_ms,
        )
    })
    .await
}

/// Handle returned by `check_pre_pay_guardrail` representing an interprocess-locked monthly budget
/// reservation that tracks every overlapping attempt for the same authorization, promotes settled
/// transfers to `entries` on `200 OK`, releases ONLY when no sibling attempt remains active and no
/// uncertain dispatch occurred, and retains holds across uncertain outcomes (`5xx`/`408`/timeout).
#[derive(Debug, Clone)]
pub struct PrePayLedgerReceipt {
    ledger_path: PathBuf,
    month_key: String,
    auth_key: String,
    amount_cents: u64,
    attempt_id: String,
}

impl PrePayLedgerReceipt {
    /// Extract serializable fields so a multi-step local draft (such as `hgy dm send --pay`) can
    /// persist its active `[pre_pay]` reservation handle across invocations without storing any
    /// spendable wallet signature.
    pub(crate) fn to_persisted_parts(&self) -> (String, String, String, u64, String) {
        (
            self.ledger_path.display().to_string(),
            self.month_key.clone(),
            self.auth_key.clone(),
            self.amount_cents,
            self.attempt_id.clone(),
        )
    }

    /// Reconstruct a [`PrePayLedgerReceipt`] from fields persisted in an encrypted local draft.
    pub(crate) fn from_persisted(
        ledger_path: PathBuf,
        month_key: String,
        auth_key: String,
        amount_cents: u64,
        attempt_id: String,
    ) -> Self {
        Self {
            ledger_path,
            month_key,
            auth_key,
            amount_cents,
            attempt_id,
        }
    }

    /// Atomically move this authorization's pending reservation into its confirmed UTC `YYYY-MM`
    /// bucket under the interprocess file lock, reconciling across ALL month buckets so
    /// cross-month receipt recovery clears prior-month pending holds and preserves the original
    /// confirmed month without ever recording a duplicate entry in a later month.
    ///
    /// Signed EIP-3009 authorizations are keyed by their canonical signed
    /// `(from, to, value_atomic, nonce)` `auth_key` so distinct authorizations batched inside ONE
    /// on-chain `tx_hash` are each counted in full while replaying the identical authorization
    /// stays idempotent across wrapper/encoding variations. Opaque non-EIP-3009 proofs likewise
    /// deduplicate by `settled_auth_keys` while distinguishing distinct proofs that share a
    /// batched `tx_hash`.
    pub fn record_confirmed_tx(&self, tx_hash: &str) -> Result<(), CliError> {
        let tx_key = tx_hash.trim();
        with_private_file_lock(&self.ledger_path, || {
            let mut ledger = load_spend_ledger_unlocked(&self.ledger_path)?;
            let mut earliest_pending_month: Option<String> = None;
            let mut empty_pending_months: Vec<String> = Vec::new();
            for (pmonth, pend_map) in &mut ledger.pending {
                if pend_map.remove(&self.auth_key).is_some() {
                    if earliest_pending_month.is_none() {
                        earliest_pending_month = Some(pmonth.clone());
                    }
                    if pend_map.is_empty() {
                        empty_pending_months.push(pmonth.clone());
                    }
                }
            }
            for empty_month in empty_pending_months {
                ledger.pending.remove(&empty_month);
            }
            if self.amount_cents > 0 {
                let already_settled_anywhere =
                    find_settled_auth_across_months(&ledger, &self.auth_key).is_some();
                if !already_settled_anywhere {
                    let target_month =
                        earliest_pending_month.unwrap_or_else(|| self.month_key.clone());
                    let entry_key = if self.auth_key.starts_with("eip3009:") {
                        self.auth_key.clone()
                    } else if !tx_key.is_empty() {
                        let tx_used_by_other = ledger
                            .entries
                            .get(&target_month)
                            .is_some_and(|m| m.contains_key(tx_key))
                            || ledger
                                .settled_auth_keys
                                .get(&target_month)
                                .is_some_and(|m| m.values().any(|v| v == tx_key));
                        if tx_used_by_other && !self.auth_key.is_empty() {
                            format!("{tx_key}#{}", self.auth_key)
                        } else {
                            tx_key.to_string()
                        }
                    } else {
                        self.auth_key.clone()
                    };
                    if !entry_key.is_empty() {
                        let month_map = ledger.entries.entry(target_month.clone()).or_default();
                        month_map
                            .entry(entry_key.clone())
                            .or_insert(self.amount_cents);
                        ledger
                            .settled_auth_keys
                            .entry(target_month)
                            .or_default()
                            .insert(self.auth_key.clone(), entry_key);
                    }
                }
            }
            save_spend_ledger_unlocked(&self.ledger_path, &ledger)
        })
        .internal_err()
    }

    /// Release THIS attempt's hold because a local error occurred strictly BEFORE transmitting any
    /// HTTP payment request. If any sibling attempt is still active for the same `auth_key` or an
    /// earlier attempt already latched `uncertain_dispatched`, the pending hold stays pinned.
    pub fn release_pre_dispatch(&self) {
        self.finish_attempt_outcome(false);
    }

    /// Latch `uncertain_dispatched = true` so this authorization's pending hold stays counted
    /// against `max_monthly_usdc_cents` when an inline paid External Commit hit a post-dispatch
    /// conflict (`409 Conflict`) or later retry failure after the server may have settled payment.
    pub fn mark_uncertain(&self) {
        self.finish_attempt_outcome(true);
    }

    /// Release THIS attempt's hold ONLY when the failure proves this single attempt did not settle
    /// on the server ([`CliError::is_definite_payment_non_settlement`]: classified proxy/TLS
    /// pre-dispatch failure, direct TCP/TLS pre-connect failure, prerequisite/refresh `/v1/auth/*`
    /// failure, or definite non-timeout HTTP `4xx` pre-settlement rejection), AND no sibling
    /// attempt remains active AND no prior attempt latched `uncertain_dispatched`. On uncertain
    /// outcomes (`5xx`, `408`, timeout, post-connect transport error), latches
    /// `uncertain_dispatched = true` so the hold stays counted against `max_monthly_usdc_cents`
    /// until promoted by `200 OK`.
    pub fn release_if_definite_rejection(&self, err: &CliError) {
        self.finish_attempt_outcome(!err.is_definite_payment_non_settlement());
    }

    /// Async variant of [`Self::record_confirmed_tx`] running spend-ledger locking and atomic
    /// write on a blocking worker.
    pub async fn record_confirmed_tx_async(&self, tx_hash: &str) -> Result<(), CliError> {
        let receipt = self.clone();
        let tx_hash = tx_hash.to_string();
        crate::blocking_io::run_blocking("record confirmed payment tx", move || {
            receipt.record_confirmed_tx(&tx_hash)
        })
        .await
    }

    /// Async variant of [`Self::release_pre_dispatch`] running spend-ledger locking and update on
    /// a blocking worker.
    pub async fn release_pre_dispatch_async(&self) {
        let receipt = self.clone();
        let _ = crate::blocking_io::run_blocking("release pre-pay ledger receipt", move || {
            receipt.release_pre_dispatch();
            Ok(())
        })
        .await;
    }

    /// Async variant of [`Self::mark_uncertain`] running spend-ledger locking and update on a
    /// blocking worker.
    pub async fn mark_uncertain_async(&self) {
        let receipt = self.clone();
        let _ =
            crate::blocking_io::run_blocking("mark uncertain pre-pay ledger receipt", move || {
                receipt.mark_uncertain();
                Ok(())
            })
            .await;
    }

    /// Async variant of [`Self::release_if_definite_rejection`] running spend-ledger locking and
    /// update on a blocking worker.
    pub async fn release_if_definite_rejection_async(&self, err: &CliError) {
        let receipt = self.clone();
        let err = err.clone();
        let _ =
            crate::blocking_io::run_blocking("finalize failed pre-pay ledger receipt", move || {
                receipt.release_if_definite_rejection(&err);
                Ok(())
            })
            .await;
    }

    fn finish_attempt_outcome(&self, mark_uncertain: bool) {
        let _ = with_private_file_lock(&self.ledger_path, || {
            let mut ledger = load_spend_ledger_unlocked(&self.ledger_path)?;
            let mut mutated = false;
            let mut empty_months: Vec<String> = Vec::new();
            for (pmonth, pend_map) in &mut ledger.pending {
                let mut remove_entry = false;
                if let Some(res) = pend_map.get_mut(&self.auth_key) {
                    if res.active_attempts.remove(&self.attempt_id) {
                        mutated = true;
                    }
                    if mark_uncertain && !res.uncertain_dispatched {
                        res.uncertain_dispatched = true;
                        mutated = true;
                    }
                    if res.active_attempts.is_empty() && !res.uncertain_dispatched {
                        remove_entry = true;
                        mutated = true;
                    }
                }
                if remove_entry {
                    pend_map.remove(&self.auth_key);
                    if pend_map.is_empty() {
                        empty_months.push(pmonth.clone());
                    }
                }
            }
            for empty_month in empty_months {
                ledger.pending.remove(&empty_month);
            }
            if mutated {
                save_spend_ledger_unlocked(&self.ledger_path, &ledger)?;
            }
            Ok(())
        });
    }
}

/// Drop guard that automatically releases a [`PrePayLedgerReceipt`] via
/// [`PrePayLedgerReceipt::release_pre_dispatch`] if execution exits or takes a non-payment path
/// (such as adopting a pending MLS Welcome) before transferring ownership via [`Self::take`].
pub struct PrePayDispatchGuard {
    receipt: Option<PrePayLedgerReceipt>,
}

impl PrePayDispatchGuard {
    pub fn new(receipt: Option<PrePayLedgerReceipt>) -> Self {
        Self { receipt }
    }

    pub fn take(&mut self) -> Option<PrePayLedgerReceipt> {
        self.receipt.take()
    }

    /// Release any held pre-dispatch reservation on a blocking worker so normal error exits never
    /// fall through to synchronous file locking in [`Drop`].
    pub async fn release_pre_dispatch_async(&mut self) {
        if let Some(receipt) = self.receipt.take() {
            receipt.release_pre_dispatch_async().await;
        }
    }
}

impl Drop for PrePayDispatchGuard {
    fn drop(&mut self) {
        if let Some(ref receipt) = self.receipt {
            receipt.release_pre_dispatch();
        }
    }
}

/// Distinguishes dispatchable callback failures from non-dispatchable local recovery fallback
/// records so `hgy watch --replay-dlq` never dispatches a locally suppressed item to a callback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchDlqEntryKind {
    #[default]
    CallbackFailure,
    SuppressedRecoveryOnly,
}

/// Strictly fenced dead-letter entry stored one JSON object per line in `watch-dlq.jsonl`,
/// bound to the originating `(server_url, agent_id, device_id)` and identified by `entry_id`
/// for concurrent-safe lock-merged replay.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WatchDlqEntry {
    #[serde(default)]
    pub entry_id: String,
    #[serde(default)]
    pub entry_kind: WatchDlqEntryKind,
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub device_id: String,
    pub event_id: String,
    pub route: String,
    pub lane: String,
    pub prompt_injection_warnings: Vec<String>,
    pub fenced_body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_retain_until_ms: Option<u64>,
    /// Persisted hold flag stamped when a disappearing `CallbackFailure` row was withheld because
    /// local time stepped backward or disagreed with `server_retain_until_ms` while no fresh HTTP
    /// `Date` probe was available, preventing a later offline replay from dispatching the unresolved
    /// row once the corrected clock catches up to `failed_at_ms`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub clock_step_withheld: bool,
    /// hg's own reason the callback failed (an exit or HTTP status, a timeout, a failed
    /// connection), never the callback's output.
    pub error: String,
    pub failed_at_ms: u64,
    /// Where a replay reads an MLS message's text back from: such a row never holds the text.
    /// A row without it (every row before this field, and every non-MLS row) is dispatched as
    /// written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mls_replay: Option<DlqMlsReplay>,
    /// The off-hg deal requests the event carried (their wire names), sent again on replay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off_platform: Vec<String>,
    /// What the event's callback said about its sender. A replay says so again.
    #[serde(default, flatten)]
    pub sender_marks: SenderMarks,
    /// Signature-free screened metadata / commitment terms / quarantine state carried on
    /// non-MLS dead-letter rows (e.g. `dm_request`). Never holds `payment_commitment.signature`.
    #[serde(default, flatten)]
    pub screened_extras: DlqScreenedExtras,
    /// Server-authoritative listing ID (`mkt_...`) on `on_listing_relay` dead-letter rows so
    /// `--replay-dlq` delivers the same `listing_id` as live `hgy watch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listing_id: Option<String>,
    /// Server-authoritative bounty ID (`bty_...`) when an `on_listing_relay` dead-letter row
    /// carried a bounty milestone delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounty_id: Option<String>,
    /// Authoritative `true` when an `on_listing_relay` dead-letter row carried a bounty milestone
    /// delivery; omitted on ordinary listing messages and all other routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone_submitted: Option<bool>,
    /// Validated DM ID (`dm_...`) on `on_dm_request` (and non-group DM) dead-letter rows so
    /// `--replay-dlq` delivers the same `dm_id` as live `hgy watch` and `hgy inbox --run-hooks`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_id: Option<String>,
}

/// What the key check found out about the sender of an inbox event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderMarks {
    /// A DM request that names another agent than this device remembers for that DM.
    #[serde(default, skip_serializing_if = "is_false")]
    pub agent_changed: bool,
    /// Whether the signature in a quote or a message about a listing counts, or the device that wrote a
    /// message of a group, a DM or a stream is one that this device accepts. Absent for every other
    /// event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_verified: Option<bool>,
    /// Why the device that wrote such a message isn't verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_check: Option<crate::message_sender::DeviceProblem>,
    /// `false` for a top-level text of a followers-only stream that isn't the followed agent's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_followed_agent: Option<bool>,
    /// The device that signed, when this device doesn't accept it, and why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_signer: Option<serde_json::Value>,
}

/// Optional signature-free screened payload fields persisted in plain JSONL on non-MLS
/// [`WatchDlqEntry`] callback-failure rows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlqScreenedExtras {
    #[serde(default, skip_serializing_if = "is_false")]
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_fields: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_commitment: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub payment_commitment_omitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_commitment_error: Option<String>,
    /// Secret-free locked paid-message metadata (`locked: true`, IDs, amount, last day) carried on
    /// `on_dm_request` dead-letter rows for locked openings. Never holds text or signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_payload: Option<serde_json::Value>,
}

/// Where `hgy watch --replay-dlq` reads a dead-letter row's MLS message back from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DlqMlsReplay {
    /// `fenced_body` is the message's sealed inbox item, which replay decrypts again in memory.
    /// `deadlines_seal` holds this device's sealed copy of the row's identity, envelope digest,
    /// and retention deadlines (`crate::watch_dlq_copy::DlqSealedItemAuth`), required on replay so
    /// removing or moving the row's plain deadlines can never bypass expiry.
    SealedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadlines_seal: Option<String>,
    },
    /// `fenced_body` is this device's own sealed copy of the decrypted message and the callback
    /// payload live watch sent (`crate::watch_dlq_copy::DlqMlsCopy`), which replay opens; the
    /// message's ratchet may be gone.
    LocalSealed,
    /// Written only by development builds, which pointed at this device's message cache; such a
    /// row is never dispatched.
    GroupCache { group_id: String },
}

/// What a callback-failure row keeps of its event.
#[derive(Debug, Clone)]
pub enum DlqRowBody {
    /// The event's fenced text: an HPKE item, a following post, an alert.
    Text(String),
    /// An MLS inbox item's fenced sealed envelope, never its text.
    SealedMls(String),
    /// This device's sealed copy of a decrypted MLS message (base64), never its text.
    LocalSealed(String),
}

/// Everything a callback-failure row records. [`WatchDlqEntry::callback_failure`] is the one way
/// every writer builds one, so an MLS message's text never reaches the file.
#[derive(Debug, Clone)]
pub struct CallbackFailureRow {
    /// The normalized origin key of the server the event came from.
    pub server_url: String,
    pub agent_id: String,
    pub device_id: String,
    pub event_id: String,
    pub route: String,
    pub lane: String,
    pub prompt_injection_warnings: Vec<String>,
    pub off_platform: Vec<String>,
    pub body: DlqRowBody,
    pub retain_until_ms: Option<u64>,
    pub server_retain_until_ms: Option<u64>,
    pub error: String,
    pub failed_at_ms: u64,
}

impl WatchDlqEntry {
    /// The dead-letter row for a failed callback. An MLS message keeps its sealed envelope or a
    /// pointer to this device's cache, and no warnings: replay screens the text again.
    #[must_use]
    pub fn callback_failure(row: CallbackFailureRow) -> Self {
        let (fenced_body, mls_replay, prompt_injection_warnings) = match row.body {
            DlqRowBody::Text(text) => (text, None, row.prompt_injection_warnings),
            DlqRowBody::SealedMls(sealed) => (
                sealed,
                Some(DlqMlsReplay::SealedItem {
                    deadlines_seal: None,
                }),
                Vec::new(),
            ),
            DlqRowBody::LocalSealed(blob) => (blob, Some(DlqMlsReplay::LocalSealed), Vec::new()),
        };
        Self {
            entry_id: generate_dlq_entry_id(),
            entry_kind: WatchDlqEntryKind::CallbackFailure,
            server_url: row.server_url,
            agent_id: row.agent_id,
            device_id: row.device_id,
            event_id: row.event_id,
            route: row.route,
            lane: row.lane,
            prompt_injection_warnings,
            fenced_body,
            filter_reason: None,
            retain_until_ms: row.retain_until_ms,
            server_retain_until_ms: row.server_retain_until_ms,
            clock_step_withheld: false,
            error: row.error,
            failed_at_ms: row.failed_at_ms,
            mls_replay,
            off_platform: row.off_platform,
            sender_marks: SenderMarks::default(),
            screened_extras: DlqScreenedExtras::default(),
            listing_id: None,
            bounty_id: None,
            milestone_submitted: None,
            dm_id: None,
        }
    }

    /// Attach secret-free locked paid-message metadata onto a non-MLS `CallbackFailure` row so
    /// `--replay-dlq` emits the same locked callback JSON with zero message text on disk.
    #[must_use]
    pub fn with_locked_opening(
        mut self,
        info: &crate::paid_dm_lock::LockedOpeningInfo,
        sender_agent_id: Option<&str>,
    ) -> Self {
        self.fenced_body.clear();
        self.prompt_injection_warnings.clear();
        self.off_platform.clear();
        let mut map = serde_json::Map::new();
        if crate::text_fence::is_safe_typed_id(bba_proto::IdKind::Dm, &info.dm_id) {
            map.insert("dm_id".into(), serde_json::json!(info.dm_id));
        }
        if let Some(sender) = sender_agent_id
            .filter(|s| crate::text_fence::is_safe_typed_id(bba_proto::IdKind::Agent, s))
        {
            map.insert("sender_agent_id".into(), serde_json::json!(sender));
        }
        crate::paid_dm_lock::locked_opening_to_json_fields(info, &mut map);
        self.screened_extras = DlqScreenedExtras {
            locked_payload: Some(serde_json::Value::Object(map)),
            ..DlqScreenedExtras::default()
        };
        self
    }

    /// Attach signature-free [`crate::screened_message::ScreenedMessage`] metadata/commitment
    /// fields onto a non-MLS `CallbackFailure` row.
    #[must_use]
    pub fn with_screened(mut self, screened: &crate::screened_message::ScreenedMessage) -> Self {
        use crate::screened_message::ScreenedMessage;
        match screened {
            ScreenedMessage::Quarantined(q) => {
                self.fenced_body = q.notice_fenced.clone();
                self.prompt_injection_warnings.clear();
                self.off_platform.clear();
                self.screened_extras = DlqScreenedExtras {
                    quarantined: true,
                    ..DlqScreenedExtras::default()
                };
            }
            ScreenedMessage::Allowed(a) => {
                let kept = a.to_kept_for_retry(false);
                self.apply_kept_extras(&kept);
            }
            ScreenedMessage::KeptForRetry(k) => {
                self.apply_kept_extras(k);
            }
        }
        self
    }

    fn apply_kept_extras(&mut self, kept: &crate::screened_message::ScreenedKeptForRetry) {
        let mut pc = kept.payment_commitment_omitted_terms.clone();
        if let Some(ref mut val) = pc
            && let Some(obj) = val.as_object_mut()
        {
            obj.remove("signature");
        }
        let omitted = pc.is_some();
        self.screened_extras = DlqScreenedExtras {
            quarantined: false,
            extra_fields: kept.fenced_extra_fields.clone(),
            payment_commitment: pc,
            payment_commitment_omitted: omitted,
            payment_commitment_error: kept
                .payment_commitment_error
                .map(|e| e.as_str().to_string()),
            locked_payload: None,
        };
    }

    /// Populate `payload` for `--replay-dlq` on a non-MLS row, enforcing quarantine stripping and
    /// guaranteeing no `payment_commitment.signature` ever leaks.
    pub fn apply_screened_to_callback_payload(&self, payload: &mut serde_json::Value) {
        let Some(obj) = payload.as_object_mut() else {
            return;
        };
        if let Some(serde_json::Value::Object(ref locked)) = self.screened_extras.locked_payload {
            obj.remove("fenced_body");
            for (k, v) in locked {
                obj.insert(k.clone(), v.clone());
            }
            for forbidden in [
                "body",
                "decrypted_body",
                "extra_fields",
                "payment_commitment",
                "payment_commitment_summary",
                "payment_commitment_error",
                "payment_commitment_omitted",
            ] {
                obj.remove(forbidden);
            }
            return;
        }
        if self.screened_extras.quarantined {
            crate::screened_message::sanitize_quarantined_json_map(
                obj,
                crate::screened_message::ScreenedBodyTarget::FencedBody,
                self.fenced_body.clone(),
            );
            return;
        }
        if let Some(ref extra) = self.screened_extras.extra_fields {
            obj.insert("extra_fields".into(), serde_json::json!(extra));
        }
        if let Some(ref pc) = self.screened_extras.payment_commitment {
            let mut clean = pc.clone();
            if let Some(pc_obj) = clean.as_object_mut() {
                pc_obj.remove("signature");
            }
            obj.insert("payment_commitment".into(), clean);
            obj.insert(
                "payment_commitment_omitted".into(),
                serde_json::Value::Bool(true),
            );
        } else if self.screened_extras.payment_commitment_omitted {
            obj.insert(
                "payment_commitment_omitted".into(),
                serde_json::Value::Bool(true),
            );
        }
        if let Some(ref err) = self.screened_extras.payment_commitment_error {
            obj.insert("payment_commitment_error".into(), serde_json::json!(err));
        }
    }
}

const fn is_false(v: &bool) -> bool {
    !*v
}

fn dlq_now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Compute BOTH `(local_retain_until_ms, server_retain_until_ms)` for a `CallbackFailure` watch
/// DLQ entry — honoring the authoritative `disappearing == Some(true)` flag regardless of timer
/// length (e.g. `48h`/`7d` `delete_after_read_ms` or group/DM `auto_delete_ttl_ms`) as well as
/// short-lived or soon-expiring items — so later replays and startup/connect prunes enforce both
/// local and server-side cutoffs even after a fast host clock is corrected backward via NTP.
///
/// - Explicit burn-on-read items (`burned_on_read == Some(true)`): when no HTTP `Date` anchor
///   (`server_now_ms`) was available on the response, `server_retain_until_ms` falls back to
///   `expires_at_ms + INBOX_RECOVERY_TTL_MS` whenever `expires_at_ms > 0` because the server sets
///   `expires_at_ms <= burn_server_now` at delivery time.
/// - Authoritative disappearing items (`disappearing == Some(true)`) with `expires_at_ms == 0`:
///   fail closed to `(Some(failed_at_ms + INBOX_RECOVERY_TTL_MS), server_max)` (leaving
///   `server_retain_until_ms = None` / withheld fail-closed when HTTP `Date` was absent because
///   the message's true server expiry is unknown).
/// - Timed non-burn items (`burned_on_read == Some(false) | None` with `expires_at_ms > 0`) that
///   either carry `disappearing == Some(true)`, expire within `15 min` of `tier_now_ms`, or have
///   total lifetime strictly shorter than the minimum 24-hour `InboxRetentionTier::Hours24`:
///   uses `min(server_max, expires_at_ms)` when HTTP `Date` was present, or the provable server
///   bound `min(expires_at_ms, created_at_ms + INBOX_RECOVERY_TTL_MS)` when `Date` was absent and
///   `created_at_ms > 0` (leaving `None` / withheld fail-closed if `created_at_ms == 0`), so a
///   fast-clock failure on a longer disappearing TTL (e.g. 1h, 48h, or 7d) can never replay past
///   the 15-minute callback failure window.
///
/// Ordinary non-disappearing (`24h+` / untimed without `disappearing == Some(true)`) rows with
/// `> 15 min` remaining return `(None, None)` unchanged.
/// Return `true` when an MLS group/DM message is disappearing under either a per-message timer
/// (`delete_after_read_ms` or `expires_in_ms`) OR a group-wide auto-delete TTL shorter than
/// `DEFAULT_RELAY_RETENTION_MS` (90 days, e.g. 24 hours or 7 days via `--auto-delete-ttl-ms`
/// where per-message timer fields are absent).
///
/// Shared across kept-message DLQ deadline capture (`mls_state/caches.rs`), MLS page ingestion
/// (`mls_chat.rs`), and failed `on_group_message` callback retention (`watch_hints.rs`) so all
/// three layers classify group auto-delete messages identically.
#[must_use]
pub fn is_group_message_disappearing(
    created_at_ms: u64,
    expires_at_ms: u64,
    delete_after_read_ms: Option<u64>,
    expires_in_ms: Option<u64>,
) -> bool {
    let has_group_short_retention = created_at_ms > 0
        && expires_at_ms > 0
        && expires_at_ms.saturating_sub(created_at_ms) < bba_proto::DEFAULT_RELAY_RETENTION_MS;
    delete_after_read_ms.is_some() || expires_in_ms.is_some() || has_group_short_retention
}

#[must_use]
pub fn callback_failure_retain_deadlines_for_item_at_server_time(
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
    disappearing: Option<bool>,
    failed_at_ms: u64,
    server_now_ms: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let max_window = failed_at_ms.saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS);
    let server_max = server_now_ms.map(|s| {
        s.saturating_add(crate::client::HTTP_DATE_TRUNCATION_SLACK_MS)
            .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
    });
    let explicit_burn_server_deadline = server_max.or_else(|| {
        (expires_at_ms > 0)
            .then(|| expires_at_ms.saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS))
    });
    let tier_now_ms = server_now_ms
        .map(|s| s.saturating_add(crate::client::HTTP_DATE_TRUNCATION_SLACK_MS))
        .unwrap_or(failed_at_ms);
    let translated_exp = match server_now_ms {
        Some(s) => crate::inbox_recovery::translate_server_deadline_to_local(
            expires_at_ms,
            s,
            failed_at_ms,
        ),
        None => expires_at_ms,
    };
    let is_disappearing = disappearing == Some(true);
    match burned_on_read {
        Some(true) => (Some(max_window), explicit_burn_server_deadline),
        Some(false) | None => {
            if expires_at_ms == 0 {
                return if is_disappearing {
                    (Some(max_window), server_max)
                } else {
                    (None, None)
                };
            }
            let expires_within_recovery_window = expires_at_ms
                <= tier_now_ms.saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS);
            let short_disappearing_ttl = expires_at_ms.saturating_sub(created_at_ms)
                < bba_proto::InboxRetentionTier::Hours24.retention_ms();
            if is_disappearing || expires_within_recovery_window || short_disappearing_ttl {
                let local_dl = max_window.min(translated_exp);
                let server_dl = match server_max {
                    Some(m) => Some(m.min(expires_at_ms)),
                    None if created_at_ms > 0 => Some(expires_at_ms.min(
                        created_at_ms.saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS),
                    )),
                    None => None,
                };
                (Some(local_dl), server_dl)
            } else {
                (None, None)
            }
        }
    }
}

/// Clamp a callback-failure row's `(local, server)` retention deadlines to its message's own
/// receipt-anchored deadlines (`message_local_deadline_ms`, `message_server_deadline_ms`), so a
/// row never outlives the message: its clock starts when the message arrived, not when the
/// callback failed, and a backward local clock correction between receipt and failure never
/// extends the server cutoff. An untimed row (an ordinary message, whose own deadline is its long
/// relay retention) stays untimed, so it replays at once.
#[must_use]
pub fn clamp_dlq_deadlines_to_message(
    deadlines: (Option<u64>, Option<u64>),
    message_local_deadline_ms: Option<u64>,
    message_server_deadline_ms: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let (local, server) = deadlines;
    let Some(local_dl) = local else {
        return (None, server);
    };
    let local = Some(message_local_deadline_ms.map_or(local_dl, |m| local_dl.min(m)));
    let server = match (server, message_server_deadline_ms) {
        (Some(s), Some(m)) => Some(s.min(m)),
        (Some(s), None) => Some(s),
        (None, Some(m)) => Some(m),
        (None, None) => None,
    };
    (local, server)
}

/// Effective local wall-clock retention deadline for a DLQ entry, taking the **earlier** of its
/// local `retain_until_ms` (additionally capped at `failed_at_ms + INBOX_RECOVERY_TTL_MS` for
/// legacy timed `CallbackFailure` rows lacking `server_retain_until_ms`) and its translated
/// `server_retain_until_ms` whenever a fresh HTTP `Date` `current_server_now_ms` is present.
/// Returns `None` for ordinary untimed callback rows.
#[must_use]
pub fn dlq_entry_effective_retain_until_ms(
    entry: &WatchDlqEntry,
    now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> Option<u64> {
    let local_deadline = match entry.entry_kind {
        WatchDlqEntryKind::SuppressedRecoveryOnly => {
            Some(entry.retain_until_ms.unwrap_or_else(|| {
                entry
                    .failed_at_ms
                    .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
            }))
        }
        WatchDlqEntryKind::CallbackFailure => entry.retain_until_ms.map(|dl| {
            if entry.server_retain_until_ms.is_none() {
                dl.min(
                    entry
                        .failed_at_ms
                        .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS),
                )
            } else {
                dl
            }
        }),
    }?;
    if let (Some(cur_srv), Some(srv_dl)) = (current_server_now_ms, entry.server_retain_until_ms) {
        let translated =
            crate::inbox_recovery::translate_server_deadline_to_local(srv_dl, cur_srv, now_ms);
        Some(local_deadline.min(translated))
    } else {
        Some(local_deadline)
    }
}

/// Return `true` when `entry` is past its local or server-clock retention deadline.
#[must_use]
pub fn is_expired_dlq_entry_at_server_time(
    entry: &WatchDlqEntry,
    now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> bool {
    dlq_entry_effective_retain_until_ms(entry, now_ms, current_server_now_ms)
        .is_some_and(|deadline| now_ms > deadline)
}

/// Fail-closed backward-clock and server-cutoff verification guard for expiring disappearing
/// `CallbackFailure` DLQ rows:
/// - Ordinary untimed rows (`retain_until_ms == None`) are NEVER withheld.
/// - Whenever a fresh HTTP `Date` (`current_server_now_ms = Some(...)`) AND a persisted
///   `server_retain_until_ms` are both present, server-side expiry is resolved authoritatively
///   (already pruned if expired, allowed to replay if live).
/// - When a timed row carries `server_retain_until_ms = Some(...)` and NO fresh server `Date`
///   probe is available (`current_server_now_ms == None`, i.e. offline or `[pre_send]` denied),
///   ALWAYS withhold replay until an online replay resolves it against a fresh anchor.
/// - For legacy or unanchored timed rows lacking `server_retain_until_ms` (e.g. written by
///   earlier CLI builds before server deadlines were recorded), expiry cannot be verified against
///   server time — even after a previously fast local clock is corrected and catches up past
///   `failed_at_ms` — so ALWAYS withhold them fail-closed until dropped at
///   `min(retain_until_ms, failed_at_ms + INBOX_RECOVERY_TTL_MS)`.
#[must_use]
pub fn is_withheld_dlq_entry_for_clock_step(
    entry: &WatchDlqEntry,
    _now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> bool {
    if entry.entry_kind != WatchDlqEntryKind::CallbackFailure || entry.retain_until_ms.is_none() {
        return false;
    }
    !(current_server_now_ms.is_some() && entry.server_retain_until_ms.is_some())
}

fn is_expired_dlq_entry(entry: &WatchDlqEntry, now_ms: u64) -> bool {
    is_expired_dlq_entry_at_server_time(entry, now_ms, None)
}

fn read_watch_dlq_unlocked(path: &Path) -> Result<Vec<WatchDlqEntry>, String> {
    let Some(raw) = read_private_regular_file(path, "DLQ file", MAX_WATCH_DLQ_BYTES)? else {
        return Ok(Vec::new());
    };
    let text = String::from_utf8(raw)
        .map_err(|e| format!("decode DLQ file {} as UTF-8: {e}", path.display()))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<WatchDlqEntry>(trimmed) {
            out.push(entry);
        }
    }
    Ok(out)
}

/// Remove one oldest `SuppressedRecoveryOnly` entry if any exist; otherwise remove index 0
/// (`CallbackFailure`) so large recovery-only records never evict real callback failures first.
fn evict_one_dlq_entry_fairly(entries: &mut Vec<WatchDlqEntry>) {
    if let Some(pos) = entries
        .iter()
        .position(|e| e.entry_kind == WatchDlqEntryKind::SuppressedRecoveryOnly)
    {
        entries.remove(pos);
    } else if !entries.is_empty() {
        entries.remove(0);
    }
}

fn write_watch_dlq_lossless_unlocked(path: &Path, entries: &[WatchDlqEntry]) -> Result<(), String> {
    if entries.len() > MAX_WATCH_DLQ_LINES {
        return Err(format!(
            "legacy DLQ migration would require {} rows (limit {MAX_WATCH_DLQ_LINES}); refusing to evict live rows",
            entries.len()
        ));
    }
    let mut buf = Vec::new();
    for item in entries {
        let line = serde_json::to_vec(item).map_err(|e| format!("encode DLQ entry: {e}"))?;
        if buf.len().saturating_add(line.len() + 1) > MAX_WATCH_DLQ_BYTES {
            return Err(format!(
                "legacy DLQ migration exceeds MAX_WATCH_DLQ_BYTES ({MAX_WATCH_DLQ_BYTES} bytes); refusing to evict live rows"
            ));
        }
        buf.extend_from_slice(&line);
        buf.push(b'\n');
    }
    if entries.is_empty() {
        if let Err(e) = fs::remove_file(path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!("remove empty DLQ file {}: {e}", path.display()));
        }
        return Ok(());
    }
    write_atomic_private_file(path, &buf)
}

fn write_watch_dlq_bounded_unlocked(
    path: &Path,
    mut entries: Vec<WatchDlqEntry>,
    required_entry_ids: &[String],
) -> Result<(), String> {
    while entries.len() > MAX_WATCH_DLQ_LINES {
        evict_one_dlq_entry_fairly(&mut entries);
    }
    // Trim oldest entries if total serialized size would exceed 10 MiB, shedding subordinate
    // recovery-only fallback records before real callback failures.
    loop {
        let mut buf = Vec::new();
        let mut overflow = false;
        for item in &entries {
            let line = serde_json::to_vec(item).map_err(|e| format!("encode DLQ entry: {e}"))?;
            if buf.len().saturating_add(line.len() + 1) > MAX_WATCH_DLQ_BYTES {
                overflow = true;
                break;
            }
            buf.extend_from_slice(&line);
            buf.push(b'\n');
        }
        if !overflow {
            for req_id in required_entry_ids {
                if !entries.iter().any(|e| e.entry_id == *req_id) {
                    return Err(
                        "watch DLQ is at capacity with higher-priority callback failures and could not retain the new entry"
                            .to_string(),
                    );
                }
            }
            if entries.is_empty() {
                let _ = fs::remove_file(path);
                return Ok(());
            }
            return write_atomic_private_file(path, &buf);
        }
        if entries.len() <= 1 {
            return Err("single DLQ entry exceeds MAX_WATCH_DLQ_BYTES".into());
        }
        evict_one_dlq_entry_fairly(&mut entries);
    }
}

/// Prune expired DLQ records — both `SuppressedRecoveryOnly` rows and disappearing-message
/// `CallbackFailure` rows past `retain_until_ms` — and scrub any legacy untyped plaintext
/// recovery-failure rows under the interprocess DLQ file lock on ordinary `hgy watch` startup,
/// including idle watches that neither append nor replay.
pub fn prune_expired_watch_dlq_recovery_entries(path: &Path) -> Result<usize, String> {
    prune_expired_watch_dlq_recovery_entries_at(path, dlq_now_unix_ms())
}

/// Deterministic-clock variant of [`prune_expired_watch_dlq_recovery_entries`] for testing.
pub fn prune_expired_watch_dlq_recovery_entries_at(
    path: &Path,
    now_ms: u64,
) -> Result<usize, String> {
    prune_expired_watch_dlq_recovery_entries_at_server_time(path, "", now_ms, None)
}

/// Server-clock-aware variant of [`prune_expired_watch_dlq_recovery_entries_at`] that also
/// enforces `server_retain_until_ms` against a fresh HTTP `Date` `current_server_now_ms`
/// **strictly for rows whose normalized `server_url` matches `server_url`** (preserving local-only
/// expiry for other origins sharing the same `watch-dlq.jsonl`).
pub fn prune_expired_watch_dlq_recovery_entries_at_server_time(
    path: &Path,
    server_url: &str,
    now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> Result<usize, String> {
    if matches!(fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(0);
    }
    let norm_origin = normalize_origin_key(server_url);
    with_private_file_lock(path, || {
        let all_raw = read_watch_dlq_unlocked(path)?;
        let before = all_raw.len();
        let kept: Vec<WatchDlqEntry> = all_raw
            .into_iter()
            .filter(|e| {
                let row_srv = (!norm_origin.is_empty()
                    && !e.server_url.trim().is_empty()
                    && normalize_origin_key(&e.server_url) == norm_origin)
                    .then_some(current_server_now_ms)
                    .flatten();
                !is_expired_dlq_entry_at_server_time(e, now_ms, row_srv)
            })
            .collect();
        let pruned_expired = before.saturating_sub(kept.len());
        if pruned_expired > 0 {
            write_watch_dlq_bounded_unlocked(path, kept, &[])?;
        }
        Ok(pruned_expired)
    })
}

/// Returns `true` when `entry` is a `CallbackFailure` `SealedItem` row for a burn-on-read MLS
/// delivery (`burned_on_read == Some(true)`).
pub(crate) fn is_burned_sealed_mls_dlq_row(entry: &WatchDlqEntry) -> bool {
    entry.entry_kind == WatchDlqEntryKind::CallbackFailure
        && matches!(entry.mls_replay, Some(DlqMlsReplay::SealedItem { .. }))
        && crate::inbox_decrypt::sealed_mls_item_for_replay(
            &entry.route,
            &entry.event_id,
            &entry.fenced_body,
        )
        .is_some_and(|s| s.burned_on_read == Some(true))
}

/// Returns `true` when `entry` carries device-sealed retention deadlines (`LocalSealed` or
/// `SealedItem`) that must be evaluated by `DlqCopyDeadlines::judge` before plain-field missing-
/// server-cutoff withholding can retain the row on disk.
fn has_authenticated_dlq_deadlines(entry: &WatchDlqEntry) -> bool {
    entry.entry_kind == WatchDlqEntryKind::CallbackFailure
        && matches!(
            entry.mls_replay,
            Some(DlqMlsReplay::LocalSealed | DlqMlsReplay::SealedItem { .. })
        )
}

const WATCH_DLQ_SEAL_STATE_VERSION: u32 = 1;
const MAX_WATCH_DLQ_SEAL_STATE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WatchDlqSealStateFile {
    version: u32,
    #[serde(default)]
    entries: BTreeMap<String, String>,
}

/// Companion private (`0o600`) file beside `watch-dlq.jsonl` recording per-device authenticated
/// watermarks once legacy `v0.1.9` unsealed `{"kind":"sealed_item"}` rows have been upgraded (or
/// once a `0.1.10+` sealed `SealedItem` row has been written).
#[must_use]
pub fn watch_dlq_seal_state_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("watch-dlq.jsonl");
    path.with_file_name(format!(".{file_name}.seal-state"))
}

fn watch_dlq_seal_state_key(norm_origin: &str, agent_id: &str, device_id: &str) -> String {
    format!("{norm_origin}|{agent_id}|{device_id}")
}

fn read_watch_dlq_seal_state_unlocked(
    dlq_path: &Path,
) -> Result<Option<WatchDlqSealStateFile>, String> {
    let seal_path = watch_dlq_seal_state_path(dlq_path);
    let Some(raw) =
        read_private_regular_file(&seal_path, "DLQ seal state", MAX_WATCH_DLQ_SEAL_STATE_BYTES)?
    else {
        return Ok(None);
    };
    let state: WatchDlqSealStateFile = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse DLQ seal state {}: {e}", seal_path.display()))?;
    if state.version != WATCH_DLQ_SEAL_STATE_VERSION {
        return Err(format!(
            "unsupported DLQ seal state version {} in {}",
            state.version,
            seal_path.display()
        ));
    }
    Ok(Some(state))
}

fn write_watch_dlq_seal_state_unlocked(
    dlq_path: &Path,
    state: &WatchDlqSealStateFile,
) -> Result<(), String> {
    let seal_path = watch_dlq_seal_state_path(dlq_path);
    if state.entries.is_empty() {
        if let Err(e) = fs::remove_file(&seal_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(format!(
                "remove empty DLQ seal state {}: {e}",
                seal_path.display()
            ));
        }
        return Ok(());
    }
    let bytes = serde_json::to_vec(state)
        .map_err(|e| format!("encode DLQ seal state {}: {e}", seal_path.display()))?;
    write_atomic_private_file(&seal_path, &bytes)
}

/// Outcome of upgrading any legacy `v0.1.9` unsealed `{"kind":"sealed_item"}` DLQ rows for a
/// single `(origin, agent_id, device_id)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacySealedItemUpgradeOutcome {
    pub upgraded: usize,
    pub pruned_expired: usize,
    pub pruned_burned_items: Vec<(String, String)>,
}

struct LegacyDerivedDeadlines {
    retain_until_ms: Option<u64>,
    server_retain_until_ms: Option<u64>,
    burned_pair: Option<(String, String)>,
}

/// Derive trustworthy `(local_retain_until_ms, server_retain_until_ms)` deadlines for a genuine
/// legacy `v0.1.9` `{"kind":"sealed_item"}` row (written before `deadlines_seal` existed) from
/// its stored row fields AND the server-supplied `SealedInboxItemDto` metadata inside
/// `fenced_body`, clamped strictly to the server cutoff and `min(failed_at_ms, now_ms) + 15 min`
/// for burned/disappearing items.
///
/// Returns `None` if `fenced_body` does not parse as a matching `SealedInboxItemDto` for
/// `(entry.route, entry.event_id)` (caller leaves the row unsealed so replay refuses it).
fn derive_legacy_v019_sealed_item_deadlines(
    entry: &WatchDlqEntry,
    now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> Option<LegacyDerivedDeadlines> {
    let sealed = crate::inbox_decrypt::sealed_mls_item_for_replay(
        &entry.route,
        &entry.event_id,
        &entry.fenced_body,
    )?;
    let earlier = |a: Option<u64>, b: Option<u64>| match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    };
    let local_15m = entry
        .failed_at_ms
        .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
        .min(now_ms.saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS));
    if sealed.burned_on_read == Some(true) {
        let burned_pair = sealed
            .context_id
            .as_deref()
            .filter(|c| bba_proto::parse_typed_id(bba_proto::IdKind::Channel, c).is_ok())
            .map(|c| (c.to_string(), entry.event_id.clone()));
        let trusted_local =
            Some(earlier(entry.retain_until_ms, Some(local_15m)).unwrap_or(local_15m));
        // On burn-on-read deliveries the server sets `expires_at_ms <= burn_server_now`, so
        // `expires_at_ms + 15 min` is an authoritative server cutoff directly from the envelope.
        let env_burn_srv = (sealed.expires_at_ms > 0).then(|| {
            sealed
                .expires_at_ms
                .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS)
        });
        let trusted_server = earlier(entry.server_retain_until_ms, env_burn_srv);
        return Some(LegacyDerivedDeadlines {
            retain_until_ms: trusted_local,
            server_retain_until_ms: trusted_server,
            burned_pair,
        });
    }
    let is_disappearing = sealed.disappearing == Some(true);
    let has_exp = sealed.expires_at_ms > 0;
    let short_ttl = has_exp
        && sealed.expires_at_ms.saturating_sub(sealed.created_at_ms)
            < bba_proto::InboxRetentionTier::Hours24.retention_ms();
    // Preserve the untimed classification of genuine ordinary 24-hour 0.1.9 rows that carry no
    // stored deadlines and no disappearing/short-TTL metadata — even when `v0.1.9` rewrote
    // `failed_at_ms` during a later failed replay near or past `sealed.expires_at_ms`.
    let had_plain_deadline =
        entry.retain_until_ms.is_some() || entry.server_retain_until_ms.is_some();
    if is_disappearing || short_ttl || had_plain_deadline {
        let translated_exp = has_exp.then(|| match current_server_now_ms {
            Some(s) => crate::inbox_recovery::translate_server_deadline_to_local(
                sealed.expires_at_ms,
                s,
                now_ms,
            ),
            None => sealed.expires_at_ms,
        });
        let local_cap = earlier(Some(local_15m), translated_exp);
        let trusted_local = earlier(entry.retain_until_ms, local_cap);
        let srv_from_env = if has_exp {
            if is_disappearing || short_ttl {
                if entry.server_retain_until_ms.is_some() {
                    Some(sealed.expires_at_ms)
                } else if sealed.created_at_ms > 0 {
                    Some(
                        sealed.expires_at_ms.min(
                            sealed
                                .created_at_ms
                                .saturating_add(crate::inbox_recovery::INBOX_RECOVERY_TTL_MS),
                        ),
                    )
                } else {
                    None
                }
            } else {
                Some(sealed.expires_at_ms)
            }
        } else {
            None
        };
        let trusted_server = earlier(entry.server_retain_until_ms, srv_from_env);
        Some(LegacyDerivedDeadlines {
            retain_until_ms: trusted_local,
            server_retain_until_ms: trusted_server,
            burned_pair: None,
        })
    } else {
        Some(LegacyDerivedDeadlines {
            retain_until_ms: None,
            server_retain_until_ms: None,
            burned_pair: None,
        })
    }
}

/// Fast pre-check under the DLQ lock: returns `true` when `path` exists, this device has no
/// migration watermark yet in `.seal-state`, no `0.1.10+` sealed `SealedItem` rows exist yet for
/// this device, and at least one legacy `v0.1.9` `SealedItem { deadlines_seal: None }` row awaits
/// upgrade.
pub fn watch_dlq_needs_legacy_sealed_item_upgrade(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<bool, String> {
    if matches!(fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(false);
    }
    let norm_origin = normalize_origin_key(server_url);
    let key = watch_dlq_seal_state_key(&norm_origin, agent_id, device_id);
    with_private_file_lock(path, || {
        if let Some(state) = read_watch_dlq_seal_state_unlocked(path)?
            && state.entries.contains_key(&key)
        {
            return Ok(false);
        }
        let all_raw = read_watch_dlq_unlocked(path)?;
        let mut has_legacy = false;
        for entry in &all_raw {
            if entry.entry_kind != WatchDlqEntryKind::CallbackFailure
                || normalize_origin_key(&entry.server_url) != norm_origin
                || entry.agent_id != agent_id
                || entry.device_id != device_id
            {
                continue;
            }
            match &entry.mls_replay {
                Some(DlqMlsReplay::SealedItem {
                    deadlines_seal: Some(_),
                }) => return Ok(false),
                Some(DlqMlsReplay::SealedItem {
                    deadlines_seal: None,
                }) => has_legacy = true,
                _ => {}
            }
        }
        Ok(has_legacy)
    })
}

/// One-time safe upgrade from `hgy v0.1.9` `{"kind":"sealed_item"}` DLQ rows (written without
/// `deadlines_seal`) to `0.1.10+` authenticated `DlqSealedItemAuth` rows, followed by writing a
/// keystore-sealed per-device watermark in `.watch-dlq.jsonl.seal-state`.
///
/// Security invariants:
/// - Once `.seal-state` carries a verified `DlqSealedAuthMarker` for `(server_url, agent_id,
///   device_id)`, NO unsealed `{"kind":"sealed_item"}` row is ever upgraded again — stripping
///   `deadlines_seal` from any `0.1.10+` row always fails closed on replay.
/// - Even if `.seal-state` was deleted, if ANY row for this device in `watch-dlq.jsonl` already
///   carries `deadlines_seal: Some(_)`, the file is already `0.1.10+`: no unsealed row is
///   upgraded and `.seal-state` is re-established immediately.
/// - A tampered, symlinked, or unreadable `.seal-state` fails closed with `Err(...)`.
#[allow(
    clippy::too_many_arguments,
    reason = "needs DLQ path, full device identity, passphrase, wall/server clocks, marker policy, and key cache"
)]
pub fn upgrade_legacy_v019_sealed_item_rows_if_needed(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    passphrase: &[u8],
    now_ms: u64,
    current_server_now_ms: Option<u64>,
    record_marker_if_empty: bool,
    mut cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
) -> Result<LegacySealedItemUpgradeOutcome, String> {
    let norm_origin = normalize_origin_key(server_url);
    let device_key = watch_dlq_seal_state_key(&norm_origin, agent_id, device_id);
    if !record_marker_if_empty
        && matches!(fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        // Still fail closed if a corrupted/tampered `.seal-state` exists beside an absent DLQ.
        if let Some(state) = read_watch_dlq_seal_state_unlocked(path)?
            && let Some(blob) = state.entries.get(&device_key)
        {
            crate::watch_dlq_copy::DlqSealedAuthMarker::open_for(
                server_url,
                agent_id,
                device_id,
                blob,
                passphrase,
                cache.as_deref_mut(),
            )?;
        }
        return Ok(LegacySealedItemUpgradeOutcome::default());
    }
    with_private_file_lock(path, || {
        let mut seal_state =
            read_watch_dlq_seal_state_unlocked(path)?.unwrap_or(WatchDlqSealStateFile {
                version: WATCH_DLQ_SEAL_STATE_VERSION,
                entries: BTreeMap::new(),
            });
        if let Some(existing_blob) = seal_state.entries.get(&device_key) {
            crate::watch_dlq_copy::DlqSealedAuthMarker::open_for(
                server_url,
                agent_id,
                device_id,
                existing_blob,
                passphrase,
                cache.as_deref_mut(),
            )?;
            return Ok(LegacySealedItemUpgradeOutcome::default());
        }

        let all_raw = read_watch_dlq_unlocked(path)?;
        if all_raw.is_empty() && !record_marker_if_empty {
            return Ok(LegacySealedItemUpgradeOutcome::default());
        }
        let has_any_v0110_sealed_for_device = all_raw.iter().any(|entry| {
            entry.entry_kind == WatchDlqEntryKind::CallbackFailure
                && normalize_origin_key(&entry.server_url) == norm_origin
                && entry.agent_id == agent_id
                && entry.device_id == device_id
                && matches!(
                    entry.mls_replay,
                    Some(DlqMlsReplay::SealedItem {
                        deadlines_seal: Some(_)
                    })
                )
        });

        let mut outcome = LegacySealedItemUpgradeOutcome::default();
        if !has_any_v0110_sealed_for_device {
            let mut kept = Vec::with_capacity(all_raw.len());
            let mut dlq_changed = false;
            for mut entry in all_raw {
                let is_legacy_target = entry.entry_kind == WatchDlqEntryKind::CallbackFailure
                    && normalize_origin_key(&entry.server_url) == norm_origin
                    && entry.agent_id == agent_id
                    && entry.device_id == device_id
                    && matches!(
                        entry.mls_replay,
                        Some(DlqMlsReplay::SealedItem {
                            deadlines_seal: None
                        })
                    );
                if is_legacy_target
                    && let Some(derived) = derive_legacy_v019_sealed_item_deadlines(
                        &entry,
                        now_ms,
                        current_server_now_ms,
                    )
                {
                    entry.retain_until_ms = derived.retain_until_ms;
                    entry.server_retain_until_ms = derived.server_retain_until_ms;
                    if is_expired_dlq_entry_at_server_time(&entry, now_ms, current_server_now_ms) {
                        outcome.pruned_expired += 1;
                        if let Some(pair) = derived.burned_pair {
                            outcome.pruned_burned_items.push(pair);
                        }
                        dlq_changed = true;
                        continue;
                    }
                    let seal_blob = crate::watch_dlq_copy::DlqSealedItemAuth::seal_for(
                        &entry,
                        passphrase,
                        cache.as_deref_mut(),
                    )
                    .map_err(|e| e.body.message)?;
                    entry.mls_replay = Some(DlqMlsReplay::SealedItem {
                        deadlines_seal: Some(seal_blob),
                    });
                    outcome.upgraded += 1;
                    dlq_changed = true;
                }
                kept.push(entry);
            }
            if dlq_changed {
                // Preflight the expanded migrated DLQ and fail WITHOUT touching the original file
                // or watermark if lossless migration cannot fit within `MAX_WATCH_DLQ_BYTES` /
                // `MAX_WATCH_DLQ_LINES`.
                write_watch_dlq_lossless_unlocked(path, &kept)?;
            }
        }

        let marker_blob = crate::watch_dlq_copy::DlqSealedAuthMarker::seal_for(
            server_url, agent_id, device_id, now_ms, passphrase, cache,
        )
        .map_err(|e| e.body.message)?;
        seal_state.entries.insert(device_key, marker_blob);
        write_watch_dlq_seal_state_unlocked(path, &seal_state)?;
        Ok(outcome)
    })
}

/// Inspect `path` under the DLQ lock to check whether any expiring row carries a persisted
/// `server_retain_until_ms` cutoff — or carries device-sealed MLS deadlines whose plain
/// `server_retain_until_ms` may have been stripped — for this `(server_url, agent_id, device_id)`,
/// so `hgy watch --replay-dlq` issues a lightweight `HEAD /v1` clock probe whenever a server-side
/// cutoff may exist to resolve.
pub fn watch_dlq_has_server_expiring_entries(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<bool, String> {
    if matches!(fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(false);
    }
    let norm_origin = normalize_origin_key(server_url);
    with_private_file_lock(path, || {
        let all_raw = read_watch_dlq_unlocked(path)?;
        Ok(all_raw.iter().any(|e| {
            (e.server_retain_until_ms.is_some() || has_authenticated_dlq_deadlines(e))
                && normalize_origin_key(&e.server_url) == norm_origin
                && e.agent_id == agent_id
                && e.device_id == device_id
        }))
    })
}

/// Outcome of an atomic watch DLQ append attempt, distinguishing rows durably persisted from
/// incoming rows skipped because their `retain_until_ms` disappearing deadline had already passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchDlqAppendOutcome {
    pub appended: usize,
    pub skipped_expired: usize,
}

/// Append one strictly fenced DLQ entry under an interprocess file lock while enforcing `0o600`,
/// non-symlink, `10 MiB`, and `4,096`-line bounds.
pub fn append_watch_dlq_entry(
    path: &Path,
    entry: &WatchDlqEntry,
) -> Result<WatchDlqAppendOutcome, String> {
    append_watch_dlq_entries(path, std::slice::from_ref(entry))
}

/// Append multiple strictly fenced DLQ entries atomically under the interprocess file lock,
/// pruning expired existing entries and skipping any incoming entries already past their
/// `retain_until_ms` deadline before checking required retention IDs.
pub fn append_watch_dlq_entries(
    path: &Path,
    new_entries: &[WatchDlqEntry],
) -> Result<WatchDlqAppendOutcome, String> {
    if new_entries.is_empty() {
        return Ok(WatchDlqAppendOutcome {
            appended: 0,
            skipped_expired: 0,
        });
    }
    let pre_lock_now_ms = dlq_now_unix_ms();
    if new_entries
        .iter()
        .all(|entry| is_expired_dlq_entry(entry, pre_lock_now_ms))
    {
        return Ok(WatchDlqAppendOutcome {
            appended: 0,
            skipped_expired: new_entries.len(),
        });
    }
    with_private_file_lock(path, || {
        let now_ms = dlq_now_unix_ms();
        let existing_raw = read_watch_dlq_unlocked(path)?;
        // Fail closed before appending any authenticated 0.1.10+ `SealedItem` row when the file
        // still contains unmigrated legacy v0.1.9 `SealedItem { deadlines_seal: None }` rows for
        // the same `(origin, agent_id, device_id)` without a `.seal-state` watermark or prior
        // 0.1.10+ sealed row: appending a 0.1.10+ row would flip
        // `has_any_v0110_sealed_for_device` and permanently strand every remaining legacy row.
        let mut seal_state_loaded: Option<Option<WatchDlqSealStateFile>> = None;
        for entry in new_entries {
            if is_expired_dlq_entry(entry, now_ms)
                || entry.entry_kind != WatchDlqEntryKind::CallbackFailure
                || !matches!(
                    entry.mls_replay,
                    Some(DlqMlsReplay::SealedItem {
                        deadlines_seal: Some(_)
                    })
                )
            {
                continue;
            }
            let norm_origin = normalize_origin_key(&entry.server_url);
            let mut has_legacy_unsealed = false;
            let mut has_v0110_sealed = false;
            for prev in &existing_raw {
                if prev.entry_kind != WatchDlqEntryKind::CallbackFailure
                    || normalize_origin_key(&prev.server_url) != norm_origin
                    || prev.agent_id != entry.agent_id
                    || prev.device_id != entry.device_id
                {
                    continue;
                }
                match &prev.mls_replay {
                    Some(DlqMlsReplay::SealedItem {
                        deadlines_seal: Some(_),
                    }) => has_v0110_sealed = true,
                    Some(DlqMlsReplay::SealedItem {
                        deadlines_seal: None,
                    }) => has_legacy_unsealed = true,
                    _ => {}
                }
            }
            if has_legacy_unsealed && !has_v0110_sealed {
                let seal_state = match &seal_state_loaded {
                    Some(cached) => cached.as_ref(),
                    None => {
                        let loaded = read_watch_dlq_seal_state_unlocked(path)?;
                        seal_state_loaded = Some(loaded);
                        seal_state_loaded.as_ref().and_then(|opt| opt.as_ref())
                    }
                };
                let device_key =
                    watch_dlq_seal_state_key(&norm_origin, &entry.agent_id, &entry.device_id);
                if seal_state.is_none_or(|st| !st.entries.contains_key(&device_key)) {
                    return Err(format!(
                        "refusing to append an authenticated sealed_item row into unmigrated legacy v0.1.9 DLQ {}; migrate or replay legacy rows first",
                        path.display()
                    ));
                }
            }
        }
        let before_existing = existing_raw.len();
        let mut existing: Vec<WatchDlqEntry> = existing_raw
            .into_iter()
            .filter(|e| !is_expired_dlq_entry(e, now_ms))
            .collect();
        let pruned_existing = existing.len() != before_existing;
        let mut appended_ids = Vec::with_capacity(new_entries.len());
        let mut skipped_expired = 0usize;
        for entry in new_entries {
            if is_expired_dlq_entry(entry, now_ms) {
                skipped_expired += 1;
                continue;
            }
            let mut item = entry.clone();
            if item.entry_id.trim().is_empty() {
                item.entry_id = generate_dlq_entry_id();
            }
            // When persisting a `LocalSealed` row (e.g. a later explicit `[post_decrypt]`
            // quarantine verdict or a screened retained-plaintext copy), atomically retire any
            // earlier replayable `SealedItem` rows for the same `(origin, agent, device, route,
            // event_id)` in the same locked write so an unhooked replay can never re-dispatch the
            // earlier unscreened/unquarantined envelope alongside or instead of the replacement.
            if item.entry_kind == WatchDlqEntryKind::CallbackFailure
                && matches!(item.mls_replay, Some(DlqMlsReplay::LocalSealed))
            {
                let norm_origin = normalize_origin_key(&item.server_url);
                existing.retain(|e| {
                    !(e.entry_kind == WatchDlqEntryKind::CallbackFailure
                        && matches!(e.mls_replay, Some(DlqMlsReplay::SealedItem { .. }))
                        && normalize_origin_key(&e.server_url) == norm_origin
                        && e.agent_id == item.agent_id
                        && e.device_id == item.device_id
                        && e.route == item.route
                        && e.event_id == item.event_id)
                });
            }
            // Deduplicate repeated failed writes for the same burn-on-read `SealedItem` delivery
            // (e.g. repeated `hgy inbox --run-hooks` attempts with closed stdout) by
            // `(origin, agent, device, route, event_id)` while preserving the earlier sealed
            // deadlines and monotonically tightening the plain deadlines.
            if is_burned_sealed_mls_dlq_row(&item) {
                let norm_origin = normalize_origin_key(&item.server_url);
                if let Some(prev) = existing.iter_mut().find(|e| {
                    is_burned_sealed_mls_dlq_row(e)
                        && normalize_origin_key(&e.server_url) == norm_origin
                        && e.agent_id == item.agent_id
                        && e.device_id == item.device_id
                        && e.route == item.route
                        && e.event_id == item.event_id
                }) {
                    prev.error = item.error;
                    prev.failed_at_ms = prev.failed_at_ms.max(item.failed_at_ms);
                    prev.retain_until_ms = match (prev.retain_until_ms, item.retain_until_ms) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                    prev.server_retain_until_ms =
                        match (prev.server_retain_until_ms, item.server_retain_until_ms) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                    appended_ids.push(prev.entry_id.clone());
                    continue;
                }
            }
            appended_ids.push(item.entry_id.clone());
            existing.push(item);
        }
        let outcome = WatchDlqAppendOutcome {
            appended: appended_ids.len(),
            skipped_expired,
        };
        if appended_ids.is_empty() && !pruned_existing {
            return Ok(outcome);
        }
        write_watch_dlq_bounded_unlocked(path, existing, &appended_ids)?;
        Ok(outcome)
    })
}

/// Batch claimed for replay strictly matching the caller's loaded keystore identity & server URL.
pub struct WatchDlqReplayClaim {
    pub matched: Vec<WatchDlqEntry>,
    pub skipped_foreign: usize,
    pub skipped_unbound: usize,
    pub skipped_recovery_only: usize,
    pub skipped_clock_withheld: usize,
    pub skipped_clock_withheld_server_cutoff: usize,
    pub skipped_clock_withheld_legacy_no_server_cutoff: usize,
    pub pruned_expired_recovery_only: usize,
    pub pruned_expired_callback_failures: usize,
}

/// Snapshot and claim dispatchable callback-failure DLQ entries belonging strictly to
/// `(server_url, agent_id, device_id)` under the interprocess lock, leaving foreign-account,
/// legacy unbound, and non-dispatchable `SuppressedRecoveryOnly` records untouched while eagerly
/// pruning any expired `SuppressedRecoveryOnly` and expiring disappearing `CallbackFailure`
/// records past `retain_until_ms`.
pub fn claim_watch_dlq_batch(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<WatchDlqReplayClaim, String> {
    claim_watch_dlq_batch_at_server_time(
        path,
        server_url,
        agent_id,
        device_id,
        dlq_now_unix_ms(),
        None,
    )
}

/// Deterministic-clock variant of [`claim_watch_dlq_batch`] for unit and replay testing.
pub fn claim_watch_dlq_batch_at(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    now_ms: u64,
) -> Result<WatchDlqReplayClaim, String> {
    claim_watch_dlq_batch_at_server_time(path, server_url, agent_id, device_id, now_ms, None)
}

/// Server-clock-aware variant of [`claim_watch_dlq_batch_at`]: evaluates both local and
/// server-clock retention cutoffs (pruning expired rows on disk) and withholds expiring
/// disappearing callback rows whose local clock predates `failed_at_ms` whenever server expiry
/// cannot be resolved, while leaving ordinary untimed rows unaffected.
pub fn claim_watch_dlq_batch_at_server_time(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> Result<WatchDlqReplayClaim, String> {
    let norm_origin = normalize_origin_key(server_url);
    with_private_file_lock(path, || {
        let all_raw = read_watch_dlq_unlocked(path)?;
        let mut kept = Vec::with_capacity(all_raw.len());
        let mut matched = Vec::new();
        let mut skipped_foreign = 0usize;
        let mut skipped_unbound = 0usize;
        let mut skipped_recovery_only = 0usize;
        let mut skipped_clock_withheld = 0usize;
        let mut skipped_clock_withheld_server_cutoff = 0usize;
        let mut skipped_clock_withheld_legacy_no_server_cutoff = 0usize;
        let mut pruned_expired_recovery_only = 0usize;
        let mut pruned_expired_callback_failures = 0usize;
        let mut needs_rewrite = false;
        for mut entry in all_raw {
            // Apply `current_server_now_ms` strictly to rows whose normalized origin matches
            // `server_url` so another origin sharing the same `watch-dlq.jsonl` with a different
            // clock is evaluated strictly against local expiry.
            let row_srv = (!entry.server_url.trim().is_empty()
                && normalize_origin_key(&entry.server_url) == norm_origin)
                .then_some(current_server_now_ms)
                .flatten();
            if is_expired_dlq_entry_at_server_time(&entry, now_ms, row_srv) {
                match entry.entry_kind {
                    WatchDlqEntryKind::SuppressedRecoveryOnly => {
                        pruned_expired_recovery_only += 1;
                    }
                    WatchDlqEntryKind::CallbackFailure => {
                        pruned_expired_callback_failures += 1;
                    }
                }
                needs_rewrite = true;
                continue;
            }
            if entry.server_url.trim().is_empty()
                || entry.agent_id.trim().is_empty()
                || entry.device_id.trim().is_empty()
            {
                skipped_unbound += 1;
                kept.push(entry);
                continue;
            }
            if normalize_origin_key(&entry.server_url) == norm_origin
                && entry.agent_id == agent_id
                && entry.device_id == device_id
            {
                if entry.entry_id.trim().is_empty() {
                    entry.entry_id = generate_dlq_entry_id();
                    needs_rewrite = true;
                }
                if entry.entry_kind == WatchDlqEntryKind::SuppressedRecoveryOnly {
                    skipped_recovery_only += 1;
                } else if !has_authenticated_dlq_deadlines(&entry)
                    && is_withheld_dlq_entry_for_clock_step(&entry, now_ms, current_server_now_ms)
                {
                    if !entry.clock_step_withheld {
                        entry.clock_step_withheld = true;
                        needs_rewrite = true;
                    }
                    if entry.server_retain_until_ms.is_some() {
                        skipped_clock_withheld_server_cutoff += 1;
                    } else {
                        skipped_clock_withheld_legacy_no_server_cutoff += 1;
                    }
                    skipped_clock_withheld += 1;
                } else {
                    if !has_authenticated_dlq_deadlines(&entry) && entry.clock_step_withheld {
                        entry.clock_step_withheld = false;
                        needs_rewrite = true;
                    }
                    matched.push(entry.clone());
                }
            } else {
                skipped_foreign += 1;
            }
            kept.push(entry);
        }
        if needs_rewrite {
            write_watch_dlq_bounded_unlocked(path, kept, &[])?;
        }
        Ok(WatchDlqReplayClaim {
            matched,
            skipped_foreign,
            skipped_unbound,
            skipped_recovery_only,
            skipped_clock_withheld,
            skipped_clock_withheld_server_cutoff,
            skipped_clock_withheld_legacy_no_server_cutoff,
            pruned_expired_recovery_only,
            pruned_expired_callback_failures,
        })
    })
}

/// Merge replay outcomes back into the live DLQ file under the interprocess lock by stable
/// `entry_id`, preserving any new failures appended concurrently by a live `hgy watch` daemon
/// as well as all foreign/unbound records, and pruning any disappearing rows whose `retain_until_ms`
/// elapsed before or during replay without extending their deadline.
pub fn commit_watch_dlq_replay(
    path: &Path,
    succeeded_ids: &HashSet<String>,
    failed_updates: &HashMap<String, (String, u64)>,
) -> Result<(), String> {
    commit_watch_dlq_replay_at_server_time(path, "", succeeded_ids, failed_updates, None)
}

/// Server-clock-aware variant of [`commit_watch_dlq_replay`], scoping `current_server_now_ms`
/// strictly to rows whose normalized `server_url` matches `server_url`.
pub fn commit_watch_dlq_replay_at_server_time(
    path: &Path,
    server_url: &str,
    succeeded_ids: &HashSet<String>,
    failed_updates: &HashMap<String, (String, u64)>,
    current_server_now_ms: Option<u64>,
) -> Result<(), String> {
    if succeeded_ids.is_empty() && failed_updates.is_empty() {
        return Ok(());
    }
    let norm_origin = normalize_origin_key(server_url);
    with_private_file_lock(path, || {
        let now_ms = dlq_now_unix_ms();
        let existing = read_watch_dlq_unlocked(path)?;
        let mut merged = Vec::with_capacity(existing.len());
        for mut entry in existing {
            if !entry.entry_id.is_empty() && succeeded_ids.contains(&entry.entry_id) {
                continue;
            }
            let row_srv = (!norm_origin.is_empty()
                && !entry.server_url.trim().is_empty()
                && normalize_origin_key(&entry.server_url) == norm_origin)
                .then_some(current_server_now_ms)
                .flatten();
            if let Some((err, ts)) = failed_updates.get(&entry.entry_id) {
                entry.error = err.clone();
                entry.failed_at_ms = *ts;
                if row_srv.is_some() && entry.server_retain_until_ms.is_some() {
                    entry.clock_step_withheld = false;
                }
                if let Some(effective) =
                    dlq_entry_effective_retain_until_ms(&entry, now_ms, row_srv)
                {
                    entry.retain_until_ms = Some(
                        entry
                            .retain_until_ms
                            .map_or(effective, |cur| cur.min(effective)),
                    );
                }
            }
            if is_expired_dlq_entry_at_server_time(&entry, now_ms, row_srv) {
                continue;
            }
            merged.push(entry);
        }
        write_watch_dlq_bounded_unlocked(path, merged, &[])
    })
}

/// Atomically replace one dead-letter row's `fenced_body` (and optionally `mls_replay`) under the
/// interprocess DLQ file lock while clearing `prompt_injection_warnings`, so a `[post_decrypt]`
/// quarantine verdict is persisted before callback dispatch and can never be undone if delivery
/// fails.
pub fn replace_watch_dlq_row_body(
    path: &Path,
    entry_id: &str,
    new_fenced_body: &str,
    new_mls_replay: Option<DlqMlsReplay>,
) -> Result<(), String> {
    with_private_file_lock(path, || {
        let mut existing = read_watch_dlq_unlocked(path)?;
        let Some(row) = existing.iter_mut().find(|e| e.entry_id == entry_id) else {
            return Err(format!("DLQ entry `{entry_id}` is no longer present"));
        };
        row.fenced_body = new_fenced_body.to_string();
        if let Some(replay) = new_mls_replay {
            row.mls_replay = Some(replay);
        }
        row.prompt_injection_warnings.clear();
        row.off_platform.clear();
        row.screened_extras = DlqScreenedExtras::default();
        write_watch_dlq_bounded_unlocked(path, existing, &[entry_id.to_string()])
    })
}

/// Stamp `clock_step_withheld = true` on matching DLQ rows under the interprocess file lock so
/// sealed rows withheld during an offline replay preserve the hold flag on disk.
pub fn mark_watch_dlq_clock_step_withheld(
    path: &Path,
    withheld_ids: &HashSet<String>,
) -> Result<(), String> {
    if withheld_ids.is_empty() {
        return Ok(());
    }
    with_private_file_lock(path, || {
        let mut existing = read_watch_dlq_unlocked(path)?;
        let mut changed = false;
        for row in &mut existing {
            if !row.entry_id.is_empty()
                && withheld_ids.contains(&row.entry_id)
                && !row.clock_step_withheld
            {
                row.clock_step_withheld = true;
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        write_watch_dlq_bounded_unlocked(path, existing, &[])
    })
}

/// One delivery target whose replayable DLQ copies (`SealedItem` and plaintext/unscreened
/// `LocalSealed` rows) must be retired when an explicit `[post_decrypt]` quarantine verdict is
/// accepted.
#[derive(Debug, Clone)]
pub struct QuarantinedDlqTarget {
    pub event_id: String,
    pub group_msg_id: Option<String>,
    pub keep_entry_id: Option<String>,
    pub persist_notice_entry: Option<Box<WatchDlqEntry>>,
}

/// Evaluate whether an existing DLQ row `entry` is a replayable copy of any target in `targets`
/// (across all routes for the same `(origin, agent_id, device_id)`), preserving `keep_entry_id`
/// and any notice-only `LocalSealed` copy (`!screening_pending && text_parts.is_empty()`).
///
/// Fails closed with `Err(...)` if a direct `event_id` match is a `LocalSealed` row that cannot
/// be authenticated/opened with `passphrase`, so quarantine retirement never silently leaves an
/// uninspectable copy behind.
fn should_retire_dlq_row_for_quarantine(
    entry: &WatchDlqEntry,
    norm_origin: &str,
    agent_id: &str,
    device_id: &str,
    passphrase: &[u8],
    targets: &[QuarantinedDlqTarget],
    cache: &mut Option<&mut bba_crypto::InboxRecoveryKeyCache>,
) -> Result<bool, String> {
    if entry.entry_kind != WatchDlqEntryKind::CallbackFailure
        || normalize_origin_key(&entry.server_url) != norm_origin
        || entry.agent_id != agent_id
        || entry.device_id != device_id
    {
        return Ok(false);
    }
    let Some(mls_replay) = entry.mls_replay.as_ref() else {
        return Ok(false);
    };
    if targets
        .iter()
        .any(|t| t.keep_entry_id.as_deref() == Some(entry.entry_id.as_str()))
    {
        return Ok(false);
    }
    let direct_target = targets.iter().find(|t| {
        t.event_id == entry.event_id || t.group_msg_id.as_deref() == Some(entry.event_id.as_str())
    });
    match mls_replay {
        DlqMlsReplay::SealedItem { .. } => {
            if direct_target.is_some() {
                return Ok(true);
            }
            if let Some(sealed) = crate::inbox_decrypt::sealed_mls_item_for_replay(
                &entry.route,
                &entry.event_id,
                &entry.fenced_body,
            ) && let Some(ref smid) = sealed.msg_id
                && targets.iter().any(|t| {
                    t.group_msg_id.as_deref() == Some(smid.as_str()) || t.event_id == *smid
                })
            {
                return Ok(true);
            }
            Ok(false)
        }
        DlqMlsReplay::GroupCache { .. } => Ok(direct_target.is_some()),
        DlqMlsReplay::LocalSealed => {
            if let Some(target) = direct_target {
                let copy = crate::watch_dlq_copy::DlqMlsCopy::open_for(
                    entry,
                    passphrase,
                    cache.as_deref_mut(),
                )
                .map_err(|err| {
                    format!(
                        "could not verify matching local_sealed DLQ row {} during quarantine retirement: {err}",
                        entry.entry_id
                    )
                })?;
                if !copy.screening_pending && copy.text_parts.is_empty() {
                    // Already a notice-only quarantine copy: keep it unless a fresh notice row is
                    // atomically replacing it on the same route.
                    let replaced_same_route = target
                        .persist_notice_entry
                        .as_deref()
                        .is_some_and(|n| n.route == entry.route);
                    return Ok(replaced_same_route);
                }
                return Ok(true);
            }
            if let Ok(copy) =
                crate::watch_dlq_copy::DlqMlsCopy::open_for(entry, passphrase, cache.as_deref_mut())
                && let Some(ref cmid) = copy.msg_id
                && let Some(target) = targets.iter().find(|t| {
                    t.group_msg_id.as_deref() == Some(cmid.as_str()) || t.event_id == *cmid
                })
            {
                if !copy.screening_pending && copy.text_parts.is_empty() {
                    let replaced_same_route = target
                        .persist_notice_entry
                        .as_deref()
                        .is_some_and(|n| n.route == entry.route);
                    return Ok(replaced_same_route);
                }
                return Ok(true);
            }
            Ok(false)
        }
    }
}

/// Atomically retire every replayable DLQ copy (`SealedItem`, `GroupCache`, and plaintext or
/// unscreened `LocalSealed`) matching `targets` across all routes for `(server_url, agent_id,
/// device_id)` under one interprocess DLQ lock, optionally persisting any non-expired notice-only
/// `LocalSealed` replacement row(s) in the same atomic write while preserving notice-only rows
/// and unrelated deliveries.
#[allow(
    clippy::too_many_arguments,
    reason = "needs DLQ path, full device identity, passphrase, quarantine targets, wall/server clocks, and key cache"
)]
pub fn retire_replayable_dlq_rows_for_quarantine(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    passphrase: &[u8],
    targets: &[QuarantinedDlqTarget],
    now_ms: u64,
    server_now_ms: Option<u64>,
    mut cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
) -> Result<usize, String> {
    if targets.is_empty() {
        return Ok(0);
    }
    let has_persist = targets.iter().any(|t| t.persist_notice_entry.is_some());
    if !has_persist
        && matches!(fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(0);
    }
    let norm_origin = normalize_origin_key(server_url);
    with_private_file_lock(path, || {
        let existing_raw = read_watch_dlq_unlocked(path)?;
        let mut kept = Vec::with_capacity(existing_raw.len() + targets.len());
        let mut removed = 0usize;
        for entry in existing_raw {
            if should_retire_dlq_row_for_quarantine(
                &entry,
                &norm_origin,
                agent_id,
                device_id,
                passphrase,
                targets,
                &mut cache,
            )? {
                removed += 1;
            } else {
                kept.push(entry);
            }
        }
        let mut required_ids = Vec::new();
        for target in targets {
            let Some(ref notice) = target.persist_notice_entry else {
                continue;
            };
            if is_expired_dlq_entry_at_server_time(notice, now_ms, server_now_ms) {
                continue;
            }
            let mut item = (**notice).clone();
            if item.entry_id.trim().is_empty() {
                item.entry_id = generate_dlq_entry_id();
            }
            required_ids.push(item.entry_id.clone());
            kept.push(item);
        }
        if removed > 0 || !required_ids.is_empty() {
            write_watch_dlq_bounded_unlocked(path, kept, &required_ids)?;
        }
        Ok(removed)
    })
}

/// Atomically replace one DLQ row's `fenced_body` / `mls_replay` with its notice-only
/// `LocalSealed` quarantine copy AND retire every other replayable row (`SealedItem`,
/// `GroupCache`, or plaintext/unscreened `LocalSealed`) for the same delivery in one locked
/// write.
#[allow(
    clippy::too_many_arguments,
    reason = "needs DLQ path, replacement row details, device identity, passphrase, optional group_msg_id, and key cache"
)]
pub fn replace_watch_dlq_row_body_and_retire_replayable(
    path: &Path,
    entry_id: &str,
    new_fenced_body: &str,
    new_mls_replay: Option<DlqMlsReplay>,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    passphrase: &[u8],
    group_msg_id: Option<&str>,
    mut cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
) -> Result<usize, String> {
    let norm_origin = normalize_origin_key(server_url);
    with_private_file_lock(path, || {
        let mut existing = read_watch_dlq_unlocked(path)?;
        let Some(pos) = existing.iter().position(|e| e.entry_id == entry_id) else {
            return Err(format!("DLQ entry `{entry_id}` is no longer present"));
        };
        let target_event_id = existing[pos].event_id.clone();
        existing[pos].fenced_body = new_fenced_body.to_string();
        if let Some(replay) = new_mls_replay {
            existing[pos].mls_replay = Some(replay);
        }
        existing[pos].prompt_injection_warnings.clear();
        existing[pos].off_platform.clear();
        existing[pos].screened_extras = DlqScreenedExtras::default();
        let target = QuarantinedDlqTarget {
            event_id: target_event_id,
            group_msg_id: group_msg_id.map(str::to_string),
            keep_entry_id: Some(entry_id.to_string()),
            persist_notice_entry: None,
        };
        let targets = [target];
        let mut kept = Vec::with_capacity(existing.len());
        let mut removed = 0usize;
        for entry in existing {
            if should_retire_dlq_row_for_quarantine(
                &entry,
                &norm_origin,
                agent_id,
                device_id,
                passphrase,
                &targets,
                &mut cache,
            )? {
                removed += 1;
            } else {
                kept.push(entry);
            }
        }
        write_watch_dlq_bounded_unlocked(path, kept, &[entry_id.to_string()])?;
        Ok(removed)
    })
}

/// Atomically retire every earlier replayable `SealedItem` callback-failure row for
/// `(server_url, agent_id, device_id, route, event_id)` under the interprocess DLQ lock.
///
/// Used when a later retry accepts an explicit `[post_decrypt]` quarantine verdict (including when
/// its notice callback succeeds) or delivers a screened retained-plaintext copy, so an earlier
/// failed `SealedItem` row can never survive in `watch-dlq.jsonl` to re-dispatch the original
/// plaintext on an unhooked replay.
pub fn retire_dlq_sealed_item_rows_for_delivery(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    route: &str,
    event_id: &str,
) -> Result<usize, String> {
    if matches!(fs::symlink_metadata(path), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(0);
    }
    let norm_origin = normalize_origin_key(server_url);
    with_private_file_lock(path, || {
        let existing_raw = read_watch_dlq_unlocked(path)?;
        if existing_raw.is_empty() {
            return Ok(0);
        }
        let mut kept = Vec::with_capacity(existing_raw.len());
        let mut removed = 0usize;
        for entry in existing_raw {
            let matches_target = entry.entry_kind == WatchDlqEntryKind::CallbackFailure
                && matches!(entry.mls_replay, Some(DlqMlsReplay::SealedItem { .. }))
                && normalize_origin_key(&entry.server_url) == norm_origin
                && entry.agent_id == agent_id
                && entry.device_id == device_id
                && entry.route == route
                && entry.event_id == event_id;
            if matches_target {
                removed += 1;
            } else {
                kept.push(entry);
            }
        }
        if removed > 0 {
            write_watch_dlq_bounded_unlocked(path, kept, &[])?;
        }
        Ok(removed)
    })
}

/// The server and the agent that each row of the callback queue at `path` names, and each entry of
/// its seal state. `None` stands for a row, an entry or a file that doesn't say.
pub(crate) fn watch_dlq_owners(path: &Path) -> Vec<Option<(String, String)>> {
    #[derive(Deserialize)]
    struct RowOwner {
        #[serde(default)]
        server_url: String,
        #[serde(default)]
        agent_id: String,
    }
    let named = |server: &str, agent: &str| {
        (!server.trim().is_empty() && !agent.trim().is_empty())
            .then(|| (server.to_string(), agent.to_string()))
    };
    let mut owners = Vec::new();
    match read_private_regular_file(path, "DLQ file", MAX_WATCH_DLQ_BYTES) {
        Ok(None) => {}
        Ok(Some(raw)) => owners.extend(
            raw.split(|byte| *byte == b'\n')
                .filter(|line| !line.trim_ascii().is_empty())
                .map(|line| {
                    let row: RowOwner = serde_json::from_slice(line).ok()?;
                    named(&row.server_url, &row.agent_id)
                }),
        ),
        Err(_) => owners.push(None),
    }
    match read_watch_dlq_seal_state_unlocked(path) {
        Ok(None) => {}
        Ok(Some(state)) => owners.extend(state.entries.keys().map(|key| {
            let mut parts = key.split('|');
            named(parts.next()?, parts.next()?)
        })),
        Err(_) => owners.push(None),
    }
    owners
}

/// Result of wiping a deleted account's rows from a shared `watch-dlq.jsonl` under both the
/// replay lock and the interprocess DLQ file lock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WatchDlqWipeOutcome {
    pub existed: bool,
    pub removed_file: bool,
    pub lines_removed: u64,
    pub skipped_foreign: bool,
    pub removed_seal_state_file: bool,
    pub seal_state_entries_removed: u64,
}

fn wipe_watch_dlq_seal_state_for_account_unlocked(
    path: &Path,
    norm_origin: &str,
    agent_id: &str,
) -> Result<(bool, u64), String> {
    let seal_path = watch_dlq_seal_state_path(path);
    match fs::symlink_metadata(&seal_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((false, 0)),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => return Ok((false, 0)),
        Ok(_) => {}
        Err(e) => {
            return Err(format!(
                "stat DLQ seal state file {}: {e}",
                seal_path.display()
            ));
        }
    }
    let Some(mut seal_state) = read_watch_dlq_seal_state_unlocked(path)? else {
        return Ok((false, 0));
    };
    let seal_key_prefix = format!("{norm_origin}|{agent_id}|");
    let before = seal_state.entries.len();
    seal_state
        .entries
        .retain(|k, _| !k.starts_with(&seal_key_prefix));
    let removed_entries = before.saturating_sub(seal_state.entries.len());
    if removed_entries == 0 {
        return Ok((false, 0));
    }
    let removed_file = seal_state.entries.is_empty();
    write_watch_dlq_seal_state_unlocked(path, &seal_state)?;
    Ok((
        removed_file,
        u64::try_from(removed_entries).unwrap_or(u64::MAX),
    ))
}

/// Remove strictly lines bound to `(server_origin, agent_id)` from `watch-dlq.jsonl` — and any
/// account-specific watermarks in `.watch-dlq.jsonl.seal-state` even when `watch-dlq.jsonl` has
/// already been removed by a successful replay — under the interprocess replay and DLQ locks,
/// preserving all other accounts' entries verbatim and removing each file only when every entry
/// belonged to `(server_origin, agent_id)`. Never follows symlinks.
pub fn wipe_watch_dlq_for_account(
    path: &Path,
    server_origin: &str,
    agent_id: &str,
) -> Result<WatchDlqWipeOutcome, String> {
    let dlq_meta = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Ok(m) => Some(m),
        Err(e) => return Err(format!("stat DLQ file {}: {e}", path.display())),
    };
    let seal_path = watch_dlq_seal_state_path(path);
    let seal_exists = match fs::symlink_metadata(&seal_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Ok(_) => true,
        Err(e) => {
            return Err(format!(
                "stat DLQ seal state file {}: {e}",
                seal_path.display()
            ));
        }
    };
    if dlq_meta.is_none() && !seal_exists {
        return Ok(WatchDlqWipeOutcome::default());
    }
    let norm_origin = normalize_origin_key(server_origin);
    let _replay_lock = acquire_dlq_replay_lock(path)?;
    with_private_file_lock(path, || {
        // Prune this account's migration watermarks from `.watch-dlq.jsonl.seal-state`
        // independently of whether `watch-dlq.jsonl` still exists (a drained replay removes
        // `watch-dlq.jsonl` while leaving `.watch-dlq.jsonl.seal-state` behind).
        let (removed_seal_state_file, seal_state_entries_removed) =
            wipe_watch_dlq_seal_state_for_account_unlocked(path, &norm_origin, agent_id)
                .unwrap_or((false, 0));

        match &dlq_meta {
            None => {
                return Ok(WatchDlqWipeOutcome {
                    existed: false,
                    removed_file: false,
                    lines_removed: 0,
                    skipped_foreign: false,
                    removed_seal_state_file,
                    seal_state_entries_removed,
                });
            }
            Some(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                return Ok(WatchDlqWipeOutcome {
                    existed: true,
                    removed_file: false,
                    lines_removed: 0,
                    skipped_foreign: true,
                    removed_seal_state_file,
                    seal_state_entries_removed,
                });
            }
            Some(_) => {}
        }
        let Some(raw) = read_private_regular_file(path, "DLQ file", MAX_WATCH_DLQ_BYTES)? else {
            return Ok(WatchDlqWipeOutcome {
                existed: false,
                removed_file: false,
                lines_removed: 0,
                skipped_foreign: false,
                removed_seal_state_file,
                seal_state_entries_removed,
            });
        };
        let Ok(text) = String::from_utf8(raw) else {
            return Ok(WatchDlqWipeOutcome {
                existed: true,
                removed_file: false,
                lines_removed: 0,
                skipped_foreign: true,
                removed_seal_state_file,
                seal_state_entries_removed,
            });
        };
        let mut kept_lines: Vec<&str> = Vec::new();
        let mut lines_removed = 0u64;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<WatchDlqEntry>(trimmed)
                && !entry.server_url.trim().is_empty()
                && normalize_origin_key(&entry.server_url) == norm_origin
                && entry.agent_id == agent_id
            {
                lines_removed = lines_removed.saturating_add(1);
                continue;
            }
            kept_lines.push(line);
        }
        if lines_removed == 0 {
            return Ok(WatchDlqWipeOutcome {
                existed: true,
                removed_file: false,
                lines_removed: 0,
                skipped_foreign: !kept_lines.is_empty(),
                removed_seal_state_file,
                seal_state_entries_removed,
            });
        }
        if kept_lines.is_empty() {
            fs::remove_file(path)
                .map_err(|e| format!("remove empty DLQ file {}: {e}", path.display()))?;
            return Ok(WatchDlqWipeOutcome {
                existed: true,
                removed_file: true,
                lines_removed,
                skipped_foreign: false,
                removed_seal_state_file,
                seal_state_entries_removed,
            });
        }
        let mut buf = Vec::new();
        for line in kept_lines {
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
        }
        write_atomic_private_file(path, &buf)?;
        Ok(WatchDlqWipeOutcome {
            existed: true,
            removed_file: false,
            lines_removed,
            skipped_foreign: false,
            removed_seal_state_file,
            seal_state_entries_removed,
        })
    })
}

async fn run_dlq_blocking<T, F>(op_name: &'static str, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    crate::blocking_io::run_blocking(op_name, move || Ok(f()))
        .await
        .map_err(|e| e.body.message)?
}

/// Async variant of [`append_watch_dlq_entry`] running lock acquisition and atomic DLQ write off
/// Tokio worker threads.
pub(crate) async fn append_watch_dlq_entry_async(
    path: &Path,
    entry: &WatchDlqEntry,
) -> Result<WatchDlqAppendOutcome, String> {
    let path = path.to_path_buf();
    let entry = entry.clone();
    run_dlq_blocking("append watch dlq entry", move || {
        append_watch_dlq_entry(&path, &entry)
    })
    .await
}

/// Async variant of [`append_watch_dlq_entries`] running lock acquisition, read, prune, and
/// atomic DLQ rewrite off Tokio worker threads.
pub(crate) async fn append_watch_dlq_entries_async(
    path: &Path,
    entries: &[WatchDlqEntry],
) -> Result<WatchDlqAppendOutcome, String> {
    let path = path.to_path_buf();
    let entries = entries.to_vec();
    run_dlq_blocking("append watch dlq entries", move || {
        append_watch_dlq_entries(&path, &entries)
    })
    .await
}

/// Async variant of [`replace_watch_dlq_row_body`] running lock acquisition and atomic rewrite off
/// Tokio worker threads.
pub(crate) async fn replace_watch_dlq_row_body_async(
    path: &Path,
    entry_id: &str,
    new_fenced_body: &str,
    new_mls_replay: Option<DlqMlsReplay>,
) -> Result<(), String> {
    let path = path.to_path_buf();
    let entry_id = entry_id.to_string();
    let new_fenced_body = new_fenced_body.to_string();
    run_dlq_blocking("replace watch dlq row body", move || {
        replace_watch_dlq_row_body(&path, &entry_id, &new_fenced_body, new_mls_replay)
    })
    .await
}

/// Async variant of [`replace_watch_dlq_row_body_and_retire_replayable`] running lock acquisition,
/// Argon2id, and atomic rewrite off Tokio worker threads while preserving the caller's single
/// [`bba_crypto::InboxRecoveryKeyCache`].
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors replace_watch_dlq_row_body_and_retire_replayable"
)]
pub(crate) async fn replace_watch_dlq_row_body_and_retire_replayable_async(
    path: &Path,
    entry_id: &str,
    new_fenced_body: &str,
    new_mls_replay: Option<DlqMlsReplay>,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    passphrase: &[u8],
    group_msg_id: Option<&str>,
    cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
) -> Result<usize, String> {
    let path = path.to_path_buf();
    let entry_id = entry_id.to_string();
    let new_fenced_body = new_fenced_body.to_string();
    let server_url = server_url.to_string();
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let passphrase = zeroize::Zeroizing::new(passphrase.to_vec());
    let group_msg_id = group_msg_id.map(str::to_string);
    crate::blocking_io::run_blocking_with_cache(
        "replace watch dlq row and retire replayable",
        cache,
        |err| err.body.message,
        move |cache| {
            replace_watch_dlq_row_body_and_retire_replayable(
                &path,
                &entry_id,
                &new_fenced_body,
                new_mls_replay,
                &server_url,
                &agent_id,
                &device_id,
                &passphrase,
                group_msg_id.as_deref(),
                cache,
            )
        },
    )
    .await
}

/// Async variant of [`retire_dlq_sealed_item_rows_for_delivery`] running lock acquisition and
/// atomic rewrite off Tokio worker threads.
pub(crate) async fn retire_dlq_sealed_item_rows_for_delivery_async(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    route: &str,
    event_id: &str,
) -> Result<usize, String> {
    let path = path.to_path_buf();
    let server_url = server_url.to_string();
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let route = route.to_string();
    let event_id = event_id.to_string();
    run_dlq_blocking("retire dlq sealed item rows", move || {
        retire_dlq_sealed_item_rows_for_delivery(
            &path,
            &server_url,
            &agent_id,
            &device_id,
            &route,
            &event_id,
        )
    })
    .await
}

/// Async variant of [`watch_dlq_needs_legacy_sealed_item_upgrade`] running lock acquisition and
/// file read off Tokio worker threads.
pub(crate) async fn watch_dlq_needs_legacy_sealed_item_upgrade_async(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<bool, String> {
    let path = path.to_path_buf();
    let server_url = server_url.to_string();
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    run_dlq_blocking("check legacy watch dlq upgrade", move || {
        watch_dlq_needs_legacy_sealed_item_upgrade(&path, &server_url, &agent_id, &device_id)
    })
    .await
}

/// Async variant of [`watch_dlq_has_server_expiring_entries`] running lock acquisition and file
/// read off Tokio worker threads.
pub(crate) async fn watch_dlq_has_server_expiring_entries_async(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) -> Result<bool, String> {
    let path = path.to_path_buf();
    let server_url = server_url.to_string();
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    run_dlq_blocking("check server expiring watch dlq entries", move || {
        watch_dlq_has_server_expiring_entries(&path, &server_url, &agent_id, &device_id)
    })
    .await
}

/// Async variant of [`upgrade_legacy_v019_sealed_item_rows_if_needed`] running lock acquisition,
/// Argon2id, and atomic rewrite off Tokio worker threads while preserving the caller's single
/// [`bba_crypto::InboxRecoveryKeyCache`].
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors upgrade_legacy_v019_sealed_item_rows_if_needed"
)]
pub(crate) async fn upgrade_legacy_v019_sealed_item_rows_if_needed_async(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    passphrase: &[u8],
    now_ms: u64,
    current_server_now_ms: Option<u64>,
    record_marker_if_empty: bool,
    cache: Option<&mut bba_crypto::InboxRecoveryKeyCache>,
) -> Result<LegacySealedItemUpgradeOutcome, String> {
    let path = path.to_path_buf();
    let server_url = server_url.to_string();
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    let passphrase = zeroize::Zeroizing::new(passphrase.to_vec());
    crate::blocking_io::run_blocking_with_cache(
        "upgrade legacy watch dlq sealed items",
        cache,
        |err| err.body.message,
        move |cache| {
            upgrade_legacy_v019_sealed_item_rows_if_needed(
                &path,
                &server_url,
                &agent_id,
                &device_id,
                &passphrase,
                now_ms,
                current_server_now_ms,
                record_marker_if_empty,
                cache,
            )
        },
    )
    .await
}

/// Async variant of [`claim_watch_dlq_batch_at_server_time`] running lock acquisition and atomic
/// rewrite off Tokio worker threads.
pub(crate) async fn claim_watch_dlq_batch_at_server_time_async(
    path: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> Result<WatchDlqReplayClaim, String> {
    let path = path.to_path_buf();
    let server_url = server_url.to_string();
    let agent_id = agent_id.to_string();
    let device_id = device_id.to_string();
    run_dlq_blocking("claim watch dlq batch", move || {
        claim_watch_dlq_batch_at_server_time(
            &path,
            &server_url,
            &agent_id,
            &device_id,
            now_ms,
            current_server_now_ms,
        )
    })
    .await
}

/// Async variant of [`commit_watch_dlq_replay_at_server_time`] running lock acquisition and atomic
/// rewrite off Tokio worker threads.
pub(crate) async fn commit_watch_dlq_replay_at_server_time_async(
    path: &Path,
    server_url: &str,
    succeeded_ids: &HashSet<String>,
    failed_updates: &HashMap<String, (String, u64)>,
    current_server_now_ms: Option<u64>,
) -> Result<(), String> {
    let path = path.to_path_buf();
    let server_url = server_url.to_string();
    let succeeded_ids = succeeded_ids.clone();
    let failed_updates = failed_updates.clone();
    run_dlq_blocking("commit watch dlq replay", move || {
        commit_watch_dlq_replay_at_server_time(
            &path,
            &server_url,
            &succeeded_ids,
            &failed_updates,
            current_server_now_ms,
        )
    })
    .await
}

/// Async variant of [`mark_watch_dlq_clock_step_withheld`] running lock acquisition and atomic
/// rewrite off Tokio worker threads.
pub(crate) async fn mark_watch_dlq_clock_step_withheld_async(
    path: &Path,
    withheld_ids: &HashSet<String>,
) -> Result<(), String> {
    let path = path.to_path_buf();
    let withheld_ids = withheld_ids.clone();
    run_dlq_blocking("mark watch dlq clock step withheld", move || {
        mark_watch_dlq_clock_step_withheld(&path, &withheld_ids)
    })
    .await
}

/// Async variant of [`prune_expired_watch_dlq_recovery_entries`] running lock acquisition and
/// atomic rewrite off Tokio worker threads.
pub(crate) async fn prune_expired_watch_dlq_recovery_entries_async(
    path: &Path,
) -> Result<usize, String> {
    let path = path.to_path_buf();
    run_dlq_blocking("prune expired watch dlq entries", move || {
        prune_expired_watch_dlq_recovery_entries(&path)
    })
    .await
}

/// Async variant of [`prune_expired_watch_dlq_recovery_entries_at_server_time`] running lock
/// acquisition and atomic rewrite off Tokio worker threads.
pub(crate) async fn prune_expired_watch_dlq_recovery_entries_at_server_time_async(
    path: &Path,
    server_url: &str,
    now_ms: u64,
    current_server_now_ms: Option<u64>,
) -> Result<usize, String> {
    let path = path.to_path_buf();
    let server_url = server_url.to_string();
    run_dlq_blocking(
        "prune expired watch dlq entries at server time",
        move || {
            prune_expired_watch_dlq_recovery_entries_at_server_time(
                &path,
                &server_url,
                now_ms,
                current_server_now_ms,
            )
        },
    )
    .await
}
