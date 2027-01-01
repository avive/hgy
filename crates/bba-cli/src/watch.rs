//! Safe local callback hook runner for `hgy watch` and owner guardrails.
//!
//! Enforces every client-side defensive subprocess invariant:
//! 1. Uses a fixed system `PATH` (`/usr/bin:/bin` on Unix) and pins `cwd` to `/` on Unix.
//!    For EVERY hook tier (root-owned Layer 1 system floor, passwd-home Layer 2 owner floor, and
//!    agent-configured hooks):
//!    - Stops forwarding caller `LANG`/`LC_*` and pins a fixed UTF-8 locale (`en_US.UTF-8` on
//!      macOS, `C.UTF-8` on other Unix), plus `PYTHONUTF8=1` and `PYTHONIOENCODING=utf-8` so
//!      non-UTF-8 caller locale overrides (such as `LC_ALL=en_US.ISO8859-1`) cannot cause Python
//!      or shell hooks to mis-decode UTF-8 stdin JSON and miss non-ASCII terms.
//!    - Forwards only minimal non-security-sensitive terminal variables (`TMPDIR`, `TERM`, `TZ`,
//!      `USER`) and never forwards `PATH`, `HOME`, `SHELL`, `LANG`, `LC_*`, or any `BBA_*`
//!      variable (such as `HGY_PASSPHRASE`) or ambient credentials.
//!
//!    Whenever a valid root-owned system floor (`/etc/hgy/hooks.toml`) is loaded:
//!    - Additionally isolates `HOME` and `XDG_CONFIG_HOME` to `/var/empty` (when verified
//!      root-owned and non-writable) or `/` so agent-writable dotfiles that honor `HOME`
//!      (`~/.zshenv`, `~/.jq`, XDG configs) cannot hijack system-floor hooks.
//!    - Sets `PYTHONNOUSERSITE=1` so user `site-packages` (`usercustomize.py`) cannot inject code
//!      into system-floor Python hooks.
//!    - Sets `CURL_HOME` to the verified system-floor directory (e.g. `/etc/hgy`) when it contains
//!      an empty, non-symlink, non-writable (root-owned in production) `.curlrc` so `curl(1)` stops
//!      at that empty file instead of falling back via `getpwuid(3)` to the user's `~/.curlrc`;
//!      otherwise pins `CURL_HOME` to the isolated `HOME` (note that `HOME` isolation alone does
//!      NOT prevent `getpwuid(3)` fallbacks such as `~/.curlrc` when no earlier `.curlrc` exists
//!      or `~/.ssh/config`, so system-floor hook authors should also pass `curl -q` and
//!      `ssh -F /dev/null`).
//!
//!    Without an active system floor, pins `HOME` strictly to the OS passwd home directory (failing
//!    closed if OS lookup fails) and leaves user `site-packages` untouched (`PYTHONNOUSERSITE` is
//!    not forced) for home-only hooks.
//! 2. Passes untrusted event payloads strictly via **stdin** (never interpolated into argv).
//! 3. Isolates the hook in its own OS process group on Unix and enforces bounded execution
//!    timeout, input (`4 MiB`), and output (`64 KiB`) size caps, killing the entire process group
//!    so neither the hook nor any spawned grandchild processes can survive timeout or leak open
//!    pipes.

use crate::hooks_config::SystemFloorContext;
use serde_json::Value;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Command;

/// Hard upper bound on serialized JSON input delivered to local callback hooks
/// (command stdin as well as loopback HTTP and Unix-socket watch routes).
///
/// Sized at `4 MiB` so legitimate large payloads — including full-size `1 MiB` paid items
/// (~1.07 MB measured; ~2.1 MiB even under worst-case JSON escaping) and `64 KiB` living docs —
/// pass cleanly while bounding client memory and pipe I/O fail-closed before spawning any child.
pub const MAX_HOOK_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_HOOK_OUTPUT_BYTES: usize = 64 * 1024;
const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// `std::io::Write` sink enforcing a hard byte cap during JSON serialization so oversized
/// payloads fail closed before allocating unbounded serialized buffers or spawning a child.
struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            exceeded: false,
        }
    }
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "hook input payload exceeds size cap",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Failure returned by [`run_json_hook_command`] and [`encode_bounded_hook_payload`].
///
/// Distinguishes content-induced input-size refusals (`InputTooLarge`, `is_hang() == false`) from
/// process spawn, environment verification, I/O, and timeout errors (`Runtime` / `TimedOut`,
/// `is_hang() == true`) so oversized payloads fail closed without tripping removal hang circuit
/// breakers for remaining documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookCommandError {
    /// Serialized JSON input exceeded the hard byte cap; no subprocess or socket was opened.
    InputTooLarge { limit_bytes: usize },
    /// Subprocess exceeded its execution deadline and its process group was killed.
    TimedOut { timeout_ms: u128 },
    /// Environment verification, JSON encoding, spawn, or pipe/wait I/O error.
    Runtime(String),
}

impl HookCommandError {
    /// Returns `true` strictly for subprocess hangs, spawn failures, or I/O errors (never for
    /// content-induced input-size cap refusals).
    #[must_use]
    pub const fn is_hang(&self) -> bool {
        !matches!(self, Self::InputTooLarge { .. })
    }

    /// Returns `true` strictly when the subprocess hit its execution deadline.
    #[must_use]
    pub const fn is_timeout(&self) -> bool {
        matches!(self, Self::TimedOut { .. })
    }
}

impl std::fmt::Display for HookCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InputTooLarge { limit_bytes } => {
                write!(f, "hook input payload exceeded {limit_bytes} byte cap")
            }
            Self::TimedOut { timeout_ms } => {
                write!(
                    f,
                    "callback hook timed out after {timeout_ms} ms and was terminated"
                )
            }
            Self::Runtime(msg) => f.write_str(msg),
        }
    }
}

/// Serialize a hook JSON payload into a newly allocated byte vector bounded strictly by
/// [`MAX_HOOK_INPUT_BYTES`]. Stops serialization immediately if the cap would be exceeded.
pub fn encode_bounded_hook_payload(payload: &Value) -> Result<Vec<u8>, HookCommandError> {
    let mut writer = BoundedVecWriter::new(MAX_HOOK_INPUT_BYTES);
    match serde_json::to_writer(&mut writer, payload) {
        Ok(()) => Ok(writer.buf),
        Err(e) => {
            if writer.exceeded {
                Err(HookCommandError::InputTooLarge {
                    limit_bytes: MAX_HOOK_INPUT_BYTES,
                })
            } else {
                Err(HookCommandError::Runtime(format!(
                    "encode hook payload: {e}"
                )))
            }
        }
    }
}

#[cfg(unix)]
const SAFE_HOOK_PATH: &str = "/usr/bin:/bin";

/// Pick a safe installed UTF-8 locale from `locale -a` output, preferring `C.UTF-8`, `C.utf8`,
/// `en_US.UTF-8`, and `en_US.utf8`, then the first valid ASCII UTF-8 locale identifier.
pub fn select_safe_hook_utf8_locale(locale_a_output: &str) -> Option<String> {
    let mut valid_utf8: Vec<&str> = Vec::new();
    for raw_line in locale_a_output.lines() {
        let cand = raw_line.trim();
        if cand.is_empty()
            || !cand
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
        {
            continue;
        }
        let lower = cand.to_ascii_lowercase();
        let base = lower.split('@').next().unwrap_or(&lower);
        if base.ends_with(".utf-8") || base.ends_with(".utf8") {
            valid_utf8.push(cand);
        }
    }
    for preferred in ["C.UTF-8", "C.utf8", "en_US.UTF-8", "en_US.utf8"] {
        if valid_utf8.contains(&preferred) {
            return Some(preferred.to_string());
        }
    }
    valid_utf8.first().map(|s| (*s).to_string())
}

#[cfg(target_os = "macos")]
pub fn safe_hook_utf8_locale() -> &'static str {
    "en_US.UTF-8"
}

#[cfg(all(unix, not(target_os = "macos")))]
fn detect_non_macos_utf8_locale() -> String {
    for bin in ["/usr/bin/locale", "/bin/locale"] {
        if let Ok(out) = std::process::Command::new(bin)
            .arg("-a")
            .env_clear()
            .env("PATH", SAFE_HOOK_PATH)
            .output()
            && out.status.success()
            && let Ok(text) = std::str::from_utf8(&out.stdout)
            && let Some(chosen) = select_safe_hook_utf8_locale(text)
        {
            return chosen;
        }
    }
    "C.UTF-8".to_string()
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn safe_hook_utf8_locale() -> &'static str {
    static LOCALE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    LOCALE.get_or_init(detect_non_macos_utf8_locale).as_str()
}

fn is_allowed_hook_env_key(key: &str) -> bool {
    if key.starts_with("BBA_")
        || key.starts_with("bba_")
        || key.starts_with("HGY_")
        || key.starts_with("hgy_")
    {
        return false;
    }
    // Never forward ambient `PATH`, `HOME`, `SHELL`, `LANG`, or `LC_*`: `PATH` is pinned to a
    // fixed system search path, `HOME` is pinned to an isolated root-owned directory (under a
    // system floor) or the real OS passwd home, and fixed UTF-8 locale variables are set
    // unconditionally on every hook tier so a caller setting a non-UTF-8 locale (e.g.
    // `LC_ALL=en_US.ISO8859-1`) cannot cause Python hooks to decode raw UTF-8 stdin JSON as
    // Latin-1 and miss non-ASCII block terms.
    matches!(key, "TMPDIR" | "TERM" | "TZ" | "USER")
}

#[cfg(unix)]
fn safe_kill_binary() -> Option<&'static str> {
    if std::path::Path::new("/bin/kill").is_file() {
        Some("/bin/kill")
    } else if std::path::Path::new("/usr/bin/kill").is_file() {
        Some("/usr/bin/kill")
    } else {
        None
    }
}

/// Return a root-owned, non-agent-writable empty directory (`/var/empty` when present and verified
/// root-owned with `mode & 0o022 == 0`, otherwise `/`) for `HOME` and `XDG_CONFIG_HOME` when
/// executing hooks under an active root-owned system floor so agent-writable dotfiles honoring
/// `HOME` (`~/.zshenv`, `~/.jq`, XDG config files) cannot hijack system-floor hook interpreters.
///
/// Note: tools that fall back to `getpwuid(3)` when no config file exists in `HOME` (`curl`
/// `~/.curlrc`, OpenSSH `~/.ssh/config`) are NOT stopped by `HOME=/var/empty` alone; see
/// [`verified_empty_curlrc_dir`] and pass `curl -q` / `ssh -F /dev/null` in system-floor hooks.
#[cfg(unix)]
fn isolated_system_floor_home() -> std::path::PathBuf {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let var_empty = std::path::Path::new("/var/empty");
    if let Ok(meta) = std::fs::symlink_metadata(var_empty)
        && meta.file_type().is_dir()
        && !meta.file_type().is_symlink()
        && meta.uid() == 0
        && (meta.permissions().mode() & 0o022) == 0
    {
        return var_empty.to_path_buf();
    }
    std::path::PathBuf::from("/")
}

/// Return `floor_dir` when it is an existing non-symlink directory (not group/world-writable, and
/// root-owned when `require_root_owned` is true) holding a readable, empty (`0`-byte), non-symlink
/// regular `.curlrc` file with matching ownership and permission guarantees.
///
/// `curl(1)` resolves its default config file in order `CURL_HOME/.curlrc`,
/// `XDG_CONFIG_HOME/.curlrc`, `HOME/.curlrc`, and finally `getpwuid(3)` home's `.curlrc` if none
/// of the earlier paths exist. Setting `CURL_HOME` to a root-owned directory holding an empty
/// root-owned `.curlrc` causes `curl` to stop at that empty file instead of reading the user's
/// writable `~/.curlrc`.
#[cfg(unix)]
fn verified_empty_curlrc_dir(
    floor_dir: &std::path::Path,
    require_root_owned: bool,
) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let dir_meta = std::fs::symlink_metadata(floor_dir).ok()?;
    if !dir_meta.file_type().is_dir()
        || dir_meta.file_type().is_symlink()
        || (dir_meta.permissions().mode() & 0o022) != 0
        || (require_root_owned && dir_meta.uid() != 0)
    {
        return None;
    }
    let curlrc_path = floor_dir.join(".curlrc");
    let link_meta = std::fs::symlink_metadata(&curlrc_path).ok()?;
    if !link_meta.file_type().is_file()
        || link_meta.file_type().is_symlink()
        || link_meta.len() != 0
        || (link_meta.permissions().mode() & 0o022) != 0
        || (require_root_owned && link_meta.uid() != 0)
    {
        return None;
    }
    let file = std::fs::File::open(&curlrc_path).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.file_type().is_file()
        || fd_meta.dev() != link_meta.dev()
        || fd_meta.ino() != link_meta.ino()
        || fd_meta.len() != 0
        || (fd_meta.permissions().mode() & 0o022) != 0
        || (require_root_owned && fd_meta.uid() != 0)
    {
        return None;
    }
    Some(floor_dir.to_path_buf())
}

/// RAII guard ensuring that if a hook future is cancelled (e.g., during `hgy watch` shutdown),
/// its entire Unix process group (`-pgid`) is still killed cleanly without unsafe syscalls.
struct ProcessGroupGuard {
    #[cfg(unix)]
    pgid: Option<u32>,
    #[cfg(unix)]
    kill_bin: Option<&'static str>,
}

impl ProcessGroupGuard {
    fn new(child: &tokio::process::Child, kill_bin: Option<&'static str>) -> Self {
        #[cfg(unix)]
        {
            Self {
                pgid: child.id(),
                kill_bin,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (child, kill_bin);
            Self {}
        }
    }

    fn disarm(&mut self) {
        #[cfg(unix)]
        {
            self.pgid = None;
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.pgid.take()
            && let Some(kill_bin) = self.kill_bin
        {
            let _ = std::process::Command::new(kill_bin)
                .args(["-KILL", &format!("-{pid}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Terminate both the child process and its entire Unix process group (`-pgid`) so timed-out
/// hooks cannot leave background grandchildren holding stdout pipes open.
async fn terminate_hook_process_group(
    child: &mut tokio::process::Child,
    kill_bin: Option<&'static str>,
) {
    #[cfg(unix)]
    if let Some(pid) = child.id()
        && let Some(kill_bin) = kill_bin
    {
        let _ = Command::new(kill_bin)
            .args(["-KILL", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    #[cfg(not(unix))]
    let _ = kill_bin;
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Fresh per-hook child environment values resolved inside one blocking worker before spawning a
/// callback or guardrail subprocess.
struct PreparedHookEnv {
    #[cfg(unix)]
    utf8_locale: &'static str,
    home: std::path::PathBuf,
    #[cfg(unix)]
    xdg_config_home: Option<std::path::PathBuf>,
    #[cfg(unix)]
    curl_home: Option<std::path::PathBuf>,
    #[cfg(unix)]
    python_no_user_site: bool,
    kill_bin: Option<&'static str>,
}

fn prepare_hook_env_blocking(
    system_floor: Option<SystemFloorContext>,
) -> Result<PreparedHookEnv, HookCommandError> {
    #[cfg(unix)]
    {
        let effective_system_floor: Option<SystemFloorContext> = match system_floor {
            Some(ctx) => Some(ctx),
            None if crate::hooks_config::has_valid_root_owned_system_floor() => {
                Some(SystemFloorContext {
                    floor_dir: std::path::PathBuf::from("/etc/hgy"),
                    require_root_owned: true,
                })
            }
            None => None,
        };
        let utf8_locale = safe_hook_utf8_locale();
        let kill_bin = safe_kill_binary();
        if let Some(ref sf) = effective_system_floor {
            // Under an active system floor, additionally isolate `HOME`/`XDG_CONFIG_HOME` away from
            // the user's writable passwd home, block user `site-packages` (`usercustomize.py`), and
            // point `CURL_HOME` at the verified system-floor directory whenever it holds an empty
            // non-writable `.curlrc` so `curl(1)` stops before falling back via `getpwuid(3)` to
            // `~/.curlrc`.
            let child_home = isolated_system_floor_home();
            let curl_home = verified_empty_curlrc_dir(&sf.floor_dir, sf.require_root_owned)
                .unwrap_or_else(|| child_home.clone());
            Ok(PreparedHookEnv {
                utf8_locale,
                xdg_config_home: Some(child_home.clone()),
                home: child_home,
                curl_home: Some(curl_home),
                python_no_user_site: true,
                kill_bin,
            })
        } else {
            let child_home = crate::hooks_config::os_passwd_home_dir_strict().map_err(|e| {
                HookCommandError::Runtime(format!(
                    "refusing to run callback hook without verified OS passwd home (add a passwd entry for this UID or install root-owned /etc/hgy/hooks.toml): {e}"
                ))
            })?;
            Ok(PreparedHookEnv {
                utf8_locale,
                home: child_home,
                xdg_config_home: None,
                curl_home: None,
                python_no_user_site: false,
                kill_bin,
            })
        }
    }
    #[cfg(not(unix))]
    {
        let _ = system_floor;
        let child_home = crate::hooks_config::os_passwd_home_dir_strict().map_err(|e| {
            HookCommandError::Runtime(format!(
                "refusing to run callback hook without verified OS passwd home (add a passwd entry for this UID or install root-owned /etc/hgy/hooks.toml): {e}"
            ))
        })?;
        Ok(PreparedHookEnv {
            home: child_home,
            kill_bin: None,
        })
    }
}

/// Result returned by [`run_json_hook_command`], tracking both bounded stdout content and whether
/// stdout exceeded `MAX_HOOK_OUTPUT_BYTES` or contained invalid UTF-8 so security guardrail hooks
/// (`[pre_send]`, `[pre_pay]`, `[post_decrypt]`) can fail closed instead of silently accepting
/// truncated or corrupted verdicts.
#[derive(Debug, Clone)]
pub(crate) struct HookCommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stdout_truncated: bool,
    pub stdout_invalid_utf8: bool,
}

/// Invoke a local executable directly (no shell) with a scrubbed baseline environment
/// allowlist, strict stdin-only JSON delivery bounded to `4 MiB` ([`MAX_HOOK_INPUT_BYTES`]),
/// Unix process-group isolation, bounded `64 KiB` stdout capture, and hard process-group
/// termination on timeout.
pub(crate) async fn run_json_hook_command(
    program: &str,
    args: &[String],
    payload: &Value,
    timeout: Option<Duration>,
    system_floor: Option<&SystemFloorContext>,
) -> Result<HookCommandOutput, HookCommandError> {
    let payload_bytes = encode_bounded_hook_payload(payload)?;
    run_encoded_hook_command(program, args, &payload_bytes, timeout, system_floor).await
}

/// Variant of [`run_json_hook_command`] that accepts already-encoded UTF-8 JSON bytes (for
/// example prepared on a blocking worker) while sharing the `4 MiB` size cap, scrubbed
/// environment, process-group isolation, timeout, and bounded `64 KiB` stdout checks.
pub(crate) async fn run_encoded_hook_command(
    program: &str,
    args: &[String],
    payload_bytes: &[u8],
    timeout: Option<Duration>,
    system_floor: Option<&SystemFloorContext>,
) -> Result<HookCommandOutput, HookCommandError> {
    if payload_bytes.len() > MAX_HOOK_INPUT_BYTES {
        return Err(HookCommandError::InputTooLarge {
            limit_bytes: MAX_HOOK_INPUT_BYTES,
        });
    }

    let owned_floor = system_floor.cloned();
    let prepared_env = crate::blocking_io::run_blocking("prepare hook environment", move || {
        Ok(prepare_hook_env_blocking(owned_floor))
    })
    .await
    .map_err(|e| HookCommandError::Runtime(e.body.message))??;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env_clear();
    #[cfg(unix)]
    {
        // Place hook in its own process group (pgid = child pid) so timeout cleanup terminates
        // any spawned background grandchildren cleanly without unsafe syscalls, and pin working
        // directory to `/` so no child can accidentally resolve relative paths from caller CWD.
        cmd.process_group(0);
        cmd.current_dir("/");
    }

    // Forward strictly the minimal non-security-sensitive variables using `vars_os()` so non-UTF-8
    // ambient environment variables never panic the CLI, then pin `PATH`, fixed UTF-8 locale and
    // Python UTF-8 flags on every hook tier, plus `HOME` (and `XDG_CONFIG_HOME`, `CURL_HOME`, and
    // `PYTHONNOUSERSITE=1` under an active system floor).
    for (k, v) in std::env::vars_os() {
        if let Some(k_str) = k.to_str()
            && is_allowed_hook_env_key(k_str)
        {
            cmd.env(&k, v);
        }
    }
    #[cfg(unix)]
    {
        cmd.env("PATH", SAFE_HOOK_PATH);
        cmd.env("LANG", prepared_env.utf8_locale);
        cmd.env("LC_ALL", prepared_env.utf8_locale);
    }
    #[cfg(not(unix))]
    if let Some(path_val) = std::env::var_os("PATH") {
        cmd.env("PATH", path_val);
    }
    cmd.env("PYTHONUTF8", "1");
    cmd.env("PYTHONIOENCODING", "utf-8");
    cmd.env("HOME", &prepared_env.home);
    #[cfg(unix)]
    {
        if let Some(ref xdg_home) = prepared_env.xdg_config_home {
            cmd.env("XDG_CONFIG_HOME", xdg_home);
        }
        if let Some(ref curl_home) = prepared_env.curl_home {
            cmd.env("CURL_HOME", curl_home);
        }
        if prepared_env.python_no_user_site {
            cmd.env("PYTHONNOUSERSITE", "1");
        }
    }

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            HookCommandError::Runtime(format!(
                "spawn callback hook `{program}`: {e} (hook children run with pinned PATH=/usr/bin:/bin and cwd=/; use absolute paths for executables and scripts outside /usr/bin and /bin)"
            ))
        } else {
            HookCommandError::Runtime(format!("spawn callback hook `{program}`: {e}"))
        }
    })?;
    let mut pg_guard = ProcessGroupGuard::new(&child, prepared_env.kill_bin);

    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let deadline = timeout.unwrap_or(DEFAULT_HOOK_TIMEOUT);

    // Run stdin write, bounded stdout read, and child wait concurrently inside the
    // single deadline so a hook that ignores stdin or emits >64 KiB can never deadlock
    // outside timeout or leak an orphan process.
    let wait_res = tokio::time::timeout(deadline, async {
        let write_fut = async {
            if let Some(mut stdin) = stdin_pipe {
                // Ignore BrokenPipe if the child intentionally exits without reading all stdin.
                if let Err(e) = stdin.write_all(payload_bytes).await
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(e);
                }
                let _ = stdin.shutdown().await;
            }
            Ok::<(), std::io::Error>(())
        };
        let read_fut = async {
            let mut buf = Vec::new();
            if let Some(out) = stdout_pipe {
                // Read up to `MAX_HOOK_OUTPUT_BYTES + 1` so callers can distinguish an exact 64 KiB
                // payload from a truncated stdout stream, and propagate read I/O errors fail-closed.
                let mut limited = out.take((MAX_HOOK_OUTPUT_BYTES + 1) as u64);
                limited.read_to_end(&mut buf).await?;
                // Drop pipe immediately so excess child stdout receives EPIPE instead of blocking wait().
            }
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let (write_res, read_res) = tokio::join!(write_fut, read_fut);
        write_res?;
        let mut buf = read_res?;
        let stdout_truncated = if buf.len() > MAX_HOOK_OUTPUT_BYTES {
            buf.truncate(MAX_HOOK_OUTPUT_BYTES);
            true
        } else {
            false
        };
        let status = child.wait().await?;
        Ok::<(std::process::ExitStatus, Vec<u8>, bool), std::io::Error>((
            status,
            buf,
            stdout_truncated,
        ))
    })
    .await;

    match wait_res {
        Ok(Ok((status, buf, stdout_truncated))) => {
            pg_guard.disarm();
            let stdout_invalid_utf8 = std::str::from_utf8(&buf).is_err();
            Ok(HookCommandOutput {
                exit_code: status.code(),
                stdout: String::from_utf8_lossy(&buf).into_owned(),
                stdout_truncated,
                stdout_invalid_utf8,
            })
        }
        Ok(Err(e)) => {
            terminate_hook_process_group(&mut child, prepared_env.kill_bin).await;
            pg_guard.disarm();
            Err(HookCommandError::Runtime(format!(
                "wait on callback hook: {e}"
            )))
        }
        Err(_) => {
            terminate_hook_process_group(&mut child, prepared_env.kill_bin).await;
            pg_guard.disarm();
            Err(HookCommandError::TimedOut {
                timeout_ms: deadline.as_millis(),
            })
        }
    }
}
