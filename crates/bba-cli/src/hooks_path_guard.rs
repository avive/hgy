//! Command argument path validation and Unix root-ownership verification for `hooks.toml`.
//!
//! Enforces two fail-closed invariants:
//! 1. Across every `hooks.toml` layer, command executables (`argv[0]`) and interpreter/script path
//!    arguments (`argv[1..]`) must be absolute paths free of `..` traversal, and no non-inline
//!    argument may rely on relative `./`, `../`, or `~/` paths.
//! 2. For the root-owned Unix system floor (`/etc/hgy/hooks.toml`), every parent directory,
//!    configured command executable, resolved `/usr/bin/env` target, and script or file path
//!    argument (plus every ancestor directory along both lexical and canonical paths) must be
//!    owned by `uid == 0` with `mode & 0o022 == 0` (not group- or world-writable).

use crate::bad_input;
use crate::client::CliError;
use crate::hooks_config::{HooksConfig, collect_configured_commands};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterpreterKind {
    Env,
    Shell,
    Python,
    JsRuntime,
    Perl,
    Ruby,
    Php,
    Lua,
    Awk,
    Sed,
    GenericScript,
}

fn interpreter_kind_for_exe(exe: &str) -> Option<InterpreterKind> {
    let base = Path::new(exe).file_name()?.to_str()?;
    let lower = base.to_ascii_lowercase();
    match lower.as_str() {
        "env" => Some(InterpreterKind::Env),
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "mksh" | "ash" | "csh" | "tcsh" | "fish" => {
            Some(InterpreterKind::Shell)
        }
        "node" | "nodejs" | "deno" | "bun" => Some(InterpreterKind::JsRuntime),
        "awk" | "gawk" | "mawk" | "nawk" => Some(InterpreterKind::Awk),
        "sed" | "gsed" => Some(InterpreterKind::Sed),
        "rscript" | "tclsh" | "wish" | "osascript" => Some(InterpreterKind::GenericScript),
        s if s == "python" || s.starts_with("python2") || s.starts_with("python3") => {
            Some(InterpreterKind::Python)
        }
        s if s == "perl" || s.starts_with("perl5") => Some(InterpreterKind::Perl),
        s if s == "ruby" || s.starts_with("ruby2") || s.starts_with("ruby3") => {
            Some(InterpreterKind::Ruby)
        }
        s if s == "php" || s.starts_with("php7") || s.starts_with("php8") => {
            Some(InterpreterKind::Php)
        }
        s if s == "lua" || s.starts_with("lua5") || s == "luajit" => Some(InterpreterKind::Lua),
        _ => None,
    }
}

#[derive(Debug, Default)]
struct CommandPathAnalysis {
    inline_indices: BTreeSet<usize>,
    script_paths: Vec<String>,
    env_targets: Vec<String>,
    other_absolute_paths: Vec<String>,
}

fn validate_absolute_no_parent(section: &str, label: &str, raw: &str) -> Result<(), String> {
    let p = Path::new(raw);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "`[{section}].command` {label} must be an absolute path without `..` components (got `{raw}`)"
        ));
    }
    Ok(())
}

fn is_disallowed_relative_prefix(raw: &str) -> bool {
    matches!(raw, "." | ".." | "~")
        || raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with("~/")
}

fn is_url_like(raw: &str) -> bool {
    raw.starts_with("http://") || raw.starts_with("https://")
}

fn check_generic_arg_no_relative_path(section: &str, arg: &str) -> Result<(), String> {
    if is_disallowed_relative_prefix(arg) {
        return Err(format!(
            "`[{section}].command` refuses relative or tilde path argument `{arg}`; use an absolute path"
        ));
    }
    if let Some((_, rhs)) = arg.strip_prefix("--").and_then(|s| s.split_once('=')) {
        if is_disallowed_relative_prefix(rhs) {
            return Err(format!(
                "`[{section}].command` refuses relative or tilde path in `{arg}`; use an absolute path"
            ));
        }
        if !is_url_like(rhs)
            && rhs.contains('/')
            && Path::new(rhs)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "`[{section}].command` refuses `..` path traversal in `{arg}`"
            ));
        }
    } else if !is_url_like(arg)
        && arg.contains('/')
        && Path::new(arg)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "`[{section}].command` refuses `..` path traversal in argument `{arg}`"
        ));
    }
    Ok(())
}

fn analyze_interpreter_tail(
    section: &str,
    argv: &[String],
    start_idx: usize,
    kind: InterpreterKind,
    out: &mut CommandPathAnalysis,
) -> Result<(), String> {
    match kind {
        InterpreterKind::Env => {
            let mut i = start_idx + 1;
            let mut end_of_opts = false;
            while i < argv.len() {
                let a = &argv[i];
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                    if a == "-S"
                        || a.starts_with("-S")
                        || a == "--split-string"
                        || a.starts_with("--split-string=")
                    {
                        return Err(format!(
                            "`[{section}].command` refuses `env -S` / `--split-string`; specify the absolute executable and arguments directly in the command array"
                        ));
                    }
                    if matches!(a.as_str(), "-u" | "--unset" | "-C" | "--chdir" | "-P") {
                        if matches!(a.as_str(), "-C" | "--chdir" | "-P")
                            && let Some(val) = argv.get(i + 1)
                        {
                            validate_absolute_no_parent(section, "env directory option", val)?;
                        }
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                if a.contains('=') && !a.starts_with('/') && !a.starts_with('.') {
                    i += 1;
                    continue;
                }
                // First non-flag, non-assignment operand is the target executable.
                if is_disallowed_relative_prefix(a) || (a.contains('/') && !a.starts_with('/')) {
                    return Err(format!(
                        "`[{section}].command` refuses relative `env` target `{a}`; use an absolute path"
                    ));
                }
                if a.starts_with('/') {
                    validate_absolute_no_parent(section, "env target executable", a)?;
                }
                out.env_targets.push(a.clone());
                if let Some(sub_kind) = interpreter_kind_for_exe(a) {
                    analyze_interpreter_tail(section, argv, i, sub_kind, out)?;
                }
                return Ok(());
            }
            Err(format!(
                "`[{section}].command` invoking `env` must specify a target executable"
            ))
        }
        InterpreterKind::Shell => {
            let mut i = start_idx + 1;
            let mut end_of_opts = false;
            let mut reads_stdin = false;
            while i < argv.len() {
                let a = &argv[i];
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                    if a == "-o" || a == "+o" {
                        i += 2;
                        continue;
                    }
                    if !a.starts_with("--") {
                        let flags = &a[1..];
                        if flags.ends_with('c') {
                            if i + 1 < argv.len() {
                                out.inline_indices.insert(i + 1);
                            }
                            return Ok(());
                        }
                        if flags.contains('s') {
                            reads_stdin = true;
                        }
                    }
                    i += 1;
                    continue;
                }
                if !reads_stdin {
                    validate_absolute_no_parent(section, "shell script argument", a)?;
                    out.script_paths.push(a.clone());
                }
                return Ok(());
            }
            Ok(())
        }
        InterpreterKind::Python => {
            let mut i = start_idx + 1;
            let mut end_of_opts = false;
            while i < argv.len() {
                let a = &argv[i];
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                    if a == "-c" {
                        if i + 1 < argv.len() {
                            out.inline_indices.insert(i + 1);
                        }
                        return Ok(());
                    }
                    if a == "-m" {
                        return Ok(());
                    }
                    if matches!(a.as_str(), "-W" | "-X" | "--check-hash-based-pycs") {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                if a == "-" {
                    return Ok(());
                }
                validate_absolute_no_parent(section, "python script argument", a)?;
                out.script_paths.push(a.clone());
                return Ok(());
            }
            Ok(())
        }
        InterpreterKind::JsRuntime => {
            let mut i = start_idx + 1;
            let mut end_of_opts = false;
            let is_deno_or_bun = Path::new(&argv[start_idx])
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("deno") || n.eq_ignore_ascii_case("bun"));
            let mut skipped_subcmd = false;
            while i < argv.len() {
                let a = &argv[i];
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                    if matches!(a.as_str(), "-e" | "--eval" | "-p" | "--print") {
                        if i + 1 < argv.len() {
                            out.inline_indices.insert(i + 1);
                        }
                        return Ok(());
                    }
                    if matches!(a.as_str(), "-r" | "--require" | "--import") {
                        if let Some(val) = argv.get(i + 1) {
                            validate_absolute_no_parent(section, "preload script argument", val)?;
                            out.script_paths.push(val.clone());
                        }
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                if is_deno_or_bun && !skipped_subcmd && matches!(a.as_str(), "run" | "eval") {
                    skipped_subcmd = true;
                    if a == "eval" {
                        if i + 1 < argv.len() {
                            out.inline_indices.insert(i + 1);
                        }
                        return Ok(());
                    }
                    i += 1;
                    continue;
                }
                validate_absolute_no_parent(section, "script argument", a)?;
                out.script_paths.push(a.clone());
                return Ok(());
            }
            Ok(())
        }
        InterpreterKind::Perl | InterpreterKind::Ruby => {
            let mut i = start_idx + 1;
            let mut end_of_opts = false;
            let mut has_inline = false;
            while i < argv.len() {
                let a = &argv[i];
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                    if matches!(a.as_str(), "-e" | "-E") {
                        has_inline = true;
                        if i + 1 < argv.len() {
                            out.inline_indices.insert(i + 1);
                        }
                        i += 2;
                        continue;
                    }
                    if a == "-I" {
                        if let Some(val) = argv.get(i + 1) {
                            validate_absolute_no_parent(section, "include path argument", val)?;
                            out.other_absolute_paths.push(val.clone());
                        }
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                if !has_inline {
                    validate_absolute_no_parent(section, "script argument", a)?;
                    out.script_paths.push(a.clone());
                }
                return Ok(());
            }
            Ok(())
        }
        InterpreterKind::Php => {
            let mut i = start_idx + 1;
            let mut end_of_opts = false;
            while i < argv.len() {
                let a = &argv[i];
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                    if a == "-r" {
                        if i + 1 < argv.len() {
                            out.inline_indices.insert(i + 1);
                        }
                        return Ok(());
                    }
                    if a == "-f" || a == "--file" {
                        if let Some(val) = argv.get(i + 1) {
                            validate_absolute_no_parent(section, "php script argument", val)?;
                            out.script_paths.push(val.clone());
                        }
                        return Ok(());
                    }
                    i += 1;
                    continue;
                }
                validate_absolute_no_parent(section, "php script argument", a)?;
                out.script_paths.push(a.clone());
                return Ok(());
            }
            Ok(())
        }
        InterpreterKind::Lua | InterpreterKind::GenericScript => {
            let mut i = start_idx + 1;
            let mut end_of_opts = false;
            let mut has_inline = false;
            while i < argv.len() {
                let a = &argv[i];
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                    if a == "-e" {
                        has_inline = true;
                        if i + 1 < argv.len() {
                            out.inline_indices.insert(i + 1);
                        }
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                if !has_inline {
                    validate_absolute_no_parent(section, "script argument", a)?;
                    out.script_paths.push(a.clone());
                }
                return Ok(());
            }
            Ok(())
        }
        InterpreterKind::Awk | InterpreterKind::Sed => {
            let mut i = start_idx + 1;
            let mut end_of_opts = false;
            while i < argv.len() {
                let a = &argv[i];
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                    if a == "-f" || a == "--file" {
                        if let Some(val) = argv.get(i + 1) {
                            validate_absolute_no_parent(section, "script file argument", val)?;
                            out.script_paths.push(val.clone());
                        }
                        i += 2;
                        continue;
                    }
                    if let Some(val) = a.strip_prefix("--file=") {
                        validate_absolute_no_parent(section, "script file argument", val)?;
                        out.script_paths.push(val.to_string());
                        i += 1;
                        continue;
                    }
                    if kind == InterpreterKind::Sed && (a == "-e" || a == "--expression") {
                        if i + 1 < argv.len() {
                            out.inline_indices.insert(i + 1);
                        }
                        i += 2;
                        continue;
                    }
                    if kind == InterpreterKind::Awk && matches!(a.as_str(), "-v" | "-F") {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                // First positional argument to awk/sed without `-f` is an inline program expression.
                out.inline_indices.insert(i);
                return Ok(());
            }
            Ok(())
        }
    }
}

fn analyze_command_argv(section: &str, argv: &[String]) -> Result<CommandPathAnalysis, String> {
    if argv.is_empty() || argv[0].trim().is_empty() {
        return Err(format!(
            "`[{section}].command` must be a non-empty array with a non-empty executable path"
        ));
    }
    if argv.iter().any(|a| a.bytes().any(|b| b == 0)) {
        return Err(format!(
            "`[{section}].command` arguments cannot contain NUL bytes"
        ));
    }
    validate_absolute_no_parent(section, "command[0]", &argv[0])?;

    let mut analysis = CommandPathAnalysis::default();
    if let Some(kind) = interpreter_kind_for_exe(&argv[0]) {
        analyze_interpreter_tail(section, argv, 0, kind, &mut analysis)?;
    }

    // Also inspect generic `-f` / `--file` / `--script` flags and reject relative `./`, `../`,
    // `~/` or `..` traversal in every non-inline argument across all commands.
    let mut i = 1usize;
    while i < argv.len() {
        let arg = &argv[i];
        if analysis.inline_indices.contains(&i) {
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "--script" | "--file")
            && let Some(val) = argv.get(i + 1)
        {
            validate_absolute_no_parent(section, &format!("{arg} argument"), val)?;
            if !analysis.script_paths.contains(val) {
                analysis.script_paths.push(val.clone());
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--script=")
            .or_else(|| arg.strip_prefix("--file="))
        {
            validate_absolute_no_parent(section, "script path argument", val)?;
            let owned = val.to_string();
            if !analysis.script_paths.contains(&owned) {
                analysis.script_paths.push(owned);
            }
            i += 1;
            continue;
        }
        check_generic_arg_no_relative_path(section, arg)?;
        if arg.starts_with('/') && !arg.starts_with("/dev/") {
            if !analysis.script_paths.contains(arg) && !analysis.other_absolute_paths.contains(arg)
            {
                analysis.other_absolute_paths.push(arg.clone());
            }
        } else if let Some((_, rhs)) = arg.strip_prefix("--").and_then(|s| s.split_once('='))
            && rhs.starts_with('/')
            && !rhs.starts_with("/dev/")
        {
            let owned = rhs.to_string();
            if !analysis.script_paths.contains(&owned)
                && !analysis.other_absolute_paths.contains(&owned)
            {
                analysis.other_absolute_paths.push(owned);
            }
        }
        i += 1;
    }

    Ok(analysis)
}

/// Strictly validate `command` argv for every `hooks.toml` layer: requires an absolute `argv[0]`
/// with zero `..` components, requires absolute script paths for interpreters and `--script` /
/// `--file` options, and refuses relative `./`, `../`, or `~/` path arguments.
pub(crate) fn validate_command_argv_paths(
    section: &str,
    argv: Vec<String>,
) -> Result<Vec<String>, String> {
    let _ = analyze_command_argv(section, &argv)?;
    Ok(argv)
}

#[cfg(unix)]
fn validate_root_owned_dir_meta(
    dir: &Path,
    meta: &std::fs::Metadata,
    label: &str,
) -> Result<(), CliError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    if !meta.file_type().is_dir() {
        return Err(bad_input(format!(
            "{label} parent {} must be a directory",
            dir.display()
        )));
    }
    if meta.uid() != 0 {
        return Err(bad_input(format!(
            "refusing {label} parent directory {} not owned by root (uid={})",
            dir.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(bad_input(format!(
            "refusing group- or world-writable {label} parent directory {} (mode {:04o})",
            dir.display(),
            mode
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_root_owned_regular_file_meta(
    path: &Path,
    meta: &std::fs::Metadata,
    label: &str,
) -> Result<(), CliError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    if !meta.file_type().is_file() {
        return Err(bad_input(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    if meta.uid() != 0 {
        return Err(bad_input(format!(
            "refusing {label} {} not owned by root (uid={})",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(bad_input(format!(
            "refusing group- or world-writable {label} {} (mode {:04o})",
            path.display(),
            mode
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn validate_root_owned_ancestors(
    target: &Path,
    label: &str,
    forbid_immediate_parent_symlink: bool,
) -> Result<(), CliError> {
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
            if forbid_immediate_parent_symlink && is_immediate {
                return Err(bad_input(format!(
                    "refusing symlink {label} parent directory {}",
                    dir.display()
                )));
            }
            if lmeta.uid() != 0 {
                return Err(bad_input(format!(
                    "refusing symlink {label} parent directory {} not owned by root (uid={})",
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
                validate_root_owned_dir_meta(&cdir, &cmeta, label)?;
            }
        } else {
            validate_root_owned_dir_meta(&dir, &lmeta, label)?;
        }
    }
    Ok(())
}

/// Verify every parent directory of the root-owned system floor config file (e.g. `/etc/hgy/hooks.toml`)
/// is owned by `uid == 0` with `mode & 0o022 == 0`, forbidding symlinks on the immediate parent directory
/// while permitting root-owned OS directory symlinks such as `/etc -> /private/etc` on macOS.
#[cfg(unix)]
pub(crate) fn validate_root_owned_system_floor_parents_for(path: &Path) -> Result<(), CliError> {
    validate_root_owned_ancestors(path, "system hooks", true)
}

/// Verify that `target` is an existing regular file owned by `uid == 0` with `mode & 0o022 == 0`,
/// and that every ancestor directory (both lexical and canonical across any root-owned symlinks)
/// is owned by `uid == 0` with `mode & 0o022 == 0`.
#[cfg(unix)]
pub fn validate_root_owned_path(target: &Path, label: &str) -> Result<(), CliError> {
    use std::os::unix::fs::MetadataExt as _;
    if !target.is_absolute()
        || target
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(bad_input(format!(
            "refusing non-absolute or traversal {label} {}",
            target.display()
        )));
    }
    validate_root_owned_ancestors(target, label, false)?;

    let lmeta = std::fs::symlink_metadata(target)
        .map_err(|e| bad_input(format!("cannot stat {label} {}: {e}", target.display())))?;
    if lmeta.file_type().is_symlink() {
        if lmeta.uid() != 0 {
            return Err(bad_input(format!(
                "refusing symlink {label} {} not owned by root (uid={})",
                target.display(),
                lmeta.uid()
            )));
        }
        let canonical = std::fs::canonicalize(target).map_err(|e| {
            bad_input(format!(
                "cannot resolve symlink {label} {}: {e}",
                target.display()
            ))
        })?;
        validate_root_owned_ancestors(&canonical, label, false)?;
        let cmeta = std::fs::symlink_metadata(&canonical).map_err(|e| {
            bad_input(format!(
                "cannot stat resolved {label} {}: {e}",
                canonical.display()
            ))
        })?;
        validate_root_owned_regular_file_meta(&canonical, &cmeta, label)?;
    } else {
        validate_root_owned_regular_file_meta(target, &lmeta, label)?;
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_safe_system_bin(program: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin"] {
        let candidate = Path::new(dir).join(program);
        if std::fs::symlink_metadata(&candidate).is_ok() {
            return Some(candidate);
        }
    }
    None
}

/// Enforce root-ownership (`uid == 0`, `mode & 0o022 == 0`) on every configured command executable,
/// resolved `/usr/bin/env` target, script path argument, existing file path argument, and all
/// containing parent directories inside a root-owned system floor (`/etc/hgy/hooks.toml`).
#[cfg(unix)]
pub(crate) fn validate_root_owned_hooks_commands(cfg: &HooksConfig) -> Result<(), CliError> {
    for argv in collect_configured_commands(cfg) {
        let analysis = analyze_command_argv("system_floor", &argv).map_err(bad_input)?;
        validate_root_owned_path(Path::new(&argv[0]), "system hooks command executable")?;
        for env_target in &analysis.env_targets {
            let resolved = if env_target.starts_with('/') {
                PathBuf::from(env_target)
            } else {
                resolve_safe_system_bin(env_target).ok_or_else(|| {
                    bad_input(format!(
                        "system hooks `env` target `{env_target}` not found in trusted system directories `/usr/bin:/bin`"
                    ))
                })?
            };
            validate_root_owned_path(&resolved, "system hooks env target executable")?;
        }
        for script in &analysis.script_paths {
            validate_root_owned_path(Path::new(script), "system hooks script path")?;
        }
        for extra in &analysis.other_absolute_paths {
            let p = Path::new(extra);
            if let Ok(meta) = std::fs::symlink_metadata(p) {
                if meta.file_type().is_dir() {
                    validate_root_owned_ancestors(p, "system hooks argument directory", false)?;
                    validate_root_owned_dir_meta(p, &meta, "system hooks argument directory")?;
                } else {
                    validate_root_owned_path(p, "system hooks argument file")?;
                }
            }
        }
    }
    Ok(())
}
