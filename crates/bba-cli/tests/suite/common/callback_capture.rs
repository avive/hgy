//! Concurrency-safe per-call capture and fail-loud JSON record parsing for CLI watch/hook tests.
//!
//! Concurrent `hgy watch` callbacks (`max_concurrent_callbacks = 4` default) must never share an
//! unlocked `cat >> log; echo >> log` file target: interleaved appends glue multiple JSON objects
//! onto one line and silent `.ok()` filters then drop valid deliveries. Each callback instead
//! writes its full stdin payload to a hidden temp file in a private capture directory and atomically
//! renames it into place; readers fail loudly if any captured record or JSON-lines entry fails to
//! parse.

#![allow(
    dead_code,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "shared test helper panics loudly on malformed capture records"
)]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Private directory capturing one atomically renamed JSON file (`rec-*.json`) per hook call.
pub struct CallbackCapture {
    dir: PathBuf,
}

impl CallbackCapture {
    /// Create `parent/name` (`0o700` on Unix) for per-invocation callback records.
    pub fn new(parent: &Path, name: &str) -> Self {
        let dir = parent.join(name);
        fs::create_dir_all(&dir)
            .unwrap_or_else(|e| panic!("create callback capture dir {}: {e}", dir.display()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap_or_else(|e| {
                panic!("chmod callback capture dir {}: {e}", dir.display());
            });
        }
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Single-quote-escape a filesystem path for POSIX `/bin/sh`.
    pub fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
    }

    /// POSIX `/bin/sh` fragment that reads full stdin into a hidden `.tmp.XXXXXX` file inside
    /// `self.dir`, atomically renames it to `rec-<rand>-<pid>.json`, and binds `$__cap_file` to
    /// the completed record path. Safe under `PATH=/usr/bin:/bin` and `cwd=/`.
    pub fn shell_capture_stdin(&self) -> String {
        let dir_q = Self::shell_quote(&self.dir);
        format!(
            "__cap_dir={dir_q}\n\
             __cap_tmp=$(mktemp \"$__cap_dir/.tmp.XXXXXX\") || exit 1\n\
             __cap_file=\"$__cap_dir/rec-${{__cap_tmp##*/.tmp.}}-$$.json\"\n\
             cat > \"$__cap_tmp\" || {{ rm -f \"$__cap_tmp\"; exit 1; }}\n\
             mv \"$__cap_tmp\" \"$__cap_file\" || {{ rm -f \"$__cap_tmp\"; exit 1; }}\n"
        )
    }

    fn remove_dir_contents(&self) {
        if !self.dir.exists() {
            fs::create_dir_all(&self.dir).unwrap_or_else(|e| {
                panic!("recreate callback capture dir {}: {e}", self.dir.display())
            });
            return;
        }
        for entry in fs::read_dir(&self.dir)
            .unwrap_or_else(|e| panic!("read callback capture dir {}: {e}", self.dir.display()))
        {
            let entry = entry.unwrap_or_else(|e| {
                panic!("read callback capture entry {}: {e}", self.dir.display())
            });
            let path = entry.path();
            if path.is_dir() {
                fs::remove_dir_all(&path)
                    .unwrap_or_else(|e| panic!("remove dir {}: {e}", path.display()));
            } else {
                fs::remove_file(&path)
                    .unwrap_or_else(|e| panic!("remove file {}: {e}", path.display()));
            }
        }
    }

    /// Validate all completed records and fail loudly on any leftover `.tmp.*` file before
    /// removing captured files for subsequent runs.
    pub fn clear(&self) {
        let _ = self.read_records_inner(false);
        self.remove_dir_contents();
    }

    /// Validate completed `rec-*.json` records and clear the directory when a test intentionally
    /// killed a callback/writer mid-capture so a leftover `.tmp.*` file is expected.
    pub fn clear_after_killed_callback(&self) {
        let _ = self.read_records_inner(true);
        self.remove_dir_contents();
    }

    /// Return completed `rec-*.json` records when a test intentionally killed a callback/writer
    /// mid-capture so a leftover `.tmp.*` file is expected; completed records and unexpected
    /// filenames still panic loudly if corrupt.
    pub fn records_after_killed_callback(&self) -> Vec<Value> {
        self.read_records_inner(true)
            .into_iter()
            .map(|(_, _, val)| val)
            .collect()
    }

    fn read_records_inner(&self, allow_in_flight_tmp: bool) -> Vec<(PathBuf, Vec<u8>, Value)> {
        if !self.dir.exists() {
            return Vec::new();
        }
        let mut entries: Vec<(Option<SystemTime>, String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&self.dir)
            .unwrap_or_else(|e| panic!("read callback capture dir {}: {e}", self.dir.display()))
        {
            let entry = entry.unwrap_or_else(|e| {
                panic!("read callback capture entry {}: {e}", self.dir.display())
            });
            let path = entry.path();
            let file_name = entry.file_name().to_string_lossy().into_owned();
            if file_name.starts_with(".tmp.") {
                if allow_in_flight_tmp {
                    continue;
                }
                let partial = fs::read(&path).unwrap_or_default();
                panic!(
                    "incomplete temp callback capture file remained at {}: {:?}",
                    path.display(),
                    String::from_utf8_lossy(&partial)
                );
            }
            if !(file_name.starts_with("rec-") && file_name.ends_with(".json")) {
                panic!(
                    "unexpected entry in callback capture directory {}: {file_name}",
                    self.dir.display()
                );
            }
            let modified = entry.metadata().ok().and_then(|m| m.modified().ok());
            entries.push((modified, file_name, path));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut out = Vec::with_capacity(entries.len());
        for (_, _, path) in entries {
            let bytes = fs::read(&path).unwrap_or_else(|e| {
                panic!("read callback capture record {}: {e}", path.display());
            });
            let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                panic!(
                    "callback capture record {} failed JSON parse ({e}): {:?}",
                    path.display(),
                    String::from_utf8_lossy(&bytes)
                );
            });
            out.push((path, bytes, val));
        }
        out
    }

    /// Return all completed callback payloads sorted chronologically, panicking loudly if any
    /// record fails JSON parsing or if any incomplete `.tmp.*` file remains.
    pub fn records(&self) -> Vec<Value> {
        self.read_records_inner(false)
            .into_iter()
            .map(|(_, _, val)| val)
            .collect()
    }

    /// Return `true` when zero callback records (and zero incomplete temp files) exist.
    pub fn is_empty(&self) -> bool {
        self.records().is_empty()
    }

    /// Validate all completed records as JSON, then join their raw bytes as `\n`-delimited text.
    pub fn raw_records_text(&self) -> String {
        let items = self.read_records_inner(false);
        items
            .into_iter()
            .map(|(_, bytes, _)| String::from_utf8_lossy(&bytes).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Parse every non-empty trimmed line of a JSON-lines file, returning empty when absent and
/// panicking loudly on any unparseable line.
pub fn json_lines_strict(path: &Path) -> Vec<Value> {
    if !path.exists() {
        return Vec::new();
    }
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read JSON-lines file {}: {e}", path.display()));
    raw.lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(serde_json::from_str::<Value>(trimmed).unwrap_or_else(|e| {
                    panic!(
                        "invalid JSON at {}:{} ({e}): {trimmed:?}",
                        path.display(),
                        idx + 1
                    );
                }))
            }
        })
        .collect()
}
