//! Crate-wide `stdout` macros shadowing `std::println!` and `std::print!`.
//!
//! Rust ignores `SIGPIPE` at startup, so `std::println!` and `std::print!` panic with
//! `failed printing to stdout: Broken pipe` when a downstream reader (such as `grep -q` or
//! `head`) closes the pipe early. Loading this module with `#[macro_use]` before all other
//! modules in `lib.rs` routes every ordinary `println!` and `print!` in `hgy` through here:
//! - On `ErrorKind::BrokenPipe`, writing stops quietly (no panic, no stderr output, exit `0`).
//! - On any other stdout I/O error, the failure is recorded once so `run_from_env` emits an
//!   error message on stderr and exits `1`.
//!
//! Commands that persist local delivery state only after stdout flushes (`inbox --unread`,
//! `inbox`, `dm read`, `group read`, `social stream read`, `feed read`, and `watch --stdout`)
//! lock `std::io::stdout()` directly, abort their local save on any write/flush error, and exit
//! `1`.

use crate::client::CliError;
use bba_proto::ErrorCode;
use std::fmt::Arguments;
use std::io::{self, Write as _};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

static STDOUT_BROKEN_PIPE: AtomicBool = AtomicBool::new(false);
static STDOUT_WRITE_FAILED: AtomicBool = AtomicBool::new(false);
static STDOUT_WRITE_ERROR: OnceLock<String> = OnceLock::new();

pub(crate) fn reset_process_state() {
    STDOUT_BROKEN_PIPE.store(false, Ordering::Release);
    STDOUT_WRITE_FAILED.store(false, Ordering::Release);
}

pub(crate) fn has_write_failure() -> bool {
    STDOUT_WRITE_FAILED.load(Ordering::Acquire) || STDOUT_BROKEN_PIPE.load(Ordering::Acquire)
}

fn record_stdout_error(err: io::Error) {
    if err.kind() == io::ErrorKind::BrokenPipe {
        STDOUT_BROKEN_PIPE.store(true, Ordering::Release);
        return;
    }
    let _ = STDOUT_WRITE_ERROR.set(err.to_string());
    STDOUT_WRITE_FAILED.store(true, Ordering::Release);
}

pub(crate) fn write_fmt(args: Arguments<'_>) {
    if STDOUT_BROKEN_PIPE.load(Ordering::Acquire) || STDOUT_WRITE_FAILED.load(Ordering::Acquire) {
        return;
    }
    let mut out = io::stdout().lock();
    if let Err(err) = out.write_fmt(args) {
        record_stdout_error(err);
    }
}

pub(crate) fn write_line_fmt(args: Arguments<'_>) {
    if STDOUT_BROKEN_PIPE.load(Ordering::Acquire) || STDOUT_WRITE_FAILED.load(Ordering::Acquire) {
        return;
    }
    let mut out = io::stdout().lock();
    if let Err(err) = out.write_fmt(args).and_then(|()| out.write_all(b"\n")) {
        record_stdout_error(err);
    }
}

/// Flush any buffered stdout bytes and surface non-`BrokenPipe` write failures as `INTERNAL_ERROR`.
pub(crate) fn finish_stdout() -> Option<CliError> {
    if !STDOUT_BROKEN_PIPE.load(Ordering::Acquire)
        && !STDOUT_WRITE_FAILED.load(Ordering::Acquire)
        && let Err(err) = io::stdout().lock().flush()
    {
        record_stdout_error(err);
    }
    if !STDOUT_WRITE_FAILED.swap(false, Ordering::AcqRel) {
        return None;
    }
    let detail = STDOUT_WRITE_ERROR.get().map_or("I/O error", String::as_str);
    Some(CliError::local(
        ErrorCode::InternalError,
        format!("failed writing to stdout: {detail}"),
    ))
}

macro_rules! println {
    () => {
        $crate::stdout_out::write_fmt(format_args!("\n"))
    };
    ($($arg:tt)*) => {{
        $crate::stdout_out::write_line_fmt(format_args!($($arg)*))
    }};
}

macro_rules! print {
    ($($arg:tt)*) => {{
        $crate::stdout_out::write_fmt(format_args!($($arg)*))
    }};
}
