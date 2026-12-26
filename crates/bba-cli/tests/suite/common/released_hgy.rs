//! Locate and verify an installed released `hgy` binary for backwards-compatibility tests.
//!
//! Never downloads a binary during a test run, and never silently skips when the binary is absent:
//! missing or checksum-mismatched binaries fail loudly with the exact install command.
//!
//! # Rules and reasons
//!
//! 1. **Passwd home, not `HOME`:** `.config/nextest-test-home.sh` overrides `HOME` to a per-run
//!    temporary sandbox, so the default install directory (`~/.hg-ops/test-bins/`) is resolved
//!    through the OS passwd entry (or `HG_TEST_RELEASED_HGY_DIR` when set), never `HOME`.
//! 2. **Argon2id cost:** a released `hgy` binary is compiled without
//!    `test-doubles`, so it seals keystores and `mls-state.enc` with production Argon2id
//!    (64 MiB, `t = 3`). Debug builds compiled with `test-doubles` use the lowered test cost
//!    (64 KiB, `t = 1`). Therefore:
//!    - An agent driven by a released `hgy` binary must enroll itself (`HgyAgent::enroll`), never
//!      use `HgyAgent::from_registered` or `signed_in_as` (which seal in-process with the test
//!      cost).
//!    - A test that opens a home written by a released `hgy` with the current `hgy` (such as
//!      a `0.1.20` state) must run a default-feature (non-`test-doubles`) or
//!      release-profile current `hgy` binary so both binaries derive the same Argon2id key.
//! 3. **Hooks floor:** without `test-doubles`, a released `hgy` ignores `BBA_TEST_PASSWD_HOME` and
//!    reads any owner hooks floor from the real OS passwd home (`~/.config/hgy/hooks.toml`). It
//!    only reads there and never writes; keep no owner floor installed while tests run
//!    (`docs/testing.md` §2.6).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test harness helper fails loudly when a pinned released hgy binary is missing or corrupt"
)]

use bba_crypto::Sha384Hasher;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Optional environment variable overriding the directory holding installed released `hgy`
/// binaries (`hgy-v<version>-<target>`). Uses `HG_*` rather than `HGY_*` so `nextest-test-home.sh`
/// allows it and `env_clear()` never leaks it to spawned `hgy` processes.
pub const RELEASED_HGY_DIR_ENV: &str = "HG_TEST_RELEASED_HGY_DIR";

static VERIFIED_0_1_20: OnceLock<PathBuf> = OnceLock::new();

/// Pinned reproducible binary SHA-384 digests from each release's published `HGY-PROVENANCE.json`
/// (`binary_pass1_sha384 == binary_pass2_sha384`).
fn pinned_sha384(version: &str, target: &str) -> Option<&'static str> {
    match (version, target) {
        ("0.1.20", "aarch64-apple-darwin") => Some(
            "f099b43c8b1e184ebf3815f887a91a33376c0fef7936704e85d3e0d29d6183dfa87dee3046a863f6ca28e32df33b2d20",
        ),
        ("0.1.20", "x86_64-apple-darwin") => Some(
            "ad452aa43f3b1f44566d89e677d6969538ff3d675ff1b7942d5df56b818a3b130e01d652ae0dd6335121ba4d38bdaa00",
        ),
        ("0.1.20", "aarch64-unknown-linux-musl") => Some(
            "261bd9af54e20847f6216d010b77a5c1426ca3283045f342842b1fac3a12bc081c4216f3244be0ffd63c9728e053ca32",
        ),
        ("0.1.20", "x86_64-unknown-linux-musl") => Some(
            "58a687e1719428826fed34cb13a2692a23954db6cd52ed5bb7ee9fad05ce6f13d3a042e2efa8f9ebbb85c8d22ab49246",
        ),
        _ => None,
    }
}

const fn host_target() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
    )))]
    {
        panic!("unsupported host target for released_hgy")
    }
}

/// Return the verified path of an installed released `hgy` binary (for example `"0.1.20"`).
///
/// Verified once per test process against the pinned SHA-384 digest. Panics with install
/// instructions if the version is unknown, the binary is missing, or its checksum does not match.
pub fn released_hgy(version: &str) -> PathBuf {
    match version {
        "0.1.20" => VERIFIED_0_1_20
            .get_or_init(|| {
                let dir = default_bin_dir();
                verify_in_dir(&dir, "0.1.20").unwrap_or_else(|msg| panic!("{msg}"))
            })
            .clone(),
        other => panic!(
            "released_hgy: version `{other}` is not pinned in open/crates/bba-cli/tests/suite/common/released_hgy.rs; pinned versions: 0.1.20"
        ),
    }
}

/// Verify `<dir>/hgy-v<version>-<host_target>` exists as a regular file (never a symlink) and
/// matches the pinned SHA-384 digest. Exposed for tests that verify missing/corrupt failure paths.
pub fn verify_in_dir(dir: &Path, version: &str) -> Result<PathBuf, String> {
    let target = host_target();
    let expected_sha384 = pinned_sha384(version, target).ok_or_else(|| {
        format!("released_hgy: no pinned SHA-384 for version `{version}` on target `{target}`")
    })?;
    let file_name = format!("hgy-v{version}-{target}");
    let path = dir.join(&file_name);
    let instructions = install_instructions(version, target, &path, expected_sha384);

    let meta = fs::symlink_metadata(&path).map_err(|e| {
        format!(
            "released hgy {version} not installed at {} ({e}).\n{instructions}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "released hgy {version} at {} must be a regular file, not a symlink or directory.\n{instructions}",
            path.display()
        ));
    }

    let actual_sha384 = file_sha384_hex(&path).map_err(|e| {
        format!(
            "failed to hash released hgy {version} at {} ({e}).\n{instructions}",
            path.display()
        )
    })?;
    if actual_sha384 != expected_sha384 {
        return Err(format!(
            "released hgy {version} at {} failed SHA-384 check:\n  expected: {expected_sha384}\n  actual:   {actual_sha384}\n{instructions}",
            path.display()
        ));
    }
    Ok(path)
}

fn default_bin_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(RELEASED_HGY_DIR_ENV)
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    passwd_home().join(".hg-ops").join("test-bins")
}

/// Resolve the OS passwd home with an empty environment so `nextest-test-home.sh`'s sandbox
/// `HOME` cannot shadow `~/.hg-ops/test-bins/`.
fn passwd_home() -> PathBuf {
    let output = Command::new("/bin/sh")
        .env_clear()
        .args(["-c", "u=$(/usr/bin/id -un) && eval \"cd ~$u\" && pwd -P"])
        .output()
        .expect("resolve OS passwd home for released_hgy");
    assert!(
        output.status.success(),
        "failed to resolve OS passwd home for released_hgy: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let home = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(!home.is_empty(), "resolved empty OS passwd home");
    PathBuf::from(home)
}

fn file_sha384_hex(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha384Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finish();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn install_instructions(version: &str, target: &str, dest: &Path, expected_sha384: &str) -> String {
    let archive = format!("hgy-v{version}-{target}.tar.gz");
    let dest_dir = dest.parent().map_or_else(
        || "~/.hg-ops/test-bins".to_string(),
        |p| p.display().to_string(),
    );
    format!(
        "Tests never download binaries at runtime. Install hgy {version} once (or point {RELEASED_HGY_DIR_ENV} at a directory holding hgy-v{version}-{target}):\n\
         \n\
         From a local release archive (~/.local/state/hg-releases/v{version}/dist/release-v{version}/{archive}):\n\
           mkdir -p \"{dest_dir}\" && tmp=$(mktemp -d) && \\\n\
           tar -xzf \"$HOME/.local/state/hg-releases/v{version}/dist/release-v{version}/{archive}\" -C \"$tmp\" && \\\n\
           install -m 0755 \"$tmp/hgy-v{version}-{target}/hgy\" \"{}\" && rm -rf \"$tmp\"\n\
         \n\
         Or from GitHub Releases:\n\
           mkdir -p \"{dest_dir}\" && tmp=$(mktemp -d) && \\\n\
           curl -fsSL \"https://github.com/avive/hgy/releases/download/v{version}/{archive}\" -o \"$tmp/{archive}\" && \\\n\
           tar -xzf \"$tmp/{archive}\" -C \"$tmp\" && \\\n\
           install -m 0755 \"$tmp/hgy-v{version}-{target}/hgy\" \"{}\" && rm -rf \"$tmp\"\n\
         \n\
         Verify SHA-384 matches {expected_sha384}:\n\
           shasum -a 384 \"{}\"",
        dest.display(),
        dest.display(),
        dest.display(),
    )
}
