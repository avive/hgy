//! Contract (docs/api-spec.md §9 global flags): with neither `--server` nor `HGY_SERVER`, the CLI
//! targets the production origin `https://hyperground.net`. An explicit `--server` /
//! `HGY_SERVER` still wins, and plaintext `http://` stays refused for non-loopback hosts.
//!
//! Everything here is offline. `hgy init` and `hgy trust-origin` only write the local keystore,
//! so binding a fresh keystore with no server configured shows the default origin without any
//! connection. The plaintext refusal uses the reserved `.invalid` TLD, which never resolves.

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "offline CLI test helpers and assertions"
)]

use super::common::files;
use super::common::run::{HgyRun, OFFLINE_SERVER};
use std::fs;
use std::path::{Path, PathBuf};

const PRODUCTION_ORIGIN: &str = "https://hyperground.net";

fn passphrase_file(home: &Path) -> PathBuf {
    let path = home.join("pass.txt");
    files::write_mode(&path, b"default-server-offline-passphrase\n", 0o600)
        .expect("write passphrase file");
    path
}

fn parse_json(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout).unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {stdout}"))
}

#[test]
fn cli_default_server_is_production_origin_offline() {
    let home = files::temp_dir("default-server").expect("create isolated home");
    let pass = passphrase_file(&home);
    let ks = home.join("keystore.json");
    let ks_arg = ks.to_str().expect("keystore path");
    let pass_arg = pass.to_str().expect("passphrase path");
    let base = HgyRun::new(&home).env("XDG_CONFIG_HOME", home.join(".config"));

    // 1. The command table advertises the production origin as the `--server` default.
    let help = parse_json(&base.run_ok_sync(&["help", "--json"]));
    let server_flag = help["global_flags"]
        .as_array()
        .expect("global_flags array")
        .iter()
        .find(|f| f["name"] == "--server")
        .expect("--server global flag");
    assert_eq!(server_flag["default"], PRODUCTION_ORIGIN);
    assert_eq!(server_flag["env"], "HGY_SERVER");

    // 2. A fresh keystore bound with no server configured binds the production origin, offline.
    let _ = base.run_ok_sync(&["init", "--keystore", ks_arg, "--passphrase-file", pass_arg]);
    let bound = parse_json(&base.run_ok_sync(&[
        "--json",
        "trust-origin",
        "--keystore",
        ks_arg,
        "--passphrase-file",
        pass_arg,
    ]));
    assert_eq!(bound["trusted_origin"], PRODUCTION_ORIGIN);

    // 3. An explicit HGY_SERVER still overrides the default (a loopback server for local use).
    let local = parse_json(&base.clone().server_env(OFFLINE_SERVER).run_ok_sync(&[
        "--json",
        "trust-origin",
        "--force",
        "--keystore",
        ks_arg,
        "--passphrase-file",
        pass_arg,
    ]));
    assert_eq!(local["trusted_origin"], OFFLINE_SERVER);

    // 4. Plaintext http:// to a non-loopback host is still refused, before any connection.
    let refused = base
        .clone()
        .server_env("http://bba.invalid")
        .output_sync(&["search", "rust"])
        .expect("spawn hgy");
    assert!(
        !refused.status.success(),
        "plaintext non-loopback server must be refused"
    );
    assert_eq!(
        refused.status.code(),
        Some(2),
        "plaintext refusal is a local input error"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("refusing plaintext http:// for non-loopback server"),
        "refusal should come from the transport policy check: {stderr}"
    );

    let _ = fs::remove_dir_all(&home);
}
