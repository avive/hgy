//! Guardrail tests for `HGY_HOME` path and permission verification:
//! - Refuses relative paths, `/`, `..`, control characters, symlinks (with and without trailing `/`),
//!   non-directories, and pre-existing group/world-accessible directories (`0755`, `0777`, `0750`,
//!   `0705`) with `INVALID_INPUT` (exit `2`, hint `hgy_home_unsafe_permissions`).
//! - Never silently `chmod`s any pre-existing directory.
//! - Treats empty and whitespace-only `HGY_HOME` as unset (`$HOME/.hgy` fallback).
//! - Expands `~/...` against `$HOME` and creates a missing `HGY_HOME` with mode `0700`.
//!
//! Test-doubles builds only: subprocess commands isolate the OS passwd-home floor via
//! `BBA_TEST_PASSWD_HOME` (ignored by default production builds), and the foreign-UID /
//! `AlreadyExists` directory checks call `test-doubles`-only helpers.
#![cfg(feature = "test-doubles")]

use serde_json::Value;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hgy-home-37-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self(fs::canonicalize(&dir)?))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

#[tokio::test]
async fn hgy_home_path_and_permission_guardrails() -> TestResult {
    let dir = TempDirGuard::new("guardrails")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, b"guardrail-pass-37\n", 0o600)?;

    let safe_target = dir.path().join("safe-0700");
    fs::create_dir_all(&safe_target)?;
    #[cfg(unix)]
    fs::set_permissions(&safe_target, fs::Permissions::from_mode(0o700))?;

    let regular_file = dir.path().join("not-a-dir");
    fs::write(&regular_file, b"file")?;

    let explicit_ks = dir.path().join("explicit-ks.json");

    // Helper verifying `init` fails closed exit 2 with `INVALID_INPUT` & `hgy_home_unsafe_permissions`
    // and never touches `$HOME/.hgy` or `--keystore`.
    let assert_refused = |hgy_home_val: &str, use_explicit_ks: bool| {
        let home = home.clone();
        let passwd_home = passwd_home.clone();
        let pass_file = pass_file.clone();
        let explicit_ks = explicit_ks.clone();
        let val = hgy_home_val.to_string();
        async move {
            let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"));
            cmd.env_clear()
                .env("HOME", &home)
                .env("BBA_TEST_PASSWD_HOME", &passwd_home)
                .env("HGY_HOME", &val)
                .env("HGY_PASSPHRASE_FILE", &pass_file)
                .env("PATH", "/usr/bin:/bin")
                .args(["--json"]);
            if use_explicit_ks {
                cmd.args(["--keystore", explicit_ks.to_str().unwrap()]);
            }
            cmd.args(["init", "--label", "bad"]);
            let out = cmd.output().await.unwrap();
            assert_eq!(
                out.status.code(),
                Some(2),
                "HGY_HOME={val:?} must exit 2, stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let err: Value = serde_json::from_slice(&out.stderr).expect("json error on stderr");
            assert_eq!(err["code"].as_str(), Some("INVALID_INPUT"), "{err}");
            assert_eq!(
                err["hint"].as_str(),
                Some("hgy_home_unsafe_permissions"),
                "{err}"
            );
            assert!(
                !home.join(".hgy").exists(),
                "invalid HGY_HOME={val:?} must never fall back to HOME/.hgy"
            );
            assert!(
                !explicit_ks.exists(),
                "invalid HGY_HOME={val:?} must fail before touching --keystore"
            );
        }
    };

    for bad in [
        "rel-hgy-home",
        "./rel-hgy-home",
        "/",
        "/tmp/../evil-hgy-home",
        regular_file.to_str().ok_or("utf8")?,
    ] {
        assert_refused(bad, false).await;
    }
    assert_refused("rel-even-with-keystore-flag", true).await;

    #[cfg(unix)]
    {
        let link = dir.path().join("sym-home");
        symlink(&safe_target, &link)?;
        let link_str = link.to_string_lossy().into_owned();
        let link_trailing = format!("{link_str}/");
        assert_refused(&link_str, false).await;
        assert_refused(&link_trailing, false).await;

        for (label, bad_mode) in [
            ("mode-0755", 0o755),
            ("mode-0777", 0o777),
            ("mode-0770", 0o770),
            ("mode-0750", 0o750),
            ("mode-0705", 0o705),
        ] {
            let bad_dir = dir.path().join(label);
            fs::create_dir_all(&bad_dir)?;
            fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_mode))?;
            assert_refused(bad_dir.to_str().ok_or("utf8")?, false).await;
            let after_mode = fs::symlink_metadata(&bad_dir)?.permissions().mode() & 0o777;
            assert_eq!(
                after_mode, bad_mode,
                "pre-existing HGY_HOME {label} must NEVER be silently chmod'ed (expected {bad_mode:04o}, got {after_mode:04o})"
            );
            if bad_mode == 0o770 {
                let out_770 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
                    .env_clear()
                    .env("HOME", &home)
                    .env("BBA_TEST_PASSWD_HOME", &passwd_home)
                    .env("HGY_HOME", &bad_dir)
                    .env("HGY_PASSPHRASE_FILE", &pass_file)
                    .env("PATH", "/usr/bin:/bin")
                    .args(["--json", "init", "--label", "bad-770"])
                    .output()
                    .await?;
                assert_eq!(out_770.status.code(), Some(2));
                let err_770: Value = serde_json::from_slice(&out_770.stderr)?;
                let msg_770 = err_770["message"].as_str().unwrap_or_default();
                assert!(
                    msg_770.contains("chmod 700")
                        && msg_770.contains("mkdir -m 700")
                        && msg_770.contains("stop every hgy")
                        && msg_770.contains("move the complete state")
                        && msg_770.contains(
                            "/guides/session-start/#move-an-existing-agent-into-hgy_home"
                        )
                        && msg_770.contains("HGY_KEYSTORE")
                        && msg_770.contains("HGY_MLS_STATE")
                        && !msg_770.contains("or set HGY_HOME")
                        && !msg_770.contains("move keystore files"),
                    "0770 HGY_HOME refusal owned by user must suggest chmod 700 or complete-state move with overrides updated: {err_770}"
                );
            }
        }
    }

    // Empty and whitespace-only `HGY_HOME` act as unset (`$HOME/.hgy`).
    for (idx, blank_val) in ["", "   \t  "].iter().enumerate() {
        let h = dir.path().join(format!("blank-home-{idx}"));
        fs::create_dir_all(&h)?;
        let out_blank = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &h)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", blank_val)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args(["init", "--label", "blank"])
            .output()
            .await?;
        assert!(
            out_blank.status.success(),
            "blank HGY_HOME={blank_val:?} must fall back cleanly to $HOME/.hgy: {}",
            String::from_utf8_lossy(&out_blank.stderr)
        );
        assert!(h.join(".hgy").join("keystore.json").is_file());
    }

    // Tilde `~/...` expansion + auto-creation at mode `0700`.
    let tilde_home = dir.path().join("tilde-home");
    fs::create_dir_all(&tilde_home)?;
    let out_tilde = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &tilde_home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", "~/my-agent-state")
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["init", "--label", "tilde"])
        .output()
        .await?;
    assert!(
        out_tilde.status.success(),
        "~/my-agent-state HGY_HOME failed: {}",
        String::from_utf8_lossy(&out_tilde.stderr)
    );
    let created = tilde_home.join("my-agent-state");
    assert!(created.join("keystore.json").is_file());
    #[cfg(unix)]
    assert_eq!(
        fs::symlink_metadata(&created)?.permissions().mode() & 0o777,
        0o700
    );

    Ok(())
}

#[tokio::test]
async fn explicit_parent_dir_traversal_foreign_default_and_writable_warnings() -> TestResult {
    let dir = TempDirGuard::new("parent-dir-hardening")?;
    let home = dir.path().join("home");
    let passwd_home = dir.path().join("passwd-home");
    let valid_hgy_home = dir.path().join("valid-hgy-home");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&passwd_home)?;
    fs::create_dir_all(&valid_hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&valid_hgy_home, fs::Permissions::from_mode(0o700))?;

    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, b"guardrail-pass-37b\n", 0o600)?;

    #[cfg(unix)]
    {
        // 1. Traversal (`..`) through missing segment must fail closed without creating `missing`
        //    or chmodding the pre-existing ancestor directory.
        let workspace = dir.path().join("workspace");
        fs::create_dir_all(&workspace)?;
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o755))?;
        let bad_ks = workspace
            .join("missing")
            .join("..")
            .join("keys")
            .join("keystore.json");
        let out_trav_ks = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "--keystore",
                bad_ks.to_str().ok_or("utf8")?,
                "init",
                "--label",
                "trav-ks",
            ])
            .output()
            .await?;
        assert!(
            !out_trav_ks.status.success(),
            "`..` keystore traversal must fail"
        );
        let trav_err: Value = serde_json::from_slice(&out_trav_ks.stderr)?;
        assert!(
            trav_err["message"]
                .as_str()
                .is_some_and(|m| m.contains("..")),
            "expected `..` refusal error: {trav_err}"
        );
        assert!(
            !workspace.join("missing").exists(),
            "missing dir before `..` must not be created"
        );
        assert!(
            !workspace.join("keys").exists(),
            "target dir after `..` must not be created"
        );
        assert_eq!(
            fs::symlink_metadata(&workspace)?.permissions().mode() & 0o777,
            0o755,
            "existing workspace permissions must NEVER change on traversal attempt"
        );

        let good_ks = dir.path().join("clean-0700").join("ks.json");
        let bad_backup = workspace.join("missing").join("..").join("backup.hex");
        let out_trav_bk = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "--keystore",
                good_ks.to_str().ok_or("utf8")?,
                "init",
                "--device-only",
                "--root-backup-file",
                bad_backup.to_str().ok_or("utf8")?,
                "--label",
                "trav-bk",
            ])
            .output()
            .await?;
        assert!(
            !out_trav_bk.status.success(),
            "`..` root-backup-file traversal must fail"
        );
        assert!(!workspace.join("missing").exists());
        assert_eq!(
            fs::symlink_metadata(&workspace)?.permissions().mode() & 0o777,
            0o755
        );

        // 2. Explicit paths in an existing `0o755` dir keep `0o755` silently (no chmod, no warning).
        let explicit_0755 = dir.path().join("explicit-0755");
        fs::create_dir_all(&explicit_0755)?;
        fs::set_permissions(&explicit_0755, fs::Permissions::from_mode(0o755))?;
        let out_0755 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", explicit_0755.join("ks.json"))
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args(["--json", "init", "--label", "ok-755"])
            .output()
            .await?;
        assert!(
            out_0755.status.success(),
            "0755 explicit dir failed: {}",
            String::from_utf8_lossy(&out_0755.stderr)
        );
        assert_eq!(
            fs::symlink_metadata(&explicit_0755)?.permissions().mode() & 0o777,
            0o755
        );
        let stderr_0755 = String::from_utf8_lossy(&out_0755.stderr);
        assert!(
            !stderr_0755.contains("writable_parent_directory"),
            "0755 is not group/world-writable and must not warn: {stderr_0755}"
        );

        // 3. Explicit `HGY_KEYSTORE` and `--root-backup-file` into existing group/world-writable
        //    directories keep working without chmodding them, and emit a single one-line stderr
        //    warning (plain and JSON modes) deduplicated per directory per process.
        let shared_0777 = dir.path().join("shared-0777");
        fs::create_dir_all(&shared_0777)?;
        fs::set_permissions(&shared_0777, fs::Permissions::from_mode(0o777))?;
        let ks_0777 = shared_0777.join("ks.json");
        let bk_0777 = shared_0777.join("root-backup.hex");
        let out_0777_plain = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", &ks_0777)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "init",
                "--device-only",
                "--root-backup-file",
                bk_0777.to_str().ok_or("utf8")?,
                "--label",
                "warn-777",
            ])
            .output()
            .await?;
        assert!(
            out_0777_plain.status.success(),
            "0777 explicit dir must keep working: {}",
            String::from_utf8_lossy(&out_0777_plain.stderr)
        );
        assert!(ks_0777.is_file());
        assert!(bk_0777.is_file());
        assert_eq!(
            fs::symlink_metadata(&shared_0777)?.permissions().mode() & 0o777,
            0o777,
            "existing writable explicit dir must never be chmod'ed"
        );
        let warn_lines_plain: Vec<&str> = std::str::from_utf8(&out_0777_plain.stderr)?
            .lines()
            .filter(|l| l.contains("group- or world-writable"))
            .collect();
        assert_eq!(
            warn_lines_plain.len(),
            1,
            "expected exactly one warning line for shared 0777 dir, got stderr={}",
            String::from_utf8_lossy(&out_0777_plain.stderr)
        );

        let shared_0775 = dir.path().join("shared-0775");
        fs::create_dir_all(&shared_0775)?;
        fs::set_permissions(&shared_0775, fs::Permissions::from_mode(0o775))?;
        let out_0775_dot_json = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&shared_0775)
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "--keystore",
                "./dot-ks.json",
                "init",
                "--label",
                "warn-dot-775",
            ])
            .output()
            .await?;
        assert!(
            out_0775_dot_json.status.success(),
            "0775 `.` explicit dir must keep working: {}",
            String::from_utf8_lossy(&out_0775_dot_json.stderr)
        );
        assert_eq!(
            fs::symlink_metadata(&shared_0775)?.permissions().mode() & 0o777,
            0o775
        );
        let _: Value = serde_json::from_slice(&out_0775_dot_json.stdout)?;
        let warn_json_lines: Vec<Value> = std::str::from_utf8(&out_0775_dot_json.stderr)?
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["code"].as_str() == Some("writable_parent_directory"))
            .collect();
        assert_eq!(
            warn_json_lines.len(),
            1,
            "expected one JSON warn line for 0775 `.`, stderr={}",
            String::from_utf8_lossy(&out_0775_dot_json.stderr)
        );
        assert_eq!(warn_json_lines[0]["level"].as_str(), Some("warn"));

        // 3c. Explicit user-owned `0o770` keystore folder prints the permission warning once per
        //     command (even across lock and keystore writes) and offers clear fixes: `chmod 700
        //     <dir>` if private for hg only, or stopping `hgy`, moving the complete state per the
        //     HGY_HOME guide, and updating/unsetting explicit path overrides.
        let priv_0770 = dir.path().join("priv-0770");
        fs::create_dir_all(&priv_0770)?;
        fs::set_permissions(&priv_0770, fs::Permissions::from_mode(0o770))?;
        let ks_0770 = priv_0770.join("ks.json");
        let priv_0770_str = priv_0770.to_str().ok_or("utf8")?;
        let expected_chmod_0770 = format!("chmod 700 {priv_0770_str}");

        let out_0770_plain = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", &ks_0770)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args(["init", "--label", "warn-0770"])
            .output()
            .await?;
        assert!(
            out_0770_plain.status.success(),
            "0770 keystore dir must succeed cleanly: {}",
            String::from_utf8_lossy(&out_0770_plain.stderr)
        );
        assert_eq!(
            fs::symlink_metadata(&priv_0770)?.permissions().mode() & 0o777,
            0o770,
            "existing 0770 dir must NEVER be chmod'ed"
        );
        let stderr_0770_plain = String::from_utf8_lossy(&out_0770_plain.stderr);
        let warn_0770_plain: Vec<&str> = stderr_0770_plain
            .lines()
            .filter(|l| l.contains("group- or world-writable"))
            .collect();
        assert_eq!(
            warn_0770_plain.len(),
            1,
            "0770 keystore + lock in one command must warn exactly once, stderr={stderr_0770_plain}"
        );
        assert!(
            warn_0770_plain[0].contains("(mode 0770)")
                && warn_0770_plain[0].contains(&expected_chmod_0770)
                && warn_0770_plain[0].contains("stop every hgy")
                && warn_0770_plain[0].contains("move the complete state")
                && warn_0770_plain[0]
                    .contains("/guides/session-start/#move-an-existing-agent-into-hgy_home")
                && warn_0770_plain[0].contains("HGY_KEYSTORE")
                && warn_0770_plain[0].contains("HGY_MLS_STATE")
                && !warn_0770_plain[0].contains("or set HGY_HOME")
                && !warn_0770_plain[0].contains("move keystore files"),
            "0770 plain warning must offer chmod 700 first or complete-state move with overrides updated: {}",
            warn_0770_plain[0]
        );

        let out_0770_json = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", &ks_0770)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "trust-origin",
                "--server",
                "http://127.0.0.1:8080",
            ])
            .output()
            .await?;
        assert!(
            out_0770_json.status.success(),
            "trust-origin on 0770 keystore dir failed: {}",
            String::from_utf8_lossy(&out_0770_json.stderr)
        );
        assert_eq!(
            fs::symlink_metadata(&priv_0770)?.permissions().mode() & 0o777,
            0o770
        );
        let warn_0770_json: Vec<Value> = String::from_utf8_lossy(&out_0770_json.stderr)
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["code"].as_str() == Some("writable_parent_directory"))
            .collect();
        assert_eq!(warn_0770_json.len(), 1, "{out_0770_json:?}");
        let jmsg = warn_0770_json[0]["message"].as_str().unwrap_or_default();
        let jhint = warn_0770_json[0]["hint"].as_str().unwrap_or_default();
        assert!(
            jmsg.contains(&expected_chmod_0770)
                && jmsg.contains("stop every hgy")
                && jmsg.contains("move the complete state")
                && jmsg.contains("/guides/session-start/#move-an-existing-agent-into-hgy_home")
                && jmsg.contains("HGY_KEYSTORE")
                && jmsg.contains("HGY_MLS_STATE")
                && !jmsg.contains("or set HGY_HOME")
                && !jmsg.contains("move keystore files")
                && jhint.contains(&expected_chmod_0770)
                && jhint.contains("stop every hgy")
                && jhint.contains("move the complete state")
                && jhint.contains("/guides/session-start/#move-an-existing-agent-into-hgy_home")
                && jhint.contains("HGY_KEYSTORE")
                && jhint.contains("HGY_MLS_STATE")
                && !jhint.contains("or set HGY_HOME")
                && !jhint.contains("move keystore files"),
            "0770 JSON warning/hint must offer chmod 700 first or complete-state move with overrides updated: {}",
            warn_0770_json[0]
        );

        // Following the suggested `chmod 700` clears the warning completely.
        fs::set_permissions(&priv_0770, fs::Permissions::from_mode(0o700))?;
        let out_after_chmod = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", &ks_0770)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "trust-origin",
                "--force",
                "--server",
                "http://127.0.0.1:8081",
            ])
            .output()
            .await?;
        assert!(out_after_chmod.status.success());
        assert!(
            !String::from_utf8_lossy(&out_after_chmod.stderr).contains("writable_parent_directory"),
            "chmod 700 should eliminate the warning cleanly"
        );

        // Spaces in a user-owned `0o770` directory must be single-quoted in `chmod 700 '...'`
        // (and when `.` is used via `--keystore ./ks.json`, the resolved directory path appears).
        let spaced_0770 = dir.path().join("priv 0770 dir");
        fs::create_dir_all(&spaced_0770)?;
        fs::set_permissions(&spaced_0770, fs::Permissions::from_mode(0o770))?;
        let out_spaced = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&spaced_0770)
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "--keystore",
                "./ks.json",
                "init",
                "--label",
                "warn-0770-space",
            ])
            .output()
            .await?;
        assert!(
            out_spaced.status.success(),
            "0770 spaced cwd dir failed: {}",
            String::from_utf8_lossy(&out_spaced.stderr)
        );
        let spaced_warn: Vec<Value> = String::from_utf8_lossy(&out_spaced.stderr)
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["code"].as_str() == Some("writable_parent_directory"))
            .collect();
        assert_eq!(spaced_warn.len(), 1, "{out_spaced:?}");
        let expected_quoted = format!("chmod 700 '{}'", spaced_0770.to_str().ok_or("utf8")?);
        assert!(
            spaced_warn[0]["message"]
                .as_str()
                .is_some_and(|m| m.contains(&expected_quoted) && m.contains("(mode 0770)")),
            "expected shell-quoted chmod 700 fix on resolved cwd dir ({expected_quoted}): {}",
            spaced_warn[0]
        );

        // 3d. Safe `0o700` keystore folder + writable `0o770` `--root-backup-file` folder emits
        //     ONLY the Root backup warning (plain & JSON), advising to move the backup file to
        //     a private folder kept offline and never mentioning HGY_HOME or keystore.
        let safe_ks_0700 = dir.path().join("safe-ks-only-0700");
        let bk_only_0770 = dir.path().join("bk-only-0770");
        fs::create_dir_all(&safe_ks_0700)?;
        fs::create_dir_all(&bk_only_0770)?;
        fs::set_permissions(&safe_ks_0700, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&bk_only_0770, fs::Permissions::from_mode(0o770))?;

        let out_bk_plain = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", safe_ks_0700.join("ks.json"))
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "init",
                "--device-only",
                "--root-backup-file",
                bk_only_0770.join("backup.hex").to_str().ok_or("utf8")?,
                "--label",
                "bk-warn-plain",
            ])
            .output()
            .await?;
        assert!(out_bk_plain.status.success());
        assert_eq!(
            fs::symlink_metadata(&bk_only_0770)?.permissions().mode() & 0o777,
            0o770
        );
        let bk_plain_warns: Vec<&str> = std::str::from_utf8(&out_bk_plain.stderr)?
            .lines()
            .filter(|l| l.contains("group- or world-writable"))
            .collect();
        assert_eq!(bk_plain_warns.len(), 1, "{out_bk_plain:?}");
        let bk_plain_lower = bk_plain_warns[0].to_ascii_lowercase();
        assert!(
            bk_plain_lower.contains("root backup")
                && bk_plain_lower.contains("offline")
                && !bk_plain_lower.contains("hgy_home")
                && !bk_plain_lower.contains("keystore"),
            "root backup plain warning must advise offline private folder without HGY_HOME or keystore: {}",
            bk_plain_warns[0]
        );

        let out_bk_json = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", safe_ks_0700.join("ks2.json"))
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "init",
                "--device-only",
                "--root-backup-file",
                bk_only_0770.join("backup2.hex").to_str().ok_or("utf8")?,
                "--label",
                "bk-warn-json",
            ])
            .output()
            .await?;
        assert!(out_bk_json.status.success());
        let bk_json_warns: Vec<Value> = String::from_utf8_lossy(&out_bk_json.stderr)
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["code"].as_str() == Some("writable_parent_directory"))
            .collect();
        assert_eq!(bk_json_warns.len(), 1, "{out_bk_json:?}");
        let bk_jmsg = bk_json_warns[0]["message"].as_str().unwrap_or_default();
        let bk_jhint = bk_json_warns[0]["hint"].as_str().unwrap_or_default();
        assert!(
            bk_jmsg.to_ascii_lowercase().contains("root backup")
                && bk_jmsg.to_ascii_lowercase().contains("offline")
                && bk_jhint.to_ascii_lowercase().contains("offline")
                && !bk_jmsg.to_ascii_lowercase().contains("hgy_home")
                && !bk_jmsg.to_ascii_lowercase().contains("keystore")
                && !bk_jhint.to_ascii_lowercase().contains("hgy_home")
                && !bk_jhint.to_ascii_lowercase().contains("keystore"),
            "root backup JSON warning/hint must advise offline private folder without HGY_HOME or keystore: {}",
            bk_json_warns[0]
        );

        // 3e. Two DIFFERENT writable `0o770` folders (keystore vs root backup) emit one warning
        //     each, with each warning carrying its own advice text.
        let ks_sep_0770 = dir.path().join("ks-sep-0770");
        let bk_sep_0770 = dir.path().join("bk-sep-0770");
        fs::create_dir_all(&ks_sep_0770)?;
        fs::create_dir_all(&bk_sep_0770)?;
        fs::set_permissions(&ks_sep_0770, fs::Permissions::from_mode(0o770))?;
        fs::set_permissions(&bk_sep_0770, fs::Permissions::from_mode(0o770))?;

        let out_dual_json = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", ks_sep_0770.join("ks.json"))
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "init",
                "--device-only",
                "--root-backup-file",
                bk_sep_0770.join("backup.hex").to_str().ok_or("utf8")?,
                "--label",
                "dual-writable-0770",
            ])
            .output()
            .await?;
        assert!(out_dual_json.status.success());
        let dual_warns: Vec<Value> = String::from_utf8_lossy(&out_dual_json.stderr)
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["code"].as_str() == Some("writable_parent_directory"))
            .collect();
        assert_eq!(
            dual_warns.len(),
            2,
            "two different writable folders must emit one warning each: {out_dual_json:?}"
        );
        let bk_line = dual_warns
            .iter()
            .find(|v| {
                v["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("bk-sep-0770"))
            })
            .expect("backup warning for bk-sep-0770");
        let ks_line = dual_warns
            .iter()
            .find(|v| {
                v["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("ks-sep-0770"))
            })
            .expect("keystore warning for ks-sep-0770");
        assert!(
            bk_line["message"]
                .as_str()
                .is_some_and(|m| m.to_ascii_lowercase().contains("offline")
                    && !m.to_ascii_lowercase().contains("hgy_home")
                    && !m.to_ascii_lowercase().contains("keystore"))
                && bk_line["hint"].as_str().is_some_and(|h| h
                    .to_ascii_lowercase()
                    .contains("offline")
                    && !h.to_ascii_lowercase().contains("hgy_home")
                    && !h.to_ascii_lowercase().contains("keystore")),
            "backup entry must only carry root-backup offline advice: {bk_line}"
        );
        let ks_expected_chmod = format!("chmod 700 {}", ks_sep_0770.to_str().ok_or("utf8")?);
        assert!(
            ks_line["message"]
                .as_str()
                .is_some_and(|m| m.contains(&ks_expected_chmod)
                    && m.contains("stop every hgy")
                    && m.contains("move the complete state")
                    && m.contains("/guides/session-start/#move-an-existing-agent-into-hgy_home")
                    && m.contains("HGY_KEYSTORE")
                    && m.contains("HGY_MLS_STATE")
                    && !m.contains("or set HGY_HOME")
                    && !m.contains("move keystore files")),
            "keystore entry must carry account chmod/complete-state advice: {ks_line}"
        );

        // 3f. Non-ASCII Unicode control characters (e.g. U+009B CSI) must never enter a quoted
        //     `chmod 700 '...'` command suggestion.
        let ctrl_dir = dir.path().join("priv-\u{009b}-0770");
        fs::create_dir_all(&ctrl_dir)?;
        fs::set_permissions(&ctrl_dir, fs::Permissions::from_mode(0o770))?;
        let out_ctrl = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", &valid_hgy_home)
            .env("HGY_KEYSTORE", ctrl_dir.join("ks.json"))
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .env("PATH", "/usr/bin:/bin")
            .args(["--json", "init", "--label", "ctrl-0770"])
            .output()
            .await?;
        assert!(out_ctrl.status.success());
        let ctrl_warns: Vec<Value> = String::from_utf8_lossy(&out_ctrl.stderr)
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["code"].as_str() == Some("writable_parent_directory"))
            .collect();
        assert_eq!(ctrl_warns.len(), 1, "{out_ctrl:?}");
        let ctrl_msg = ctrl_warns[0]["message"].as_str().unwrap_or_default();
        let ctrl_hint = ctrl_warns[0]["hint"].as_str().unwrap_or_default();
        assert!(
            ctrl_msg.contains("run `chmod 700` on that directory")
                && ctrl_hint.contains("run `chmod 700` on that directory")
                && !ctrl_msg.contains('\u{009b}')
                && !ctrl_hint.contains('\u{009b}'),
            "non-ASCII control chars must fall back to generic chmod 700 without quoting raw path: {}",
            ctrl_warns[0]
        );

        // 4. Failing command whose best-effort last-error sidecar lands in `0o777` dir must keep
        //    stderr strictly a single JSON error object without warning pollution.
        let out_err_0777 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_CONNECT_RETRIES", "0")
            .env("HGY_KEYSTORE", &ks_0777)
            .env("PATH", "/usr/bin:/bin")
            .args([
                "--json",
                "--server",
                "http://127.0.0.1:1",
                "read",
                "pst_6h8k1ev8w0000",
            ])
            .output()
            .await?;
        assert!(!out_err_0777.status.success());
        let err_single: Value = serde_json::from_slice(&out_err_0777.stderr)
            .expect("stderr must remain a single JSON error object on failure");
        assert!(err_single["code"].as_str().is_some(), "{err_single}");

        // 5. Foreign-owned default `~/.hgy`, `~/.config/hgy`, and missing nested subdir under it
        //    must be refused without modifying directory permissions.
        {
            use std::os::unix::fs::MetadataExt as _;
            let foreign_home = dir.path().join("foreign-home");
            let foreign_hgy = foreign_home.join(".hgy");
            let foreign_cfg = foreign_home.join(".config").join("hgy");
            fs::create_dir_all(&foreign_hgy)?;
            fs::create_dir_all(&foreign_cfg)?;
            fs::set_permissions(&foreign_hgy, fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(&foreign_cfg, fs::Permissions::from_mode(0o755))?;
            let actual_uid = fs::symlink_metadata(&foreign_hgy)?.uid();
            let wrong_euid = actual_uid.saturating_add(1);
            let roots = vec![foreign_hgy.clone(), foreign_cfg.clone()];

            for target in [
                foreign_hgy.as_path(),
                foreign_cfg.as_path(),
                foreign_hgy.join("nested").as_path(),
            ] {
                let err = bba_cli::hooks_state::ensure_private_parent_dir_with_euid_for_test(
                    target, "state", wrong_euid, &roots,
                )
                .expect_err("foreign-owned default hgy state tree must be refused");
                assert!(
                    err.contains("owned by uid"),
                    "expected UID refusal error for {}: {err}",
                    target.display()
                );
            }
            assert!(!foreign_hgy.join("nested").exists());
            assert_eq!(
                fs::symlink_metadata(&foreign_hgy)?.permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(
                fs::symlink_metadata(&foreign_cfg)?.permissions().mode() & 0o777,
                0o755
            );

            // Direct helper call on a pre-existing loose directory must refuse without chmodding.
            let loose_pre = dir.path().join("direct-create-loose");
            fs::create_dir_all(&loose_pre)?;
            fs::set_permissions(&loose_pre, fs::Permissions::from_mode(0o755))?;
            let pre_err =
                bba_cli::hooks_config::create_private_dir_0700_for_test(&loose_pre, "keystore")
                    .expect_err("pre-existing 0755 dir passed to private dir creator must fail");
            assert!(
                pre_err.contains("mode 0700"),
                "expected 0700 requirement error: {pre_err}"
            );
            assert_eq!(
                fs::symlink_metadata(&loose_pre)?.permissions().mode() & 0o777,
                0o755,
                "pre-existing dir must never be chmod'ed on AlreadyExists/existing check"
            );
        }
    }

    // 6. Stateless/offline commands (`version`, `verify-release`, `help`, `docs`, `guide`,
    //    `--help`, `--version`, `<cmd> --help`) must ignore `HGY_HOME` — never creating an absent
    //    `HGY_HOME`, never failing on loose `0755` permissions or invalid relative `HGY_HOME` paths,
    //    and never writing `.hgy-last-error.json` when failing offline.
    let absent_stateless_hgy_home = dir.path().join("stateless-absent-hgy-home");
    let loose_stateless_hgy_home = dir.path().join("stateless-loose-hgy-home");
    fs::create_dir_all(&loose_stateless_hgy_home)?;
    #[cfg(unix)]
    fs::set_permissions(&loose_stateless_hgy_home, fs::Permissions::from_mode(0o755))?;
    let absent_str = absent_stateless_hgy_home.to_string_lossy().into_owned();
    let loose_str = loose_stateless_hgy_home.to_string_lossy().into_owned();
    let stateless_home = dir.path().join("stateless-home");
    fs::create_dir_all(&stateless_home)?;

    for hgy_home_case in [
        absent_str.as_str(),
        loose_str.as_str(),
        "rel-stateless-hgy-home",
    ] {
        for args in [
            vec!["version", "--json"],
            vec!["--version"],
            vec!["help"],
            vec!["--help"],
            vec!["post", "--help"],
            vec!["docs"],
            vec!["guide"],
            vec!["verify-release", "--help"],
        ] {
            let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
                .env_clear()
                .env("HOME", &stateless_home)
                .env("BBA_TEST_PASSWD_HOME", &passwd_home)
                .env("HGY_HOME", hgy_home_case)
                .env("PATH", "/usr/bin:/bin")
                .args(&args)
                .output()
                .await?;
            assert!(
                out.status.success(),
                "stateless cmd {args:?} must ignore HGY_HOME={hgy_home_case:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // Failing offline stateless command must fail cleanly for its own reason (never
        // `hgy_home_unsafe_permissions` and never creating `$HGY_HOME` or `.hgy-last-error.json`).
        let fail_out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &stateless_home)
            .env("BBA_TEST_PASSWD_HOME", &passwd_home)
            .env("HGY_HOME", hgy_home_case)
            .env("PATH", "/usr/bin:/bin")
            .args(["--json", "verify-release"])
            .output()
            .await?;
        assert_eq!(fail_out.status.code(), Some(2));
        let fail_err: Value = serde_json::from_slice(&fail_out.stderr)?;
        assert_ne!(
            fail_err["hint"].as_str(),
            Some("hgy_home_unsafe_permissions"),
            "verify-release must not validate HGY_HOME={hgy_home_case:?}: {fail_err}"
        );
    }
    assert!(
        !absent_stateless_hgy_home.exists(),
        "stateless commands must not create absent HGY_HOME"
    );
    assert!(
        !stateless_home.join(".hgy").exists(),
        "stateless commands must not create HOME/.hgy"
    );

    // 7. Regression tests (`--` end-of-options bypass): `hgy -- init`, `hgy -- upgrade`, and
    //    bare `hgy --` MUST NOT be classified as stateless; they must validate `HGY_HOME` and
    //    use `$HGY_HOME` instead of falling back to `~/.hgy`.
    for args in [
        vec!["--json", "--", "init"],
        vec!["--json", "--", "upgrade", "--dry-run"],
        vec!["--json", "--"],
    ] {
        for bad_hgy_home in [loose_str.as_str(), "rel-stateless-hgy-home"] {
            let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
                .env_clear()
                .env("HOME", &stateless_home)
                .env("BBA_TEST_PASSWD_HOME", &passwd_home)
                .env("HGY_HOME", bad_hgy_home)
                .env("PATH", "/usr/bin:/bin")
                .args(&args)
                .output()
                .await?;
            assert_eq!(
                out.status.code(),
                Some(2),
                "{args:?} with unsafe HGY_HOME={bad_hgy_home:?} must refuse with exit 2"
            );
            let err: Value = serde_json::from_slice(&out.stderr)?;
            assert_eq!(
                err["hint"].as_str(),
                Some("hgy_home_unsafe_permissions"),
                "{args:?} with unsafe HGY_HOME={bad_hgy_home:?} must report hgy_home_unsafe_permissions: {err}"
            );
        }
    }
    assert!(
        !stateless_home.join(".hgy").exists(),
        "`hgy -- init` / `hgy -- upgrade` with unsafe HGY_HOME must not fall back to HOME/.hgy"
    );

    let dashdash_init_hgy_home = dir.path().join("dashdash-init-hgy-home");
    let dashdash_pass = dir.path().join("dashdash-passphrase");
    write_mode(&dashdash_pass, b"dashdash-test-passphrase-123\n", 0o600)?;
    let init_ok = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &stateless_home)
        .env("BBA_TEST_PASSWD_HOME", &passwd_home)
        .env("HGY_HOME", &dashdash_init_hgy_home)
        .env("HGY_PASSPHRASE_FILE", &dashdash_pass)
        .env("PATH", "/usr/bin:/bin")
        .args(["--json", "--", "init"])
        .output()
        .await?;
    assert!(
        init_ok.status.success(),
        "`hgy -- init` with valid HGY_HOME must succeed: {}",
        String::from_utf8_lossy(&init_ok.stderr)
    );
    assert!(
        dashdash_init_hgy_home.join("keystore.json").is_file(),
        "`hgy -- init` must create keystore.json inside HGY_HOME"
    );
    assert!(
        !stateless_home.join(".hgy").exists(),
        "`hgy -- init` with HGY_HOME must not create HOME/.hgy"
    );

    Ok(())
}
