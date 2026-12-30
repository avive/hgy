//! Focused regression tests for `0.1.11` Area C ergonomics and compatibility:
//! - Plain `hgy init` under `HGY_HOME` reports the resolved `<HGY_HOME>/keystore.json` and
//!   passphrase file paths without advising a `--device-only` rerun.
//! - When `HGY_HOME` is set and `$HGY_HOME/keystore.json` is absent while `~/.hgy/keystore.json`
//!   exists, account commands (`whoami`) and `hgy init` (without `--force`) name the existing
//!   keystore path and the move guide (`guides/session-start/#move-an-existing-agent-into-hgy_home`),
//!   while `hgy init --force` intentionally creates a separate identity leaving `~/.hgy/keystore.json`
//!   untouched.
//! - Non-`HGY_HOME` symlinked parent directories (`~/.hgy -> /persistent/dir` and explicit symlinked
//!   dirs such as macOS `/tmp -> private/tmp`) resolve to their target directory and apply owner/mode
//!   checks to the resolved target, while dangling symlinks, symlink-to-file targets, foreign-owned
//!   symlinked default roots, and symlinked `HGY_HOME` itself remain refused.
//! - CLI help examples for key/keystore/passphrase/backup/hooks/email flags stay off `/tmp/` and
//!   `hgy verify --token` uses an 8+-character example matching `validate_signup_token`.

use crate::common::files::write_mode;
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
        let dir =
            std::env::temp_dir().join(format!("hgy-area-c-{label}-{}-{nanos}", std::process::id()));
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

#[tokio::test]
async fn hgy_home_move_offline_command_and_existing_legacy_keystore_guard() -> TestResult {
    let dir = TempDirGuard::new("hgy-home-guard")?;
    let home_fresh = dir.path().join("home-fresh");
    let hgy_home_fresh = dir.path().join("hgy-home-fresh");
    fs::create_dir_all(&home_fresh)?;
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, b"area-c-passphrase-123\n", 0o600)?;

    // 1. Fresh `hgy init` under `HGY_HOME` reports `<HGY_HOME>/keystore.json` and the passphrase
    //    file path without advising a `--device-only` or `--force` rerun.
    let init_fresh = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_fresh)
        .env("HGY_HOME", &hgy_home_fresh)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["init"])
        .output()
        .await?;
    assert!(
        init_fresh.status.success(),
        "fresh init under HGY_HOME failed: {}",
        String::from_utf8_lossy(&init_fresh.stderr)
    );
    let expected_ks = hgy_home_fresh.join("keystore.json");
    let stdout_fresh = String::from_utf8_lossy(&init_fresh.stdout);
    assert!(
        stdout_fresh.contains(&expected_ks.display().to_string())
            && stdout_fresh.contains(&pass_file.display().to_string())
            && !stdout_fresh.contains("--device-only")
            && !stdout_fresh.contains("--force"),
        "plain init under HGY_HOME must report keystore and passphrase paths without --device-only advice: {stdout_fresh}"
    );

    // 2. Existing legacy `~/.hgy/keystore.json` with a new empty `HGY_HOME`:
    let home_legacy = dir.path().join("home-legacy");
    fs::create_dir_all(&home_legacy)?;
    let init_legacy = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_legacy)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["init", "--label", "legacy-dev"])
        .output()
        .await?;
    assert!(
        init_legacy.status.success(),
        "legacy init failed: {}",
        String::from_utf8_lossy(&init_legacy.stderr)
    );
    let legacy_ks = home_legacy.join(".hgy").join("keystore.json");
    let legacy_bytes_before = fs::read(&legacy_ks)?;

    let hgy_home_new = dir.path().join("hgy-home-new");
    let move_anchor = "/guides/session-start/#move-an-existing-agent-into-hgy_home";

    // 2a. `whoami` without passphrase and with passphrase both exit 3 (`UNAUTHORIZED`) and point
    //     to the existing `~/.hgy/keystore.json` and the move guide.
    for with_pass in [false, true] {
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"));
        cmd.env_clear()
            .env("HOME", &home_legacy)
            .env("HGY_HOME", &hgy_home_new)
            .env("PATH", "/usr/bin:/bin");
        if with_pass {
            cmd.env("HGY_PASSPHRASE_FILE", &pass_file);
        }
        let out = cmd
            .args(["--non-interactive", "--json", "whoami"])
            .output()
            .await?;
        assert_eq!(
            out.status.code(),
            Some(3),
            "whoami with_pass={with_pass}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(err["code"].as_str(), Some("UNAUTHORIZED"), "{err}");
        assert_eq!(
            err["hint"].as_str(),
            Some("existing_keystore_at_default_home"),
            "{err}"
        );
        let msg = err["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains(&legacy_ks.display().to_string())
                && msg.contains(move_anchor)
                && !msg.contains("--force"),
            "whoami error must name legacy keystore and move guide and must NEVER suggest --force: {msg}"
        );
    }

    // 2b. `hgy init` without `--force` refuses with ALREADY_EXISTS (exit 5), naming the existing
    //     keystore, the move guide, and a pinned `--keystore` command (never bare `hgy init --force`),
    //     without creating `$HGY_HOME/keystore.json`.
    let refused_init = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_legacy)
        .env("HGY_HOME", &hgy_home_new)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--json", "init", "--label", "accidental-dup"])
        .output()
        .await?;
    assert_eq!(
        refused_init.status.code(),
        Some(5),
        "init without --force must exit 5: {}",
        String::from_utf8_lossy(&refused_init.stderr)
    );
    let init_err: Value = serde_json::from_slice(&refused_init.stderr)?;
    assert_eq!(
        init_err["code"].as_str(),
        Some("ALREADY_EXISTS"),
        "{init_err}"
    );
    assert_eq!(
        init_err["hint"].as_str(),
        Some("existing_keystore_at_default_home"),
        "{init_err}"
    );
    let init_msg = init_err["message"].as_str().unwrap_or_default();
    assert!(
        init_msg.contains(&legacy_ks.display().to_string())
            && init_msg.contains(move_anchor)
            && init_msg.contains("--keystore")
            && init_msg.contains(&hgy_home_new.join("keystore.json").display().to_string())
            && !init_msg.contains("hgy init --force"),
        "init refusal must name legacy keystore, move guide, and pinned --keystore without recommending bare `hgy init --force`: {init_msg}"
    );
    assert!(
        !hgy_home_new.join("keystore.json").exists(),
        "refused init must not create $HGY_HOME/keystore.json"
    );

    // 2c. Pinning `--keystore <new-path>` (even without HGY_HOME or --force) safely creates a
    //     separate identity without touching `~/.hgy/keystore.json`, and `HGY_HOME=... hgy init --force`
    //     likewise creates a separate identity leaving `~/.hgy/keystore.json` untouched.
    let pinned_ks = hgy_home_new.join("keystore.json");
    let pinned_init = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_legacy)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "--keystore",
            pinned_ks.to_str().ok_or("utf8")?,
            "init",
            "--label",
            "pinned-separate-id",
        ])
        .output()
        .await?;
    assert!(
        pinned_init.status.success(),
        "pinned --keystore init failed: {}",
        String::from_utf8_lossy(&pinned_init.stderr)
    );
    assert!(pinned_ks.is_file());
    assert_eq!(
        fs::read(&legacy_ks)?,
        legacy_bytes_before,
        "pinned --keystore init must leave legacy ~/.hgy/keystore.json untouched"
    );

    let hgy_home_forced = dir.path().join("hgy-home-forced");
    let forced_init = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_legacy)
        .env("HGY_HOME", &hgy_home_forced)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--json", "init", "--force", "--label", "separate-id"])
        .output()
        .await?;
    assert!(
        forced_init.status.success(),
        "init --force failed: {}",
        String::from_utf8_lossy(&forced_init.stderr)
    );
    assert!(hgy_home_forced.join("keystore.json").is_file());
    assert_eq!(
        fs::read(&legacy_ks)?,
        legacy_bytes_before,
        "init --force in HGY_HOME must leave legacy ~/.hgy/keystore.json untouched"
    );

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_parent_dirs_work_while_dangling_foreign_and_symlink_hgy_home_fail() -> TestResult
{
    let dir = TempDirGuard::new("symlink-parent")?;
    let pass_file = dir.path().join("pass.txt");
    write_mode(&pass_file, b"area-c-symlink-pass-456\n", 0o600)?;

    // 1. `~/.hgy -> /persistent/dir` (initially 0755 owned by current user) works on `hgy init`
    //    and tightens the resolved target directory to 0700.
    let home_sym = dir.path().join("home-sym");
    let persistent_dir = dir.path().join("persistent-state");
    fs::create_dir_all(&home_sym)?;
    fs::create_dir_all(&persistent_dir)?;
    fs::set_permissions(&persistent_dir, fs::Permissions::from_mode(0o755))?;
    symlink(&persistent_dir, home_sym.join(".hgy"))?;

    let out_sym_home = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_sym)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--json", "init", "--label", "sym-home-dev"])
        .output()
        .await?;
    assert!(
        out_sym_home.status.success(),
        "symlinked ~/.hgy -> persistent dir must succeed: {}",
        String::from_utf8_lossy(&out_sym_home.stderr)
    );
    assert!(persistent_dir.join("keystore.json").is_file());
    assert_eq!(
        fs::symlink_metadata(&persistent_dir)?.permissions().mode() & 0o777,
        0o700,
        "resolved ~/.hgy target owned by user should be tightened to 0700"
    );

    // 2. Explicit symlinked parent dirs (matching macOS `/tmp -> private/tmp`):
    //    - 0755 target: succeeds silently, never chmod'ed.
    //    - 0777 target: succeeds, emits one `writable_parent_directory` warning, never chmod'ed.
    let home_plain = dir.path().join("home-plain");
    fs::create_dir_all(&home_plain)?;

    let target_0755 = dir.path().join("target-0755");
    fs::create_dir_all(&target_0755)?;
    fs::set_permissions(&target_0755, fs::Permissions::from_mode(0o755))?;
    let link_0755 = dir.path().join("link-0755");
    symlink(&target_0755, &link_0755)?;

    let out_755 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_plain)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "--keystore",
            link_0755.join("ks.json").to_str().ok_or("utf8")?,
            "init",
            "--label",
            "sym-755",
        ])
        .output()
        .await?;
    assert!(
        out_755.status.success(),
        "symlinked 0755 explicit parent dir must succeed: {}",
        String::from_utf8_lossy(&out_755.stderr)
    );
    assert!(target_0755.join("ks.json").is_file());
    assert_eq!(
        fs::symlink_metadata(&target_0755)?.permissions().mode() & 0o777,
        0o755
    );
    assert!(
        !String::from_utf8_lossy(&out_755.stderr).contains("writable_parent_directory"),
        "0755 symlink target must not emit writable warning"
    );

    let target_0777 = dir.path().join("target-0777");
    fs::create_dir_all(&target_0777)?;
    fs::set_permissions(&target_0777, fs::Permissions::from_mode(0o777))?;
    let link_0777 = dir.path().join("link-0777");
    symlink(&target_0777, &link_0777)?;

    let out_777 = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_plain)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "--keystore",
            link_0777.join("ks.json").to_str().ok_or("utf8")?,
            "init",
            "--device-only",
            "--root-backup-file",
            link_0777.join("backup.hex").to_str().ok_or("utf8")?,
            "--label",
            "sym-777",
        ])
        .output()
        .await?;
    assert!(
        out_777.status.success(),
        "symlinked 0777 explicit parent dir (like macOS /tmp) must succeed: {}",
        String::from_utf8_lossy(&out_777.stderr)
    );
    assert!(target_0777.join("ks.json").is_file());
    assert!(target_0777.join("backup.hex").is_file());
    assert_eq!(
        fs::symlink_metadata(&target_0777)?.permissions().mode() & 0o777,
        0o777,
        "explicit symlink target must never be chmod'ed"
    );
    let warn_lines: Vec<Value> = String::from_utf8_lossy(&out_777.stderr)
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["code"].as_str() == Some("writable_parent_directory"))
        .collect();
    assert_eq!(
        warn_lines.len(),
        1,
        "expected one writable_parent_directory warning for 0777 symlink target, stderr={}",
        String::from_utf8_lossy(&out_777.stderr)
    );

    // 3. Dangling symlink and symlink-to-file parent dirs still fail closed.
    let dangling_link = dir.path().join("dangling-link");
    symlink(dir.path().join("does-not-exist"), &dangling_link)?;
    let out_dangling = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_plain)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "--keystore",
            dangling_link.join("ks.json").to_str().ok_or("utf8")?,
            "init",
        ])
        .output()
        .await?;
    assert!(
        !out_dangling.status.success(),
        "dangling symlink parent dir must fail closed"
    );

    let file_target = dir.path().join("not-a-dir-file");
    fs::write(&file_target, b"plain file")?;
    let file_link = dir.path().join("file-link");
    symlink(&file_target, &file_link)?;
    let out_file_link = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_plain)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--json",
            "--keystore",
            file_link.join("ks.json").to_str().ok_or("utf8")?,
            "init",
        ])
        .output()
        .await?;
    assert!(
        !out_file_link.status.success(),
        "symlink-to-file parent dir must fail closed"
    );

    // 4. Foreign-owned resolved target under symlinked `~/.hgy` is refused without chmodding.
    #[cfg(feature = "test-doubles")]
    {
        use std::os::unix::fs::MetadataExt as _;
        let foreign_target = dir.path().join("foreign-target");
        let foreign_home = dir.path().join("foreign-sym-home");
        fs::create_dir_all(&foreign_target)?;
        fs::create_dir_all(&foreign_home)?;
        fs::set_permissions(&foreign_target, fs::Permissions::from_mode(0o755))?;
        let foreign_hgy = foreign_home.join(".hgy");
        symlink(&foreign_target, &foreign_hgy)?;
        let actual_uid = fs::symlink_metadata(&foreign_target)?.uid();
        let wrong_euid = actual_uid.saturating_add(1);
        let roots = vec![foreign_hgy.clone()];
        let err = bba_cli::hooks_state::ensure_private_parent_dir_with_euid_for_test(
            &foreign_hgy,
            "keystore",
            wrong_euid,
            &roots,
        )
        .expect_err("foreign-owned symlinked ~/.hgy target must be refused");
        assert!(err.contains("owned by uid"), "{err}");
        assert_eq!(
            fs::symlink_metadata(&foreign_target)?.permissions().mode() & 0o777,
            0o755,
            "foreign-owned symlink target must never be chmod'ed"
        );
    }

    // 5. Symlinked `HGY_HOME` itself remains strictly refused (`hgy_home_unsafe_permissions`).
    let safe_0700 = dir.path().join("safe-0700");
    fs::create_dir_all(&safe_0700)?;
    fs::set_permissions(&safe_0700, fs::Permissions::from_mode(0o700))?;
    let sym_hgy_home = dir.path().join("sym-hgy-home");
    symlink(&safe_0700, &sym_hgy_home)?;
    let out_sym_hgy_home = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home_plain)
        .env("HGY_HOME", &sym_hgy_home)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .env("PATH", "/usr/bin:/bin")
        .args(["--json", "init"])
        .output()
        .await?;
    assert_eq!(out_sym_hgy_home.status.code(), Some(2));
    let sym_err: Value = serde_json::from_slice(&out_sym_hgy_home.stderr)?;
    assert_eq!(
        sym_err["hint"].as_str(),
        Some("hgy_home_unsafe_permissions"),
        "{sym_err}"
    );

    Ok(())
}

#[tokio::test]
async fn cli_help_examples_avoid_tmp_for_secrets_and_use_valid_signup_token_length() -> TestResult {
    let home = crate::common::files::temp_dir("signup-help-examples")?;
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(["help", "--all", "--format", "json"])
        .output()
        .await?;
    let _ = fs::remove_dir_all(&home);
    assert!(
        out.status.success(),
        "hgy help --all --format json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout)?;

    // Global `--hooks-config` example must not use `/tmp/`.
    let global_flags = doc["global_flags"]
        .as_array()
        .ok_or("missing global_flags array")?;
    for flag in global_flags {
        if flag["name"].as_str() == Some("--hooks-config") {
            let ex = flag["example"].as_str().unwrap_or_default();
            assert!(!ex.starts_with("/tmp/"), "--hooks-config example: {ex}");
        }
    }

    // Secret/key/keystore/passphrase/backup/email examples stay off `/tmp/`, and `verify --token`
    // example satisfies `8..=128` ASCII `[0-9A-Za-z_-]`.
    let commands = doc["commands"].as_array().ok_or("missing commands array")?;
    let mut saw_verify_token = false;
    for cmd in commands {
        let path: Vec<&str> = cmd["path"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        for flag in cmd["flags"].as_array().into_iter().flatten() {
            let name = flag["name"].as_str().unwrap_or_default();
            let ex = flag["example"].as_str().unwrap_or_default();
            if matches!(
                name,
                "--root-backup-file"
                    | "--root-seed-file"
                    | "--out-keystore"
                    | "--out-passphrase-file"
                    | "--email-file"
            ) {
                assert!(
                    !ex.starts_with("/tmp/"),
                    "command {path:?} flag {name} example must not use /tmp/: {ex}"
                );
            }
            if path == ["verify"] && name == "--token" {
                saw_verify_token = true;
                assert!(
                    (8..=128).contains(&ex.len())
                        && ex
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                    "verify --token example must pass validate_signup_token (8..=128 chars): {ex:?}"
                );
            }
        }
    }
    assert!(
        saw_verify_token,
        "expected verify --token flag in help JSON"
    );

    Ok(())
}
