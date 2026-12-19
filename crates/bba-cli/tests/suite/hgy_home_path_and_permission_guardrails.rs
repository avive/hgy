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
