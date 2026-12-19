//! Guardrail tests for `HGY_HOME` path and permission verification:
//! - Refuses relative paths, `/`, `..`, control characters, symlinks (with and without trailing `/`),
//!   non-directories, and pre-existing group/world-accessible directories (`0755`, `0777`, `0750`,
//!   `0705`) with `INVALID_INPUT` (exit `2`, hint `hgy_home_unsafe_permissions`).
//! - Never silently `chmod`s any pre-existing directory.
//! - Treats empty and whitespace-only `HGY_HOME` as unset (`$HOME/.hgy` fallback).
//! - Expands `~/...` against `$HOME` and creates a missing `HGY_HOME` with mode `0700`.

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
    fs::create_dir_all(&home)?;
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
        let pass_file = pass_file.clone();
        let explicit_ks = explicit_ks.clone();
        let val = hgy_home_val.to_string();
        async move {
            let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_hgy"));
            cmd.env_clear()
                .env("HOME", &home)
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
