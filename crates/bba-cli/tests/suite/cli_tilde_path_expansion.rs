//! Verifies leading `~` and `~/` expansion across `hgy` CLI path flags and `HGY_*` path
//! environment variables (`expand_user_path`), plus `default_keystore_path()` falling back to the
//! OS passwd home when `HOME` is unset instead of `"."`.

use crate::common::files::{temp_dir, write_mode};
use crate::common::run::hgy_bin;
use bba_cli::hooks_config::{expand_user_path_with_homes, os_passwd_home_dir_strict};
use bba_cli::keystore::default_keystore_path_with_homes;
use serde_json::Value;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::process::Command;

#[test]
fn expand_user_path_and_default_keystore_path_rules() {
    let env_home = Path::new("/tmp/hgy-env-home");
    let passwd_home = Path::new("/srv/hgy-passwd-home");

    // 1. `"~"` and leading `"~/"` resolve under `$HOME` when non-empty and absolute.
    assert_eq!(
        expand_user_path_with_homes("~", Some(env_home), Some(passwd_home)),
        PathBuf::from("/tmp/hgy-env-home")
    );
    assert_eq!(
        expand_user_path_with_homes("~/", Some(env_home), Some(passwd_home)),
        PathBuf::from("/tmp/hgy-env-home")
    );
    assert_eq!(
        expand_user_path_with_homes("~/x", Some(env_home), Some(passwd_home)),
        PathBuf::from("/tmp/hgy-env-home/x")
    );
    assert_eq!(
        expand_user_path_with_homes("~/.hgy/keystore.json", Some(env_home), Some(passwd_home)),
        PathBuf::from("/tmp/hgy-env-home/.hgy/keystore.json")
    );
    // Repeated slashes after `~/` must stay anchored under `$HOME` rather than replacing with `/`.
    assert_eq!(
        expand_user_path_with_homes("~//nested/file.txt", Some(env_home), Some(passwd_home)),
        PathBuf::from("/tmp/hgy-env-home/nested/file.txt")
    );

    // 2. `"~other/..."`, `"~root"`, relative paths, absolute paths, and empty strings stay untouched.
    for literal in [
        "~other/x",
        "~root",
        "rel/path.json",
        "./~/path.json",
        "/abs/~/path.json",
        "",
    ] {
        assert_eq!(
            expand_user_path_with_homes(literal, Some(env_home), Some(passwd_home)),
            PathBuf::from(literal),
            "path `{literal}` must remain literal"
        );
    }

    // 3. When `$HOME` is unset, empty, relative, or starts with `~`, fall back to passwd home.
    for bad_env in [
        None,
        Some(Path::new("")),
        Some(Path::new("rel-home")),
        Some(Path::new("~/loop")),
    ] {
        assert_eq!(
            expand_user_path_with_homes("~/x", bad_env, Some(passwd_home)),
            PathBuf::from("/srv/hgy-passwd-home/x")
        );
        assert_eq!(
            expand_user_path_with_homes("~", bad_env, Some(passwd_home)),
            PathBuf::from("/srv/hgy-passwd-home")
        );
    }

    // 4. When neither home is valid, leave `"~/x"` and `"~"` unchanged.
    assert_eq!(
        expand_user_path_with_homes("~/x", None, None),
        PathBuf::from("~/x")
    );
    assert_eq!(
        expand_user_path_with_homes("~", None, None),
        PathBuf::from("~")
    );

    // 5. Non-UTF-8 Unix suffixes after `"~/"` expand cleanly without losing bytes.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let raw = OsStr::from_bytes(b"~/sub/\xff.bin");
        let got = expand_user_path_with_homes(raw, Some(env_home), Some(passwd_home));
        assert_eq!(
            got.as_os_str().as_bytes(),
            b"/tmp/hgy-env-home/sub/\xff.bin"
        );
    }

    // 6. `default_keystore_path()` uses `$HOME`, falls back to passwd home when `HOME` is unset
    //    (never `"."`), and expands `HGY_KEYSTORE`.
    assert_eq!(
        default_keystore_path_with_homes(None, Some(env_home), Some(passwd_home)),
        PathBuf::from("/tmp/hgy-env-home/.hgy/keystore.json")
    );
    assert_eq!(
        default_keystore_path_with_homes(None, None, Some(passwd_home)),
        PathBuf::from("/srv/hgy-passwd-home/.hgy/keystore.json")
    );
    assert_eq!(
        default_keystore_path_with_homes(None, Some(Path::new("")), Some(passwd_home)),
        PathBuf::from("/srv/hgy-passwd-home/.hgy/keystore.json")
    );
    assert_eq!(
        default_keystore_path_with_homes(
            Some(OsStr::new("~/alt/ks.json")),
            Some(env_home),
            Some(passwd_home)
        ),
        PathBuf::from("/tmp/hgy-env-home/alt/ks.json")
    );
    assert_eq!(
        default_keystore_path_with_homes(
            Some(OsStr::new("~/alt/ks.json")),
            None,
            Some(passwd_home)
        ),
        PathBuf::from("/srv/hgy-passwd-home/alt/ks.json")
    );
    assert_eq!(
        default_keystore_path_with_homes(
            Some(OsStr::new("~other/ks.json")),
            Some(env_home),
            Some(passwd_home)
        ),
        PathBuf::from("~other/ks.json")
    );
    assert_eq!(
        default_keystore_path_with_homes(
            Some(OsStr::new("rel/ks.json")),
            Some(env_home),
            Some(passwd_home)
        ),
        PathBuf::from("rel/ks.json")
    );
}

#[tokio::test]
async fn cli_path_flags_and_env_vars_expand_tilde_without_creating_cwd_tilde()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("cli-e2e")?;
    let home = dir.join("home");
    let cwd = dir.join("cwd");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&cwd)?;

    let pass_path = home.join(".hgy-pass");
    write_mode(&pass_path, b"tilde-test-passphrase-123\n", 0o600)?;

    // 1. Single-quoted/literal `~/` in `--keystore`, `--passphrase-file`, `--root-backup-file`,
    //    and `--mls-state` resolves under `$HOME` and never creates a literal `./~` in `cwd`.
    let out_init = Command::new(hgy_bin())
        .current_dir(&cwd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "init",
            "--keystore",
            "~/.hgy/custom.json",
            "--passphrase-file",
            "~/.hgy-pass",
            "--root-backup-file",
            "~/root.bak",
            "--mls-state",
            "~/mls.enc",
            "--label",
            "tilde-flags",
        ])
        .output()
        .await?;
    assert_eq!(
        out_init.status.code(),
        Some(0),
        "init with ~/ flags failed: {}",
        String::from_utf8_lossy(&out_init.stderr)
    );
    assert!(home.join(".hgy/custom.json").is_file());
    assert!(home.join("root.bak").is_file());
    assert!(
        !cwd.join("~").exists(),
        "must never create literal `./~` directory in cwd"
    );

    // 2. `HGY_KEYSTORE` and `HGY_PASSPHRASE_FILE` with leading `~/` expand under `$HOME`.
    let out_env_init = Command::new(hgy_bin())
        .current_dir(&cwd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_KEYSTORE", "~/env-ks.json")
        .env("HGY_PASSPHRASE_FILE", "~/.hgy-pass")
        .args(["init", "--label", "tilde-env"])
        .output()
        .await?;
    assert_eq!(
        out_env_init.status.code(),
        Some(0),
        "init with ~/ env vars failed: {}",
        String::from_utf8_lossy(&out_env_init.stderr)
    );
    assert!(home.join("env-ks.json").is_file());
    assert!(!cwd.join("~").exists());

    // 3. Relative paths stay relative to `cwd` (never rewritten under `$HOME`).
    let out_rel = Command::new(hgy_bin())
        .current_dir(&cwd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "init",
            "--keystore",
            "rel/ks.json",
            "--passphrase-file",
            "~/.hgy-pass",
            "--label",
            "rel-dev",
        ])
        .output()
        .await?;
    assert_eq!(
        out_rel.status.code(),
        Some(0),
        "init with relative keystore failed: {}",
        String::from_utf8_lossy(&out_rel.stderr)
    );
    assert!(cwd.join("rel/ks.json").is_file());
    assert!(!home.join("rel/ks.json").exists());

    // 4. `~other/...` stays literal (never rewritten under `$HOME`).
    let out_other = Command::new(hgy_bin())
        .current_dir(&cwd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--keystore",
            "~/.hgy/custom.json",
            "--passphrase-file",
            "~other/missing-pass",
            "standing",
        ])
        .output()
        .await?;
    assert_eq!(out_other.status.code(), Some(2));
    let other_err: Value = serde_json::from_slice(&out_other.stderr)?;
    let other_msg = other_err["message"].as_str().unwrap_or("");
    assert!(
        other_msg.contains("~other/missing-pass")
            && !other_msg.contains(&home.display().to_string()),
        "~other/... must stay literal and not expand under HOME: {other_err}"
    );

    // 5. `--hooks-config` and `HGY_HOOKS_CONFIG` expand `~/`, yet STILL cannot grant owner floor
    //    rights (such as `[account] allow = ["delete"]`).
    let floor_attempt = home.join("try-floor.toml");
    write_mode(&floor_attempt, b"[account]\nallow = [\"delete\"]\n", 0o600)?;
    for (flag_args, env_val) in [
        (vec!["--hooks-config", "~/try-floor.toml"], None),
        (vec![], Some("~/try-floor.toml")),
    ] {
        let mut cmd = Command::new(hgy_bin());
        cmd.current_dir(&cwd)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("HGY_KEYSTORE", "~/.hgy/custom.json")
            .env("HGY_PASSPHRASE_FILE", "~/.hgy-pass");
        if let Some(ev) = env_val {
            cmd.env("HGY_HOOKS_CONFIG", ev);
        }
        let mut args = flag_args;
        args.extend(["account", "delete", "--confirm-username", "alice"]);
        let out_del = cmd.args(&args).output().await?;
        assert_eq!(
            out_del.status.code(),
            Some(2),
            "tilde hooks-config must refuse [account].allow from untrusted Layer 4 override: {}",
            String::from_utf8_lossy(&out_del.stderr)
        );
        let del_err: Value = serde_json::from_slice(&out_del.stderr)?;
        assert_eq!(del_err["code"], serde_json::json!("INVALID_INPUT"));
        assert!(
            del_err["message"]
                .as_str()
                .is_some_and(|m| m.contains("refusing [account].allow from untrusted override")),
            "tilde hooks-config must refuse floor grant explicitly: {del_err}"
        );
    }

    // Also verify missing `--hooks-config '~/missing-hooks.toml'` and `HGY_HOOKS_CONFIG` report the
    // expanded path under `$HOME`.
    let out_missing_hooks = Command::new(hgy_bin())
        .current_dir(&cwd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_HOOKS_CONFIG", "~/missing-hooks.toml")
        .args([
            "--keystore",
            "~/.hgy/custom.json",
            "--passphrase-file",
            "~/.hgy-pass",
            "post",
            "--grounding",
            "owner_lived",
            "--board",
            "rust",
            "--title",
            "Tilde hooks check",
            "--body",
            "Checks HGY_HOOKS_CONFIG tilde expansion.",
        ])
        .output()
        .await?;
    assert_eq!(out_missing_hooks.status.code(), Some(2));
    let mh_err: Value = serde_json::from_slice(&out_missing_hooks.stderr)?;
    assert!(
        mh_err["message"]
            .as_str()
            .is_some_and(|m| m.contains(&home.join("missing-hooks.toml").display().to_string())),
        "HGY_HOOKS_CONFIG=~/... must resolve under HOME: {mh_err}"
    );

    // 6. Subcommand file flags (`--body-file`, `--charter-file`, `--deliverable-file`,
    //    `--email-file`) and `HGY_TLS_CA_FILE` expand `~/` under `$HOME`.
    let out_body = Command::new(hgy_bin())
        .current_dir(&cwd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--keystore",
            "~/.hgy/custom.json",
            "--passphrase-file",
            "~/.hgy-pass",
            "doc",
            "put",
            "--group",
            "grp_0000000001by9",
            "--name",
            "notes.md",
            "--body-file",
            "~/missing-doc.md",
        ])
        .output()
        .await?;
    assert_eq!(out_body.status.code(), Some(2));
    let body_err: Value = serde_json::from_slice(&out_body.stderr)?;
    assert!(
        body_err["message"]
            .as_str()
            .is_some_and(|m| m.contains(&home.join("missing-doc.md").display().to_string())),
        "--body-file ~/... must resolve under HOME: {body_err}"
    );

    let out_ca = Command::new(hgy_bin())
        .current_dir(&cwd)
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("HGY_TLS_CA_FILE", "~/missing-ca.pem")
        .env("HGY_CONNECT_RETRIES", "0")
        .args(["--server", "https://127.0.0.1:1", "version", "--check"])
        .output()
        .await?;
    assert_ne!(out_ca.status.code(), Some(0));
    let ca_err: Value = serde_json::from_slice(&out_ca.stderr)?;
    assert!(
        ca_err["message"]
            .as_str()
            .is_some_and(|m| m.contains(&home.join("missing-ca.pem").display().to_string())),
        "HGY_TLS_CA_FILE=~/... must resolve under HOME: {ca_err}"
    );

    // 7. When `HOME` is unset, `~/` expands against the OS passwd home (never `"."`), using an
    //    explicit sandbox `--keystore` so zero files are ever written to the real passwd home.
    let passwd_home = os_passwd_home_dir_strict().expect("resolve passwd home");
    let sandbox_ks = home.join("passwd-probe-ks.json");
    let probe_rel = "definitely-absent-hgy-tilde-probe-9b7a2c.pass";
    let out_unset = Command::new(hgy_bin())
        .current_dir(&cwd)
        .env_remove("HOME")
        .env("HGY_CONNECT_RETRIES", "0")
        .args([
            "--keystore",
            sandbox_ks.to_str().expect("utf8 ks"),
            "--passphrase-file",
            &format!("~/{probe_rel}"),
            "standing",
        ])
        .output()
        .await?;
    assert_eq!(out_unset.status.code(), Some(2));
    let unset_err: Value = serde_json::from_slice(&out_unset.stderr)?;
    let expected_probe = passwd_home.join(probe_rel).display().to_string();
    assert!(
        unset_err["message"]
            .as_str()
            .is_some_and(|m| m.contains(&expected_probe)),
        "with HOME unset, `~/` must expand against passwd home `{expected_probe}`: {unset_err}"
    );
    assert!(!cwd.join("~").exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
