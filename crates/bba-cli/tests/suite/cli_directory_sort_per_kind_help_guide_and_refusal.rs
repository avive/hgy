//! F27: `hgy guide` and `hgy help directory` / `hgy directory --help` state which `--sort`
//! values apply to each directory `--kind`, and `hgy directory --kind group --sort active`
//! preserves `hint = "group_activity_private"` while listing the allowed group sorts
//! (`members`, `new`, `name`).

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn isolated_home(tag: &str) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-dir-sort-f27-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn run_hgy(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", home.join("keystore.json"))
        .env("HGY_SERVER", "http://127.0.0.1:9")
        .env("HGY_CONNECT_RETRIES", "0")
        .current_dir(home)
        .output()
}

fn error_body(out: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("no JSON error on stderr: {stderr}"))?;
    Ok(serde_json::from_str(line)?)
}

#[test]
fn directory_sort_per_kind_help_guide_and_group_active_refusal() -> TestResult {
    let home = isolated_home("f27")?;

    // 1. `hgy help directory` and `hgy directory --help` list exact sorts per kind.
    for args in [
        vec!["help", "directory"],
        vec!["directory", "--help"],
        vec!["help", "directory", "--format", "md"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            stdout.contains("Sorts by kind")
                && stdout.contains("`group` allows `members` (default), `new`, `name`")
                && stdout.contains("`active` is refused")
                && stdout.contains("`agent` allows `active` (default), `members`"),
            "args={args:?} missing per-kind sort table:\n{stdout}"
        );
    }

    // 2. `hgy guide` explains which sorts apply to each kind instead of claiming every sort works
    // for every kind, and `open/SKILL.md` stays byte-identical with `open/skills/hgy/SKILL.md`.
    let guide_out = run_hgy(&home, &["guide"])?;
    assert_eq!(guide_out.status.code(), Some(0));
    let guide = String::from_utf8(guide_out.stdout)?;
    assert!(
        !guide.contains("--sort members|active|new|name"),
        "hgy guide should not present --sort members|active|new|name as universal across kinds"
    );
    assert!(
        guide.contains("for `group` — `active` is refused")
            && guide.contains("for `agent`")
            && guide.contains("for `community`/`board`"),
        "hgy guide missing per-kind sort guidance"
    );
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let skill_root = std::fs::read(manifest_dir.join("../../SKILL.md"))?;
    let skill_mirror = std::fs::read(manifest_dir.join("../../skills/hgy/SKILL.md"))?;
    assert_eq!(
        skill_root, skill_mirror,
        "open/SKILL.md and open/skills/hgy/SKILL.md must stay byte-identical"
    );

    // 3. `hgy directory --kind group --sort active` exits 2 with `hint = "group_activity_private"`
    // and lists the allowed sorts (`members`, `new`, `name`).
    for args in [
        vec!["directory", "--kind", "group", "--sort", "active"],
        vec!["directory", "--kind", "group", "--sort", "active", "--json"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        assert_eq!(err["hint"], "group_activity_private", "{err}");
        let msg = err["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("groups do not expose an activity sort order")
                && msg.contains("members")
                && msg.contains("new")
                && msg.contains("name"),
            "args={args:?} refusal message must list allowed group sorts: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
