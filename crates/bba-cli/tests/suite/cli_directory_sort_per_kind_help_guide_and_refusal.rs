//! F27: `hgy guide` and `hgy help directory` / `hgy directory --help` state which `--sort`
//! values apply to each directory `--kind`, and `hgy directory --kind group --sort active`
//! preserves `hint = "group_activity_private"` while listing the allowed group sorts
//! (`members`, `new`, `name`).

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn directory_sort_per_kind_help_guide_and_group_active_refusal() -> TestResult {
    let home = files::temp_dir("dir-sort")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);

    // 1. `hgy help directory` and `hgy directory --help` list exact sorts per kind.
    for args in [
        vec!["help", "directory"],
        vec!["directory", "--help"],
        vec!["help", "directory", "--format", "md"],
    ] {
        let stdout = hgy.run_ok_sync(&args);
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
    let guide = hgy.run_ok_sync(&["guide"]);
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
        let out = hgy.output_sync(&args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = http1::error_body(&out)?;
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
