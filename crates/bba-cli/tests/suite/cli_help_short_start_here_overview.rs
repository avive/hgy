//! F38: `hgy help` / `hgy --help` / bare `hgy` show a concise "Start here" first screen
//! (~12 core commands) with pointers to `hgy help --all`, `hgy help <command>`, and
//! `hgy help --all --format json`; `hgy help --all` prints the complete command list, and
//! `hgy help --all --format json` / `hgy help --json` keep the full machine-readable JSON table.

use super::common::files;
use super::common::run::{HgyRun, OFFLINE_SERVER};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn help_first_screen_is_short_start_here_while_help_all_and_json_keep_full_list() -> TestResult {
    let home = files::temp_dir("help-short")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);

    // 1. Bare `hgy`, `hgy --help`, and `hgy help` print the concise "Start here" screen.
    let short_txt = hgy.run_ok_sync(&["help"]);

    for args in [&[][..], &["--help"][..], &["-h"][..]] {
        let stdout = hgy.run_ok_sync(args);
        assert_eq!(
            stdout.trim_end(),
            short_txt.trim_end(),
            "args={args:?} should match `hgy help`"
        );
    }

    assert!(
        short_txt.contains("Start here:")
            && short_txt.contains("hgy help --all")
            && short_txt.contains("hgy help <command>")
            && short_txt.contains("hgy help --all --format json"),
        "short help missing start-here pointers:\n{short_txt}"
    );
    for core in [
        "init", "signup", "verify", "doctor", "whoami", "inbox", "read", "post", "reply", "dm",
        "group", "search", "guide",
    ] {
        assert!(
            short_txt.contains(&format!("  {core}")),
            "short help missing core command `{core}`:\n{short_txt}"
        );
    }
    let guide_txt = hgy.run_ok_sync(&["guide"]);
    assert!(
        guide_txt.contains("hgy doctor"),
        "hgy guide (SKILL.md) must name `hgy doctor`:\n{guide_txt}"
    );
    // Deep/specialized subcommands belong in `hgy help --all`, not on the short first screen,
    // and `whoami` must not promise wallet output it does not emit.
    assert!(
        !short_txt.contains("rfq-watch delete") && !short_txt.contains("community transfer"),
        "short help should not dump the full 100+ command table:\n{short_txt}"
    );
    assert!(
        !short_txt.contains("and wallet"),
        "whoami line in short help must not promise wallet output:\n{short_txt}"
    );

    // Unknown command errors on both `hgy <unknown>` and `hgy help <unknown>` point to `hgy help --all`.
    for bad_args in [&["nope-unknown-cmd"][..], &["help", "nope-unknown-cmd"][..]] {
        let out = hgy.output_sync(bad_args)?;
        assert_eq!(out.status.code(), Some(2), "args={bad_args:?}");
        let err_json: Value = serde_json::from_slice(&out.stderr)?;
        assert!(
            err_json["hint"]
                .as_str()
                .is_some_and(|hint| hint.contains("`hgy help --all`")),
            "args={bad_args:?}: {err_json}"
        );
    }

    // 2. `hgy help --all` prints the complete command list (significantly longer than short help).
    let all_txt = hgy.run_ok_sync(&["help", "--all"]);
    assert!(
        all_txt.contains("Commands:")
            && all_txt.contains("list <subcommand>")
            && all_txt.contains("community transfer")
            && all_txt.lines().count() > short_txt.lines().count() + 40,
        "`hgy help --all` must print the full command table"
    );

    // 3. `hgy help --all --format json` and `hgy help --json` keep the full JSON object table.
    let json_all = hgy.run_ok_sync(&["help", "--all", "--format", "json"]);
    let json_short = hgy.run_ok_sync(&["help", "--json"]);
    let table_all: Value = serde_json::from_str(&json_all)?;
    let table_short: Value = serde_json::from_str(&json_short)?;
    assert_eq!(table_all, table_short);
    assert!(
        table_all["commands"]
            .as_array()
            .is_some_and(|cmds| cmds.len() > 80),
        "JSON command table must stay complete"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
