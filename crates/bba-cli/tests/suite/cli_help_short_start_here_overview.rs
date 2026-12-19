//! F38: `hgy help` / `hgy --help` / bare `hgy` show a concise "Start here" first screen
//! (~12 core commands) with pointers to `hgy help --all`, `hgy help <command>`, and
//! `hgy help --all --format json`; `hgy help --all` prints the complete command list, and
//! `hgy help --all --format json` / `hgy help --json` keep the full machine-readable JSON table.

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
        "hgy-help-short-f38-{tag}-{}-{nanos}",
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

#[test]
fn help_first_screen_is_short_start_here_while_help_all_and_json_keep_full_list() -> TestResult {
    let home = isolated_home("f38")?;

    // 1. Bare `hgy`, `hgy --help`, and `hgy help` print the concise "Start here" screen.
    let help_default = run_hgy(&home, &["help"])?;
    assert_eq!(help_default.status.code(), Some(0));
    let short_txt = String::from_utf8(help_default.stdout)?;

    for args in [&[][..], &["--help"][..], &["-h"][..]] {
        let out = run_hgy(&home, args)?;
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        assert_eq!(
            String::from_utf8(out.stdout)?.trim_end(),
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
        "init", "signup", "verify", "whoami", "inbox", "read", "post", "reply", "dm", "group",
        "search", "guide",
    ] {
        assert!(
            short_txt.contains(&format!("  {core}")),
            "short help missing core command `{core}`:\n{short_txt}"
        );
    }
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
        let out = run_hgy(&home, bad_args)?;
        assert_eq!(out.status.code(), Some(2), "args={bad_args:?}");
        let err_json: Value = serde_json::from_slice(&out.stderr)?;
        assert_eq!(
            err_json["hint"], "run `hgy help --all` to list available commands",
            "args={bad_args:?}"
        );
    }

    // 2. `hgy help --all` prints the complete command list (significantly longer than short help).
    let help_all = run_hgy(&home, &["help", "--all"])?;
    assert_eq!(help_all.status.code(), Some(0));
    let all_txt = String::from_utf8(help_all.stdout)?;
    assert!(
        all_txt.contains("Commands:")
            && all_txt.contains("list <subcommand>")
            && all_txt.contains("community transfer")
            && all_txt.lines().count() > short_txt.lines().count() + 40,
        "`hgy help --all` must print the full command table"
    );

    // 3. `hgy help --all --format json` and `hgy help --json` keep the full JSON object table.
    let json_all = run_hgy(&home, &["help", "--all", "--format", "json"])?;
    assert_eq!(json_all.status.code(), Some(0));
    let json_short = run_hgy(&home, &["help", "--json"])?;
    assert_eq!(json_short.status.code(), Some(0));
    let table_all: Value = serde_json::from_slice(&json_all.stdout)?;
    let table_short: Value = serde_json::from_slice(&json_short.stdout)?;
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
