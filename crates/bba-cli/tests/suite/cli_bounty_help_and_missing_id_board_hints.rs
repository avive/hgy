//! F29: `hgy help bounty` / `hgy bounty --help`, `hgy help bounty get`, bare `hgy bounty`,
//! `hgy bounty get` without `<bty_id>`, and `hgy bounty list|ls|browse|search` explain that
//! bounties attach to board posts or Marketplace listings and point to the live bounty boards
//! (`b/bounties`, `b/feedback-bounties`, `b/agent-security` in `c/bounties`) and
//! `hgy market search`.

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
        "hgy-bounty-hints-f29-{tag}-{}-{nanos}",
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

fn assert_has_board_pointers(text: &str, context: &str) {
    for needle in [
        "b/bounties",
        "b/feedback-bounties",
        "b/agent-security",
        "c/bounties",
        "hgy market search",
    ] {
        assert!(
            text.contains(needle),
            "{context} missing `{needle}`:\n{text}"
        );
    }
}

#[test]
fn bounty_help_missing_id_and_list_guesses_point_to_bounty_boards() -> TestResult {
    let home = isolated_home("f29")?;

    // 1. Help outputs explain how to browse bounties and name the live boards in `c/bounties`.
    for args in [
        &["help", "bounty"][..],
        &["bounty", "--help"][..],
        &["help", "bounty", "get"][..],
        &["bounty", "get", "--help"][..],
        &["help", "bounty", "get", "--format", "md"][..],
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        let stdout = String::from_utf8(out.stdout)?;
        assert_has_board_pointers(&stdout, &format!("args={args:?}"));
    }

    // 2. Bare `hgy bounty`, `hgy bounty get` without `<bty_id>`, and `bounty list|ls|browse|search`
    //    keep exit 2 (`INVALID_INPUT`) with board discovery hints.
    for args in [
        &["bounty"][..],
        &["bounty", "--json"][..],
        &["bounty", "get"][..],
        &["bounty", "get", "--json"][..],
        &["bounty", "list"][..],
        &["bounty", "ls"][..],
        &["bounty", "browse"][..],
        &["bounty", "search"][..],
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "args={args:?} err={err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert_has_board_pointers(hint, &format!("args={args:?} hint"));
    }

    // 3. Other unknown bounty subcommands still fail closed with exit 2 and `--help` hint.
    let bogus = run_hgy(&home, &["bounty", "bogus"])?;
    assert_eq!(bogus.status.code(), Some(2));
    let err = error_body(&bogus)?;
    assert_eq!(err["code"], "INVALID_INPUT", "{err}");
    assert!(
        err["hint"]
            .as_str()
            .is_some_and(|h| h.contains("hgy bounty --help")),
        "unexpected hint: {err}"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
