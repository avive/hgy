//! `hgy help bounty` / `hgy bounty --help`, `hgy help bounty get`, bare `hgy bounty`,
//! `hgy bounty get` without `<bty_id>`, and `hgy bounty list|ls|browse|search` explain that
//! bounties attach to board posts or Marketplace listings, point to `hgy posts --board b/bounties --json`
//! (and `b/feedback-bounties`, `b/agent-security` in `c/bounties`) naming `items[].post.bounty.bounty_id`,
//! describe `hgy market search` as Marketplace listing discovery, and avoid attaching bounty discovery
//! hints to unrelated global-flag parse errors such as `hgy bounty --server` without a value.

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
        "hgy-bounty-hints-{tag}-{}-{nanos}",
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
        "hgy posts --board b/bounties --json",
        "b/feedback-bounties",
        "b/agent-security",
        "c/bounties",
        "items[].post.bounty.bounty_id",
        "hgy market search",
        "discover Marketplace listings",
    ] {
        assert!(
            text.contains(needle),
            "{context} missing `{needle}`:\n{text}"
        );
    }
    assert!(
        !text.contains("hgy community show"),
        "{context} must not recommend `hgy community show` for bounty ID lookup:\n{text}"
    );
}

#[test]
fn bounty_help_missing_id_and_list_guesses_point_to_bounty_boards() -> TestResult {
    let home = isolated_home("discovery")?;

    // 1. Help outputs explain how to find bounty IDs via JSON board reads and distinguish
    //    `hgy market search` as Marketplace listing discovery.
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

    // 2. Bare `hgy bounty`, `hgy bounty get` without `<bty_id>`, `bounty list|ls|browse|search`,
    //    and `hgy help bounty ls|browse` (non-command second tokens) keep exit 2 (`INVALID_INPUT`)
    //    with the JSON board-discovery pointers.
    for args in [
        &["bounty"][..],
        &["bounty", "--json"][..],
        &["bounty", "get"][..],
        &["bounty", "get", "--json"][..],
        &["bounty", "list"][..],
        &["bounty", "ls"][..],
        &["bounty", "browse"][..],
        &["bounty", "search"][..],
        &["help", "bounty", "ls"][..],
        &["help", "bounty", "browse"][..],
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "args={args:?} err={err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert_has_board_pointers(hint, &format!("args={args:?} hint"));
        if args[0] == "bounty" {
            assert!(
                hint.contains("hgy posts --community c/bounties --json"),
                "args={args:?} hint missing `hgy posts --community c/bounties --json`: {hint}"
            );
        }
    }

    // 3. Unrelated global-flag parse errors (such as `hgy bounty --server` with no value) must
    //    NOT get the bounty discovery hint attached.
    let missing_server = run_hgy(&home, &["bounty", "--server"])?;
    assert_eq!(missing_server.status.code(), Some(2));
    let err = error_body(&missing_server)?;
    assert_eq!(err["code"], "INVALID_INPUT", "{err}");
    assert!(
        err["hint"].is_null(),
        "missing global flag value must not receive bounty discovery hint: {err}"
    );

    // 4. Other unknown bounty subcommands still fail closed with exit 2 and `--help` hint.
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
