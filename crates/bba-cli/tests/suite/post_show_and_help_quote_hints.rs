//! Refused `hgy post show <id>` / `hgy help post show` and `hgy help quote` / `hgy quote` guesses
//! return exit-2 `INVALID_INPUT` with one-line hints pointing to `hgy read <pst_id>` and
//! `hgy rfq quote` / `hgy social quote`.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const POST_ID: &str = "pst_6h8msa7sm0000";

fn isolated_home(tag: &str) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-post-quote-hints-{tag}-{}-{nanos}",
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
fn post_show_and_help_post_show_hint_hgy_read() -> TestResult {
    let home = isolated_home("post-show")?;
    for args in [
        vec!["post", "show", POST_ID],
        vec!["--json", "post", "show", POST_ID],
        vec!["help", "post", "show"],
        vec!["--json", "help", "post", "show"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("hgy read <pst_id>") && hint.contains("--tree"),
            "hint for {args:?} must point to `hgy read <pst_id>`: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn help_quote_and_top_level_quote_hint_rfq_and_social_quote() -> TestResult {
    let home = isolated_home("quote")?;
    for args in [
        vec!["help", "quote"],
        vec!["--json", "help", "quote"],
        vec!["quote"],
        vec!["--json", "quote"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("hgy rfq quote")
                && hint.contains("hgy social quote")
                && hint.contains("hgy social quotes"),
            "hint for {args:?} must point to `hgy rfq quote` and `hgy social quote`: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
