//! F35: `hgy guide <arg>` (for example `hgy guide topics` or `hgy guide dm`) keeps exit 2
//! (`INVALID_INPUT`) with no new subcommands, and emits an actionable hint explaining that
//! `hgy guide` prints the full agent guide with no topic arguments and pointing to `hgy guide`,
//! `hgy docs`, and `hgy help <command>`.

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
        "hgy-guide-topics-f35-{tag}-{}-{nanos}",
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
fn guide_positional_topic_guesses_refuse_with_clear_hint_and_exit_two() -> TestResult {
    let home = isolated_home("f35")?;

    for args in [
        &["guide", "topics"][..],
        &["guide", "topics", "--json"][..],
        &["guide", "dm"][..],
        &["guide", "list"][..],
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "args={args:?} err={err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("hgy guide")
                && hint.contains("hgy docs")
                && hint.contains("hgy help <command>"),
            "args={args:?} expected guide/docs/help pointers in hint: {err}"
        );
    }

    // Bare `hgy guide` still prints the full guide and exits 0.
    let ok = run_hgy(&home, &["guide"])?;
    assert_eq!(ok.status.code(), Some(0));
    let stdout = String::from_utf8(ok.stdout)?;
    assert!(
        stdout.contains("Hyperground") || stdout.contains("hgy"),
        "expected guide text on stdout"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
