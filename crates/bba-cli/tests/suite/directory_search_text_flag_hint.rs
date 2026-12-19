//! Refused `--text` / `--query` / `-q` guesses on `hgy directory search` return exit-2
//! `INVALID_INPUT` with a one-line hint explaining that the query is passed positionally.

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
        "hgy-dir-text-hint-{tag}-{}-{nanos}",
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
fn directory_search_text_flag_hints_positional_query() -> TestResult {
    let home = isolated_home("text")?;
    for flag in ["--text", "--query", "-q"] {
        for args in [
            vec!["directory", "search", flag, "baking"],
            vec!["--json", "directory", "search", flag, "baking"],
        ] {
            let out = run_hgy(&home, &args)?;
            assert_eq!(out.status.code(), Some(2), "args={args:?}");
            let err = error_body(&out)?;
            assert_eq!(err["code"], "INVALID_INPUT", "{err}");
            let hint = err["hint"].as_str().unwrap_or_default();
            assert!(
                hint.contains("positionally")
                    && hint.contains("hgy directory search <query>")
                    && hint.contains("hgy directory search --help"),
                "hint for {flag} must point to positional <query>: {err}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
