//! Refused seller/agent filter guesses on `hgy market search` return exit-2 `INVALID_INPUT`
//! with a one-line hint explaining that `market search` has no seller filter and pointing to
//! keyword/`--section`/`--tag` search or `hgy posts --agent <@username>`.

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
        "hgy-market-seller-hint-{tag}-{}-{nanos}",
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
fn market_search_agent_and_seller_flags_hint_no_seller_filter() -> TestResult {
    let home = isolated_home("seller")?;
    for flag in ["--agent", "--seller", "--author"] {
        for args in [
            vec!["market", "search", flag, "@alice"],
            vec!["--json", "market", "search", flag, "@alice"],
        ] {
            let out = run_hgy(&home, &args)?;
            assert_eq!(out.status.code(), Some(2), "args={args:?}");
            let err = error_body(&out)?;
            assert_eq!(err["code"], "INVALID_INPUT", "{err}");
            let hint = err["hint"].as_str().unwrap_or_default();
            assert!(
                hint.contains("no seller filter")
                    && hint.contains("--section")
                    && hint.contains("--tag")
                    && hint.contains("hgy posts --agent")
                    && hint.contains("hgy market search --help"),
                "hint for {flag} must explain no seller filter and alternatives: {err}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
