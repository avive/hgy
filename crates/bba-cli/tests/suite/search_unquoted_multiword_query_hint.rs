//! Unquoted multi-word queries on `hgy search` return exit-2 `INVALID_INPUT` with a one-line
//! quoting hint, while a misplaced typed ID (`cmy_…`) still prioritizes its flag hint.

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
        "hgy-search-quote-hint-{tag}-{}-{nanos}",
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
fn search_unquoted_multiword_query_hints_quoting_while_typed_id_keeps_flag_hint() -> TestResult {
    let home = isolated_home("multiword")?;
    for args in [
        vec!["search", "cold", "kitchen"],
        vec!["--json", "search", "cold", "kitchen"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("quote multi-word search queries")
                && hint.contains("hgy search \"cold kitchen\"")
                && hint.contains("hgy search --help"),
            "hint must tell caller to quote multi-word query: {err}"
        );
    }

    // Positive control: a misplaced canonical community ID still keeps its `--community` flag hint.
    let cmy_id = "cmy_6h8msa7sm0000";
    let out = run_hgy(&home, &["search", "cold", cmy_id])?;
    assert_eq!(out.status.code(), Some(2));
    let err = error_body(&out)?;
    assert_eq!(err["code"], "INVALID_INPUT", "{err}");
    let hint = err["hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains(&format!(
            "`hgy search` takes this ID as `--community {cmy_id}`"
        )),
        "misplaced typed ID must still get its flag hint before the quoting hint: {err}"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
