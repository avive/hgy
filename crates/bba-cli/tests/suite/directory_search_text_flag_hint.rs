//! Refused `--text` / `--query` / `-q` guesses on `hgy directory search` return exit-2
//! `INVALID_INPUT` with a one-line hint explaining that the query is passed positionally.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn directory_search_text_flag_hints_positional_query() -> TestResult {
    let home = files::temp_dir("dir-text-hint")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);
    for flag in ["--text", "--query", "-q"] {
        for args in [
            vec!["directory", "search", flag, "baking"],
            vec!["--json", "directory", "search", flag, "baking"],
        ] {
            let out = hgy.output_sync(&args)?;
            assert_eq!(out.status.code(), Some(2), "args={args:?}");
            let err = http1::error_body(&out)?;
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
