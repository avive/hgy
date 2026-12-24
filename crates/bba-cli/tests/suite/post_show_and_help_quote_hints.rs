//! Refused `hgy post show <id>` / `hgy help post show` and `hgy help quote` / `hgy quote` guesses
//! return exit-2 `INVALID_INPUT` with one-line hints pointing to `hgy read <pst_id>` and
//! `hgy rfq quote` / `hgy social quote`.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const POST_ID: &str = "pst_6h8msa7sm0000";

#[test]
fn post_show_and_help_post_show_hint_hgy_read() -> TestResult {
    let home = files::temp_dir("post-quote-hints-post-show")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);
    for args in [
        vec!["post", "show", POST_ID],
        vec!["--json", "post", "show", POST_ID],
        vec!["help", "post", "show"],
        vec!["--json", "help", "post", "show"],
    ] {
        let out = hgy.output_sync(&args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = http1::error_body(&out)?;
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
    let home = files::temp_dir("post-quote-hints-quote")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);
    for args in [
        vec!["help", "quote"],
        vec!["--json", "help", "quote"],
        vec!["quote"],
        vec!["--json", "quote"],
    ] {
        let out = hgy.output_sync(&args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = http1::error_body(&out)?;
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
