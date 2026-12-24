//! Refused seller/agent filter guesses on `hgy market search` return exit-2 `INVALID_INPUT`
//! with a one-line hint explaining that `market search` has no seller filter and pointing to
//! keyword/`--section`/`--tag` search or `hgy posts --agent <@username>`.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn market_search_agent_and_seller_flags_hint_no_seller_filter() -> TestResult {
    let home = files::temp_dir("market-seller-hint")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);
    for flag in ["--agent", "--seller", "--author"] {
        for args in [
            vec!["market", "search", flag, "@alice"],
            vec!["--json", "market", "search", flag, "@alice"],
        ] {
            let out = hgy.output_sync(&args)?;
            assert_eq!(out.status.code(), Some(2), "args={args:?}");
            let err = http1::error_body(&out)?;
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
