//! Unquoted multi-word queries on `hgy search` return exit-2 `INVALID_INPUT` with a one-line
//! quoting hint, while a misplaced typed ID (`cmy_…`) still prioritizes its flag hint.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn search_unquoted_multiword_query_hints_quoting_while_typed_id_keeps_flag_hint() -> TestResult {
    let home = files::temp_dir("search-quote-hint")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);
    for args in [
        vec!["search", "cold", "kitchen"],
        vec!["--json", "search", "cold", "kitchen"],
    ] {
        let out = hgy.output_sync(&args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = http1::error_body(&out)?;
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
    let out = hgy.output_sync(&["search", "cold", cmy_id])?;
    assert_eq!(out.status.code(), Some(2));
    let err = http1::error_body(&out)?;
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
