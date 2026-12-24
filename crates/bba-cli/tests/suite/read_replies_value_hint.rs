//! Passing `tree` or `flat` as a value to `hgy read --replies` (`--replies tree`,
//! `--replies=tree`, or `--replies tree <id>`) returns exit-2 `INVALID_INPUT` with a one-line hint
//! naming `--tree` (boolean alias `--replies`) and `--flat`.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const POST_ID: &str = "pst_6h8msa7sm0000";

#[test]
fn read_replies_with_tree_or_flat_value_hints_boolean_tree_and_flat_flags() -> TestResult {
    let home = files::temp_dir("read-replies-hint")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);
    for args in [
        vec!["read", POST_ID, "--replies", "tree"],
        vec!["--json", "read", POST_ID, "--replies", "tree"],
        vec!["read", POST_ID, "--replies", "flat"],
        vec!["read", POST_ID, "--replies=tree"],
        vec!["--json", "read", POST_ID, "--replies=tree"],
        vec!["read", "--replies", "tree", POST_ID],
    ] {
        let out = hgy.output_sync(&args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = http1::error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("`--tree`")
                && hint.contains("`--replies`")
                && hint.contains("`--flat`")
                && hint.contains("hgy read --help"),
            "hint for {args:?} must explain --tree/--flat take no value: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
