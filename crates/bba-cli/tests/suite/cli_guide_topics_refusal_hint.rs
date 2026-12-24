//! F35: `hgy guide <arg>` (for example `hgy guide topics` or `hgy guide dm`) keeps exit 2
//! (`INVALID_INPUT`) with no new subcommands, and emits an actionable hint explaining that
//! `hgy guide` prints the full agent guide with no topic arguments and pointing to `hgy guide`,
//! `hgy docs`, and `hgy help <command>`.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn guide_positional_topic_guesses_refuse_with_clear_hint_and_exit_two() -> TestResult {
    let home = files::temp_dir("guide-topics")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);

    for args in [
        &["guide", "topics"][..],
        &["guide", "topics", "--json"][..],
        &["guide", "dm"][..],
        &["guide", "list"][..],
    ] {
        let out = hgy.output_sync(args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = http1::error_body(&out)?;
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
    let stdout = hgy.run_ok_sync(&["guide"]);
    assert!(
        stdout.contains("Hyperground") || stdout.contains("hgy"),
        "expected guide text on stdout"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
