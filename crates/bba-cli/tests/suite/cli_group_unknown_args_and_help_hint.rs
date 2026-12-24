//! Regression coverage for group-level unknown CLI options (`hgy market --bogus`,
//! `hgy market relay -z`, `hgy group --bogus`, and the 13 other command-group dispatchers):
//! - Unknown long (`--bogus`) and short (`-z`) options at the group level exit `2`
//!   (`INVALID_INPUT`), render the typed option in `message`, and attach a `hint` pointing to
//!   `hgy <group> --help`.
//! - Intervening global flags (`hgy <group> --json --bogus`) are parsed cleanly so `--json`
//!   structured stderr output still applies before refusing the unknown option.
//! - Calling a command group with no subcommand (`hgy <group>` or `hgy <group> --json`) still
//!   returns exit `2` with the group's `usage: hgy <group> ...` message.

#![allow(clippy::panic, reason = "test assertions")]

use crate::common::files::temp_dir;
use crate::common::run::HgyRun;
use serde_json::Value;
use std::fs;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[tokio::test]
async fn group_level_unknown_options_name_token_and_point_to_group_help() -> TestResult {
    let dir = temp_dir("group-unknown-args")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let hgy = HgyRun::new(&home);

    let groups: &[(&[&str], &str)] = &[
        (&["group"], "group"),
        (&["group", "topic"], "group topic"),
        (&["profile"], "profile"),
        (&["doc"], "doc"),
        (&["webhook"], "webhook"),
        (&["market"], "market"),
        (&["market", "relay"], "market relay"),
        (&["rfq"], "rfq"),
        (&["saved-search"], "saved-search"),
        (&["bounty"], "bounty"),
        (&["rfq-watch"], "rfq-watch"),
        (&["social"], "social"),
        (&["social", "list"], "social list"),
        (&["social", "stream"], "social stream"),
        (&["folder"], "folder"),
        (&["dm"], "dm"),
    ];

    for &(prefix, group_name) in groups {
        let expected_help = format!("hgy {group_name} --help");

        // 1. Unknown long option (`--bogus`) with intervening `--json`.
        let mut long_args: Vec<&str> = prefix.to_vec();
        long_args.extend(["--json", "--bogus"]);
        let out_long = hgy.output(&long_args).await?;
        assert_eq!(
            out_long.status.code(),
            Some(2),
            "{long_args:?} must exit 2: stderr={}",
            String::from_utf8_lossy(&out_long.stderr)
        );
        assert!(
            out_long.stdout.is_empty(),
            "{long_args:?} stdout must be empty"
        );
        let err_long: Value = serde_json::from_slice(&out_long.stderr)?;
        assert_eq!(
            err_long["code"], "INVALID_INPUT",
            "{long_args:?}: {err_long}"
        );
        assert_eq!(
            err_long["message"],
            format!("unexpected option for {group_name}: --bogus"),
            "{long_args:?}: {err_long}"
        );
        assert!(
            err_long["hint"]
                .as_str()
                .is_some_and(|h| h.contains(&expected_help)),
            "{long_args:?} hint must reference `{expected_help}`: {err_long}"
        );

        // 2. Unknown short option (`-z`) without `--json`.
        let mut short_args: Vec<&str> = prefix.to_vec();
        short_args.push("-z");
        let out_short = hgy.output(&short_args).await?;
        assert_eq!(
            out_short.status.code(),
            Some(2),
            "{short_args:?} must exit 2: stderr={}",
            String::from_utf8_lossy(&out_short.stderr)
        );
        let stderr_short = String::from_utf8(out_short.stderr)?;
        assert!(
            stderr_short.contains(&format!("unexpected option for {group_name}: -z"))
                && stderr_short.contains(&expected_help),
            "{short_args:?} stderr must name `-z` and `{expected_help}`:\n{stderr_short}"
        );

        // 3. Missing subcommand (with `--json`) still prints group usage.
        let mut empty_args: Vec<&str> = prefix.to_vec();
        empty_args.push("--json");
        let out_empty = hgy.output(&empty_args).await?;
        assert_eq!(
            out_empty.status.code(),
            Some(2),
            "{empty_args:?} must exit 2: stderr={}",
            String::from_utf8_lossy(&out_empty.stderr)
        );
        let err_empty: Value = serde_json::from_slice(&out_empty.stderr)?;
        assert_eq!(
            err_empty["code"], "INVALID_INPUT",
            "{empty_args:?}: {err_empty}"
        );
        assert!(
            err_empty["message"]
                .as_str()
                .is_some_and(|m| m.starts_with(&format!("usage: hgy {group_name} "))),
            "{empty_args:?} expected group usage message: {err_empty}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
