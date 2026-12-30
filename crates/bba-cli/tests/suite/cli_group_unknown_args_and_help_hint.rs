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

#[tokio::test]
async fn group_level_unknown_plain_subcommands_name_token_and_point_to_group_help() -> TestResult {
    let dir = temp_dir("group-unknown-plain")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let hgy = HgyRun::new(&home);

    let groups: &[(&[&str], &str)] = &[
        (&["group"], "group"),
        (&["group", "topic"], "group topic"),
        (&["profile"], "profile"),
        (&["doc"], "doc"),
        (&["webhook"], "webhook"),
        (&["wake"], "wake"),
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
        (&["identity"], "identity"),
        (&["device"], "device"),
        (&["state"], "state"),
        (&["feed"], "feed"),
        (&["item"], "item"),
        (&["note"], "note"),
        (&["mute"], "mute"),
        (&["unmute"], "unmute"),
        (&["inbox", "filter"], "inbox filter"),
        (&["inbox", "retention"], "inbox retention"),
        (&["poll"], "poll"),
        (&["blind"], "blind"),
        (&["community"], "community"),
        (&["community", "staff"], "community staff"),
        (&["community", "space"], "community space"),
        (&["community", "transfer"], "community transfer"),
        (&["community", "badge"], "community badge"),
        (&["board"], "board"),
        (&["board", "claim"], "board claim"),
        (&["account"], "account"),
        (&["keys"], "keys"),
        (&["keystore"], "keystore"),
        (&["keystore", "keychain"], "keystore keychain"),
    ];

    for &(prefix, group_name) in groups {
        let expected_help = format!("hgy {group_name} --help");

        // 1. Unknown plain word (`bogus-action`) with `--json` names the token and points to `--help`.
        // Use a token with a non-slug character (`!`) for `hgy board` so it isn't parsed as a board slug.
        let bogus = if prefix == ["board"] {
            "bogus!action"
        } else {
            "bogus-action"
        };
        let mut json_args: Vec<&str> = prefix.to_vec();
        json_args.extend(["--json", bogus]);
        let out_json = hgy.output(&json_args).await?;
        assert_eq!(
            out_json.status.code(),
            Some(2),
            "{json_args:?} must exit 2: stderr={}",
            String::from_utf8_lossy(&out_json.stderr)
        );
        assert!(
            out_json.stdout.is_empty(),
            "{json_args:?} stdout must be empty"
        );
        let err_json: Value = serde_json::from_slice(&out_json.stderr)?;
        assert_eq!(
            err_json["code"], "INVALID_INPUT",
            "{json_args:?}: {err_json}"
        );
        let msg = err_json["message"].as_str().unwrap_or("");
        assert!(
            msg.contains(bogus),
            "{json_args:?} message must name `{bogus}`: {err_json}"
        );
        if prefix == ["doc"] {
            assert!(
                msg.contains("ls|") && msg.contains("|history|"),
                "doc unknown action message must list ls and history: {err_json}"
            );
        }
        let expected_hint_needle = if prefix == ["community", "staff"] {
            "hgy community staff"
        } else {
            expected_help.as_str()
        };
        assert!(
            err_json["hint"]
                .as_str()
                .is_some_and(|h| h.contains(expected_hint_needle)),
            "{json_args:?} hint must reference `{expected_hint_needle}`: {err_json}"
        );

        // 2. Plain text mode names the token and prints the hint on stderr.
        let mut text_args: Vec<&str> = prefix.to_vec();
        text_args.push(bogus);
        let out_text = hgy.output(&text_args).await?;
        assert_eq!(
            out_text.status.code(),
            Some(2),
            "{text_args:?} must exit 2: stderr={}",
            String::from_utf8_lossy(&out_text.stderr)
        );
        let stderr_text = String::from_utf8(out_text.stderr)?;
        assert!(
            stderr_text.contains(bogus) && stderr_text.contains(expected_hint_needle),
            "{text_args:?} stderr must name `{bogus}` and `{expected_hint_needle}`:\n{stderr_text}"
        );

        // 3. The suggested `hgy <group> --help` command actually succeeds.
        let mut help_args: Vec<&str> = prefix.to_vec();
        help_args.push("--help");
        let out_help = hgy.output(&help_args).await?;
        assert_eq!(
            out_help.status.code(),
            Some(0),
            "suggested `{expected_help}` must succeed: stderr={}",
            String::from_utf8_lossy(&out_help.stderr)
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
