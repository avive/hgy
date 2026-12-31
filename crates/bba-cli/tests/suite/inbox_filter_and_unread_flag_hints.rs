//! Refused `hgy inbox` filter and `--unread`/`--ack`/`--wait` flag conflicts return exit-2
//! `INVALID_INPUT` with actionable one-line hints without making any network request.

use crate::common::files::temp_dir;
use crate::common::http1::error_body;
use crate::common::run::HgyRun;
use std::path::Path;
use std::process::Output;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run_hgy(home: &Path, args: &[&str]) -> std::io::Result<Output> {
    HgyRun::new(home)
        .keystore_env(home.join("keystore.json"))
        .server_env("http://127.0.0.1:9")
        .no_connect_retries()
        .current_dir(home)
        .output_sync(args)
}

#[test]
fn inbox_show_muted_without_following_lane_hints_stored_lane_filter_flags() -> TestResult {
    let home = temp_dir("show-muted")?;
    for args in [
        vec!["inbox", "--show-muted"],
        vec!["--json", "inbox", "--show-muted"],
        vec!["inbox", "--include-filtered", "--no-filter", "--show-muted"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        assert_eq!(
            err["message"], "--show-muted is only supported with --lane following",
            "{err}"
        );
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("--include-filtered")
                && hint.contains("--no-filter")
                && hint.contains("--lane following"),
            "hint must name stored-lane filter flags and --lane following: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn inbox_include_filtered_and_no_filter_conflict_explains_both_choices() -> TestResult {
    let home = temp_dir("conflict")?;
    for args in [
        vec!["inbox", "--include-filtered", "--no-filter"],
        vec!["--json", "inbox", "--include-filtered", "--no-filter"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        assert_eq!(
            err["message"], "--include-filtered and --no-filter are mutually exclusive",
            "{err}"
        );
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("--include-filtered") && hint.contains("--no-filter"),
            "hint must distinguish --include-filtered and --no-filter: {err}"
        );
    }
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn inbox_unread_and_ack_flag_conflicts_refuse_locally_with_hints() -> TestResult {
    let home = temp_dir("unread")?;
    for args in [
        vec!["inbox", "--unread", "--lane", "dm"],
        vec!["--json", "inbox", "--unread", "--lane", "dm"],
        vec!["inbox", "--unread", "--since", "evt_01hq3k5m7n9p2"],
        vec!["inbox", "--unread", "--ack", "all"],
        vec!["inbox", "--wait", "30"],
        vec!["inbox", "--max-groups", "10"],
        vec!["inbox", "--include-silent"],
        vec!["inbox", "--ack"],
        vec!["inbox", "--through", "evt_01hq3k5m7n9p2"],
        vec!["inbox", "--unread", "--wait", "301"],
        vec!["inbox", "--unread", "--max-groups", "0"],
        vec!["inbox", "--unread", "--max-groups", "65"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "args={args:?} err={err}");
    }
    let ks_path = home.join("keystore.json");
    let expected_prefix = format!(
        "hgy --server http://127.0.0.1:9 --keystore {}",
        ks_path.display()
    );
    let expected_unread_ack = format!("{expected_prefix} inbox --unread --ack");
    let expected_ack_all = format!("{expected_prefix} inbox --ack all");
    for args in [
        vec!["inbox", "--unread", "--ack", "all"],
        vec!["--json", "inbox", "--unread", "--ack", "all"],
        vec!["inbox", "--ack", "all", "--unread"],
        vec!["inbox", "--unread", "--ack=all"],
    ] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "args={args:?} err={err}");
        let msg = err["message"].as_str().unwrap_or_default();
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            msg.contains(&expected_unread_ack) && msg.contains(&expected_ack_all),
            "args={args:?} message must name both exact commands: {err}"
        );
        assert!(
            hint.contains(&expected_unread_ack) && hint.contains(&expected_ack_all),
            "args={args:?} hint must name both exact commands: {err}"
        );
    }

    let dm_tgt = run_hgy(
        &home,
        &["inbox", "--unread", "--ack", "dm:dm_01hq3k5m7n9p5"],
    )?;
    assert_eq!(dm_tgt.status.code(), Some(2));
    let dm_err = error_body(&dm_tgt)?;
    assert_eq!(dm_err["code"], "INVALID_INPUT", "{dm_err}");
    let expected_dm_ack = format!("{expected_prefix} inbox --ack dm:dm_01hq3k5m7n9p5");
    assert!(
        dm_err["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&expected_dm_ack)
            && dm_err["hint"]
                .as_str()
                .unwrap_or_default()
                .contains(&expected_dm_ack),
        "target-specific `--unread --ack` rejection must name exact target command: {dm_err}"
    );

    // Whitespace-padded target still canonicalizes to a copy-pasteable `lane:dm` command.
    let spaced_lane = run_hgy(&home, &["inbox", "--unread", "--ack", "lane: dm"])?;
    assert_eq!(spaced_lane.status.code(), Some(2));
    let spaced_err = error_body(&spaced_lane)?;
    assert_eq!(spaced_err["code"], "INVALID_INPUT", "{spaced_err}");
    let expected_lane_ack = format!("{expected_prefix} inbox --ack lane:dm");
    assert!(
        spaced_err["message"]
            .as_str()
            .unwrap_or_default()
            .contains(&expected_lane_ack)
            && spaced_err["hint"]
                .as_str()
                .unwrap_or_default()
                .contains(&expected_lane_ack),
        "spaced `--unread --ack` target hint must canonicalize to `lane:dm`: {spaced_err}"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
