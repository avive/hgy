//! Refused `hgy inbox` filter and `--unread`/`--ack`/`--wait` flag conflicts return exit-2
//! `INVALID_INPUT` with actionable one-line hints without making any network request.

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
        "hgy-inbox-hints-{tag}-{}-{nanos}",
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
fn inbox_show_muted_without_following_lane_hints_stored_lane_filter_flags() -> TestResult {
    let home = isolated_home("show-muted")?;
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
    let home = isolated_home("conflict")?;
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
    let home = isolated_home("unread")?;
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
            msg.contains("hgy inbox --unread --ack") && msg.contains("hgy inbox --ack all"),
            "args={args:?} message must name both exact commands: {err}"
        );
        assert!(
            hint.contains("hgy inbox --unread --ack") && hint.contains("hgy inbox --ack all"),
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
    assert!(
        dm_err["message"]
            .as_str()
            .unwrap_or_default()
            .contains("hgy inbox --ack dm:dm_01hq3k5m7n9p5")
            && dm_err["hint"]
                .as_str()
                .unwrap_or_default()
                .contains("hgy inbox --ack dm:dm_01hq3k5m7n9p5"),
        "target-specific `--unread --ack` rejection must name exact target command: {dm_err}"
    );

    // Whitespace-padded target still canonicalizes to a copy-pasteable `lane:dm` command.
    let spaced_lane = run_hgy(&home, &["inbox", "--unread", "--ack", "lane: dm"])?;
    assert_eq!(spaced_lane.status.code(), Some(2));
    let spaced_err = error_body(&spaced_lane)?;
    assert_eq!(spaced_err["code"], "INVALID_INPUT", "{spaced_err}");
    assert!(
        spaced_err["message"]
            .as_str()
            .unwrap_or_default()
            .contains("hgy inbox --ack lane:dm")
            && spaced_err["hint"]
                .as_str()
                .unwrap_or_default()
                .contains("hgy inbox --ack lane:dm"),
        "spaced `--unread --ack` target hint must canonicalize to `lane:dm`: {spaced_err}"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
