//! Verifies that extra non-group positional arguments (such as a message body passed
//! positionally instead of via `--body "<text>"`) exit `2` (`INVALID_INPUT`) with a clear
//! `unexpected argument "<first 40 chars>…"` message naming `--body "<text>"` on `group send`
//! and `group announce`, rather than misleadingly claiming a duplicate group ID.

use bba_crypto::random_bytes;
use bba_proto::{IdKind, format_typed_id};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::process::Command;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn temp_dir(tag: &str) -> TestResult<PathBuf> {
    let salt = random_bytes::<8>()?;
    let mut hex = String::with_capacity(16);
    for b in salt {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let dir = std::env::temp_dir().join(format!("hg-{tag}-{hex}"));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

async fn run_hgy(home: &Path, args: &[&str]) -> TestResult<std::process::Output> {
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(args)
        .output()
        .await?;
    Ok(out)
}

fn parse_stderr_err(out: &std::process::Output) -> TestResult<Value> {
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on usage error, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let err: Value = serde_json::from_slice(&out.stderr).map_err(|e| {
        format!(
            "expected JSON error line on stderr ({e}), got: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    Ok(err)
}

#[tokio::test]
async fn group_send_and_announce_positional_body_suggests_body_flag_and_exits_2() -> TestResult {
    let dir = temp_dir("grp-pos-body")?;
    let home = dir.join("home");
    fs::create_dir_all(&home)?;

    let grp_id = format_typed_id(IdKind::Channel, 0x101);
    let evt_id = format_typed_id(IdKind::Event, 0x202);

    // 1. Positional body on `group send` and `group announce` across flag/positional orders and
    //    both plain and `--json` output modes.
    for (cmd_path, args, expected_preview) in [
        (
            "group send",
            vec!["group", "send", &grp_id, "hello team"],
            "hello team",
        ),
        (
            "group send",
            vec!["--json", "group", "send", &grp_id, "hello team"],
            "hello team",
        ),
        (
            "group send",
            vec!["group", "send", "--group", &grp_id, "hello team"],
            "hello team",
        ),
        (
            "group send",
            vec!["group", "send", "hello team", "--group", &grp_id],
            "hello team",
        ),
        (
            "group send",
            vec!["group", "send", "hello team", &grp_id],
            "hello team",
        ),
        (
            "group announce",
            vec!["group", "announce", &grp_id, "hello everyone"],
            "hello everyone",
        ),
        (
            "group announce",
            vec![
                "--json",
                "group",
                "announce",
                "--group",
                &grp_id,
                "hello everyone",
            ],
            "hello everyone",
        ),
        (
            "group announce",
            vec!["group", "announce", "hello everyone", "--group", &grp_id],
            "hello everyone",
        ),
    ] {
        let out = run_hgy(&home, &args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_stderr_err(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{args:?}: {err}");
        let msg = err["message"].as_str().unwrap_or_default();
        assert_eq!(
            msg,
            format!(
                "unexpected argument \"{expected_preview}\": give the message with --body \"<text>\""
            ),
            "{args:?}: {err}"
        );
        assert!(
            !msg.contains("--body-file") && !msg.contains("specified more than once"),
            "{args:?} must not name nonexistent --body-file or duplicate group ID: {err}"
        );
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains(&format!("hgy {cmd_path} --help")),
            "{args:?} hint must point to `hgy {cmd_path} --help`: {err}"
        );
    }

    // 2. Arguments longer than 40 characters truncate cleanly at 40 chars + `…` (including
    //    multi-byte UTF-8 boundaries).
    let long_ascii = "1234567890123456789012345678901234567890EXTRA_TAIL";
    let expected_ascii_40 = "1234567890123456789012345678901234567890…";
    let long_utf8 = format!("{}résumé", "α".repeat(38));
    let expected_utf8_40 = format!("{}ré…", "α".repeat(38));
    for (cmd_sub, long_arg, expected_preview) in [
        ("send", long_ascii, expected_ascii_40),
        ("announce", long_utf8.as_str(), expected_utf8_40.as_str()),
    ] {
        let out = run_hgy(&home, &["group", cmd_sub, &grp_id, long_arg]).await?;
        assert_eq!(out.status.code(), Some(2));
        let err = parse_stderr_err(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT");
        assert_eq!(
            err["message"],
            format!(
                "unexpected argument \"{expected_preview}\": give the message with --body \"<text>\""
            )
        );
    }

    // 3. Negative controls:
    //    - When `--body` is already set on `group send`, an extra positional does not tell the
    //      user to give `--body` again.
    let body_already_set = run_hgy(
        &home,
        &["group", "send", &grp_id, "--body", "hi team", "stray_arg"],
    )
    .await?;
    assert_eq!(body_already_set.status.code(), Some(2));
    let body_err = parse_stderr_err(&body_already_set)?;
    assert_eq!(body_err["code"], "INVALID_INPUT");
    let body_msg = body_err["message"].as_str().unwrap_or_default();
    assert!(
        body_msg.contains("unexpected argument for group send: \"stray_arg\"")
            && !body_msg.contains("give the message with --body"),
        "expected plain unexpected-arg message when --body is already set: {body_err}"
    );

    //    - `group announce <grp_id> <evt_id>` points to `--notify-only <evt_id>`.
    let notify_hint = run_hgy(&home, &["group", "announce", &grp_id, &evt_id]).await?;
    assert_eq!(notify_hint.status.code(), Some(2));
    let notify_err = parse_stderr_err(&notify_hint)?;
    assert_eq!(notify_err["code"], "INVALID_INPUT");
    assert_eq!(
        notify_err["message"],
        format!("unexpected argument \"{evt_id}\"")
    );
    assert!(
        notify_err["hint"]
            .as_str()
            .is_some_and(|h| h.contains(&format!("--notify-only {evt_id}"))),
        "expected --notify-only hint for positional event ID: {notify_err}"
    );

    //    - Single-group commands that do not take `--body` (`group read`, `group topic ls`) report
    //      an unexpected argument without mentioning `--body` or duplicate group IDs.
    for args in [
        &["group", "read", &grp_id, "hello team"][..],
        &["group", "topic", "ls", &grp_id, "hello team"][..],
    ] {
        let out = run_hgy(&home, args).await?;
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = parse_stderr_err(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{args:?}: {err}");
        let msg = err["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("unexpected argument \"hello team\"")
                && !msg.contains("--body")
                && !msg.contains("specified more than once"),
            "{args:?}: {err}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
