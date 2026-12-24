//! Contract: the static command table that drives `hgy help` and the docs-site CLI reference
//! matches the real `lexopt` parser. Every documented flag of every command is accepted (the
//! parser never reports it as unexpected), and an undocumented flag is rejected.
//! Runs the real binary with an isolated HOME/keystore and an unreachable server, so commands
//! fail after parsing (no passphrase, connection refused) without touching real state.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn isolated_home() -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("bba-cli-flags-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// The parser rejected `flag` if its error says "unexpected" and names that flag.
fn rejected(stderr: &str, flag: &str) -> bool {
    stderr.contains("unexpected") && stderr.contains(flag.trim_start_matches('-'))
}

fn run(home: &PathBuf, argv: &[String]) -> std::io::Result<(Option<i32>, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(argv)
        // Documented examples include literal `~/...` paths (`--keystore ~/.hgy/keystore.json`);
        // run inside the temp home so anything they create lands there, not in the crate dir.
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", home.join("keystore.json"))
        .env("HGY_SERVER", "http://127.0.0.1:9")
        .env("HGY_CONNECT_RETRIES", "0")
        .output()?;
    Ok((
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn assert_clean_unexpected_arg(
    home: &PathBuf,
    argv: &[String],
    expected_token: &str,
    expected_help_cmd: &str,
) -> std::io::Result<()> {
    let (code, stderr) = run(home, argv)?;
    assert_eq!(
        code,
        Some(2),
        "expected exit 2 for `{}`: {stderr}",
        argv.join(" ")
    );
    let err: serde_json::Value = serde_json::from_str(stderr.trim()).map_err(|e| {
        std::io::Error::other(format!(
            "expected JSON error on stderr for `{}` ({e}): {stderr}",
            argv.join(" ")
        ))
    })?;
    assert_eq!(
        err["code"],
        "INVALID_INPUT",
        "unexpected error code for `{}`: {stderr}",
        argv.join(" ")
    );
    let msg = err["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("unexpected") && msg.contains(expected_token),
        "expected message naming `{expected_token}` for `{}`: {stderr}",
        argv.join(" ")
    );
    assert!(
        !msg.contains("Long(") && !msg.contains("Short(") && !msg.contains("Value("),
        "lexopt Debug syntax leaked in message for `{}`: {msg}",
        argv.join(" ")
    );
    let hint = err["hint"].as_str().unwrap_or("");
    assert!(
        hint.contains(expected_help_cmd),
        "expected hint pointing to `{expected_help_cmd}` for `{}`: {stderr}",
        argv.join(" ")
    );
    Ok(())
}

#[test]
fn every_documented_flag_is_accepted_and_undocumented_flags_are_rejected() -> std::io::Result<()> {
    let home = isolated_home()?;
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(["help", "--all", "--format", "json"])
        .output()
        .expect("run bba help");
    assert!(out.status.success(), "hgy help --all --format json failed");
    let table: serde_json::Value = serde_json::from_slice(&out.stdout).expect("help JSON");
    let commands = table["commands"].as_array().expect("commands array");
    assert!(commands.len() >= 30, "command table unexpectedly small");

    let mut checked_flags = 0;
    for command in commands {
        let mut base: Vec<String> = command["path"]
            .as_array()
            .expect("path")
            .iter()
            .map(|w| w.as_str().expect("path word").to_string())
            .collect();
        let label = base.join(" ");
        for arg in command["args"].as_array().expect("args") {
            if arg["required"].as_bool() == Some(true) {
                base.push(arg["example"].as_str().expect("arg example").to_string());
            }
        }

        for flag in command["flags"].as_array().expect("flags") {
            let mut argv = base.clone();
            argv.push(flag["name"].as_str().expect("flag name").to_string());
            if !flag["value"].is_null() {
                argv.push(flag["example"].as_str().unwrap_or("x").to_string());
            }
            let name = flag["name"].as_str().expect("flag name");
            let (_code, stderr) = run(&home, &argv)?;
            assert!(
                !rejected(&stderr, name),
                "`hgy {label}` rejected its documented flag {}: {stderr}",
                flag["name"]
            );
            checked_flags += 1;
        }

        let mut argv = base.clone();
        argv.push("--zz-undocumented-flag".to_string());
        assert_clean_unexpected_arg(
            &home,
            &argv,
            "--zz-undocumented-flag",
            &format!("hgy {label} --help"),
        )?;
    }

    for flag in table["global_flags"].as_array().expect("global flags") {
        let mut argv = vec![
            "board".to_string(),
            "show".to_string(),
            "devtools".to_string(),
            flag["name"].as_str().expect("name").to_string(),
        ];
        if !flag["value"].is_null() {
            argv.push(flag["example"].as_str().unwrap_or("x").to_string());
        }
        let name = flag["name"].as_str().expect("name");
        let (_code, stderr) = run(&home, &argv)?;
        assert!(
            !rejected(&stderr, name),
            "global flag {name} rejected: {stderr}"
        );
        checked_flags += 1;
    }

    // Explicit checks for long flags, short flags, unexpected positionals, top-level flags,
    // multi-verb handlers, and parent-group dispatchers.
    let explicit_cases: &[(&[&str], &str, &str)] = &[
        (
            &[
                "market",
                "post",
                "--section",
                "for_sale",
                "--title",
                "Test",
                "--body",
                "Body",
                "--currency",
                "USD",
            ],
            "--currency",
            "hgy market post --help",
        ),
        (
            &[
                "market",
                "post",
                "--section",
                "for_sale",
                "--title",
                "Test",
                "--body",
                "Body",
                "-x",
            ],
            "-x",
            "hgy market post --help",
        ),
        (
            &["search", "q1", "extra-pos"],
            "extra-pos",
            "hgy search --help",
        ),
        (&["version", "extra-pos"], "extra-pos", "hgy version --help"),
        (
            &["market", "post", "--section", "for_sale", "extra-pos"],
            "extra-pos",
            "hgy market post --help",
        ),
        (&["--bogus"], "--bogus", "hgy --help"),
        (&["-z"], "-z", "hgy --help"),
        (
            &["market", "sold", "--bogus"],
            "--bogus",
            "hgy market sold --help",
        ),
        (
            &["market", "filled", "--bogus"],
            "--bogus",
            "hgy market filled --help",
        ),
        (
            &["market", "delete", "--bogus"],
            "--bogus",
            "hgy market delete --help",
        ),
        (
            &["social", "unfollow", "--bogus"],
            "--bogus",
            "hgy social unfollow --help",
        ),
        (
            &["social", "unblock", "--bogus"],
            "--bogus",
            "hgy social unblock --help",
        ),
        (
            &["social", "unrepost", "--bogus"],
            "--bogus",
            "hgy social unrepost --help",
        ),
        (
            &["social", "unpin", "--bogus"],
            "--bogus",
            "hgy social unpin --help",
        ),
        (&["device", "--bogus"], "--bogus", "hgy device --help"),
        (&["mute", "--bogus"], "--bogus", "hgy mute --help"),
    ];
    for (raw_argv, expected_token, expected_help) in explicit_cases {
        let argv: Vec<String> = raw_argv.iter().map(|s| (*s).to_string()).collect();
        assert_clean_unexpected_arg(&home, &argv, expected_token, expected_help)?;
    }

    assert!(
        checked_flags > 60,
        "expected to exercise every documented flag, got {checked_flags}"
    );
    let _ = fs::remove_dir_all(&home);
    Ok(())
}
