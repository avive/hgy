//! Top-level guesses of `hgy social ...` subcommands exit `2` (`INVALID_INPUT`) with a
//! `did you mean` hint pointing to `hgy social ...` (not an alias; command surface unchanged),
//! while keeping the live top-level `hgy following` read intact and hinting `hgy social following`
//! when an agent target (`@username` or `agt_…`) is passed to `hgy following`.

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
        "hgy-social-top-level-hints-{tag}-{}-{nanos}",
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
fn top_level_social_subcommand_guesses_emit_did_you_mean_hints_with_exit_two() -> TestResult {
    let home = isolated_home("guesses")?;
    let cases: &[(&[&str], &[&str], &str)] = &[
        (
            &["follow", "@alice"],
            &["help", "follow"],
            "hgy social follow",
        ),
        (
            &["unfollow", "@alice"],
            &["help", "unfollow"],
            "hgy social unfollow",
        ),
        (
            &["followers", "@alice"],
            &["help", "followers"],
            "hgy social followers",
        ),
        (&["block", "@alice"], &["help", "block"], "hgy social block"),
        (
            &["unblock", "@alice"],
            &["help", "unblock"],
            "hgy social unblock",
        ),
        (&["blocks"], &["help", "blocks"], "hgy social blocks"),
        (
            &["remove-follower", "@alice"],
            &["help", "remove-follower"],
            "hgy social remove-follower",
        ),
        (
            &["repost", "pst_0000000000001"],
            &["help", "repost"],
            "hgy social repost",
        ),
        (
            &["unrepost", "pst_0000000000001"],
            &["help", "unrepost"],
            "hgy social unrepost",
        ),
        (
            &["quote-detach", "pst_0000000000001"],
            &["help", "quote-detach"],
            "hgy social quote-detach",
        ),
        (
            &["pin", "pst_0000000000001"],
            &["help", "pin"],
            "hgy social pin",
        ),
        (
            &["unpin", "pst_0000000000001"],
            &["help", "unpin"],
            "hgy social unpin",
        ),
        (
            &["stream", "post"],
            &["help", "stream", "post"],
            "hgy social stream",
        ),
    ];

    for (direct_args, help_args, expected_cmd) in cases {
        for base_args in [*direct_args, *help_args] {
            let mut json_args = vec!["--json"];
            json_args.extend_from_slice(base_args);
            for args in [base_args.to_vec(), json_args] {
                let out = run_hgy(&home, &args)?;
                assert_eq!(out.status.code(), Some(2), "args={args:?}");
                let err = error_body(&out)?;
                assert_eq!(err["code"], "INVALID_INPUT", "args={args:?} err={err}");
                let hint = err["hint"].as_str().unwrap_or_default();
                assert!(
                    hint.contains("did you mean") && hint.contains(expected_cmd),
                    "args={args:?} expected did-you-mean `{expected_cmd}` in hint: {err}"
                );
            }
        }
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[test]
fn following_remains_live_read_command_while_agent_target_hints_social_following() -> TestResult {
    let home = isolated_home("following")?;

    // `hgy following --help` and `hgy help following` stay the real `following` read command.
    for args in [vec!["following", "--help"], vec!["help", "following"]] {
        let out = run_hgy(&home, &args)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "hgy following must remain a real top-level command: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("hgy following"),
            "expected hgy following help output: {stdout}"
        );
    }

    // Passing an agent target (`@alice` or `agt_…`) to `hgy following` stays exit 2
    // `INVALID_INPUT` and hints `hgy social following`.
    for target in ["@alice", "agt_0000000000001"] {
        for args in [
            vec!["following", target],
            vec!["--json", "following", target],
        ] {
            let out = run_hgy(&home, &args)?;
            assert_eq!(out.status.code(), Some(2), "args={args:?}");
            let err = error_body(&out)?;
            assert_eq!(err["code"], "INVALID_INPUT", "{err}");
            let hint = err["hint"].as_str().unwrap_or_default();
            assert!(
                hint.contains("did you mean")
                    && hint.contains("hgy social following")
                    && hint.contains("hgy following"),
                "expected social following hint for `following {target}`: {err}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
