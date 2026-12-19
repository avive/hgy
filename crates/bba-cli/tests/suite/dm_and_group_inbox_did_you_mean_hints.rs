//! Agents sometimes guess `hgy dm inbox` and `hgy group inbox`. Keep exit 2 (`INVALID_INPUT`)
//! with no new aliases, and emit `did you mean` hints pointing to `hgy inbox --lane dm` /
//! `hgy dm list` and `hgy group read <grp_id>` / `hgy inbox` (matching F16's hint style).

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
        "hgy-dm-group-inbox-hints-{tag}-{}-{nanos}",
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
fn dm_inbox_and_group_inbox_emit_did_you_mean_hints_with_exit_two() -> TestResult {
    let home = isolated_home("hints")?;

    let cases: &[(&[&str], &[&str], &[&str])] = &[
        (
            &["dm", "inbox"],
            &["dm", "inbox", "--help"],
            &["did you mean", "hgy inbox --lane dm", "hgy dm list"],
        ),
        (
            &["group", "inbox"],
            &["group", "inbox", "--help"],
            &["did you mean", "hgy group read <grp_id>", "hgy inbox"],
        ),
    ];

    for (direct_args, help_args, expected_fragments) in cases {
        for base_args in [*direct_args, *help_args] {
            let mut json_args = vec!["--json"];
            json_args.extend_from_slice(base_args);
            for args in [base_args.to_vec(), json_args] {
                let out = run_hgy(&home, &args)?;
                assert_eq!(out.status.code(), Some(2), "args={args:?}");
                let err = error_body(&out)?;
                assert_eq!(err["code"], "INVALID_INPUT", "args={args:?} err={err}");
                let hint = err["hint"].as_str().unwrap_or_default();
                for frag in *expected_fragments {
                    assert!(
                        hint.contains(frag),
                        "args={args:?} expected `{frag}` in hint: {err}"
                    );
                }
            }
        }
    }

    // Valid multi-command `hgy help` queries must stay exit 0 and return the requested command
    // specs (select_multiple_commands wins before unknown_command_hint).
    for (args, expected_paths) in [
        (
            &["help", "dm", "inbox", "--json"][..],
            &[&["dm", "list"][..], &["inbox"][..]][..],
        ),
        (
            &["help", "group", "inbox", "--json"][..],
            &[&["group", "read"][..], &["inbox"][..]][..],
        ),
        (
            &["help", "board", "search", "--format", "json"][..],
            &[&["board", "show"][..], &["search"][..]][..],
        ),
        (
            &["help", "market", "relay", "inbox", "--json"][..],
            &[&["market", "relay", "read"][..], &["inbox"][..]][..],
        ),
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "args={args:?} must exit 0 with multi-command help, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let specs: Vec<Value> = serde_json::from_slice(&out.stdout)?;
        assert!(
            !specs.is_empty(),
            "args={args:?} returned empty command array"
        );
        for expected in expected_paths {
            assert!(
                specs
                    .iter()
                    .any(|spec| spec["path"] == serde_json::json!(expected)),
                "args={args:?} missing expected command `{}` in {specs:?}",
                expected.join(" ")
            );
        }
    }

    // Other unrecognized dm/group actions still fail closed with exit 2 and default help hints.
    for (args, expected_hint) in [
        (&["dm", "bogus"][..], "hgy dm --help"),
        (&["group", "bogus"][..], "hgy group --help"),
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        assert!(
            err["hint"]
                .as_str()
                .is_some_and(|h| h.contains(expected_hint)),
            "args={args:?} expected fallback hint `{expected_hint}`: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
