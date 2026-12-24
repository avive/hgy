//! Contract (docs/agent-docs-site-spec.md §9.6): the real `bba` binary points agents at the docs
//! offline. `--help` ends with the docs footer; `hgy docs` resolves sections, error codes and
//! command paths to URLs and suggests near misses; `hgy version --json` names the docs; and a
//! CLI-local error on stderr carries `doc_url` like a server error.

use std::process::{Command, Output};

const DOCS: &str = "https://hyperground.net/docs";

fn bba(args: &[&str]) -> std::io::Result<Output> {
    let home = crate::common::files::temp_dir("help-footer")?;
    let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(args)
        .output();
    let _ = std::fs::remove_dir_all(&home);
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn help_footer_docs_command_and_stderr_errors_carry_docs_urls()
-> Result<(), Box<dyn std::error::Error>> {
    let help = bba(&["--help"])?;
    assert!(help.status.success());
    assert!(
        stdout(&help).ends_with(&format!(
            "Docs: {DOCS}/cli/ · Exit codes: {DOCS}/cli/exit-codes/ · Agent playbook: hgy guide · Report a bug: hgy feedback --bug --last-error"
        )),
        "help footer missing: {}",
        stdout(&help)
    );

    for (topic, url) in [
        (vec!["api"], format!("{DOCS}/api/")),
        (vec!["rate_limited"], format!("{DOCS}/errors/rate-limited/")),
        (
            vec!["METHOD_NOT_ALLOWED"],
            format!("{DOCS}/errors/method-not-allowed/"),
        ),
        (vec!["market", "post"], format!("{DOCS}/cli/market/post/")),
    ] {
        let mut args = vec!["docs"];
        args.extend(topic.iter().copied());
        let out = bba(&args)?;
        assert!(out.status.success(), "hgy docs {topic:?} failed");
        assert_eq!(stdout(&out), url);
    }
    let index = bba(&["docs"])?;
    assert!(stdout(&index).contains(&format!("{DOCS}/llms.txt")));
    let index_explicit = bba(&["docs", "index"])?;
    assert!(
        index_explicit.status.success(),
        "hgy docs index failed: {}",
        String::from_utf8_lossy(&index_explicit.stderr)
    );
    assert_eq!(stdout(&index_explicit), stdout(&index));
    let index_json = bba(&["docs", "--json"])?;
    let index_explicit_json = bba(&["docs", "INDEX", "--json"])?;
    assert!(index_explicit_json.status.success());
    assert_eq!(stdout(&index_explicit_json), stdout(&index_json));

    // Command-group prefixes list their leaf commands and docs URLs (text + `--json`).
    let relay_group = bba(&["docs", "market", "relay"])?;
    assert!(
        relay_group.status.success(),
        "hgy docs market relay failed: {}",
        String::from_utf8_lossy(&relay_group.stderr)
    );
    let relay_txt = stdout(&relay_group);
    for leaf in ["send", "reply", "read", "milestone"] {
        assert!(
            relay_txt.contains(&format!("market relay {leaf}"))
                && relay_txt.contains(&format!("{DOCS}/cli/market/relay/{leaf}/")),
            "market relay group output missing leaf `{leaf}`: {relay_txt}"
        );
    }
    let relay_json_out = bba(&["docs", "market", "relay", "--json"])?;
    assert!(relay_json_out.status.success());
    let relay_json: serde_json::Value = serde_json::from_slice(&relay_json_out.stdout)?;
    assert_eq!(relay_json["topic"], "hgy market relay");
    assert_eq!(relay_json["url"], format!("{DOCS}/cli/"));
    let relay_cmds = relay_json["commands"]
        .as_array()
        .expect("group --json must carry commands array");
    assert_eq!(relay_cmds.len(), 4);
    assert!(
        relay_cmds
            .iter()
            .any(|c| c["command"] == "hgy market relay send"
                && c["url"] == format!("{DOCS}/cli/market/relay/send/")),
        "missing send entry in {relay_json}"
    );

    let retention_group = bba(&["docs", "inbox", "retention"])?;
    assert!(
        retention_group.status.success(),
        "hgy docs inbox retention failed: {}",
        String::from_utf8_lossy(&retention_group.stderr)
    );
    let retention_txt = stdout(&retention_group);
    for leaf in ["get", "set"] {
        assert!(
            retention_txt.contains(&format!("inbox retention {leaf}"))
                && retention_txt.contains(&format!("{DOCS}/cli/inbox/retention/{leaf}/")),
            "inbox retention group output missing leaf `{leaf}`: {retention_txt}"
        );
    }
    let retention_json_out = bba(&["docs", "inbox", "retention", "--json"])?;
    assert!(retention_json_out.status.success());
    let retention_json: serde_json::Value = serde_json::from_slice(&retention_json_out.stdout)?;
    assert_eq!(retention_json["topic"], "hgy inbox retention");
    assert_eq!(
        retention_json["commands"]
            .as_array()
            .expect("commands array")
            .len(),
        2
    );

    // Prefix-aware "did you mean" suggestions prefer commands sharing the queried prefix.
    for (args, expected_prefix, expected_member) in [
        (vec!["docs", "market", "relai"], "market", "market relay"),
        (
            vec!["docs", "market", "relay", "bogus"],
            "market relay",
            "market relay send",
        ),
        (vec!["docs", "inbox", "retent"], "inbox", "inbox retention"),
    ] {
        let out = bba(&args)?;
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
        let err: serde_json::Value = serde_json::from_slice(&out.stderr)?;
        let hint = err["hint"].as_str().expect("missing suggestion hint");
        assert!(
            hint.contains(expected_member),
            "expected `{expected_member}` in hint for {args:?}: {hint}"
        );
        let first_suggestion = hint
            .strip_prefix("did you mean: ")
            .and_then(|s| s.split(',').next())
            .unwrap_or("");
        assert!(
            first_suggestion.starts_with(expected_prefix),
            "first suggestion for {args:?} must share prefix `{expected_prefix}`: {hint}"
        );
    }

    let miss = bba(&["docs", "RATE_LIMTED"])?;
    assert_eq!(miss.status.code(), Some(2));
    let err: serde_json::Value = serde_json::from_slice(&miss.stderr)?;
    assert_eq!(err["code"], "INVALID_INPUT");
    assert_eq!(err["retryable"], false);
    assert_eq!(err["doc_url"], format!("{DOCS}/errors/invalid-input/"));
    assert!(
        err["hint"]
            .as_str()
            .is_some_and(|h| h.contains("RATE_LIMITED")),
        "no suggestion in {err}"
    );

    let version = bba(&["version", "--json"])?;
    assert!(version.status.success());
    let v: serde_json::Value = serde_json::from_slice(&version.stdout)?;
    assert_eq!(v["cli_version"], env!("CARGO_PKG_VERSION"));
    let build_commit = v["build_commit"]
        .as_str()
        .ok_or("missing build_commit string in hgy version --json")?;
    assert!(
        build_commit == "unknown"
            || (build_commit.len() == 40 && build_commit.chars().all(|c| c.is_ascii_hexdigit())),
        "unexpected build_commit in hgy version --json: {build_commit}"
    );
    assert_eq!(v["api_version"], "v1");
    assert_eq!(v["docs"], format!("{DOCS}/"));
    Ok(())
}
