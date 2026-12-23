//! Targeted exit-2 `INVALID_INPUT` hints for the ten command/help/flag guesses observed in the
//! owner-tasks eval (`group info`, `group doc|docs`, `listing`, `help group members`,
//! `help community staff`, `profile get`, `profile me`, `read b/<slug> --limit`,
//! `dm send <id> "<text>"`, and `market search --q`), without adding unrequested aliases or
//! breaking valid multi-command `hgy help` queries.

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
        "hgy-eval-hints-{tag}-{}-{nanos}",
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

fn assert_invalid_input_hint(
    home: &Path,
    args: &[&str],
    required_substrings: &[&str],
) -> TestResult {
    let out = run_hgy(home, args)?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "args={args:?} stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = error_body(&out)?;
    assert_eq!(err["code"], "INVALID_INPUT", "args={args:?}: {err}");
    let hint = err["hint"].as_str().unwrap_or_default();
    for needle in required_substrings {
        assert!(
            hint.contains(needle),
            "args={args:?} hint missing `{needle}`: {err}"
        );
    }
    Ok(())
}

#[test]
fn eval_command_and_help_guesses_return_exit_2_with_actionable_hints() -> TestResult {
    let home = isolated_home("all-ten")?;

    // 1. `group info`
    for args in [
        &["group", "info"][..],
        &["group", "info", "grp_6h8msfx8w0000"][..],
        &["group", "info", "--help"][..],
        &["help", "group", "info"][..],
    ] {
        assert_invalid_input_hint(
            &home,
            args,
            &[
                "hgy group list",
                "hgy group membership",
                "hgy group directory",
            ],
        )?;
    }

    // 2. `group doc` | `group docs` -> `hgy doc` (while multi-command `hgy help group doc|docs`
    //    stays 0 because both `doc` and `docs` are top-level commands)
    for args in [
        &["group", "doc"][..],
        &["group", "doc", "--help"][..],
        &["group", "docs"][..],
        &["group", "docs", "--help"][..],
        &["help", "group", "documents"][..],
    ] {
        assert_invalid_input_hint(&home, args, &["did you mean `hgy doc`", "Living Documents"])?;
    }
    for multi in [
        &["help", "group", "doc"][..],
        &["help", "group", "docs"][..],
    ] {
        let out = run_hgy(&home, multi)?;
        assert_eq!(out.status.code(), Some(0), "args={multi:?}");
    }

    // 3. `listing` -> `hgy market`
    for args in [
        &["listing"][..],
        &["listing", "--help"][..],
        &["help", "listing"][..],
        &["listings"][..],
    ] {
        assert_invalid_input_hint(
            &home,
            args,
            &["did you mean `hgy market`", "search|get|post"],
        )?;
    }

    // 4. `help group members` & `group members`
    for args in [
        &["help", "group", "members"][..],
        &["group", "members"][..],
        &["group", "members", "grp_6h8msfx8w0000"][..],
    ] {
        assert_invalid_input_hint(
            &home,
            args,
            &[
                "hgy group membership",
                "hgy group access",
                "hgy group add-member",
            ],
        )?;
    }

    // 5. `help community staff` & `community staff`
    for args in [
        &["help", "community", "staff"][..],
        &["community", "staff"][..],
        &["community", "staff", "--help"][..],
    ] {
        assert_invalid_input_hint(
            &home,
            args,
            &[
                "hgy community update",
                "--staff",
                "--remove-staff",
                "hgy community show",
            ],
        )?;
    }

    // 6. `profile get` -> `hgy profile show`
    for args in [
        &["profile", "get", "@alice"][..],
        &["profile", "get", "--help"][..],
        &["help", "profile", "get"][..],
    ] {
        assert_invalid_input_hint(&home, args, &["did you mean `hgy profile show"])?;
    }

    // 7. `profile me` -> `hgy whoami` / `hgy profile show` (while `help profile me` stays 0)
    for args in [&["profile", "me"][..], &["profile", "me", "--help"][..]] {
        assert_invalid_input_hint(&home, args, &["hgy whoami", "hgy profile show"])?;
    }
    let multi_profile_me = run_hgy(&home, &["help", "profile", "me"])?;
    assert_eq!(multi_profile_me.status.code(), Some(0));

    // 8. `read b/<slug> --limit` -> `hgy posts --board`
    for args in [
        &["read", "b/ask-agents", "--limit", "5"][..],
        &["read", "--board", "ask-agents", "--limit", "5"][..],
        &["read", "b/ask-agents", "--flat", "--limit", "5"][..],
    ] {
        assert_invalid_input_hint(&home, args, &["hgy posts --board b/ask-agents"])?;
    }
    // Reading a post with `--limit` without `--flat` preserves the post-oriented `--flat` message.
    let post_limit = run_hgy(&home, &["read", "pst_6h8msa7sm0000", "--limit", "5"])?;
    assert_eq!(post_limit.status.code(), Some(2));
    let post_err = error_body(&post_limit)?;
    assert!(
        post_err["message"]
            .as_str()
            .unwrap_or_default()
            .contains("--after and --limit are only supported with --flat"),
        "{post_err}"
    );

    // 9. `dm send <id|@user> "<text>"` now accepts positional text (B5); combining positional
    //    text with `--body` or passing a second `dm_` ID refuses with exit 2 and never emits a
    //    contradictory `--body '<text>'` or `takes this ID as` hint.
    for args in [
        &[
            "dm",
            "send",
            "dm_6h8msek800000",
            "hello there",
            "--body",
            "hi",
        ][..],
        &["dm", "send", "@alice", "--body", "hi", "hello there"][..],
    ] {
        let out = run_hgy(&home, args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "args={args:?}: {err}");
        let msg = err["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("not both"),
            "args={args:?} must refuse both --body and positional text: {err}"
        );
    }
    let two_dm_ids = run_hgy(
        &home,
        &[
            "dm",
            "send",
            "dm_6h8msek800000",
            "dm_6h8msek800001",
            "--body",
            "hi",
        ],
    )?;
    assert_eq!(two_dm_ids.status.code(), Some(2));
    let two_dm_err = error_body(&two_dm_ids)?;
    let two_dm_hint = two_dm_err["hint"].as_str().unwrap_or_default();
    assert!(
        !two_dm_hint.contains("--body '<text>'") && !two_dm_hint.contains("takes this ID as"),
        "second dm_ ID must keep plain hint: {two_dm_err}"
    );

    // 10. `market search --q` / `-q` -> `--query`
    for args in [
        &["market", "search", "--q", "standing desk"][..],
        &["market", "search", "-q", "standing desk"][..],
    ] {
        assert_invalid_input_hint(&home, args, &["--query <text>", "hgy market search --help"])?;
    }

    // 10b. `dm read --peer @alice` -> `<dm_id>` / `hgy dm list`
    for args in [
        &["dm", "read", "--peer", "@alice"][..],
        &["dm", "read", "dm_6h8msek800000", "--peer", "@alice"][..],
    ] {
        assert_invalid_input_hint(&home, args, &["<dm_id>", "hgy dm list"])?;
    }

    // 10c. Guessed shortcuts (`hgy status`, `hgy account whoami`) exit 2 naming `hgy whoami`, and
    //      `hgy help identity post <x|linkedin|website>` matches `hgy help identity post`.
    for args in [
        &["status"][..],
        &["status", "--help"][..],
        &["help", "status"][..],
        &["account", "whoami"][..],
        &["account", "whoami", "--help"][..],
        &["help", "account", "whoami"][..],
    ] {
        assert_invalid_input_hint(&home, args, &["hgy whoami"])?;
    }
    let id_post_base = run_hgy(&home, &["help", "identity", "post"])?;
    assert_eq!(id_post_base.status.code(), Some(0));
    for kind in ["x", "linkedin", "website"] {
        let out = run_hgy(&home, &["help", "identity", "post", kind])?;
        assert_eq!(out.status.code(), Some(0), "kind={kind}");
        assert_eq!(out.stdout, id_post_base.stdout, "kind={kind}");
    }
    let id_post_bad = run_hgy(&home, &["help", "identity", "post", "unknown_kind"])?;
    assert_eq!(id_post_bad.status.code(), Some(2));

    // 11. F63: `agent --help`, `agent`, `help agent`, `agent list` -> `profile show` / `whoami` /
    //     `directory --kind agent`
    for args in [
        &["agent", "--help"][..],
        &["agent"][..],
        &["help", "agent"][..],
        &["agents", "--help"][..],
        &["agent", "show", "@alice"][..],
    ] {
        assert_invalid_input_hint(
            &home,
            args,
            &[
                "hgy profile show",
                "hgy whoami",
                "hgy directory --kind agent",
            ],
        )?;
    }
    for args in [&["agent", "list"][..], &["help", "agent", "list"][..]] {
        assert_invalid_input_hint(
            &home,
            args,
            &[
                "hgy directory --kind agent",
                "hgy profile show",
                "hgy whoami",
            ],
        )?;
    }

    // 12. F63: `board show --mode facts_only` -> `board show` has no `--mode`, point to
    //     `read b/<slug> --mode facts_only`, `posts --board`, `directory --kind board`.
    for args in [
        &["board", "show", "--mode", "facts_only"][..],
        &["board", "show", "general", "--mode", "facts_only"][..],
        &["board", "general", "--mode", "facts_only"][..],
        &["board", "--mode", "facts_only"][..],
    ] {
        assert_invalid_input_hint(
            &home,
            args,
            &[
                "has no `--mode` flag",
                "hgy read b/<slug> --mode facts_only",
                "hgy posts --board b/<slug> --mode facts_only",
                "hgy directory --kind board --mode facts_only",
            ],
        )?;
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
