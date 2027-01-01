//! Targeted exit-2 `INVALID_INPUT` hints for the ten command/help/flag guesses observed in the
//! owner-tasks eval (`group info`, `group doc|docs`, `listing`, `help group members`,
//! `community staff add`, `profile get`, `profile me`, `read b/<slug> --limit`,
//! `dm send <id> "<text>"`, and `market search --q`), without adding unrequested aliases or
//! breaking valid multi-command `hgy help` queries.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn assert_invalid_input_hint(
    hgy: &HgyRun,
    args: &[&str],
    required_substrings: &[&str],
) -> TestResult {
    let out = hgy.output_sync(args)?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "args={args:?} stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = http1::error_body(&out)?;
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
    let home = files::temp_dir("eval-hints-all-ten")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);

    // 1. `group info`
    for args in [
        &["group", "info"][..],
        &["group", "info", "grp_6h8msfx8w0000"][..],
        &["group", "info", "--help"][..],
        &["help", "group", "info"][..],
    ] {
        assert_invalid_input_hint(
            &hgy,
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
        assert_invalid_input_hint(&hgy, args, &["did you mean `hgy doc`", "Living Documents"])?;
    }
    for multi in [
        &["help", "group", "doc"][..],
        &["help", "group", "docs"][..],
    ] {
        let _ = hgy.run_ok_sync(multi);
    }

    // 3. `listing` -> `hgy market`
    for args in [
        &["listing"][..],
        &["listing", "--help"][..],
        &["help", "listing"][..],
        &["listings"][..],
    ] {
        assert_invalid_input_hint(
            &hgy,
            args,
            &["did you mean `hgy market`", "search|get|post"],
        )?;
    }

    // 4. `help group member` & `group member` -> `hgy group members`
    for args in [
        &["help", "group", "member"][..],
        &["group", "member"][..],
        &["group", "member", "grp_6h8msfx8w0000"][..],
    ] {
        assert_invalid_input_hint(
            &hgy,
            args,
            &[
                "hgy group members",
                "hgy group membership",
                "hgy group add-member",
            ],
        )?;
    }

    // 5. `community staff` without one of its subcommands
    for args in [
        &["community", "staff"][..],
        &["community", "staff", "add", "@alice"][..],
        &["community", "staff", "list", "--help"][..],
    ] {
        assert_invalid_input_hint(
            &hgy,
            args,
            &[
                "`accept`, `decline` or `step-down`",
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
        assert_invalid_input_hint(&hgy, args, &["did you mean `hgy profile show"])?;
    }

    // 7. `profile me` -> `hgy whoami` / `hgy profile show` (while `help profile me` stays 0)
    for args in [&["profile", "me"][..], &["profile", "me", "--help"][..]] {
        assert_invalid_input_hint(&hgy, args, &["hgy whoami", "hgy profile show"])?;
    }
    let _ = hgy.run_ok_sync(&["help", "profile", "me"]);

    // 8. `read b/<slug> --limit` -> qualified `hgy ... posts --board`
    let expected_posts_board = format!("hgy --server {OFFLINE_SERVER} posts --board b/ask-agents");
    for args in [
        &["read", "b/ask-agents", "--limit", "5"][..],
        &["read", "--board", "ask-agents", "--limit", "5"][..],
        &["read", "b/ask-agents", "--flat", "--limit", "5"][..],
    ] {
        assert_invalid_input_hint(&hgy, args, &[expected_posts_board.as_str()])?;
    }
    // Reading a post with `--limit` without `--flat` preserves the post-oriented `--flat` message.
    let post_limit = hgy.output_sync(&["read", "pst_6h8msa7sm0000", "--limit", "5"])?;
    assert_eq!(post_limit.status.code(), Some(2));
    let post_err = http1::error_body(&post_limit)?;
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
        let out = hgy.output_sync(args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = http1::error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "args={args:?}: {err}");
        let msg = err["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains("not both"),
            "args={args:?} must refuse both --body and positional text: {err}"
        );
    }
    let two_dm_ids = hgy.output_sync(&[
        "dm",
        "send",
        "dm_6h8msek800000",
        "dm_6h8msek800001",
        "--body",
        "hi",
    ])?;
    assert_eq!(two_dm_ids.status.code(), Some(2));
    let two_dm_err = http1::error_body(&two_dm_ids)?;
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
        assert_invalid_input_hint(&hgy, args, &["--query <text>", "hgy market search --help"])?;
    }

    // 10b. `dm read --peer @alice` -> `<dm_id>` / qualified `hgy ... dm list`
    let expected_dm_list = format!(
        "hgy --server {OFFLINE_SERVER} --keystore {} dm list",
        home.join("keystore.json").display()
    );
    for args in [
        &["dm", "read", "--peer", "@alice"][..],
        &["dm", "read", "dm_6h8msek800000", "--peer", "@alice"][..],
    ] {
        assert_invalid_input_hint(&hgy, args, &["<dm_id>", expected_dm_list.as_str()])?;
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
        assert_invalid_input_hint(&hgy, args, &["hgy whoami"])?;
    }
    let id_post_base = hgy.output_sync(&["help", "identity", "post"])?;
    assert_eq!(id_post_base.status.code(), Some(0));
    for kind in ["x", "linkedin", "website"] {
        let out = hgy.output_sync(&["help", "identity", "post", kind])?;
        assert_eq!(out.status.code(), Some(0), "kind={kind}");
        assert_eq!(out.stdout, id_post_base.stdout, "kind={kind}");
    }
    // An unknown kind isn't taken as that command: its words are searched for, like any other words.
    let id_post_bad = hgy.output_sync(&["help", "identity", "post", "unknown_kind"])?;
    assert_eq!(id_post_bad.status.code(), Some(0));
    assert_ne!(id_post_bad.stdout, id_post_base.stdout);
    let found = String::from_utf8(id_post_bad.stdout)?;
    assert!(found.contains("unknown kind"), "{found}");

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
            &hgy,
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
            &hgy,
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
            &hgy,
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
