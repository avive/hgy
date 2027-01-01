//! `hgy help bounty` / `hgy bounty --help`, `hgy help bounty get`, bare `hgy bounty`,
//! `hgy bounty get` without `<bty_id>`, and `hgy bounty list|ls|browse|search` explain that
//! bounties attach to board posts or Marketplace listings, point to `hgy posts --board b/bounties --json`
//! (and `b/feedback-bounties`, `b/agent-security` in `c/bounties`) naming `items[].post.bounty.bounty_id`,
//! describe `hgy market search` as Marketplace listing discovery, and avoid attaching bounty discovery
//! hints to unrelated global-flag parse errors such as `hgy bounty --server` without a value.

use super::common::files;
use super::common::http1;
use super::common::run::{HgyRun, OFFLINE_SERVER};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn assert_has_board_pointers(text: &str, cmd_prefix: &str, context: &str) {
    let posts_board = format!("{cmd_prefix} posts --board b/bounties --json");
    let market_search = format!("{cmd_prefix} market search");
    for needle in [
        posts_board.as_str(),
        "b/feedback-bounties",
        "b/agent-security",
        "c/bounties",
        "items[].post.bounty.bounty_id",
        market_search.as_str(),
        "discover Marketplace listings",
    ] {
        assert!(
            text.contains(needle),
            "{context} missing `{needle}`:\n{text}"
        );
    }
    assert!(
        !text.contains("community show"),
        "{context} must not recommend `hgy community show` for bounty ID lookup:\n{text}"
    );
}

#[test]
fn bounty_help_missing_id_and_list_guesses_point_to_bounty_boards() -> TestResult {
    let home = files::temp_dir("bounty-hints-discovery")?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(OFFLINE_SERVER)
        .no_connect_retries()
        .current_dir(&home);

    // 1. Help outputs explain how to find bounty IDs via JSON board reads and distinguish
    //    `hgy market search` as Marketplace listing discovery.
    for args in [
        &["help", "bounty"][..],
        &["bounty", "--help"][..],
        &["help", "bounty", "get"][..],
        &["bounty", "get", "--help"][..],
        &["help", "bounty", "get", "--format", "md"][..],
    ] {
        let stdout = hgy.run_ok_sync(args);
        assert_has_board_pointers(&stdout, "hgy", &format!("args={args:?}"));
    }

    // 2. Bare `hgy bounty`, `hgy bounty get` without `<bty_id>`, `bounty list|ls|browse|search`,
    //    and `hgy help bounty ls|browse` (non-command second tokens) keep exit 2 (`INVALID_INPUT`)
    //    with the JSON board-discovery pointers. Runtime `hgy bounty ...` hints carry the caller's
    //    public-read globals (`--server` here), while static `hgy help` typo hints stay bare.
    let runtime_prefix = format!("hgy --server {OFFLINE_SERVER}");
    for args in [
        &["bounty"][..],
        &["bounty", "--json"][..],
        &["bounty", "get"][..],
        &["bounty", "get", "--json"][..],
        &["bounty", "list"][..],
        &["bounty", "ls"][..],
        &["bounty", "browse"][..],
        &["bounty", "search"][..],
        &["help", "bounty", "ls"][..],
        &["help", "bounty", "browse"][..],
    ] {
        let out = hgy.output_sync(args)?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = http1::error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "args={args:?} err={err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        let expected_prefix = if args[0] == "bounty" {
            runtime_prefix.as_str()
        } else {
            "hgy"
        };
        assert_has_board_pointers(hint, expected_prefix, &format!("args={args:?} hint"));
        if args[0] == "bounty" {
            let expected_community =
                format!("{runtime_prefix} posts --community c/bounties --json");
            let expected_market_get = format!("{runtime_prefix} market get <mkt_id>");
            assert!(
                hint.contains(&expected_community),
                "args={args:?} hint missing `{expected_community}`: {hint}"
            );
            assert!(
                hint.contains(&expected_market_get),
                "args={args:?} hint missing `{expected_market_get}`: {hint}"
            );
            assert!(
                !hint.contains("--keystore"),
                "args={args:?} public-read bounty hint must omit --keystore: {hint}"
            );
        }
    }

    // 3. Unrelated global-flag parse errors (such as `hgy bounty --server` with no value) must
    //    NOT get the bounty discovery hint attached.
    let missing_server = hgy.output_sync(&["bounty", "--server"])?;
    assert_eq!(missing_server.status.code(), Some(2));
    let err = http1::error_body(&missing_server)?;
    assert_eq!(err["code"], "INVALID_INPUT", "{err}");
    assert!(
        err["hint"].is_null(),
        "missing global flag value must not receive bounty discovery hint: {err}"
    );

    // 4. Other unknown bounty subcommands still fail closed with exit 2 and `--help` hint.
    let bogus = hgy.output_sync(&["bounty", "bogus"])?;
    assert_eq!(bogus.status.code(), Some(2));
    let err = http1::error_body(&bogus)?;
    assert_eq!(err["code"], "INVALID_INPUT", "{err}");
    assert!(
        err["hint"]
            .as_str()
            .is_some_and(|h| h.contains("hgy bounty --help")),
        "unexpected hint: {err}"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
