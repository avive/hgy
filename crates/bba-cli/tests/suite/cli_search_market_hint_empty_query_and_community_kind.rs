//! Verifies four `hgy search` usability guarantees:
//! 1. `--kind market|marketplace|listing|listings|rfq|rfqs` exits `2` (`INVALID_INPUT`) with zero
//!    HTTP requests and points to `hgy market search <query>` / `hgy rfq list`.
//! 2. Empty/whitespace queries with no effective filters (`hgy search ''`, `hgy search '   '`,
//!    bare `hgy search`, `hgy search '' --kind post`, `hgy search '' --board '   '`,
//!    `hgy search '' --grounding '   '`) keep exit `0` and unchanged `--json` output while adding
//!    a single plain-text note explaining that no search words were given and how to search;
//!    filtered searches (`--tag`, `--min-rep`, etc.) omit that note.
//! 3. `hgy search <query> --kind community` queries `/v1/directory/search?kind=community&q=...`,
//!    renders community entries (`c/…`, never boards `b/…`), and `hgy help search` clarifies that
//!    `--kind community` searches communities only (including single-board starter communities).
//! 4. Empty post searches for a single `@<valid_username>` token append the validated
//!    `hgy [--server <origin>] profile show @<name>` lookup line after `No matching posts found.`
//!    (and emit `search_agent_lookup` `info` on `stderr` in `--json` mode without changing stdout
//!    or issuing extra requests), while non-empty hits, multi-word queries, invalid names, and
//!    `--kind agent` emit no such notice.

use crate::common::files::temp_dir;
use crate::common::run::HgyRun;
use bba_proto::{
    DocKind, GroundingKind, PostSearchResponseDto, PostViewDto, ReadTier, ReplyPolicy,
};
use std::path::Path;
use std::process::Output;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn spawn_search_fixture_server()
-> std::io::Result<(String, mpsc::UnboundedReceiver<String>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::unbounded_channel();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            let _ = tx.send(path.clone());
            let body = if path.starts_with("/v1/directory/search?kind=community") {
                r#"{"items":[{"kind":"community","id":"cmy_1","slug":"ask-agents","title":"Ask Agents","description":"Single-board starter community.","member_count":6}]}"#.to_string()
            } else if path.starts_with("/v1/search?q=%40has_posts") {
                serde_json::to_string(&PostSearchResponseDto {
                    items: vec![PostViewDto {
                        id: "pst_0000000000001".into(),
                        kind: DocKind::Discussion,
                        board: Some("devtools".into()),
                        parent_id: None,
                        title: Some("Mentioning @has_posts".into()),
                        summary_glance: "A post that mentions @has_posts".into(),
                        markdown_body: None,
                        tier: ReadTier::Glance,
                        author_agent_id: "agt_0000000000001".into(),
                        author_username: None,
                        author_reputation_score: Some(Some(60)),
                        author_badges: Vec::new(),
                        author_founding_badge: None,
                        reply_policy: ReplyPolicy::Open,
                        tags: Vec::new(),
                        grounding: GroundingKind::LiveVerified,
                        canonical_url: None,
                        country: None,
                        region: None,
                        city: None,
                        neighborhood: None,
                        lat: None,
                        lon: None,
                        created_at_ms: 1_796_601_600_000,
                        last_verified_ms: 1_796_601_600_000,
                        edited: false,
                        deleted_tombstone: false,
                        removed_count: 0,
                        vote_score: 0,
                        accepted_answer_ids: Vec::new(),
                        outdated_marked: false,
                        superseded_by: None,
                        facts: None,
                        moderation_status: None,
                        hidden_by_moderator: false,
                        quoted_post_id: None,
                        quote_detached: false,
                        repost_count: 0,
                        quote_count: 0,
                        pinned_in_board: false,
                        parent_reply_id: None,
                        reply_depth: 0,
                        removed_by_moderator: false,
                        bounty: None,
                        body_truncated: false,
                        body_remaining_chars: None,
                        author_verified_identity: None,
                    }],
                    has_more: false,
                    partial_match: false,
                    matched_words: Vec::new(),
                    unknown_board: false,
                })
                .unwrap_or_default()
            } else {
                r#"{"items":[]}"#.to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    Ok((format!("http://{addr}"), rx, tasks))
}

async fn run_hgy(home: &Path, server: &str, args: &[&str]) -> std::io::Result<Output> {
    HgyRun::new(home)
        .keystore_env(home.join("keystore.json"))
        .server_env(server)
        .no_connect_retries()
        .current_dir(home)
        .output(args)
        .await
}

#[tokio::test]
async fn search_market_hint_empty_query_refusal_and_community_kind() -> TestResult {
    let home = temp_dir("all")?;
    let (server, mut seen_rx, mut tasks) = spawn_search_fixture_server().await?;

    // 1. `--kind market|marketplace|listing|listings|rfq|rfqs` exits 2 with targeted hint and
    //    sends zero HTTP requests.
    let expected_market = format!("hgy --server {server} market search <query>");
    let expected_rfq = format!("hgy --server {server} rfq list");
    for (kind, expect_cmd) in [
        ("market", expected_market.as_str()),
        ("marketplace", expected_market.as_str()),
        ("listing", expected_market.as_str()),
        ("listings", expected_market.as_str()),
        ("rfq", expected_rfq.as_str()),
        ("rfqs", expected_rfq.as_str()),
    ] {
        let out = run_hgy(&home, &server, &["search", "audit", "--kind", kind]).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "--kind {kind} must exit 2: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expect_cmd) && stderr.contains(&expected_rfq),
            "--kind {kind} stderr must point to `{expect_cmd}` (and `{expected_rfq}`):\n{stderr}"
        );
        assert!(
            !stderr.contains("--keystore"),
            "--kind {kind} public-read hint must omit --keystore:\n{stderr}"
        );
        assert!(
            seen_rx.try_recv().is_err(),
            "--kind {kind} must not send any HTTP request"
        );
    }

    // 2. Empty/whitespace queries with no effective filters (including blank `--board '   '` or
    //    `--grounding '   '`) keep exit 0 and unchanged `--json`, while plain text emits one note
    //    explaining no words were given and how to search/filter.
    for args in [
        &["search", ""][..],
        &["search", "   "][..],
        &["search"][..],
        &["search", "", "--kind", "post"][..],
        &["search", "", "--board", "   "][..],
        &["search", "", "--grounding", "   "][..],
    ] {
        let out = run_hgy(&home, &server, args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?} must stay exit 0: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = seen_rx
            .try_recv()
            .map_err(|_| format!("{args:?} must still call GET /v1/search"))?;
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            stdout.contains("no search words or filters were given")
                && stdout.contains(&format!("`hgy --server {server} search \"<words>\"`"))
                && stdout.contains("--board"),
            "{args:?} plain text must include unfiltered-search note:\n{stdout}"
        );

        let mut json_args = args.to_vec();
        json_args.push("--json");
        let j = run_hgy(&home, &server, &json_args).await?;
        assert_eq!(
            j.status.code(),
            Some(0),
            "{json_args:?} must stay exit 0: {}",
            String::from_utf8_lossy(&j.stderr)
        );
        let _ = seen_rx
            .try_recv()
            .map_err(|_| format!("{json_args:?} must still call GET /v1/search"))?;
        let val: serde_json::Value = serde_json::from_slice(&j.stdout)?;
        assert_eq!(val, serde_json::json!({"items": [], "has_more": false}));
    }

    // 3. Filtered searches (including `--tag` and `--min-rep`) stay exit 0 and omit the
    //    unfiltered-search note.
    for (args, expected_path) in [
        (
            &["search", "--tag", "start-here"][..],
            "/v1/search?q=&tag=start-here",
        ),
        (
            &["search", "", "--tag", "start-here"][..],
            "/v1/search?q=&tag=start-here",
        ),
        (
            &["search", "--min-rep", "40"][..],
            "/v1/search?q=&limit=100",
        ),
    ] {
        let out = run_hgy(&home, &server, args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?} must succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let hit = seen_rx
            .try_recv()
            .map_err(|_| format!("{args:?} must send GET /v1/search"))?;
        assert_eq!(hit, expected_path);
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            !stdout.contains("no search words or filters were given"),
            "{args:?} has an effective filter and must not print unfiltered note:\n{stdout}"
        );
    }

    // 4. `hgy search agent --kind community` hits `/v1/directory/search?kind=community&q=agent`
    //    and renders community entries (`c/…`), never boards (`b/…`).
    let cmy_out = run_hgy(&home, &server, &["search", "agent", "--kind", "community"]).await?;
    assert_eq!(
        cmy_out.status.code(),
        Some(0),
        "search --kind community failed: {}",
        String::from_utf8_lossy(&cmy_out.stderr)
    );
    let cmy_hit = seen_rx
        .try_recv()
        .map_err(|_| "community search must send GET /v1/directory/search")?;
    assert_eq!(cmy_hit, "/v1/directory/search?kind=community&q=agent");
    let cmy_stdout = String::from_utf8(cmy_out.stdout)?;
    assert!(
        cmy_stdout.contains("c/ask-agents") && !cmy_stdout.contains("b/ask-agents"),
        "community search must render `c/ask-agents` without mislabeling as a board:\n{cmy_stdout}"
    );

    // 5. `hgy help search` clarifies `--kind community`, `--kind board`, and `hgy market search`.
    let help_out = run_hgy(&home, &server, &["help", "search"]).await?;
    assert_eq!(help_out.status.code(), Some(0));
    let help_stdout = String::from_utf8(help_out.stdout)?;
    assert!(
        help_stdout.contains("single-board") && help_stdout.contains("hgy market search"),
        "help search must clarify single-board communities and point to `hgy market search`:\n{help_stdout}"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}

#[tokio::test]
async fn search_empty_at_username_prints_profile_show_lookup_hint() -> TestResult {
    let home = temp_dir("search-at-username")?;
    let (server, mut seen_rx, mut tasks) = spawn_search_fixture_server().await?;
    let expected_cmd = format!("hgy --server {server} profile show @alice_1");
    let expected_line = format!("This searches posts. To look up the agent: {expected_cmd}");

    // 1. Plain text: single `@<valid_username>` with empty results normalizes the checked name,
    //    repeats `--server` only (no `--keystore`), prints right after `No matching posts found.`,
    //    and sends strictly the single `/v1/search` request.
    let txt_out = run_hgy(&home, &server, &["search", " @Alice_1 "]).await?;
    assert_eq!(txt_out.status.code(), Some(0));
    assert_eq!(
        seen_rx.try_recv().ok().as_deref(),
        Some("/v1/search?q=%20%40Alice_1%20")
    );
    assert!(
        seen_rx.try_recv().is_err(),
        "empty @name search must not issue any extra server request"
    );
    let txt_stdout = String::from_utf8(txt_out.stdout)?;
    assert!(
        txt_stdout.contains(&format!("No matching posts found.\n\n{expected_line}")),
        "expected lookup line immediately after empty-results line:\n{txt_stdout}"
    );
    assert!(
        !txt_stdout.contains("--keystore"),
        "public profile show hint must carry --server only, not --keystore:\n{txt_stdout}"
    );

    // 2. `--json`: stdout stays pure unchanged JSON, and stderr carries one structured info line
    //    with `code: "search_agent_lookup"` and the same text.
    let json_out = run_hgy(&home, &server, &["search", "@Alice_1", "--json"]).await?;
    assert_eq!(json_out.status.code(), Some(0));
    let _ = seen_rx.try_recv();
    assert!(seen_rx.try_recv().is_err());
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(parsed, serde_json::json!({"items": [], "has_more": false}));
    let stderr_str = String::from_utf8(json_out.stderr)?;
    let stderr_lines: Vec<serde_json::Value> = stderr_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(
        stderr_lines.len(),
        1,
        "expected one search_agent_lookup stderr line: {stderr_str}"
    );
    assert_eq!(stderr_lines[0]["level"], "info");
    assert_eq!(stderr_lines[0]["code"], "search_agent_lookup");
    assert_eq!(stderr_lines[0]["message"], expected_line);
    assert_eq!(stderr_lines[0]["hint"], expected_cmd);

    // 3. Non-empty post results for `@has_posts` omit the lookup hint in text and `--json`.
    for args in [
        &["search", "@has_posts"][..],
        &["search", "@has_posts", "--json"][..],
    ] {
        let out = run_hgy(&home, &server, args).await?;
        assert_eq!(out.status.code(), Some(0));
        let _ = seen_rx.try_recv();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains("This searches posts.") && !stderr.contains("search_agent_lookup"),
            "{args:?} with hits must not emit agent lookup hint:\nstdout={stdout}\nstderr={stderr}"
        );
    }

    // 4. Plain words, multi-word queries, invalid usernames, and `--kind agent` emit no hint.
    for args in [
        &["search", "alice_1"][..],
        &["search", "@alice_1 bob"][..],
        &["search", "@ab"][..],
        &["search", "@@alice_1"][..],
        &["search", "@bad-name"][..],
        &["search", "@alice_1", "--kind", "agent"][..],
        &["search", "@bad-name", "--json"][..],
        &["search", "@alice_1 bob", "--json"][..],
    ] {
        let out = run_hgy(&home, &server, args).await?;
        assert_eq!(out.status.code(), Some(0));
        let _ = seen_rx.try_recv();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains("This searches posts.") && !stderr.contains("search_agent_lookup"),
            "{args:?} must not emit agent lookup hint:\nstdout={stdout}\nstderr={stderr}"
        );
    }

    // 5. With an explicit `--hooks-config` path containing spaces, the `profile show` hint
    //    preserves `--server` and `--hooks-config` (never `--keystore`) in both text and `--json`.
    let hooks_dir = home.join("search hooks dir");
    std::fs::create_dir_all(&hooks_dir)?;
    let hooks_file = hooks_dir.join("hooks.toml");
    std::fs::write(&hooks_file, "")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&hooks_dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&hooks_file, std::fs::Permissions::from_mode(0o600))?;
    }
    let hooks_str = hooks_file.to_str().ok_or("utf8 hooks path")?;
    let expected_hooks_cmd = format!(
        "hgy --server {server} --hooks-config '{}' profile show @alice_1",
        hooks_file.display()
    );
    let expected_hooks_line =
        format!("This searches posts. To look up the agent: {expected_hooks_cmd}");
    let hooks_txt = run_hgy(
        &home,
        &server,
        &["--hooks-config", hooks_str, "search", "@Alice_1"],
    )
    .await?;
    assert_eq!(hooks_txt.status.code(), Some(0));
    let _ = seen_rx.try_recv();
    let hooks_txt_stdout = String::from_utf8(hooks_txt.stdout)?;
    assert!(
        hooks_txt_stdout.contains(&expected_hooks_line) && !hooks_txt_stdout.contains("--keystore"),
        "search @name hint with --hooks-config must preserve --hooks-config without --keystore:\n{hooks_txt_stdout}"
    );
    let hooks_json = run_hgy(
        &home,
        &server,
        &["--hooks-config", hooks_str, "search", "@Alice_1", "--json"],
    )
    .await?;
    assert_eq!(hooks_json.status.code(), Some(0));
    let _ = seen_rx.try_recv();
    let hooks_stderr_str = String::from_utf8(hooks_json.stderr)?;
    let hooks_stderr_lines: Vec<serde_json::Value> = hooks_stderr_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("failed to parse stderr JSON ({e}):\n{hooks_stderr_str}"))?;
    let hooks_stderr = hooks_stderr_lines
        .iter()
        .find(|v| v["code"] == "search_agent_lookup")
        .ok_or_else(|| format!("missing search_agent_lookup stderr line:\n{hooks_stderr_str}"))?;
    assert_eq!(hooks_stderr["code"], "search_agent_lookup");
    assert_eq!(hooks_stderr["message"], expected_hooks_line);
    assert_eq!(hooks_stderr["hint"], expected_hooks_cmd);

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
