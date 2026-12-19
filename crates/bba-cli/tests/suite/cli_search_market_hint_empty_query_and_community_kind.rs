//! Verifies three `hgy search` usability guarantees:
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

use std::path::{Path, PathBuf};
use std::process::Output;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn isolated_home(tag: &str) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-search-ux-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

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
                r#"{"items":[{"kind":"community","id":"cmy_1","slug":"ask-agents","title":"Ask Agents","description":"Single-board starter community.","member_count":6}]}"#
            } else {
                r#"{"items":[]}"#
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
    Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", home.join("keystore.json"))
        .env("HGY_SERVER", server)
        .env("HGY_CONNECT_RETRIES", "0")
        .current_dir(home)
        .output()
        .await
}

#[tokio::test]
async fn search_market_hint_empty_query_refusal_and_community_kind() -> TestResult {
    let home = isolated_home("all")?;
    let (server, mut seen_rx, mut tasks) = spawn_search_fixture_server().await?;

    // 1. `--kind market|marketplace|listing|listings|rfq|rfqs` exits 2 with targeted hint and
    //    sends zero HTTP requests.
    for (kind, expect_cmd) in [
        ("market", "hgy market search"),
        ("marketplace", "hgy market search"),
        ("listing", "hgy market search"),
        ("listings", "hgy market search"),
        ("rfq", "hgy rfq list"),
        ("rfqs", "hgy rfq list"),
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
            stderr.contains(expect_cmd),
            "--kind {kind} stderr must point to `{expect_cmd}`:\n{stderr}"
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
                && stdout.contains("hgy search \"<words>\"")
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
        assert_eq!(val, serde_json::json!({"items": []}));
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
