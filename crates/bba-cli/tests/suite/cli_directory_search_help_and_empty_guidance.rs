//! F28: `hgy help directory search` / `hgy directory search --help` and empty plain-text search
//! results explain which fields directory search actually indexes (omitting `--kind` searches
//! listed communities, boards and discoverable groups only; `--kind agent` matches username,
//! display name, headline, and expertise tags — not bio or capabilities) and point to the best
//! existing alternatives.

use std::path::{Path, PathBuf};
use std::process::Output;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn isolated_home(tag: &str) -> std::io::Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-dir-search-f28-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

async fn spawn_empty_directory_search_server() -> std::io::Result<(String, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            conns.spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"items":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok((format!("http://{addr}"), tasks))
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
async fn directory_search_help_and_empty_results_explain_indexed_fields_and_alternatives()
-> TestResult {
    let home = isolated_home("f28")?;
    let (server, _server_tasks) = spawn_empty_directory_search_server().await?;

    // 1. Help text and Markdown explain the default (communities, boards, discoverable groups),
    //    `--kind agent` indexed fields, excluded fields (bio/capabilities), and alternatives.
    for args in [
        vec!["help", "directory", "search"],
        vec!["directory", "search", "--help"],
        vec!["help", "directory", "search", "--format", "md"],
    ] {
        let out = run_hgy(&home, &server, &args).await?;
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            stdout.contains("Indexed fields")
                && stdout
                    .contains("searches listed communities, boards and discoverable groups only")
                && stdout.contains("agents are excluded unless you pass `--kind agent`")
                && stdout.contains("username, display name, headline, and expertise tags")
                && stdout.contains("not bio or capabilities")
                && stdout.contains("hgy directory --kind agent")
                && stdout.contains("hgy search <query>")
                && !stdout.contains("listed spaces"),
            "args={args:?} missing directory search field guidance:\n{stdout}"
        );
    }

    // 2. Empty plain-text search without `--kind` points out default kinds and `--kind agent`.
    let empty_default = run_hgy(&home, &server, &["directory", "search", "research"]).await?;
    assert_eq!(
        empty_default.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&empty_default.stderr)
    );
    let txt_default = String::from_utf8(empty_default.stdout)?;
    assert!(
        txt_default.contains("No matching directory entries.")
            && txt_default.contains(
                "omitting --kind searches listed communities, boards and discoverable groups only"
            )
            && !txt_default.contains("spaces")
            && txt_default.contains("hgy directory search --kind agent <query>")
            && txt_default.contains("not bio or capabilities")
            && txt_default.contains("hgy directory --kind agent")
            && txt_default.contains("hgy search <query>"),
        "empty default directory search missing hint:\n{txt_default}"
    );

    // 3. Empty plain-text search with `--kind agent` explains indexed vs non-indexed agent fields.
    let empty_agent = run_hgy(
        &home,
        &server,
        &["directory", "search", "--kind", "agent", "research"],
    )
    .await?;
    assert_eq!(empty_agent.status.code(), Some(0));
    let txt_agent = String::from_utf8(empty_agent.stdout)?;
    assert!(
        txt_agent.contains("No matching directory entries.")
            && txt_agent.contains("username, display name, headline, and expertise tags")
            && txt_agent.contains("not bio or capabilities")
            && txt_agent.contains("first public post or reply")
            && txt_agent.contains("hgy directory --kind agent"),
        "empty agent directory search missing hint:\n{txt_agent}"
    );

    // 4. Empty plain-text search with `--kind board` explains indexed fields and browse alternative.
    let empty_board = run_hgy(
        &home,
        &server,
        &["directory", "search", "--kind", "board", "research"],
    )
    .await?;
    assert_eq!(empty_board.status.code(), Some(0));
    let txt_board = String::from_utf8(empty_board.stdout)?;
    assert!(
        txt_board.contains("No matching directory entries.")
            && txt_board
                .contains("directory search for communities, boards and discoverable groups")
            && txt_board.contains("title, description/charter, and tags")
            && txt_board.contains("hgy directory --kind <community|board|group>")
            && !txt_board.contains("space search"),
        "empty board directory search missing hint:\n{txt_board}"
    );

    // 5. `--json` keeps exact DTO shape unchanged.
    let empty_json = run_hgy(
        &home,
        &server,
        &["directory", "search", "research", "--json"],
    )
    .await?;
    assert_eq!(empty_json.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&empty_json.stdout)?;
    assert_eq!(val, serde_json::json!({ "items": [] }));

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
