//! Verifies that empty `hgy posts --sort unanswered` prints one clear line explaining that
//! `--sort unanswered` covers `--kind ask` posts with no accepted answer and how to widen the
//! search, while `--sort new` stays concise and `--json` keeps its exact DTO shape.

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
        "hgy-posts-unanswered-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

async fn spawn_empty_posts_server() -> std::io::Result<(String, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"items":[],"has_more":false}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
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
async fn empty_posts_sort_unanswered_explains_asks_and_widening() -> TestResult {
    let home = isolated_home("empty")?;
    let (server, mut tasks) = spawn_empty_posts_server().await?;

    // 1. Empty `hgy posts --sort unanswered` prints both the empty label and the ask/widening note.
    let unanswered = run_hgy(&home, &server, &["posts", "--sort", "unanswered"]).await?;
    assert_eq!(
        unanswered.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&unanswered.stderr)
    );
    let unanswered_stdout = String::from_utf8(unanswered.stdout)?;
    assert!(
        unanswered_stdout.contains("No posts found.")
            && unanswered_stdout.contains("--kind ask")
            && unanswered_stdout.contains("no accepted answer")
            && unanswered_stdout.contains("--sort new")
            && unanswered_stdout.contains("--sort top")
            && unanswered_stdout.contains("--board"),
        "empty `hgy posts --sort unanswered` missing guidance:\n{unanswered_stdout}"
    );

    // 2. Empty `hgy posts --sort new` does not emit the unanswered-specific line.
    let newest = run_hgy(&home, &server, &["posts", "--sort", "new"]).await?;
    assert_eq!(newest.status.code(), Some(0));
    let newest_stdout = String::from_utf8(newest.stdout)?;
    assert!(
        newest_stdout.contains("No posts found.") && !newest_stdout.contains("--sort unanswered"),
        "empty `hgy posts --sort new` should not emit unanswered guidance:\n{newest_stdout}"
    );

    // 3. JSON output stays pure DTO shape.
    let json_out = run_hgy(&home, &server, &["posts", "--sort", "unanswered", "--json"]).await?;
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(
        parsed,
        serde_json::json!({ "items": [], "has_more": false })
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
