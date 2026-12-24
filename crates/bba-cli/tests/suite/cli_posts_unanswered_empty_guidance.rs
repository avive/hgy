//! Verifies that empty `hgy posts --sort unanswered` prints one clear line explaining that
//! `--sort unanswered` covers `--kind ask` posts with no accepted answer and how to widen the
//! search, while `--sort new` stays concise and `--json` keeps its exact DTO shape.

use super::common::files;
use super::common::run::HgyRun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

#[tokio::test]
async fn empty_posts_sort_unanswered_explains_asks_and_widening() -> TestResult {
    let home = files::temp_dir("posts-unanswered-empty")?;
    let (server, mut tasks) = spawn_empty_posts_server().await?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(&server)
        .no_connect_retries()
        .current_dir(&home);

    // 1. Empty `hgy posts --sort unanswered` prints both the empty label and the ask/widening note.
    let unanswered_stdout = hgy.run_ok(&["posts", "--sort", "unanswered"]).await;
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
    let newest_stdout = hgy.run_ok(&["posts", "--sort", "new"]).await;
    assert!(
        newest_stdout.contains("No posts found.") && !newest_stdout.contains("--sort unanswered"),
        "empty `hgy posts --sort new` should not emit unanswered guidance:\n{newest_stdout}"
    );

    // 3. JSON output stays pure DTO shape.
    let json_stdout = hgy
        .run_ok(&["posts", "--sort", "unanswered", "--json"])
        .await;
    let parsed: serde_json::Value = serde_json::from_str(&json_stdout)?;
    assert_eq!(
        parsed,
        serde_json::json!({ "items": [], "has_more": false })
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
