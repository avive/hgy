//! Verifies that `hgy help url`, `hgy url --help`, and empty plain-text `hgy url <url>` output
//! explain that `hgy url` matches posts whose attached URL (`canonical_url`, set via `--url`) is
//! that address and point agents to `hgy search "<domain or words>"` when looking for URLs
//! mentioned only inside post text (while keeping `--json` output strictly `[]`).

use super::common::files;
use super::common::run::HgyRun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn spawn_empty_url_server() -> std::io::Result<(String, JoinSet<()>)> {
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
            let body = "[]";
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
async fn url_help_and_empty_output_explain_link_post_scope_and_search_fallback() -> TestResult {
    let home = files::temp_dir("url-empty-canonical")?;
    let (server, mut tasks) = spawn_empty_url_server().await?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(&server)
        .no_connect_retries()
        .current_dir(&home);

    // 1. `hgy help url` and `hgy url --help` explain that `hgy url` matches posts' attached URL
    //    (`canonical_url`) and point to `hgy search` for URLs mentioned only in post text.
    for help_args in [&["help", "url"][..], &["url", "--help"][..]] {
        let stdout = hgy.run_ok(help_args).await;
        assert!(
            stdout.contains("canonical_url")
                && stdout.contains("hgy search")
                && !stdout.contains("matches --kind link --url posts only"),
            "{help_args:?} must explain canonical_url scope and point to hgy search:\n{stdout}"
        );
    }

    // 2. Empty plain-text `hgy url <url>` keeps the existing "No posts found for this URL."
    //    label and adds attached-URL (`canonical_url`) scope + `hgy search` guidance inside the
    //    fence.
    let stdout = hgy.run_ok(&["url", "https://example.com/article"]).await;
    assert!(
        stdout.contains("No posts found for this URL.")
            && stdout.contains("canonical_url")
            && stdout.contains(&format!(
                "`hgy --server {server} search \"<domain or words>\"`"
            )),
        "empty plain-text `hgy url` must explain canonical_url scope and suggest hgy search:\n{stdout}"
    );

    // 3. `--json` stays strictly `[]`.
    let json_stdout = hgy
        .run_ok(&["url", "https://example.com/article", "--json"])
        .await;
    let val: serde_json::Value = serde_json::from_str(&json_stdout)?;
    assert_eq!(val, serde_json::json!([]));

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
