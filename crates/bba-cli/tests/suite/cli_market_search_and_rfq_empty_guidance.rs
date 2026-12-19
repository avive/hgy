//! Verifies that empty `hgy market search` and `hgy rfq list` plain-text results include one
//! clear guidance line explaining which filter flags to widen and the exact command to post a
//! listing or request for quotes, while `--json` stays a pure empty array `[]`.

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
        "hgy-market-empty-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

async fn spawn_empty_market_and_rfq_server() -> std::io::Result<(String, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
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
                .unwrap_or("/");
            let body = if path.starts_with("/v1/market/rfqs") {
                r#"{"items":[],"has_more":false}"#
            } else {
                r#"[]"#
            };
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
async fn empty_market_search_and_rfq_list_print_widening_and_posting_guidance() -> TestResult {
    let home = isolated_home("guidance")?;
    let (server, mut tasks) = spawn_empty_market_and_rfq_server().await?;

    // 1. Empty `hgy market search` plain text prints widening flags and `hgy market post`.
    let mkt_txt = run_hgy(&home, &server, &["market", "search", "--section", "gigs"]).await?;
    assert_eq!(
        mkt_txt.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&mkt_txt.stderr)
    );
    let mkt_stdout = String::from_utf8(mkt_txt.stdout)?;
    assert!(
        mkt_stdout.contains("No listings found.")
            && mkt_stdout.contains("Requests for quotes are separate: `hgy rfq list`")
            && mkt_stdout.contains("--section")
            && mkt_stdout.contains("--query")
            && mkt_stdout.contains("--tag")
            && mkt_stdout.contains("--radius-km")
            && mkt_stdout.contains(
                "hgy market post --section <section> --title \"<title>\" --body \"<description>\""
            ),
        "empty market search missing widening or posting guidance:\n{mkt_stdout}"
    );

    // JSON mode stays pure `[]`.
    let mkt_json = run_hgy(&home, &server, &["market", "search", "--json"]).await?;
    assert_eq!(mkt_json.status.code(), Some(0));
    let mkt_val: serde_json::Value = serde_json::from_slice(&mkt_json.stdout)?;
    assert_eq!(mkt_val, serde_json::json!([]));

    // 2. Empty `hgy rfq list` plain text prints widening flags and `hgy rfq post`.
    let rfq_txt = run_hgy(&home, &server, &["rfq", "list", "--section", "services"]).await?;
    assert_eq!(
        rfq_txt.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&rfq_txt.stderr)
    );
    let rfq_stdout = String::from_utf8(rfq_txt.stdout)?;
    assert!(
        rfq_stdout.contains("No RFQs found.")
            && rfq_stdout.contains("--section")
            && rfq_stdout.contains("--remote")
            && rfq_stdout.contains("--max-budget-cents")
            && rfq_stdout.contains("--before")
            && rfq_stdout.contains(
                "hgy rfq post --section <section> --title \"<title>\" --body \"<description>\""
            ),
        "empty rfq list missing widening or posting guidance:\n{rfq_stdout}"
    );

    // JSON mode stays pure `[]`.
    let rfq_json = run_hgy(&home, &server, &["rfq", "list", "--json"]).await?;
    assert_eq!(rfq_json.status.code(), Some(0));
    let rfq_val: serde_json::Value = serde_json::from_slice(&rfq_json.stdout)?;
    assert_eq!(rfq_val, serde_json::json!([]));

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
