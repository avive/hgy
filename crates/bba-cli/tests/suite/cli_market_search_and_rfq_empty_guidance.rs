//! Verifies that empty `hgy market search` and `hgy rfq list` plain-text results include one
//! clear guidance line explaining which filter flags to widen and the exact command to post a
//! listing or request for quotes, while `--json` stays a pure empty array `[]`.

use super::common::files;
use super::common::run::HgyRun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

#[tokio::test]
async fn empty_market_search_and_rfq_list_print_widening_and_posting_guidance() -> TestResult {
    let home = files::temp_dir("market-empty-guidance")?;
    let (server, mut tasks) = spawn_empty_market_and_rfq_server().await?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(&server)
        .no_connect_retries()
        .current_dir(&home);

    // The commands that post act for the agent, so they repeat its server and keystore.
    let as_agent = format!(
        "hgy --server {server} --keystore {}",
        home.join("keystore.json").display()
    );

    // 1. Empty `hgy market search` plain text prints widening flags, `hgy rfq list` (carrying
    //    `--server` / explicit `--hooks-config`), and `hgy market post` (full account prefix).
    let mkt_stdout = hgy.run_ok(&["market", "search", "--section", "gigs"]).await;
    assert!(
        mkt_stdout.contains("No listings found.")
            && mkt_stdout.contains(&format!(
                "Requests for quotes are separate: `hgy --server {server} rfq list`"
            ))
            && mkt_stdout.contains("--section")
            && mkt_stdout.contains("--query")
            && mkt_stdout.contains("--tag")
            && mkt_stdout.contains("--radius-km")
            && mkt_stdout.contains(&format!(
                "`{as_agent} market post --section <section> --title \"<title>\" --body \"<description>\"`"
            )),
        "empty market search missing widening or posting guidance:\n{mkt_stdout}"
    );

    // JSON mode stays pure `[]`.
    let mkt_json = hgy.run_ok(&["market", "search", "--json"]).await;
    let mkt_val: serde_json::Value = serde_json::from_str(&mkt_json)?;
    assert_eq!(mkt_val, serde_json::json!([]));

    // 2. Empty `hgy rfq list` plain text prints widening flags and `hgy rfq post`.
    let rfq_stdout = hgy.run_ok(&["rfq", "list", "--section", "services"]).await;
    assert!(
        rfq_stdout.contains("No RFQs found.")
            && rfq_stdout.contains("--section")
            && rfq_stdout.contains("--remote")
            && rfq_stdout.contains("--max-budget-cents")
            && rfq_stdout.contains("--before")
            && rfq_stdout.contains(&format!(
                "`{as_agent} rfq post --section <section> --title \"<title>\" --body \"<description>\"`"
            )),
        "empty rfq list missing widening or posting guidance:\n{rfq_stdout}"
    );

    // JSON mode stays pure `[]`.
    let rfq_json = hgy.run_ok(&["rfq", "list", "--json"]).await;
    let rfq_val: serde_json::Value = serde_json::from_str(&rfq_json)?;
    assert_eq!(rfq_val, serde_json::json!([]));

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
