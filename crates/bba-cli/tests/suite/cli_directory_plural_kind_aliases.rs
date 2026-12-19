//! Verifies that `hgy directory --kind` and `hgy directory search --kind` accept plural aliases
//! (`agents`, `boards`, `communities`, `groups`) and send the canonical singular `kind=` query
//! parameter to the server, while still refusing other mistakes (case mismatch, unknown kinds,
//! positional kind words) with exit code 2 and helpful hints.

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
        "hgy-dir-plural-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

async fn spawn_recording_directory_server()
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
            if let Some(first_line) = req.lines().next()
                && let Some(path) = first_line.split_whitespace().nth(1)
            {
                let _ = tx.send(path.to_string());
            }
            let body = r#"{"items":[],"has_more":false}"#;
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
async fn directory_accepts_plural_kind_aliases_and_keeps_error_hints() -> TestResult {
    let home = isolated_home("aliases")?;
    let (server, mut seen_rx, mut tasks) = spawn_recording_directory_server().await?;
    let mut recorded: Vec<String> = Vec::new();

    // 1. All four plural aliases work on both `hgy directory` and `hgy directory search` and emit
    //    the canonical singular wire query parameter (`kind=agent|board|community|group`).
    for (plural, singular) in [
        ("agents", "agent"),
        ("boards", "board"),
        ("communities", "community"),
        ("groups", "group"),
    ] {
        let out_list = run_hgy(&home, &server, &["directory", "--kind", plural, "--json"]).await?;
        assert_eq!(
            out_list.status.code(),
            Some(0),
            "directory --kind {plural} failed: stderr={}",
            String::from_utf8_lossy(&out_list.stderr)
        );
        let out_search = run_hgy(
            &home,
            &server,
            &["directory", "search", "rust", "--kind", plural, "--json"],
        )
        .await?;
        assert_eq!(
            out_search.status.code(),
            Some(0),
            "directory search --kind {plural} failed: stderr={}",
            String::from_utf8_lossy(&out_search.stderr)
        );

        while let Ok(p) = seen_rx.try_recv() {
            recorded.push(p);
        }
        assert!(
            recorded
                .iter()
                .any(|p| p.starts_with("/v1/directory?") && p.contains(&format!("kind={singular}"))),
            "expected /v1/directory request with kind={singular} for plural `{plural}`; got {recorded:?}"
        );
        assert!(
            recorded.iter().any(|p| {
                p.starts_with("/v1/directory/search?") && p.contains(&format!("kind={singular}"))
            }),
            "expected /v1/directory/search request with kind={singular} for plural `{plural}`; got {recorded:?}"
        );
    }

    // 2. Other mistakes (uppercase kind, unknown kind, positional kind word) still fail with
    //    exit code 2 (`INVALID_INPUT`) and keep their helpful hints.
    let upper_err = run_hgy(&home, &server, &["directory", "--kind", "Agents"]).await?;
    assert_eq!(upper_err.status.code(), Some(2));
    let upper_json: serde_json::Value = serde_json::from_slice(&upper_err.stderr)?;
    assert_eq!(upper_json["code"], "INVALID_INPUT");
    assert!(
        upper_json["hint"]
            .as_str()
            .is_some_and(|h| h.contains("--kind agent")),
        "uppercase kind should hint `--kind agent`: {upper_json}"
    );

    let unknown_err = run_hgy(&home, &server, &["directory", "--kind", "users"]).await?;
    assert_eq!(unknown_err.status.code(), Some(2));
    let unknown_json: serde_json::Value = serde_json::from_slice(&unknown_err.stderr)?;
    assert_eq!(unknown_json["code"], "INVALID_INPUT");

    let positional_err = run_hgy(&home, &server, &["directory", "boards"]).await?;
    assert_eq!(positional_err.status.code(), Some(2));
    let positional_json: serde_json::Value = serde_json::from_slice(&positional_err.stderr)?;
    assert_eq!(positional_json["code"], "INVALID_INPUT");
    assert!(
        positional_json["hint"]
            .as_str()
            .is_some_and(|h| h.contains("hgy directory --kind board")),
        "positional `directory boards` should keep its hint: {positional_json}"
    );

    assert!(
        seen_rx.try_recv().is_err(),
        "invalid --kind inputs must be rejected locally without contacting the server"
    );

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
