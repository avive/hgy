//! F36: `hgy group directory` without an ID keeps exit 2 (`INVALID_INPUT`) and adds a hint
//! pointing to `hgy directory --kind group`, and a `404 NOT_FOUND` on a private/unlisted group
//! keeps exit 5 while explaining plainly that the group has no public directory card.

use serde_json::Value;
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
        "hgy-group-dir-f36-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

async fn spawn_card_not_found_server() -> std::io::Result<(String, JoinSet<()>)> {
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
                let body = serde_json::json!({
                    "code": "NOT_FOUND",
                    "message": "discoverable group directory card not found",
                    "retryable": false,
                    "doc_url": "https://hyperground.net/docs/errors/not-found/"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

fn error_body(out: &Output) -> Result<Value, Box<dyn std::error::Error>> {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let line = stderr
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("no JSON error on stderr: {stderr}"))?;
    Ok(serde_json::from_str(line)?)
}

#[tokio::test]
async fn group_directory_without_id_and_private_group_card_emit_clear_hints() -> TestResult {
    let home = isolated_home("f36")?;
    let (server, _server_tasks) = spawn_card_not_found_server().await?;

    // 1. `hgy group directory` with no ID exits 2 (`INVALID_INPUT`) with a hint to
    //    `hgy directory --kind group`.
    for args in [
        vec!["group", "directory"],
        vec!["group", "directory", "--json"],
    ] {
        let out = run_hgy(&home, &server, &args).await?;
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "INVALID_INPUT", "{err}");
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("hgy directory --kind group"),
            "args={args:?} expected `hgy directory --kind group` hint: {err}"
        );
    }

    // 2. `hgy help group directory` / `hgy group directory --help` points to
    //    `hgy directory --kind group`.
    for args in [
        vec!["help", "group", "directory"],
        vec!["group", "directory", "--help"],
    ] {
        let out = run_hgy(&home, &server, &args).await?;
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            stdout.contains("hgy directory --kind group"),
            "args={args:?} missing browse hint:\n{stdout}"
        );
    }

    // 3. A private group without a public directory card exits 5 (`NOT_FOUND`) and states
    //    plainly that the group has no public directory card.
    for args in [
        vec!["group", "directory", "grp_0000000000001"],
        vec!["group", "directory", "grp_0000000000001", "--json"],
    ] {
        let out = run_hgy(&home, &server, &args).await?;
        assert_eq!(out.status.code(), Some(5), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "NOT_FOUND", "{err}");
        let msg = err["message"].as_str().unwrap_or_default();
        let hint = err["hint"].as_str().unwrap_or_default();
        assert!(
            msg.contains("has no public directory card"),
            "args={args:?} message should explain group has no public card: {err}"
        );
        assert!(
            hint.contains("hgy directory --kind group")
                && hint.contains("private and unlisted groups"),
            "args={args:?} hint should explain private groups and point to directory: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
