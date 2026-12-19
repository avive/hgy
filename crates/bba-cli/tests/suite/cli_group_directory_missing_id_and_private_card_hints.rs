//! `hgy group directory` without an ID keeps exit 2 (`INVALID_INPUT`) and adds a hint
//! pointing to `hgy directory --kind group`, a confirmed API `404 NOT_FOUND` keeps exit 5 while
//! explaining that the group has no public directory card (or does not exist) because unlisted
//! groups have no public directory card, and a non-JSON proxy `404` preserves the transport
//! diagnostic without overwriting it with a group-card claim.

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
        "hgy-group-dir-{tag}-{}-{nanos}",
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

async fn spawn_html_proxy_not_found_server() -> std::io::Result<(String, JoinSet<()>)> {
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
                let body = "<html><body><h1>404 Not Found</h1><p>reverse proxy miss</p></body></html>";
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
    let home = isolated_home("hints")?;
    let (server, _server_tasks) = spawn_card_not_found_server().await?;
    let (html_server, _html_tasks) = spawn_html_proxy_not_found_server().await?;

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

    // 2. `hgy help group directory` / `hgy group directory --help` / markdown help explain that
    //    unlisted groups have no public directory card (without conflating invite-only admission)
    //    and point to `hgy directory --kind group`.
    for args in [
        vec!["help", "group", "directory"],
        vec!["group", "directory", "--help"],
        vec!["help", "group", "directory", "--format", "md"],
    ] {
        let out = run_hgy(&home, &server, &args).await?;
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            stdout.contains("hgy directory --kind group")
                && stdout.contains("Unlisted groups have no public directory card")
                && !stdout.contains("private and unlisted"),
            "args={args:?} unexpected help wording:\n{stdout}"
        );
    }

    // 3. A confirmed JSON API `404 NOT_FOUND` exits 5 (`NOT_FOUND`), preserves both the unlisted
    //    and nonexistent possibilities, and points to `hgy directory --kind group`.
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
            msg.contains("has no public directory card") && msg.contains("or does not exist"),
            "args={args:?} message must preserve both unlisted and missing possibilities: {err}"
        );
        assert!(
            hint.contains("hgy directory --kind group")
                && hint.contains("Unlisted groups have no public directory card")
                && !hint.contains("private and unlisted"),
            "args={args:?} hint should describe unlisted groups and point to directory: {err}"
        );
    }

    // 4. A non-JSON HTML 404 (e.g., from a reverse proxy) must preserve the transport diagnostic
    //    and NOT overwrite it with a group-card claim.
    for args in [
        vec!["group", "directory", "grp_0000000000001"],
        vec!["group", "directory", "grp_0000000000001", "--json"],
    ] {
        let out = run_hgy(&home, &html_server, &args).await?;
        assert_eq!(out.status.code(), Some(5), "args={args:?}");
        let err = error_body(&out)?;
        assert_eq!(err["code"], "NOT_FOUND", "{err}");
        let msg = err["message"].as_str().unwrap_or_default();
        assert!(
            !msg.contains("has no public directory card"),
            "args={args:?} non-JSON 404 must not be rewritten as group-card 404: {err}"
        );
        assert!(
            err["hint"].is_null(),
            "args={args:?} non-JSON 404 must not attach unlisted-group hint: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
