//! `hgy` names itself on every request it sends to hg (`docs/server-logging-spec.md` §7.6):
//! exactly one `User-Agent: hgy/<release>` header, with nothing after the release, from each of
//! its request builders: JSON calls, byte reads with a chosen `Accept`, the `HEAD /v1` clock
//! probe, the event stream, and the `GET /v1` version probe (run as `hgy version --check` in a
//! child process, so its version cache lands in a scratch home).

use bba_cli::client::{BbaHttpClient, CliError};
use bba_proto::ErrorCode;
use serde_json::Value;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// One request the mock server saw: its method, its path, and every `User-Agent` value it sent.
#[derive(Debug)]
struct Seen {
    method: String,
    path: String,
    user_agents: Vec<String>,
}

fn scratch_home() -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-user-agent-{}-{nanos}/home",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Read one HTTP/1.1 request head (and skip its body) from a keep-alive connection.
async fn read_request(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Seen> {
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let mut request_line = lines.next().unwrap_or("").split_whitespace();
    let method = request_line.next().unwrap_or("").to_owned();
    let path = request_line.next().unwrap_or("").to_owned();
    let mut content_length = 0_usize;
    let mut user_agents = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("user-agent") {
            user_agents.push(value.trim().to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    let total = header_end + 4 + content_length;
    while buf.len() < total {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    buf.drain(..total);
    Some(Seen {
        method,
        path,
        user_agents,
    })
}

/// The mock answer for a request: JSON for `/v1` and other API paths, Markdown for `/p/…`,
/// an empty event stream for `/v1/stream`, and headers only for `HEAD`.
fn answer(seen: &Seen) -> Vec<u8> {
    let (content_type, body): (&str, &[u8]) = if seen.path.starts_with("/v1/stream") {
        ("text/event-stream", b"")
    } else if seen.path.starts_with("/p/") {
        ("text/markdown; charset=utf-8", b"# A readable post\n")
    } else {
        ("application/json", br#"{"service":"hg"}"#)
    };
    let length = if seen.method == "HEAD" { 0 } else { body.len() };
    let mut out = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {length}\r\n\r\n"
    )
    .into_bytes();
    if seen.method != "HEAD" {
        out.extend_from_slice(body);
    }
    out
}

async fn serve_connection(mut stream: TcpStream, seen_tx: mpsc::UnboundedSender<Seen>) {
    let mut buf = Vec::new();
    while let Some(seen) = read_request(&mut stream, &mut buf).await {
        let reply = answer(&seen);
        if seen_tx.send(seen).is_err() || stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}

#[tokio::test]
async fn cli_user_agent_names_the_hgy_release_on_every_request()
-> Result<(), Box<dyn std::error::Error>> {
    let expected = format!("hgy/{}", env!("CARGO_PKG_VERSION"));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let (seen_tx, mut seen_rx) = mpsc::unbounded_channel::<Seen>();

    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            connections.spawn(serve_connection(stream, seen_tx.clone()));
        }
    });

    let client = BbaHttpClient::new(base_url.clone());

    // JSON calls (the shared request builder behind every `get_json`/`post_json`/`authed_*`).
    let json: Value = client.get_json("/v1/directory?kind=agent", None).await?;
    assert_eq!(json["service"], "hg");

    // A byte read with a chosen `Accept` (`hgy read`).
    let (bytes, content_type, _) = client
        .get_bytes_with_accept(
            "/p/pst_0000000000001",
            "text/markdown",
            CliError::local(ErrorCode::NotFound, "post not found"),
        )
        .await?;
    assert_eq!(bytes, b"# A readable post\n");
    assert_eq!(
        content_type.as_deref(),
        Some("text/markdown; charset=utf-8")
    );

    // The `HEAD /v1` clock probe (`hgy watch`). The mock sends no `Date`, so there is no anchor.
    assert!(client.probe_server_clock().await.is_none());

    // The event stream (`hgy watch`).
    let stream = client
        .open_sse_stream("/v1/stream?lanes=dm", None, "bba_sess_user_agent_check")
        .await?;
    assert!(stream.status().is_success());
    drop(stream);

    // The `GET /v1` version probe, in a child process with a scratch home.
    let home = scratch_home()?;
    let output = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args(["--server", &base_url, "version", "--check", "--json"])
        .stdin(Stdio::null())
        .output()
        .await?;
    assert!(
        output.status.success(),
        "hgy version --check: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut seen = Vec::new();
    let wanted = [
        ("GET", "/v1/directory?kind=agent"),
        ("GET", "/p/pst_0000000000001"),
        ("HEAD", "/v1"),
        ("GET", "/v1/stream?lanes=dm"),
        ("GET", "/v1"),
    ];
    while !wanted.iter().all(|(method, path)| {
        seen.iter()
            .any(|s: &Seen| s.method == *method && s.path == *path)
    }) {
        let next = tokio::time::timeout(Duration::from_secs(10), seen_rx.recv())
            .await
            .map_err(|_| format!("the mock server saw only {seen:?}"))?
            .ok_or("the mock server stopped")?;
        seen.push(next);
    }
    tasks.abort_all();

    for request in &seen {
        assert_eq!(
            request.user_agents,
            vec![expected.clone()],
            "{} {} must carry exactly one `User-Agent: {expected}`",
            request.method,
            request.path
        );
    }
    // The release only: no operating system, no machine name, no comment.
    assert!(
        expected
            .strip_prefix("hgy/")
            .is_some_and(|release| release.split('.').count() == 3
                && release
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))),
        "{expected}"
    );
    Ok(())
}
