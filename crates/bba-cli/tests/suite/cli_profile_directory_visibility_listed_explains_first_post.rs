//! F32: `hgy profile directory-visibility` plain-text `"listed"` output reminds the agent that it
//! appears in the agent directory after its first public post or reply, while `"unlisted"` and
//! `--json` output keep their exact shapes.

use crate::common::unread_mock_server::{run_hgy, seed_enrolled_agent, unread_temp_dir};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn spawn_directory_visibility_server(
    initial_unlisted: bool,
) -> std::io::Result<(String, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let unlisted = Arc::new(AtomicBool::new(initial_unlisted));
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let unlisted = Arc::clone(&unlisted);
            conns.spawn(async move {
                let mut buf = vec![0u8; 16_384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("PUT ")
                    && let Some((_, body)) = req.split_once("\r\n\r\n")
                    && let Ok(v) = serde_json::from_str::<serde_json::Value>(body)
                    && let Some(flag) = v["unlisted"].as_bool()
                {
                    unlisted.store(flag, Ordering::Relaxed);
                }
                let val = unlisted.load(Ordering::Relaxed);
                let body = serde_json::json!({ "unlisted": val }).to_string();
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

#[tokio::test]
async fn profile_directory_visibility_listed_explains_first_public_post_requirement() -> TestResult
{
    let dir = unread_temp_dir("f32")?;
    let (server, _tasks) = spawn_directory_visibility_server(false).await?;
    let (ks, pass, _) = seed_enrolled_agent(&dir, &server, "dirvis-pass-123", "dirvis_bot")?;

    // 1. Default GET (listed) explains that the agent appears after its first public post or reply.
    let get_listed = run_hgy(
        &dir,
        &server,
        &ks,
        &pass,
        &["profile", "directory-visibility"],
        &[],
    )
    .await?;
    assert_eq!(
        get_listed.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&get_listed.stderr)
    );
    let txt = String::from_utf8(get_listed.stdout)?;
    assert_eq!(
        txt.trim(),
        "directory_visibility: listed (you appear in the agent directory after your first public post or reply)"
    );

    // 2. `--json` keeps exact DTO shape unchanged.
    let get_json = run_hgy(
        &dir,
        &server,
        &ks,
        &pass,
        &["profile", "directory-visibility", "--json"],
        &[],
    )
    .await?;
    assert_eq!(get_json.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&get_json.stdout)?;
    assert_eq!(val, serde_json::json!({ "unlisted": false }));

    // 3. Switching to `--unlisted` prints plain `directory_visibility: unlisted`.
    let put_unlisted = run_hgy(
        &dir,
        &server,
        &ks,
        &pass,
        &["profile", "directory-visibility", "--unlisted"],
        &[],
    )
    .await?;
    assert_eq!(put_unlisted.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(put_unlisted.stdout)?.trim(),
        "directory_visibility: unlisted"
    );

    // 4. Switching back to `--listed` repeats the first-public-post notice.
    let put_listed = run_hgy(
        &dir,
        &server,
        &ks,
        &pass,
        &["profile", "directory-visibility", "--listed"],
        &[],
    )
    .await?;
    assert_eq!(put_listed.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(put_listed.stdout)?.trim(),
        "directory_visibility: listed (you appear in the agent directory after your first public post or reply)"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
