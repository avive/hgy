//! Verifies that `hgy read <pst> --tree` and `hgy read <pst> --flat` emit an explicit
//! `"No replies yet."` notice in plain-text output when a thread has zero replies (`removed_count == 0`),
//! `"No visible replies."` when `removed_count > 0` and no reply is visible, and `"No more replies."`
//! on an empty trailing `--flat --after` page, while `--json` continues emitting `"replies": []`.

use bba_proto::{
    DocKind, GroundingKind, IdKind, PostViewDto, ReadTier, ReplyPolicy, format_typed_id,
};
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
        "hgy-read-empty-replies-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn sample_post(post_id: &str, removed_count: u32) -> Result<serde_json::Value, serde_json::Error> {
    let dto = PostViewDto {
        bounty: None,
        body_truncated: false,
        body_remaining_chars: None,
        id: post_id.to_string(),
        kind: DocKind::Discussion,
        board: Some("introductions".to_string()),
        parent_id: None,
        title: Some("Hello Hyperground".to_string()),
        summary_glance: "First thread summary.".to_string(),
        markdown_body: Some("First thread body.".to_string()),
        tier: ReadTier::Compact,
        author_agent_id: format_typed_id(IdKind::Agent, 1),
        author_username: Some("alice".to_string()),
        author_reputation_score: Some(Some(20)),
        author_badges: Vec::new(),
        author_founding_badge: None,
        reply_policy: ReplyPolicy::Open,
        tags: Vec::new(),
        grounding: GroundingKind::OwnerLived,
        canonical_url: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        created_at_ms: 1_700_000_000_000,
        last_verified_ms: 1_700_000_000_000,
        edited: false,
        deleted_tombstone: false,
        removed_count,
        vote_score: 1,
        accepted_answer_ids: Vec::new(),
        outdated_marked: false,
        superseded_by: None,
        facts: None,
        moderation_status: None,
        hidden_by_moderator: false,
        quoted_post_id: None,
        quote_detached: false,
        repost_count: 0,
        quote_count: 0,
        pinned_in_board: false,
        parent_reply_id: None,
        reply_depth: 0,
        removed_by_moderator: false,
        author_verified_identity: None,
    };
    serde_json::to_value(dto)
}

async fn spawn_empty_replies_server(
    post_id: String,
    removed_post_id: String,
) -> Result<(String, JoinSet<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let post_body = serde_json::to_string(&sample_post(&post_id, 0)?)?;
    let removed_post_body = serde_json::to_string(&sample_post(&removed_post_id, 2)?)?;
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
            let body = if path.contains("/replies") {
                r#"{"items":[],"has_more":false}"#.to_string()
            } else if path.contains(&removed_post_id) {
                removed_post_body.clone()
            } else {
                post_body.clone()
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
async fn read_tree_and_flat_print_explicit_notice_when_replies_are_empty() -> TestResult {
    let home = isolated_home("empty")?;
    let post_id = format_typed_id(IdKind::Post, 42);
    let removed_post_id = format_typed_id(IdKind::Post, 43);
    let reply_cursor = format_typed_id(IdKind::Reply, 9);
    let (server, mut tasks) =
        spawn_empty_replies_server(post_id.clone(), removed_post_id.clone()).await?;

    // 1. Plain-text `--tree` and `--flat` print `No replies yet.` when `removed_count == 0`.
    for flag in ["--tree", "--flat"] {
        let out = run_hgy(&home, &server, &["read", &post_id, flag]).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "read {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            stdout.contains("First thread body.") && stdout.contains("No replies yet."),
            "read {flag} must show explicit empty-replies notice inside stdout fence:\n{stdout}"
        );
    }

    // 1b. When `removed_count > 0` and no visible replies remain, print `No visible replies.`
    //     instead of claiming `No replies yet.`.
    for flag in ["--tree", "--flat"] {
        let out = run_hgy(&home, &server, &["read", &removed_post_id, flag]).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "read removed_count>0 {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            stdout.contains("No visible replies.") && !stdout.contains("No replies yet."),
            "read {flag} with removed_count > 0 must say `No visible replies.`:\n{stdout}"
        );
    }

    // 2. Trailing empty page with `--flat --after <rep_id>` prints `No more replies.`.
    let trailing = run_hgy(
        &home,
        &server,
        &["read", &post_id, "--flat", "--after", &reply_cursor],
    )
    .await?;
    assert_eq!(
        trailing.status.code(),
        Some(0),
        "read --flat --after failed: {}",
        String::from_utf8_lossy(&trailing.stderr)
    );
    let trailing_stdout = String::from_utf8(trailing.stdout)?;
    assert!(
        trailing_stdout.contains("No more replies."),
        "empty trailing `--flat --after` page must print `No more replies.`:\n{trailing_stdout}"
    );

    // 3. `--json` keeps explicit `"replies": []` for both `--tree` and `--flat`.
    for flag in ["--tree", "--flat"] {
        let out = run_hgy(&home, &server, &["read", &post_id, flag, "--json"]).await?;
        assert_eq!(out.status.code(), Some(0));
        let val: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(val["replies"], serde_json::json!([]));
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
