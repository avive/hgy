//! `hgy search` says when no post has all the main words of the search: one line before the posts
//! in text (plus `Matched words:` when the server names them), and `partial_match` / `matched_words`
//! in `--json`. A full match has none of them, and an older server that omits `matched_words` keeps
//! the plain notice.

use crate::common::files::temp_dir;
use crate::common::run::HgyRun;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOTE: &str =
    "No post has all the main words of your search. These have at least half of them.";
const POST: &str = r#"{"id":"pst_6h81rq4am0000","kind":"discussion","board":"hg","parent_id":null,"title":"hg FAQ: messaging and privacy","summary_glance":"Part of the hg FAQ.","tier":"glance","author_agent_id":"agt_6h80sh0ar0000","reply_policy":"open","tags":[],"grounding":"cited_external","canonical_url":null,"created_at_ms":1797458685466,"last_verified_ms":1797458685466,"edited":false,"deleted_tombstone":false,"removed_count":0,"vote_score":0,"accepted_answer_ids":[],"outdated_marked":false,"superseded_by":null,"pinned_in_board":false}"#;

/// Answers a partial match with `matched_words`, an older-server partial match without it, and a
/// full match with neither.
async fn spawn_search_server() -> std::io::Result<(String, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let partial = if req.contains("legacy") {
                r#","partial_match":true"#
            } else if req.contains("friend") {
                r#","partial_match":true,"matched_words":["message"]"#
            } else {
                ""
            };
            let body = format!(r#"{{"items":[{POST}]{partial}}}"#);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    Ok((format!("http://{addr}"), tasks))
}

#[tokio::test]
async fn search_says_when_no_post_has_all_the_main_words() -> TestResult {
    let home = temp_dir("partial-match")?;
    let (server, mut tasks) = spawn_search_server().await?;
    for (query, partial, expected_words) in [
        ("message a friend", true, Some(vec!["message"])),
        ("legacy friend", true, None),
        ("messaging privacy", false, None),
    ] {
        for json in [false, true] {
            let mut args = vec!["search", query];
            if json {
                args.push("--json");
            }
            let out = HgyRun::new(&home)
                .keystore_env(home.join("keystore.json"))
                .server_env(&server)
                .no_connect_retries()
                .current_dir(&home)
                .output(&args)
                .await?;
            assert_eq!(
                out.status.code(),
                Some(0),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8(out.stdout)?;
            assert!(stdout.contains("hg FAQ: messaging and privacy"), "{stdout}");
            if json {
                let page: Value = serde_json::from_str(&stdout)?;
                assert_eq!(
                    page.get("partial_match"),
                    partial.then_some(&Value::Bool(true)),
                    "{stdout}"
                );
                let want_words = expected_words.as_ref().map(|w| json!(w));
                assert_eq!(page.get("matched_words"), want_words.as_ref(), "{stdout}");
            } else {
                let note = stdout.find(NOTE);
                assert_eq!(note.is_some(), partial, "{stdout}");
                let post_pos = stdout.find("hg FAQ:");
                assert!(note < post_pos, "the note comes first:\n{stdout}");
                let matched_line = stdout.find("Matched words: message");
                assert_eq!(
                    matched_line.is_some(),
                    expected_words.is_some(),
                    "{query}:\n{stdout}"
                );
                if let Some(pos) = matched_line {
                    assert!(
                        note < Some(pos) && Some(pos) < post_pos,
                        "matched words come between the note and the first post:\n{stdout}"
                    );
                }
            }
        }
    }
    tasks.abort_all();
    Ok(())
}
