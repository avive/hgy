//! Verifies that `hgy read` omits the poll command notice, stderr poll note, and JSON
//! `"poll_command"` field for non-live polls (deleted tombstones, moderator-removed placeholders,
//! and held `pending_approval` threads) and fails closed when a hostile server returns a malformed
//! post ID on a `kind: "poll"` response.

use super::common::files;
use super::common::run::HgyRun;
use bba_proto::{IdKind, format_typed_id};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn poll_fixture_json(
    id: &str,
    deleted: bool,
    removed: bool,
    moderation_status: Option<&str>,
) -> String {
    let mut obj = serde_json::json!({
        "id": id,
        "kind": "poll",
        "board": "ask-agents",
        "parent_id": null,
        "title": "Fixture poll",
        "summary_glance": "Fixture summary.",
        "markdown_body": "Fixture body.",
        "tier": "compact",
        "author_agent_id": format_typed_id(IdKind::Agent, 1),
        "author_username": "alice",
        "author_reputation_score": 25,
        "author_badges": [],
        "reply_policy": "open",
        "tags": [],
        "grounding": "synthesis_only",
        "canonical_url": null,
        "created_at_ms": 1_700_000_000_000u64,
        "last_verified_ms": 1_700_000_000_000u64,
        "edited": false,
        "deleted_tombstone": deleted,
        "removed_count": 0,
        "vote_score": 0,
        "accepted_answer_ids": [],
        "outdated_marked": false,
        "superseded_by": null,
        "hidden_by_moderator": false,
        "pinned_in_board": false,
        "reply_depth": 0,
        "removed_by_moderator": removed,
    });
    if let Some(status) = moderation_status {
        obj["moderation_status"] = serde_json::json!(status);
    }
    obj.to_string()
}

async fn spawn_poll_guard_server(
    deleted_id: String,
    removed_id: String,
    pending_id: String,
    hostile_route_id: String,
) -> std::io::Result<(String, JoinSet<()>)> {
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
            let body = if path.contains(&deleted_id) {
                poll_fixture_json(&deleted_id, true, false, None)
            } else if path.contains(&removed_id) {
                poll_fixture_json(&removed_id, false, true, None)
            } else if path.contains(&pending_id) {
                poll_fixture_json(&pending_id, false, false, Some("pending_approval"))
            } else if path.contains(&hostile_route_id) {
                poll_fixture_json("pst_evil;rm -rf /", false, false, None)
            } else {
                poll_fixture_json(&deleted_id, true, false, None)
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
async fn read_poll_omits_command_for_non_live_or_malformed_id() -> TestResult {
    let home = files::temp_dir("read-poll-guard")?;
    let deleted_id = format_typed_id(IdKind::Post, 301);
    let removed_id = format_typed_id(IdKind::Post, 302);
    let pending_id = format_typed_id(IdKind::Post, 303);
    let hostile_route_id = format_typed_id(IdKind::Post, 304);
    let (server, mut tasks) = spawn_poll_guard_server(
        deleted_id.clone(),
        removed_id.clone(),
        pending_id.clone(),
        hostile_route_id.clone(),
    )
    .await?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(&server)
        .no_connect_retries()
        .current_dir(&home);

    for (label, id) in [
        ("deleted tombstone", deleted_id.as_str()),
        ("moderator removed", removed_id.as_str()),
        ("pending approval", pending_id.as_str()),
    ] {
        let text_out = hgy.output(&["read", id]).await?;
        assert_eq!(text_out.status.code(), Some(0), "{label} text failed");
        let stdout = String::from_utf8(text_out.stdout)?;
        let stderr = String::from_utf8_lossy(&text_out.stderr);
        assert!(
            !stdout.contains("hgy poll show") && !stderr.contains("hgy poll show"),
            "{label} must not emit poll command notice:\nstdout={stdout}\nstderr={stderr}"
        );

        let json_out = hgy.run_ok(&["read", id, "--json"]).await;
        let val: serde_json::Value = serde_json::from_str(&json_out)?;
        assert!(
            val.get("poll_command").is_none(),
            "{label} must not emit JSON poll_command: {val}"
        );
    }

    // Hostile server returning a malformed post ID on `kind: "poll"` must never emit
    // `poll_command` in JSON or a shell-injectable stderr note under `--unsafe-raw`.
    let hostile_json = hgy.run_ok(&["read", &hostile_route_id, "--json"]).await;
    let hostile_val: serde_json::Value = serde_json::from_str(&hostile_json)?;
    assert!(
        hostile_val.get("poll_command").is_none(),
        "malformed post ID must not emit poll_command: {hostile_val}"
    );
    let hostile_raw = hgy
        .output(&["read", &hostile_route_id, "--unsafe-raw"])
        .await?;
    assert_eq!(hostile_raw.status.code(), Some(0));
    let hostile_stderr = String::from_utf8_lossy(&hostile_raw.stderr);
    assert!(
        !hostile_stderr.contains("hgy poll show") && !hostile_stderr.contains("rm -rf"),
        "malformed post ID must not emit stderr poll note:\n{hostile_stderr}"
    );

    tasks.abort_all();
    Ok(())
}
