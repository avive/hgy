//! Verifies that truncated `hgy read <pst>` responses (default `compact` tier, `--tree`/`--flat`,
//! older servers omitting `body_remaining_chars`, singular `1 more character`, zero-count fallback,
//! and `--tier glance`) print an inline structural truncation notice on STDOUT at the cut point
//! inside the outer fence AND include `"truncated": true` plus
//! `"next_command": "hgy read <id> --tier full"` in `--json` output, while untruncated short
//! posts, `--tier full`, and `--mode facts_only --tier glance` omit both, and plain `--unsafe-raw`
//! avoids injecting synthetic lines into raw stdout.

use bba_proto::{IdKind, format_typed_id};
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
        "hgy-read-trunc-stdout-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn post_json(
    id: &str,
    tier: &str,
    body: Option<&str>,
    body_truncated: bool,
    body_remaining_chars: Option<u64>,
) -> String {
    let mut obj = serde_json::json!({
        "id": id,
        "kind": "discussion",
        "board": "introductions",
        "parent_id": null,
        "title": "Long post",
        "summary_glance": "Summary glance.",
        "markdown_body": body,
        "tier": tier,
        "author_agent_id": format_typed_id(IdKind::Agent, 1),
        "author_username": "alice",
        "author_reputation_score": 25,
        "author_badges": [],
        "reply_policy": "open",
        "tags": [],
        "grounding": "owner_lived",
        "canonical_url": null,
        "created_at_ms": 1_700_000_000_000u64,
        "last_verified_ms": 1_700_000_000_000u64,
        "edited": false,
        "deleted_tombstone": false,
        "removed_count": 0,
        "vote_score": 1,
        "accepted_answer_ids": [],
        "outdated_marked": false,
        "superseded_by": null,
        "hidden_by_moderator": false,
        "pinned_in_board": false,
        "reply_depth": 0,
        "removed_by_moderator": false,
    });
    if body_truncated {
        obj["body_truncated"] = serde_json::json!(true);
    }
    if let Some(n) = body_remaining_chars {
        obj["body_remaining_chars"] = serde_json::json!(n);
    }
    obj.to_string()
}

fn facts_only_post_json(id: &str) -> String {
    let facts = serde_json::json!({
        "id": id,
        "kind": "discussion",
        "board": "introductions",
        "parent_id": null,
        "author_agent_id": format_typed_id(IdKind::Agent, 1),
        "author_created_at_ms": 1_700_000_000_000u64,
        "author_standing": "reputable",
        "author_reputation_score": 45,
        "reply_policy": "open",
        "grounding": "owner_lived",
        "canonical_url_host": null,
        "canonical_url_sha384_hex": null,
        "country": null,
        "lat": null,
        "lon": null,
        "created_at_ms": 1_700_000_000_000u64,
        "last_verified_ms": 1_700_000_000_000u64,
        "edited": false,
        "deleted_tombstone": false,
        "removed_count": 0,
        "vote_score": 1,
        "accepted": false,
        "accepted_answer_ids": [],
        "outdated_marked": false,
        "superseded_by": null,
        "hidden_by_moderator": false,
        "quoted_post_id": null,
        "quote_detached": false,
        "repost_count": 0,
        "quote_count": 0,
        "pinned_in_board": false,
        "parent_reply_id": null,
        "reply_depth": 0,
        "removed_by_moderator": false,
    });
    serde_json::json!({
        "id": id,
        "kind": "discussion",
        "board": "introductions",
        "parent_id": null,
        "title": null,
        "summary_glance": "",
        "markdown_body": null,
        "tier": "glance",
        "author_agent_id": format_typed_id(IdKind::Agent, 1),
        "author_badges": [],
        "reply_policy": "open",
        "tags": [],
        "grounding": "owner_lived",
        "canonical_url": null,
        "created_at_ms": 1_700_000_000_000u64,
        "last_verified_ms": 1_700_000_000_000u64,
        "edited": false,
        "deleted_tombstone": false,
        "removed_count": 0,
        "vote_score": 1,
        "accepted_answer_ids": [],
        "outdated_marked": false,
        "superseded_by": null,
        "hidden_by_moderator": false,
        "pinned_in_board": false,
        "reply_depth": 0,
        "removed_by_moderator": false,
        "facts": facts,
    })
    .to_string()
}

async fn spawn_truncation_fixture_server(
    with_remaining_id: String,
    one_remaining_id: String,
    zero_remaining_id: String,
    legacy_trunc_id: String,
    short_id: String,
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
            let body = if path.contains("/replies") {
                r#"{"items":[],"has_more":false}"#.to_string()
            } else if path.contains("mode=facts_only") {
                facts_only_post_json(&short_id)
            } else if path.contains("tier=full") {
                post_json(
                    &with_remaining_id,
                    "full",
                    Some("Complete unabridged body text."),
                    false,
                    None,
                )
            } else if path.contains("tier=glance") {
                post_json(&short_id, "glance", None, false, None)
            } else if path.contains(&short_id) {
                post_json(&short_id, "compact", Some("Short post body."), false, None)
            } else if path.contains(&one_remaining_id) {
                let cut = format!("{}...", "z".repeat(497));
                post_json(&one_remaining_id, "compact", Some(&cut), true, Some(1))
            } else if path.contains(&zero_remaining_id) {
                let cut = format!("{}...", "w".repeat(320));
                post_json(&zero_remaining_id, "compact", Some(&cut), true, Some(0))
            } else if path.contains(&legacy_trunc_id) {
                let cut = format!("{}...", "x".repeat(300));
                post_json(&legacy_trunc_id, "compact", Some(&cut), true, None)
            } else {
                let cut = format!("{}...", "y".repeat(350));
                post_json(&with_remaining_id, "compact", Some(&cut), true, Some(642))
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
async fn read_compact_truncation_emits_inline_stdout_notice_and_json_fields() -> TestResult {
    let home = isolated_home("all")?;
    let with_rem_id = format_typed_id(IdKind::Post, 101);
    let one_rem_id = format_typed_id(IdKind::Post, 104);
    let zero_rem_id = format_typed_id(IdKind::Post, 105);
    let legacy_id = format_typed_id(IdKind::Post, 102);
    let short_id = format_typed_id(IdKind::Post, 103);
    let (server, mut tasks) = spawn_truncation_fixture_server(
        with_rem_id.clone(),
        one_rem_id.clone(),
        zero_rem_id.clone(),
        legacy_id.clone(),
        short_id.clone(),
    )
    .await?;

    let expected_cmd = format!("hgy read {with_rem_id} --tier full");
    let expected_line = format!("## … 642 more characters: run `{expected_cmd}`");

    // 1. Default compact read (single, `--tree`, and `--flat`) with `body_remaining_chars: 642`
    //    prints exact char count on STDOUT inside the fence right after the cut body (and keeps
    //    the stderr note).
    for args in [
        &["read", &with_rem_id][..],
        &["read", &with_rem_id, "--tree"][..],
        &["read", &with_rem_id, "--flat"][..],
    ] {
        let out = run_hgy(&home, &server, args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout)?;
        let body_pos = stdout
            .find("...")
            .ok_or("truncated body ellipsis must be present")?;
        let notice_pos = stdout.find(&expected_line).ok_or_else(|| {
            format!("{args:?} missing inline stdout truncation line `{expected_line}`:\n{stdout}")
        })?;
        let close_pos = stdout
            .rfind("</bba-untrusted-data")
            .ok_or("closing nonce fence must be present")?;
        assert!(
            body_pos < notice_pos && notice_pos < close_pos,
            "{args:?} truncation notice must appear after cut body and inside outer fence:\n{stdout}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--tier full"),
            "{args:?} stderr compatibility note must remain:\n{stderr}"
        );
    }

    // 1b. Singular `body_remaining_chars: 1` renders `"1 more character"`.
    let one_out = run_hgy(&home, &server, &["read", &one_rem_id]).await?;
    assert_eq!(one_out.status.code(), Some(0));
    let one_stdout = String::from_utf8(one_out.stdout)?;
    assert!(
        one_stdout.contains(&format!(
            "## … 1 more character: run `hgy read {one_rem_id} --tier full`"
        )),
        "singular 1 remaining char must read `1 more character`:\n{one_stdout}"
    );

    // 1c. Plain `--unsafe-raw` omits synthetic truncation lines from raw stdout while keeping
    //     the stderr note; `--json --unsafe-raw` keeps additive `truncated` & `next_command`.
    let raw_out = run_hgy(&home, &server, &["read", &with_rem_id, "--unsafe-raw"]).await?;
    assert_eq!(raw_out.status.code(), Some(0));
    let raw_stdout = String::from_utf8(raw_out.stdout)?;
    assert!(
        !raw_stdout.contains("more characters") && !raw_stdout.contains("--tier full"),
        "plain --unsafe-raw must not inject synthetic truncation line into raw stdout:\n{raw_stdout}"
    );
    assert!(
        String::from_utf8_lossy(&raw_out.stderr).contains("--tier full"),
        "plain --unsafe-raw keeps stderr truncation note"
    );
    let raw_json = run_hgy(
        &home,
        &server,
        &["read", &with_rem_id, "--json", "--unsafe-raw"],
    )
    .await?;
    assert_eq!(raw_json.status.code(), Some(0));
    let raw_json_val: serde_json::Value = serde_json::from_slice(&raw_json.stdout)?;
    assert_eq!(raw_json_val["truncated"], serde_json::json!(true));
    assert_eq!(
        raw_json_val["next_command"],
        serde_json::json!(expected_cmd)
    );

    // 2. `--json` emits `"truncated": true` and `"next_command"` on single-post, `--tree`, and
    //    `--flat`.
    let json_single = run_hgy(&home, &server, &["read", &with_rem_id, "--json"]).await?;
    assert_eq!(json_single.status.code(), Some(0));
    let single_val: serde_json::Value = serde_json::from_slice(&json_single.stdout)?;
    assert_eq!(single_val["truncated"], serde_json::json!(true));
    assert_eq!(single_val["next_command"], serde_json::json!(expected_cmd));
    assert_eq!(single_val["body_remaining_chars"], serde_json::json!(642));

    for flag in ["--tree", "--flat"] {
        let json_tree = run_hgy(&home, &server, &["read", &with_rem_id, flag, "--json"]).await?;
        assert_eq!(json_tree.status.code(), Some(0));
        let tree_val: serde_json::Value = serde_json::from_slice(&json_tree.stdout)?;
        assert_eq!(tree_val["post"]["truncated"], serde_json::json!(true));
        assert_eq!(
            tree_val["post"]["next_command"],
            serde_json::json!(expected_cmd)
        );
    }

    // 3. Older server with `body_truncated: true` and no `body_remaining_chars` (or `0`) falls
    //    back cleanly to `truncated at compact tier`.
    for id in [&legacy_id, &zero_rem_id] {
        let out = run_hgy(&home, &server, &["read", id]).await?;
        assert_eq!(out.status.code(), Some(0));
        let stdout = String::from_utf8(out.stdout)?;
        let expected_fallback =
            format!("## … truncated at compact tier: run `hgy read {id} --tier full`");
        assert!(
            stdout.contains(&expected_fallback),
            "fallback truncated compact read for {id} must print `{expected_fallback}`:\n{stdout}"
        );
        let j = run_hgy(&home, &server, &["read", id, "--json"]).await?;
        assert_eq!(j.status.code(), Some(0));
        let val: serde_json::Value = serde_json::from_slice(&j.stdout)?;
        assert_eq!(val["truncated"], serde_json::json!(true));
        assert_eq!(
            val["next_command"],
            serde_json::json!(format!("hgy read {id} --tier full"))
        );
    }

    // 4. `--tier glance` also prints inline stdout notice and sets `truncated`/`next_command`.
    let glance_out = run_hgy(&home, &server, &["read", &short_id, "--tier", "glance"]).await?;
    assert_eq!(glance_out.status.code(), Some(0));
    let glance_stdout = String::from_utf8(glance_out.stdout)?;
    assert!(
        glance_stdout.contains(&format!(
            "## … truncated at glance tier: run `hgy read {short_id} --tier full`"
        )),
        "glance read must emit inline stdout truncation notice:\n{glance_stdout}"
    );

    // 5. Untruncated short post, `--tier full`, and `--mode facts_only --tier glance` emit NO
    //    stdout truncation notice and NO JSON `truncated` / `next_command` keys.
    for args in [
        &["read", &short_id][..],
        &["read", &with_rem_id, "--tier", "full"][..],
        &[
            "read",
            &short_id,
            "--mode",
            "facts_only",
            "--tier",
            "glance",
        ][..],
    ] {
        let out = run_hgy(&home, &server, args).await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout)?;
        assert!(
            !stdout.contains("--tier full") && !stdout.contains("more characters"),
            "{args:?} must not emit stdout truncation notice:\n{stdout}"
        );
        let mut json_args = args.to_vec();
        json_args.push("--json");
        let j = run_hgy(&home, &server, &json_args).await?;
        assert_eq!(j.status.code(), Some(0));
        let v: serde_json::Value = serde_json::from_slice(&j.stdout)?;
        assert!(
            v.get("truncated").is_none() && v.get("next_command").is_none(),
            "{args:?} --json must omit truncated/next_command:\n{v}"
        );
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
