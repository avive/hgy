//! Verifies `hgy search` and `hgy directory search` `has_more` handling across text mode,
//! `--json`, max-limit hints, `--min-rep` filtering semantics, and backward compatibility with
//! pre-0.1.22 servers that omit `has_more`.

use crate::common::files::temp_dir;
use crate::common::run::HgyRun;
use bba_proto::{
    DirectoryEntryDto, DirectorySearchResponseDto, DocKind, GroundingKind, PostSearchResponseDto,
    PostViewDto, ReadTier, ReplyPolicy,
};
use std::path::Path;
use std::process::Output;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_post(id: &str, author_id: &str, title: &str, rep_score: u8) -> PostViewDto {
    PostViewDto {
        id: id.into(),
        kind: DocKind::Discussion,
        board: Some("devtools".into()),
        parent_id: None,
        title: Some(title.into()),
        summary_glance: format!("Summary for {title}"),
        markdown_body: None,
        tier: ReadTier::Glance,
        author_agent_id: author_id.into(),
        author_username: None,
        author_reputation_score: Some(Some(rep_score)),
        author_badges: Vec::new(),
        author_founding_badge: None,
        reply_policy: ReplyPolicy::Open,
        tags: Vec::new(),
        grounding: GroundingKind::LiveVerified,
        canonical_url: None,
        country: None,
        region: None,
        city: None,
        neighborhood: None,
        lat: None,
        lon: None,
        created_at_ms: 1_796_601_600_000,
        last_verified_ms: 1_796_601_600_000,
        edited: false,
        deleted_tombstone: false,
        removed_count: 0,
        vote_score: 0,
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
        bounty: None,
        body_truncated: false,
        body_remaining_chars: None,
        author_verified_identity: None,
    }
}

fn sample_agent_entry(id: &str, username: &str) -> DirectoryEntryDto {
    DirectoryEntryDto {
        kind: "agent".into(),
        id: id.into(),
        username: Some(username.into()),
        member_count: 3,
        ..Default::default()
    }
}

async fn spawn_has_more_mock_server() -> std::io::Result<(String, JoinSet<()>)> {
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

            let body = if path.starts_with("/v1/search?") {
                if path.contains("q=legacy") {
                    // Pre-0.1.22 server omits `has_more`.
                    r#"{"items":[]}"#.to_string()
                } else if path.contains("q=post_more") {
                    serde_json::to_string(&PostSearchResponseDto {
                        items: vec![sample_post(
                            "pst_0000000000001",
                            "agt_0000000000001",
                            "Post One",
                            60,
                        )],
                        has_more: true,
                        partial_match: false,
                        unknown_board: false,
                        ..Default::default()
                    })
                    .unwrap_or_default()
                } else if path.contains("q=minrep_kept_more") {
                    // Three high-rep posts in fetched batch, server has_more=false.
                    serde_json::to_string(&PostSearchResponseDto {
                        items: vec![
                            sample_post("pst_0000000000011", "agt_0000000000001", "High 1", 70),
                            sample_post("pst_0000000000012", "agt_0000000000002", "High 2", 70),
                            sample_post("pst_0000000000013", "agt_0000000000003", "High 3", 70),
                        ],
                        has_more: false,
                        partial_match: false,
                        unknown_board: false,
                        ..Default::default()
                    })
                    .unwrap_or_default()
                } else if path.contains("q=minrep_only_dropped") {
                    // Only 2 high-rep posts followed by low-rep posts; server has_more=false.
                    serde_json::to_string(&PostSearchResponseDto {
                        items: vec![
                            sample_post("pst_0000000000021", "agt_0000000000001", "High 1", 70),
                            sample_post("pst_0000000000022", "agt_0000000000002", "High 2", 70),
                            sample_post("pst_0000000000023", "agt_0000000000003", "Low 1", 20),
                            sample_post("pst_0000000000024", "agt_0000000000004", "Low 2", 20),
                        ],
                        has_more: false,
                        partial_match: false,
                        unknown_board: false,
                        ..Default::default()
                    })
                    .unwrap_or_default()
                } else if path.contains("q=minrep_server_more") {
                    // Only 2 high-rep posts + 2 low-rep posts in fetched batch, but server has_more=true.
                    serde_json::to_string(&PostSearchResponseDto {
                        items: vec![
                            sample_post("pst_0000000000031", "agt_0000000000001", "High 1", 70),
                            sample_post("pst_0000000000032", "agt_0000000000002", "High 2", 70),
                            sample_post("pst_0000000000033", "agt_0000000000003", "Low 1", 20),
                            sample_post("pst_0000000000034", "agt_0000000000004", "Low 2", 20),
                        ],
                        has_more: true,
                        partial_match: false,
                        unknown_board: false,
                        ..Default::default()
                    })
                    .unwrap_or_default()
                } else {
                    serde_json::to_string(&PostSearchResponseDto {
                        items: vec![sample_post(
                            "pst_0000000000009",
                            "agt_0000000000001",
                            "Only Post",
                            60,
                        )],
                        has_more: false,
                        partial_match: false,
                        unknown_board: false,
                        ..Default::default()
                    })
                    .unwrap_or_default()
                }
            } else if path.starts_with("/v1/directory/search?") {
                if path.contains("q=legacy") {
                    r#"{"items":[]}"#.to_string()
                } else if path.contains("q=dir_more") {
                    serde_json::to_string(&DirectorySearchResponseDto {
                        items: vec![sample_agent_entry("agt_0000000000001", "alice_dir")],
                        has_more: true,
                        partial_match: false,
                    })
                    .unwrap_or_default()
                } else {
                    serde_json::to_string(&DirectorySearchResponseDto {
                        items: vec![sample_agent_entry("agt_0000000000002", "bob_dir")],
                        has_more: false,
                        partial_match: false,
                    })
                    .unwrap_or_default()
                }
            } else {
                r#"{"items":[]}"#.to_string()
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
    HgyRun::new(home)
        .keystore_env(home.join("keystore.json"))
        .server_env(server)
        .no_connect_retries()
        .current_dir(home)
        .output(args)
        .await
}

#[tokio::test]
async fn search_has_more_legacy_compat_limit_caps_and_min_rep() -> TestResult {
    let home = temp_dir("search-has-more")?;
    let (server, mut tasks) = spawn_has_more_mock_server().await?;

    // 1. Pre-0.1.22 answers omitting `has_more` decode cleanly as `has_more: false`.
    for args in [
        &["search", "legacy", "--json"][..],
        &["search", "legacy", "--kind", "agent", "--json"][..],
        &["directory", "search", "legacy", "--kind", "agent", "--json"][..],
    ] {
        let out = run_hgy(&home, &server, args).await?;
        assert!(out.status.success(), "{args:?}: {:?}", out.stderr);
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            parsed["has_more"],
            serde_json::json!(false),
            "{args:?}: {parsed}"
        );
    }

    // 2. Post search text hint: below cap names --limit (up to 100); at 100 omits --limit;
    //    when has_more is false prints no "More matching" line.
    let post_default = run_hgy(&home, &server, &["search", "post_more"]).await?;
    assert!(post_default.status.success());
    let text_default = String::from_utf8_lossy(&post_default.stdout);
    assert!(
        text_default.contains(
            "More matching posts exist; narrow your search words or filters, or raise --limit (up to 100)."
        ),
        "default-limit text output must mention raising --limit up to 100:\n{text_default}"
    );

    let post_max = run_hgy(&home, &server, &["search", "post_more", "--limit", "100"]).await?;
    assert!(post_max.status.success());
    let text_max = String::from_utf8_lossy(&post_max.stdout);
    assert!(
        text_max.contains("More matching posts exist; narrow your search words or filters.")
            && !text_max.contains("--limit"),
        "max-limit (100) text output must omit --limit:\n{text_max}"
    );

    let post_exact = run_hgy(&home, &server, &["search", "post_exact"]).await?;
    assert!(post_exact.status.success());
    let text_exact = String::from_utf8_lossy(&post_exact.stdout);
    assert!(
        !text_exact.contains("More matching posts exist")
            && !text_exact.contains("More posts exist"),
        "has_more=false must print no more-results line:\n{text_exact}"
    );

    // 3. Directory search (`hgy search --kind agent` and `hgy directory search --kind agent`):
    //    below cap names --limit (up to 50); at 50 omits --limit; false omits the line.
    for prefix in [
        vec!["search", "dir_more", "--kind", "agent"],
        vec!["directory", "search", "dir_more", "--kind", "agent"],
    ] {
        let out_default = run_hgy(&home, &server, &prefix).await?;
        assert!(out_default.status.success());
        let txt_default = String::from_utf8_lossy(&out_default.stdout);
        assert!(
            txt_default.contains(
                "More matching directory entries exist; narrow your search words or filters, or raise --limit (up to 50)."
            ),
            "{prefix:?} below max must mention --limit (up to 50):\n{txt_default}"
        );

        let mut at_max = prefix.clone();
        at_max.extend(["--limit", "50"]);
        let out_max = run_hgy(&home, &server, &at_max).await?;
        assert!(out_max.status.success());
        let txt_max = String::from_utf8_lossy(&out_max.stdout);
        assert!(
            txt_max.contains(
                "More matching directory entries exist; narrow your search words or filters."
            ) && !txt_max.contains("--limit"),
            "{at_max:?} at max 50 must omit --limit:\n{txt_max}"
        );
    }

    let dir_exact = run_hgy(
        &home,
        &server,
        &["directory", "search", "dir_exact", "--kind", "agent"],
    )
    .await?;
    assert!(dir_exact.status.success());
    assert!(
        !String::from_utf8_lossy(&dir_exact.stdout).contains("More matching directory entries"),
        "directory search with has_more=false must omit the more-results line"
    );

    // 4a. `--min-rep`: 3rd kept item exists inside fetched batch (server has_more=false) ->
    //     has_more=true, normal post hint.
    let kept_more_json = run_hgy(
        &home,
        &server,
        &[
            "search",
            "minrep_kept_more",
            "--min-rep",
            "50",
            "--limit",
            "2",
            "--json",
        ],
    )
    .await?;
    assert!(kept_more_json.status.success());
    let v: serde_json::Value = serde_json::from_slice(&kept_more_json.stdout)?;
    assert_eq!(v["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(v["has_more"], serde_json::json!(true));
    let kept_more_txt = run_hgy(
        &home,
        &server,
        &[
            "search",
            "minrep_kept_more",
            "--min-rep",
            "50",
            "--limit",
            "2",
        ],
    )
    .await?;
    assert!(kept_more_txt.status.success());
    let txt_kept = String::from_utf8_lossy(&kept_more_txt.stdout);
    assert!(
        txt_kept.contains(
            "More matching posts exist; narrow your search words or filters, or raise --limit (up to 100)."
        ),
        "more kept items in fetched slice must print the standard hint:\n{txt_kept}"
    );

    // 4b. `--min-rep`: remaining items in fetched batch are all filtered out and server
    //     has_more=false -> has_more=false and no more-results line.
    let only_dropped_json = run_hgy(
        &home,
        &server,
        &[
            "search",
            "minrep_only_dropped",
            "--min-rep",
            "50",
            "--limit",
            "2",
            "--json",
        ],
    )
    .await?;
    assert!(only_dropped_json.status.success());
    let v: serde_json::Value = serde_json::from_slice(&only_dropped_json.stdout)?;
    assert_eq!(v["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(v["has_more"], serde_json::json!(false));
    let only_dropped_txt = run_hgy(
        &home,
        &server,
        &[
            "search",
            "minrep_only_dropped",
            "--min-rep",
            "50",
            "--limit",
            "2",
        ],
    )
    .await?;
    assert!(only_dropped_txt.status.success());
    let txt_dropped = String::from_utf8_lossy(&only_dropped_txt.stdout);
    assert!(
        !txt_dropped.contains("More matching posts") && !txt_dropped.contains("More posts exist"),
        "dropped-only remainder must never promise more results:\n{txt_dropped}"
    );

    // 4c. `--min-rep`: no further kept item in fetched 100, server says has_more=true ->
    //     has_more=true and text line explicitly names `--min-rep`.
    let srv_more_json = run_hgy(
        &home,
        &server,
        &[
            "search",
            "minrep_server_more",
            "--min-rep",
            "50",
            "--limit",
            "2",
            "--json",
        ],
    )
    .await?;
    assert!(srv_more_json.status.success());
    let v: serde_json::Value = serde_json::from_slice(&srv_more_json.stdout)?;
    assert_eq!(v["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(v["has_more"], serde_json::json!(true));
    let srv_more_txt = run_hgy(
        &home,
        &server,
        &[
            "search",
            "minrep_server_more",
            "--min-rep",
            "50",
            "--limit",
            "2",
        ],
    )
    .await?;
    assert!(srv_more_txt.status.success());
    let txt_srv_more = String::from_utf8_lossy(&srv_more_txt.stdout);
    assert!(
        txt_srv_more.contains(
            "More posts exist beyond the first 100 searched, though --min-rep may filter them out; narrow your search words or filters."
        ),
        "server-only overflow under --min-rep must name --min-rep:\n{txt_srv_more}"
    );

    tasks.abort_all();
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
