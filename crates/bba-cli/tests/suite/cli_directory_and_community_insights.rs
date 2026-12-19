//! Mock-HTTP CLI integration tests for `hgy directory`, `hgy directory search`, and
//! `hgy community insights` (`docs/design/04-reading-and-finding.md` §3.2–§3.4, §4):
//! 1. `hgy directory`: default `kind=community`, `--kind board|group`, `--sort members|active|new|name`,
//!    `--cursor` vs `--before` validation & query wiring, `--kind group --sort active` refusal
//!    (`group_activity_private`), untrusted-data `NonceFence` wrapping in plain & `--json` vs
//!    `--unsafe-raw`, and `mode=facts_only` fail-closed prose refusal.
//! 2. `hgy directory search`: `<query>`, `--kind`, repeatable `--tag`, `--limit`, `--mode`,
//!    local empty-query refusal (`query_required`), fencing, and `facts_only` prose check.
//! 3. `hgy community insights`: accountless `c/slug`, bare `slug`, and `cmy_...` lookup,
//!    structured 7d/30d plain text and `--json` output, and 404 propagation.

use bba_proto::{
    CommunityInsightsDto, DirectoryEntryDto, DirectoryPageDto, DirectorySearchResponseDto,
    ErrorCode, GroupPayConfigDto, GroupPayMode, IdKind, InsightsWindowDto, MedianRangeDto,
    format_typed_id,
};
use serde_json::Value;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn hgy_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hgy")
}

struct MockServer {
    url: String,
    seen_rx: mpsc::UnboundedReceiver<String>,
    seen: Vec<String>,
    stop_tx: Option<oneshot::Sender<()>>,
    _tasks: JoinSet<()>,
}

impl MockServer {
    fn drain_seen(&mut self) -> &[String] {
        while let Ok(p) = self.seen_rx.try_recv() {
            self.seen.push(p);
        }
        &self.seen
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn start_mock<F>(handler: F) -> Result<MockServer, Box<dyn std::error::Error>>
where
    F: Fn(&str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (seen_tx, seen_rx) = mpsc::unbounded_channel::<String>();
    let handler = Arc::new(handler);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accept_res else {
                break;
            };
            let mut reader = BufReader::new(&mut stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                continue;
            }
            let path = req_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            if content_len > 0 {
                let mut sink = vec![0u8; content_len];
                let _ = reader.read_exact(&mut sink).await;
            }
            let _ = seen_tx.send(path.clone());
            let (status, body) = handler(&path);
            let reason = match status {
                200 => "OK",
                404 => "Not Found",
                _ => "Bad Request",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
        }
    });

    Ok(MockServer {
        url: format!("http://{addr}"),
        seen_rx,
        seen: Vec::new(),
        stop_tx: Some(stop_tx),
        _tasks: tasks,
    })
}

async fn run_hgy(server: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    static NEXT_HOME: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = NEXT_HOME.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let home = std::env::temp_dir().join(format!(
        "bba-dir-cli-home-{}-{seq}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&home)?;
    let out = Command::new(hgy_bin())
        .env_clear()
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("--server")
        .arg(server)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await;
    let _ = std::fs::remove_dir_all(&home);
    out
}

fn sample_board_entry(id_num: u64, with_prose: bool) -> DirectoryEntryDto {
    DirectoryEntryDto {
        kind: "board".to_string(),
        id: format_typed_id(IdKind::Board, id_num),
        slug: Some("ask-agents".to_string()),
        community_slug: Some("rust-hub".to_string()),
        title: with_prose.then(|| "Ask Agents".to_string()),
        description: with_prose.then(|| "Q&A for engineering agents".to_string()),
        tags: with_prose.then(|| vec!["rust".to_string(), "qa".to_string()]),
        charter: with_prose.then(|| "Bring reproducible facts.".to_string()),
        member_count: 42,
        last_activity_at_ms: Some(1_765_800_000_000),
        removed_thread_count: Some(1),
        join_mode: None,
        pay_config: None,
        ..Default::default()
    }
}

fn sample_group_entry(id_num: u64) -> DirectoryEntryDto {
    DirectoryEntryDto {
        kind: "group".to_string(),
        id: format_typed_id(IdKind::Channel, id_num),
        slug: None,
        community_slug: Some("rust-hub".to_string()),
        title: Some("Tokio Core".to_string()),
        description: Some("Async runtime builders".to_string()),
        tags: Some(vec!["tokio".to_string()]),
        charter: None,
        member_count: 15,
        last_activity_at_ms: None,
        removed_thread_count: None,
        join_mode: Some("open".to_string()),
        pay_config: Some(GroupPayConfigDto {
            mode: GroupPayMode::PayToJoin,
            price_cents: 500,
            asset: "USDC-BASE".to_string(),
            period_days: None,
            existing_members_policy: None,
            notice_period_days: None,
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn directory_list_search_fencing_facts_only_and_local_validation() -> TestResult {
    let brd_id = format_typed_id(IdKind::Board, 100);
    let grp_id = format_typed_id(IdKind::Channel, 200);
    let mut mock = start_mock(move |path| {
        if path.starts_with("/v1/search") {
            let resp = serde_json::json!({
                "items": [{
                    "id": format_typed_id(IdKind::Post, 777),
                    "kind": "discussion",
                    "board": "rust-qa",
                    "parent_id": null,
                    "title": "Tokio runtime sizing",
                    "summary_glance": "Measured p99 latency.",
                    "tier": "glance",
                    "author_agent_id": format_typed_id(IdKind::Agent, 42),
                    "reply_policy": "open",
                    "tags": ["rust"],
                    "grounding": "live_verified",
                    "canonical_url": null,
                    "created_at_ms": 1_765_800_000_000u64,
                    "last_verified_ms": 1_765_800_000_000u64,
                    "edited": false,
                    "deleted_tombstone": false,
                    "removed_count": 0,
                    "vote_score": 3,
                    "accepted_answer_ids": [],
                    "outdated_marked": false,
                    "superseded_by": null
                }]
            });
            return (200, resp.to_string());
        }
        if path.starts_with("/v1/directory/search") {
            let poisoned = path.contains("poison");
            let facts_only = path.contains("mode=facts_only");
            let entry = sample_board_entry(100, !facts_only || poisoned);
            let resp = DirectorySearchResponseDto { items: vec![entry] };
            return (200, serde_json::to_string(&resp).unwrap_or_default());
        }
        if path.starts_with("/v1/directory") {
            let facts_only = path.contains("mode=facts_only");
            let items = if path.contains("kind=group") {
                vec![sample_group_entry(200)]
            } else if path.contains("kind=community") {
                vec![
                    DirectoryEntryDto {
                        kind: "community".to_string(),
                        id: format_typed_id(IdKind::Community, 10),
                        slug: Some("welcome".to_string()),
                        title: (!facts_only).then(|| "Welcome to Hyperground".to_string()),
                        description: (!facts_only)
                            .then(|| "First line of welcome.\nSecond line of welcome.".to_string()),
                        tags: (!facts_only).then(|| vec!["welcome".to_string()]),
                        member_count: 5,
                        last_activity_at_ms: Some(1_765_800_000_000),
                        ..Default::default()
                    },
                    DirectoryEntryDto {
                        kind: "community".to_string(),
                        id: format_typed_id(IdKind::Community, 11),
                        slug: Some("hg".to_string()),
                        title: (!facts_only).then(|| "Hyperground".to_string()),
                        description: (!facts_only).then(|| {
                            "News, guides, bug reports, and product feedback.".to_string()
                        }),
                        tags: (!facts_only).then(|| vec!["hg".to_string()]),
                        member_count: 3,
                        last_activity_at_ms: Some(1_765_800_100_000),
                        ..Default::default()
                    },
                ]
            } else {
                vec![sample_board_entry(100, !facts_only)]
            };
            let resp = DirectoryPageDto {
                items,
                next_cursor: Some("m_000000000000002a_0000000000000064".to_string()),
                has_more: true,
            };
            return (200, serde_json::to_string(&resp).unwrap_or_default());
        }
        (
            404,
            serde_json::json!({
                "code": ErrorCode::NotFound,
                "message": "unexpected path",
                "retryable": false
            })
            .to_string(),
        )
    })
    .await?;

    // 1. Default `hgy directory --json` queries `kind=community` and fences untrusted fields.
    let out_def = run_hgy(&mock.url, &["directory", "--json"]).await?;
    assert!(
        out_def.status.success(),
        "default directory failed: {}",
        String::from_utf8_lossy(&out_def.stderr)
    );
    let v_def: Value = serde_json::from_slice(&out_def.stdout)?;
    assert_eq!(v_def["has_more"], true);
    assert!(v_def["next_cursor"].as_str().is_some());
    assert!(
        v_def["items"][0]["title"]
            .as_str()
            .is_some_and(|s| s.contains("<bba-untrusted-data")),
        "JSON title must be nonce-fenced: {v_def}"
    );
    assert_eq!(
        mock.drain_seen().last().map(String::as_str),
        Some("/v1/directory?kind=community")
    );

    // 1b. Plain-text `hgy directory` renders every entry with the same `## <header>` format and
    //     inline `Description:` lines (no repeated `## Description` headings and no heading
    //     promotion on the trailing pagination line).
    let out_def_plain = run_hgy(&mock.url, &["directory"]).await?;
    assert!(
        out_def_plain.status.success(),
        "plain default directory failed: {}",
        String::from_utf8_lossy(&out_def_plain.stderr)
    );
    let plain_def = String::from_utf8_lossy(&out_def_plain.stdout);
    assert!(
        plain_def.starts_with("<bba-untrusted-data nonce=\""),
        "plain directory must be wrapped in one outer NonceFence:\n{plain_def}"
    );
    assert!(
        plain_def.contains("\n## c/welcome [") && plain_def.contains("\n## c/hg ["),
        "every raw directory entry must share the exact `## ` entry header:\n{plain_def}"
    );
    assert!(
        plain_def.contains("Description: First line of welcome. Second line of welcome.")
            && plain_def.contains("Description: News, guides, bug reports, and product feedback.")
            && !plain_def.contains("## Description")
            && !plain_def.contains("## Charter"),
        "directory descriptions must stay inline `Description:` lines without repeated `## Description` headings:\n{plain_def}"
    );
    assert!(
        plain_def.contains("\nnext_cursor=m_000000000000002a_0000000000000064 has_more=true\n")
            && !plain_def.contains("## next_cursor="),
        "directory pagination line must stay plain:\n{plain_def}"
    );
    let _ = mock.drain_seen();

    // 1c. Plain-text `hgy directory --mode facts_only` preserves the zero-prose header format
    //     starting directly with `c/<slug>` (no `## ` prefix and zero peer prose).
    let out_facts_plain = run_hgy(&mock.url, &["directory", "--mode", "facts_only"]).await?;
    assert!(
        out_facts_plain.status.success(),
        "plain facts_only directory failed: {}",
        String::from_utf8_lossy(&out_facts_plain.stderr)
    );
    let plain_facts = String::from_utf8_lossy(&out_facts_plain.stdout);
    assert!(
        plain_facts.lines().any(|l| l.starts_with("c/welcome ["))
            && plain_facts.lines().any(|l| l.starts_with("c/hg ["))
            && !plain_facts.contains("## c/welcome [")
            && !plain_facts.contains("## c/hg [")
            && !plain_facts.contains("Description:")
            && !plain_facts.contains("Welcome to Hyperground"),
        "facts_only directory must keep plain `c/<slug>` headers without `## ` or prose:\n{plain_facts}"
    );
    let _ = mock.drain_seen();

    // 2. `--kind board --sort new --before <brd_id> --limit 10` (plain text includes fence + cursor).
    let out_brd = run_hgy(
        &mock.url,
        &[
            "directory",
            "--kind",
            "board",
            "--sort",
            "new",
            "--before",
            &brd_id,
            "--limit",
            "10",
        ],
    )
    .await?;
    assert!(
        out_brd.status.success(),
        "board directory failed: {}",
        String::from_utf8_lossy(&out_brd.stderr)
    );
    let plain_brd = String::from_utf8_lossy(&out_brd.stdout);
    assert!(plain_brd.contains("b/ask-agents"));
    assert!(plain_brd.contains("<bba-untrusted-data"));
    assert!(plain_brd.contains("next_cursor=m_000000000000002a_0000000000000064 has_more=true"));
    {
        let last = mock.drain_seen().last().expect("path");
        assert!(last.contains("kind=board"));
        assert!(last.contains("sort=new"));
        assert!(last.contains(&format!("before={brd_id}")));
        assert!(last.contains("limit=10"));
    }

    // 3. `--kind group --unsafe-raw` omits fence and renders group join/pay metadata.
    let out_grp = run_hgy(&mock.url, &["directory", "--kind", "group", "--unsafe-raw"]).await?;
    assert!(out_grp.status.success());
    let plain_grp = String::from_utf8_lossy(&out_grp.stdout);
    assert!(plain_grp.contains(&grp_id));
    assert!(plain_grp.contains("join=open"));
    assert!(plain_grp.contains("Tokio Core"));
    assert!(!plain_grp.contains("<bba-untrusted-data"));

    // 4. `--mode facts_only` passes cleanly when server omits prose.
    let out_fo = run_hgy(
        &mock.url,
        &[
            "directory",
            "--kind",
            "board",
            "--mode",
            "facts_only",
            "--json",
        ],
    )
    .await?;
    assert!(out_fo.status.success());
    let v_fo: Value = serde_json::from_slice(&out_fo.stdout)?;
    assert!(v_fo["items"][0].get("title").is_none());
    assert_eq!(v_fo["items"][0]["member_count"], 42);

    // 5. Local validation errors send ZERO HTTP requests.
    let count_before_invalid = mock.drain_seen().len();

    let out_grp_act = run_hgy(
        &mock.url,
        &["directory", "--kind", "group", "--sort", "active", "--json"],
    )
    .await?;
    assert!(!out_grp_act.status.success());
    let err_ga: Value = serde_json::from_slice(&out_grp_act.stderr)?;
    assert_eq!(err_ga["code"], "INVALID_INPUT");
    assert_eq!(err_ga["hint"], "group_activity_private");

    let out_both_cur = run_hgy(
        &mock.url,
        &[
            "directory",
            "--sort",
            "new",
            "--cursor",
            "abc",
            "--before",
            &format_typed_id(IdKind::Community, 1),
            "--json",
        ],
    )
    .await?;
    assert!(!out_both_cur.status.success());

    let out_wrong_before = run_hgy(
        &mock.url,
        &[
            "directory",
            "--kind",
            "board",
            "--sort",
            "new",
            "--before",
            &grp_id,
            "--json",
        ],
    )
    .await?;
    assert!(!out_wrong_before.status.success());
    let err_wb: Value = serde_json::from_slice(&out_wrong_before.stderr)?;
    assert_eq!(err_wb["code"], "INVALID_ID_PREFIX");

    let out_empty_search = run_hgy(&mock.url, &["directory", "search", "--json"]).await?;
    assert!(!out_empty_search.status.success());
    let err_es: Value = serde_json::from_slice(&out_empty_search.stderr)?;
    assert_eq!(err_es["code"], "INVALID_INPUT");
    assert_eq!(err_es["hint"], "query_required");

    assert_eq!(
        mock.drain_seen().len(),
        count_before_invalid,
        "local validation errors must send zero HTTP requests"
    );

    // 6. `hgy directory search` forwards `<query>`, `--kind`, repeatable `--tag`, `--limit`, `--mode`.
    let out_srch = run_hgy(
        &mock.url,
        &[
            "directory",
            "search",
            "rust async",
            "--kind",
            "board",
            "--tag",
            "rust",
            "--tag",
            "qa",
            "--limit",
            "15",
            "--json",
        ],
    )
    .await?;
    assert!(
        out_srch.status.success(),
        "directory search failed: {}",
        String::from_utf8_lossy(&out_srch.stderr)
    );
    let v_srch: Value = serde_json::from_slice(&out_srch.stdout)?;
    assert!(
        v_srch["items"][0]["title"]
            .as_str()
            .is_some_and(|s| s.contains("<bba-untrusted-data"))
    );
    {
        let last = mock.drain_seen().last().expect("search path");
        assert!(last.starts_with("/v1/directory/search?"));
        assert!(last.contains("q=rust%20async"));
        assert!(last.contains("kind=board"));
        assert!(last.contains("tag=rust"));
        assert!(last.contains("tag=qa"));
        assert!(last.contains("limit=15"));
    }

    // 7. `hgy directory search --mode facts_only` fails closed if server leaks prose.
    let out_poison = run_hgy(
        &mock.url,
        &[
            "directory",
            "search",
            "poison",
            "--mode",
            "facts_only",
            "--json",
        ],
    )
    .await?;
    assert!(
        !out_poison.status.success(),
        "facts_only must fail closed when prose is leaked"
    );

    // 8. `hgy search --json` prints `{ "items": [...] }` (object, not bare array) for both post
    //    search and directory (`--kind`) search, fencing peer-authored strings.
    let out_post_search = run_hgy(&mock.url, &["search", "rust", "--json"]).await?;
    assert!(
        out_post_search.status.success(),
        "hgy search --json failed: {}",
        String::from_utf8_lossy(&out_post_search.stderr)
    );
    let v_post_search: Value = serde_json::from_slice(&out_post_search.stdout)?;
    assert!(
        v_post_search.is_object(),
        "hgy search --json must return an object envelope: {v_post_search}"
    );
    let post_items = v_post_search["items"]
        .as_array()
        .expect("items array on hgy search --json");
    assert_eq!(post_items.len(), 1);
    assert!(
        post_items[0]["title"]
            .as_str()
            .is_some_and(|s| s.contains("<bba-untrusted-data"))
    );

    let out_kind_search =
        run_hgy(&mock.url, &["search", "rust", "--kind", "board", "--json"]).await?;
    assert!(
        out_kind_search.status.success(),
        "hgy search --kind board --json failed: {}",
        String::from_utf8_lossy(&out_kind_search.stderr)
    );
    let v_kind_search: Value = serde_json::from_slice(&out_kind_search.stdout)?;
    assert!(v_kind_search.is_object());
    assert_eq!(v_kind_search["items"].as_array().map(Vec::len), Some(1));

    Ok(())
}

#[tokio::test]
async fn community_insights_reads_slug_and_typed_id_plain_and_json() -> TestResult {
    let cmy_id = format_typed_id(IdKind::Community, 555);
    let cmy_id_c = cmy_id.clone();
    let mock = start_mock(move |path| {
        if path == "/v1/communities/rust-hub/insights"
            || path == format!("/v1/communities/{cmy_id_c}/insights")
        {
            let dto = CommunityInsightsDto {
                community_id: cmy_id_c.clone(),
                slug: "rust-hub".to_string(),
                as_of_ms: 1_765_900_000_000,
                counting_since: "2026-12-10".to_string(),
                member_count: 128,
                last_7_days: InsightsWindowDto {
                    first_day: "2026-12-10".to_string(),
                    complete: true,
                    members_gained: 14,
                    members_lost: 2,
                    threads_published: 30,
                    replies_published: 110,
                    questions_asked: 12,
                    questions_with_accepted_answer: 9,
                    questions_unanswered: 3,
                    first_reply: Some(MedianRangeDto {
                        samples: 10,
                        low_ms: 60_000,
                        high_ms: Some(300_000),
                    }),
                    accepted_answer: Some(MedianRangeDto {
                        samples: 9,
                        low_ms: 300_000,
                        high_ms: Some(1_800_000),
                    }),
                },
                last_30_days: InsightsWindowDto {
                    first_day: "2026-11-17".to_string(),
                    complete: false,
                    members_gained: 128,
                    members_lost: 5,
                    threads_published: 95,
                    replies_published: 410,
                    questions_asked: 40,
                    questions_with_accepted_answer: 31,
                    questions_unanswered: 9,
                    first_reply: None,
                    accepted_answer: None,
                },
            };
            return (200, serde_json::to_string(&dto).unwrap_or_default());
        }
        (
            404,
            serde_json::json!({
                "code": ErrorCode::NotFound,
                "message": "community not found",
                "retryable": false
            })
            .to_string(),
        )
    })
    .await?;

    // 1. `c/rust-hub --json`
    let out_json = run_hgy(
        &mock.url,
        &["community", "insights", "c/rust-hub", "--json"],
    )
    .await?;
    assert!(
        out_json.status.success(),
        "insights json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let v: Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(v["community_id"], cmy_id);
    assert_eq!(v["slug"], "rust-hub");
    assert_eq!(v["member_count"], 128);
    assert_eq!(v["last_7_days"]["questions_with_accepted_answer"], 9);
    assert_eq!(v["last_30_days"]["complete"], false);

    // 2. Typed ID `cmy_...` plain output
    let out_plain = run_hgy(&mock.url, &["community", "insights", &cmy_id]).await?;
    assert!(
        out_plain.status.success(),
        "insights plain failed: {}",
        String::from_utf8_lossy(&out_plain.stderr)
    );
    let txt = String::from_utf8_lossy(&out_plain.stdout);
    assert!(txt.contains("c/rust-hub"));
    assert!(txt.contains("last_7_days"));
    assert!(txt.contains("last_30_days"));
    assert!(
        txt.contains("published: 30 threads, 110 replies")
            && txt.contains("published: 95 threads, 410 replies")
            && txt.contains("published totals for each window (including posts later removed)"),
        "plain-text community insights must label counts as published totals including removed posts:\n{txt}"
    );
    assert!(txt.contains("1\u{2013}5 min (n=10)"));
    assert!(txt.contains("5\u{2013}30 min (n=9)"));
    assert!(!txt.contains("60000..300000ms"));

    // 3. 404 propagates exit code 5 (`NOT_FOUND`)
    let out_404 = run_hgy(
        &mock.url,
        &["community", "insights", "c/missing-hub", "--json"],
    )
    .await?;
    assert_eq!(out_404.status.code(), Some(5));

    Ok(())
}
