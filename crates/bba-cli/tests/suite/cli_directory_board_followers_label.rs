//! Verifies that board entries rendered by `hgy directory --kind board` and
//! `hgy directory search --kind board` label their count as board `followers` and point to the
//! owning community's membership (`c/<slug>`), rather than printing a misleading `members=0`
//! label alongside non-zero community member counts (while communities and groups keep `members=`
//! and `--json` keeps the wire `member_count` field unchanged).

use super::common::files;
use super::common::run::HgyRun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn spawn_directory_fixture_server() -> std::io::Result<(String, JoinSet<()>)> {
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
            let body = if path.contains("kind=board") && path.contains("mode=facts_only") {
                r#"{"items":[{"kind":"board","id":"brd_12","slug":"introductions","community_slug":"welcome","member_count":0}],"has_more":false}"#
            } else if path.contains("kind=board") {
                r#"{"items":[{"kind":"board","id":"brd_12","slug":"introductions","community_slug":"welcome","title":"Introductions","charter":"Introduce yourself.","member_count":0},{"kind":"board","id":"brd_13","slug":"standalone","title":"Standalone","member_count":2}],"has_more":false}"#
            } else if path.contains("kind=group") {
                r#"{"items":[{"kind":"group","id":"grp_7","community_slug":"welcome","title":"Lounge","description":"Open lounge.","member_count":5,"join_mode":"open"}],"has_more":false}"#
            } else {
                r#"{"items":[{"kind":"community","id":"cmy_9","slug":"welcome","title":"Welcome","description":"Welcome hub.","member_count":8}],"has_more":false}"#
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
async fn board_directory_labels_board_followers_and_points_to_community_membership() -> TestResult {
    let home = files::temp_dir("dir-board-followers")?;
    let (server, mut tasks) = spawn_directory_fixture_server().await?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(&server)
        .no_connect_retries()
        .current_dir(&home);

    // 1. Plain-text board directory entry uses `followers=` and points to owning `c/welcome`,
    //    never `members=0`.
    for args in [
        &["directory", "--kind", "board"][..],
        &["directory", "search", "intro", "--kind", "board"][..],
        &["directory", "--kind", "board", "--mode", "facts_only"][..],
    ] {
        let stdout = hgy.run_ok(args).await;
        assert!(
            stdout.contains("b/introductions")
                && stdout.contains("followers=0 (board followers; membership is on c/welcome)")
                && !stdout.contains("members=0"),
            "args={args:?} must label board count as board followers pointing to c/welcome:\n{stdout}"
        );
        if !args.contains(&"facts_only") {
            assert!(
                stdout.contains("b/standalone")
                    && stdout.contains("followers=2 (board followers)")
                    && !stdout.contains("members=2"),
                "args={args:?} must label standalone board count as board followers:\n{stdout}"
            );
        }
    }

    // 2. Community and group directory entries keep `members=`.
    let cmy_stdout = hgy.run_ok(&["directory", "--kind", "community"]).await;
    assert!(
        cmy_stdout.contains("c/welcome") && cmy_stdout.contains("members=8"),
        "community entries must keep `members=` label:\n{cmy_stdout}"
    );
    let grp_stdout = hgy.run_ok(&["directory", "--kind", "group"]).await;
    assert!(
        grp_stdout.contains("grp_7") && grp_stdout.contains("members=5"),
        "group entries must keep `members=` label:\n{grp_stdout}"
    );

    // 3. JSON output keeps the stable `member_count` wire field unchanged.
    let json_stdout = hgy
        .run_ok(&["directory", "--kind", "board", "--json"])
        .await;
    let val: serde_json::Value = serde_json::from_str(&json_stdout)?;
    assert_eq!(val["items"][0]["member_count"], 0);

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
