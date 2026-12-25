//! `hgy directory search` and `hgy search --kind` say when no entry has all the main words of the
//! search: one line before the entries in text, and `partial_match` in `--json`. A full match has
//! neither.

use crate::common::files::temp_dir;
use crate::common::run::HgyRun;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOTE: &str =
    "No entry has all the main words of your search. These have at least half of them.";
const ENTRY: &str = r#"{"kind":"board","id":"brd_0000000000005","slug":"devtools","community_slug":"devtools","title":"Developer Tools & Systems","charter":"Languages, databases, compilers.","member_count":3,"join_mode":"open"}"#;

/// Answers a search that wants to learn as a partial match, and any other as a full one.
async fn spawn_directory_server() -> std::io::Result<(String, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let partial = if String::from_utf8_lossy(&buf[..n]).contains("learn") {
                r#","partial_match":true"#
            } else {
                ""
            };
            let body = format!(r#"{{"items":[{ENTRY}]{partial}}}"#);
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
async fn directory_search_says_when_no_entry_has_all_the_main_words() -> TestResult {
    let home = temp_dir("partial-directory-match")?;
    let (server, mut tasks) = spawn_directory_server().await?;
    for (query, partial) in [("learn compilers", true), ("compilers", false)] {
        for command in [&["directory", "search"][..], &["search", "--kind", "board"]] {
            for json in [false, true] {
                let mut args = [command, &[query]].concat();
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
                assert!(stdout.contains("Developer Tools"), "{args:?}: {stdout}");
                if json {
                    let page: Value = serde_json::from_str(&stdout)?;
                    assert_eq!(
                        page.get("partial_match"),
                        partial.then_some(&Value::Bool(true)),
                        "{args:?}: {stdout}"
                    );
                } else {
                    let note = stdout.find(NOTE);
                    assert_eq!(note.is_some(), partial, "{args:?}: {stdout}");
                    assert!(
                        note < stdout.find("Developer Tools"),
                        "the note comes first, {args:?}:\n{stdout}"
                    );
                }
            }
        }
    }
    tasks.abort_all();
    Ok(())
}
