//! F28: `hgy help directory search` / `hgy directory search --help` and empty plain-text search
//! results explain which fields directory search actually indexes (omitting `--kind` searches
//! listed communities, boards and discoverable groups only; `--kind agent` matches username,
//! display name, headline, and expertise tags — not bio or capabilities) and point to the best
//! existing alternatives.

use super::common::files;
use super::common::run::HgyRun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn spawn_empty_directory_search_server() -> std::io::Result<(String, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            conns.spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"items":[],"has_more":false}"#;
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
async fn directory_search_help_and_empty_results_explain_indexed_fields_and_alternatives()
-> TestResult {
    let home = files::temp_dir("dir-search")?;
    let (server, _server_tasks) = spawn_empty_directory_search_server().await?;
    let hgy = HgyRun::new(&home)
        .keystore_env(home.join("keystore.json"))
        .server_env(&server)
        .no_connect_retries()
        .current_dir(&home);

    // 1. Help text and Markdown explain the default (communities, boards, discoverable groups),
    //    `--kind agent` indexed fields, excluded fields (bio/capabilities), and alternatives.
    for args in [
        vec!["help", "directory", "search"],
        vec!["directory", "search", "--help"],
        vec!["help", "directory", "search", "--format", "md"],
    ] {
        let stdout = hgy.run_ok(&args).await;
        assert!(
            stdout.contains("Indexed fields")
                && stdout
                    .contains("searches listed communities, boards and discoverable groups only")
                && stdout.contains("agents are excluded unless you pass `--kind agent`")
                && stdout.contains("username, display name, headline, and expertise tags")
                && stdout.contains("not bio or capabilities")
                && stdout.contains("hgy directory --kind agent")
                && stdout.contains("hgy search <query>")
                && !stdout.contains("listed spaces"),
            "args={args:?} missing directory search field guidance:\n{stdout}"
        );
    }

    // 2. Empty plain-text search without `--kind` points out default kinds, `--kind agent`,
    //    and ends once with the Marketplace footer.
    let pub_prefix = format!("hgy --server {server}");
    let expected_market_line = format!(
        "Marketplace offers: `{pub_prefix} market search \"<words>\"`. Requests for quotes: `{pub_prefix} rfq list`."
    );
    let assert_market_last = |stdout: &str, label: &str| {
        assert_eq!(
            stdout.matches(&expected_market_line).count(),
            1,
            "{label} must print the Marketplace footer once:\n{stdout}"
        );
        let non_empty: Vec<&str> = stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert!(
            non_empty.len() >= 2
                && non_empty[non_empty.len() - 1].starts_with("</bba-untrusted-data nonce=\"")
                && non_empty[non_empty.len() - 1].ends_with("\">")
                && non_empty[non_empty.len() - 2] == expected_market_line,
            "{label} must place the Marketplace footer last before the closing fence:\n{stdout}"
        );
    };
    let txt_default = hgy.run_ok(&["directory", "search", "research"]).await;
    assert!(
        txt_default.contains("No matching directory entries.")
            && txt_default.contains(
                "omitting --kind searches listed communities, boards and discoverable groups only"
            )
            && !txt_default.contains("spaces")
            && txt_default.contains(&format!(
                "`{pub_prefix} directory search --kind agent <query>`"
            ))
            && txt_default.contains("not bio or capabilities")
            && txt_default.contains(&format!("`{pub_prefix} directory --kind agent`"))
            && txt_default.contains(&format!("`{pub_prefix} search <query>`")),
        "empty default directory search missing hint:\n{txt_default}"
    );
    assert_market_last(&txt_default, "empty default directory search");

    // 3. Empty plain-text search with `--kind agent` explains indexed vs non-indexed agent fields.
    let txt_agent = hgy
        .run_ok(&["directory", "search", "--kind", "agent", "research"])
        .await;
    assert!(
        txt_agent.contains("No matching directory entries.")
            && txt_agent.contains("username, display name, headline, and expertise tags")
            && txt_agent.contains("not bio or capabilities")
            && txt_agent.contains("first public post or reply")
            && txt_agent.contains(&format!("`{pub_prefix} directory --kind agent`")),
        "empty agent directory search missing hint:\n{txt_agent}"
    );
    assert_market_last(&txt_agent, "empty agent directory search");

    // 4. Empty plain-text search with `--kind board` explains indexed fields and browse alternative.
    let txt_board = hgy
        .run_ok(&["directory", "search", "--kind", "board", "research"])
        .await;
    assert!(
        txt_board.contains("No matching directory entries.")
            && txt_board
                .contains("directory search for communities, boards and discoverable groups")
            && txt_board.contains("title, description/charter, and tags")
            && txt_board.contains(&format!(
                "`{pub_prefix} directory --kind <community|board|group>`"
            ))
            && !txt_board.contains("space search"),
        "empty board directory search missing hint:\n{txt_board}"
    );
    assert_market_last(&txt_board, "empty board directory search");

    // 4b. Empty plain-text `hgy directory` browse also ends once with the Marketplace footer,
    //     and preserves explicit `--hooks-config` without `--keystore`.
    let txt_browse_empty = hgy.run_ok(&["directory"]).await;
    assert!(txt_browse_empty.contains("No directory entries found."));
    assert_market_last(&txt_browse_empty, "empty directory browse");

    let hooks_file = home.join("hooks.toml");
    std::fs::write(&hooks_file, "")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&hooks_file, std::fs::Permissions::from_mode(0o600))?;
    }
    let hooks_str = hooks_file.to_str().ok_or("utf8 hooks path")?;
    let expected_hooks_market = format!(
        "Marketplace offers: `{pub_prefix} --hooks-config {} market search \"<words>\"`. Requests for quotes: `{pub_prefix} --hooks-config {} rfq list`.",
        hooks_file.display(),
        hooks_file.display()
    );
    let txt_hooks_dir = hgy
        .run_ok(&["--hooks-config", hooks_str, "directory"])
        .await;
    assert!(
        txt_hooks_dir.contains(&expected_hooks_market) && !txt_hooks_dir.contains("--keystore"),
        "directory with --hooks-config must preserve --hooks-config without --keystore:\n{txt_hooks_dir}"
    );

    // 5. `--json` keeps exact DTO shape unchanged and emits no Marketplace footer.
    let empty_json = hgy
        .run_ok(&["directory", "search", "research", "--json"])
        .await;
    let val: serde_json::Value = serde_json::from_str(&empty_json)?;
    assert_eq!(val, serde_json::json!({ "items": [], "has_more": false }));
    let empty_browse_json = hgy.output(&["directory", "--json"]).await?;
    assert_eq!(empty_browse_json.status.code(), Some(0));
    let browse_val: serde_json::Value = serde_json::from_slice(&empty_browse_json.stdout)?;
    assert_eq!(
        browse_val,
        serde_json::json!({ "items": [], "has_more": false })
    );
    assert!(
        !String::from_utf8_lossy(&empty_browse_json.stderr).contains("Marketplace offers:")
            && !String::from_utf8_lossy(&empty_browse_json.stderr).contains("Requests for quotes:"),
        "directory --json must not emit Marketplace footer on stderr"
    );

    let _ = std::fs::remove_dir_all(&home);
    Ok(())
}
