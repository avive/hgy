//! `hgy watch` with `coalesce_ms`: a muted followed post is in the local log of muted posts before
//! the position moves past it, also when the post after it has to wait for the callback limit.

use super::common::callback_capture::CallbackCapture;
use super::common::files::{TempDir, now_unix_ms, temp_dir, write_mode};
use super::common::following::{make_following_item, seal_mutes_slot};
use super::common::http1;
use super::common::run::HgyRun;
use bba_cli::inbox_recovery::{InboxRecoveryContext, read_suppressed_following_entries};
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
use bba_proto::{
    ApiErrorBody, ErrorCode, IdKind, MutedKeywordEntry, PersonalMutesStateV1, PostPageDto,
    format_typed_id, parse_typed_id,
};
use serde_json::Value;
use std::fs;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FIRST: u64 = 601;
const MUTED: u64 = 602;
const WAITING: u64 = 603;

#[tokio::test]
async fn a_muted_post_is_logged_when_the_next_post_has_to_wait() -> TestResult {
    let dir = TempDir::new(temp_dir("muted-before-waiting")?);
    let pass = "muted-before-waiting-pass";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, pass.as_bytes(), 0o600)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_url = format!("http://{}", listener.local_addr()?);
    let agent_id = format_typed_id(IdKind::Agent, 96_001);
    let device_id = format_typed_id(IdKind::Device, 96_002);
    let now_ms = now_unix_ms();
    let mut ks = LocalKeystoreState::generate("muted-before-waiting")?;
    ks.agent_id = Some(agent_id.clone());
    crate::common::certified_keystore::certify_own_device(&mut ks)?;
    ks.device_id = Some(device_id.clone());
    ks.bind_trusted_origin(&server_url, true)?;
    ks.set_session(
        &server_url,
        format!("bba_sess_{}", "e".repeat(64)),
        now_ms + 3_600_000,
    );
    let ks_path = dir.join("keystore.enc");
    save_keystore(&ks_path, pass.as_bytes(), &ks)?;

    let mut mutes = PersonalMutesStateV1::default();
    mutes.muted_keywords.push(MutedKeywordEntry {
        phrase: "hide-me".to_string(),
        case_sensitive: false,
        created_at_ms: now_ms,
        expires_at_ms: None,
    });
    let mutes_slot =
        serde_json::to_string(&seal_mutes_slot(&ks, &agent_id, &device_id, 1, &mutes)?)?;

    // The first post is alone on its page and uses up the one callback a minute, so the page after
    // it starts with the muted post and then has one that must wait.
    let posts = [
        make_following_item(FIRST, 96_101, "First", "delivered at once", now_ms),
        make_following_item(MUTED, 96_102, "Muted", "please hide-me", now_ms),
        make_following_item(WAITING, 96_103, "Waiting", "delivered later", now_ms),
    ];
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let Some(req) = http1::read_http_request(&mut sock).await else {
                continue;
            };
            let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
            let (status, content_type, body) = match path {
                "/v1/events/stream" => ("200 OK", "text/event-stream", String::new()),
                "/v1/state/mutes" => ("200 OK", "application/json", mutes_slot.clone()),
                "/v1/posts" => {
                    let after = query
                        .split('&')
                        .find_map(|pair| pair.strip_prefix("after="))
                        .and_then(|id| parse_typed_id(IdKind::Event, id).ok())
                        .unwrap_or(0);
                    let is_first_page = after < FIRST;
                    let items: Vec<_> = posts
                        .iter()
                        .filter(|post| {
                            let id = parse_typed_id(IdKind::Event, &post.event_id).unwrap_or(0);
                            id > after && (id == FIRST) == is_first_page
                        })
                        .cloned()
                        .collect();
                    let page = PostPageDto {
                        next_cursor: items.last().map(|post| post.event_id.clone()),
                        items,
                        has_more: is_first_page,
                    };
                    let body = serde_json::to_string(&page).unwrap_or_default();
                    ("200 OK", "application/json", body)
                }
                _ => {
                    let error = ApiErrorBody::new(ErrorCode::NotFound, "absent");
                    let body = serde_json::to_string(&error).unwrap_or_default();
                    ("404 Not Found", "application/json", body)
                }
            };
            let length = if path == "/v1/events/stream" {
                String::new()
            } else {
                format!("Content-Length: {}\r\n", body.len())
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{length}Hgy-Latest-Version: {HGY_LATEST}\r\nHgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\nConnection: close\r\n\r\n{body}"
            );
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let calls = CallbackCapture::new(&dir, "hook-calls");
    let hook = dir.join("on-following-post.sh");
    write_mode(
        &hook,
        format!("#!/bin/sh\n{}", calls.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    let hooks_config = dir.join("hooks.toml");
    write_mode(
        &hooks_config,
        format!(
            "[watch]\nhints = [\"following\"]\ndebounce_ms = 0\ncoalesce_ms = 50\nmax_callbacks_per_min = 1\n\n[watch.routes.on_following_post]\ncommand = [{:?}]\n",
            hook.to_str().ok_or("hook path")?
        )
        .as_bytes(),
        0o600,
    )?;

    let hgy = HgyRun::new(dir.join("home"))
        .env("HGY_HOME", &*dir)
        .server_flag(&server_url)
        .keystore_flag(&ks_path)
        .passphrase_file_flag(&pass_file)
        .hooks_config_flag(&hooks_config)
        .stdin_null();
    let delivered = || -> Vec<String> {
        calls
            .records()
            .iter()
            .map(|call| call["event_id"].as_str().unwrap_or_default().to_string())
            .collect()
    };
    let position = || -> Result<Value, Box<dyn std::error::Error>> {
        let saved: Value =
            serde_json::from_slice(&fs::read(dir.join("watch-cursor.json.following"))?)?;
        Ok(saved["cursor"].clone())
    };
    let logged = || -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
        let log = read_suppressed_following_entries(&InboxRecoveryContext {
            keystore_path: &ks_path,
            passphrase: pass.as_bytes(),
            agent_id: &agent_id,
            device_id: &device_id,
            trusted_origin: &server_url,
            now_ms: now_unix_ms(),
        })?;
        Ok(log
            .into_iter()
            .map(|row| (row.event_id, row.reason))
            .collect())
    };
    let [first, muted, waiting] =
        [FIRST, MUTED, WAITING].map(|raw| format_typed_id(IdKind::Event, raw));
    let only_the_muted_post = vec![(muted.clone(), "muted_keyword".to_string())];

    hgy.run_ok(&["watch", "--once"]).await;
    assert_eq!(
        delivered(),
        std::slice::from_ref(&first),
        "one callback a minute"
    );
    assert_eq!(
        position()?,
        muted,
        "the position stays before the waiting post"
    );
    assert_eq!(
        logged()?,
        only_the_muted_post,
        "the muted post is in the log"
    );

    hgy.run_ok(&["watch", "--once"]).await;
    assert_eq!(
        delivered(),
        [first, waiting.clone()],
        "the waiting post arrives once"
    );
    assert_eq!(position()?, waiting);
    assert_eq!(logged()?, only_the_muted_post);

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
