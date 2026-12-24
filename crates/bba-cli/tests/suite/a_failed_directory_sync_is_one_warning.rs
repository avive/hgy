//! `hgy` syncs the directory after it saves a private file. When only that sync fails, the file is
//! saved, so the command goes on and warns once.
//!
//! The directory has mode `0300`: files in it can be created, renamed and read by name, but the
//! directory itself can't be opened, so its sync fails.
#![cfg(unix)]

use super::common::unread_mock_server::{
    SseScript, TestResult, UnreadMockConfig, UnreadMockServer, format_sse_inbox_frame,
    make_sealed_alert_item, repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
    write_private,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

const PASS: &str = "directory-sync-pass";
const WARNING: &str = "could not sync its directory";

fn set_mode(dir: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
}

/// Two callbacks fail. The first failed save must not stop `hgy watch` before the second event.
#[tokio::test]
async fn watch_keeps_both_failed_callbacks_and_goes_on() -> TestResult {
    let dir = unread_temp_dir("dir-sync-watch")?;
    let (ks_path, _, mut ks) =
        seed_enrolled_agent(&dir, "http://127.0.0.1:9", PASS, "dir_sync_watch")?;
    let events = [501, 502].map(|raw| format_typed_id(IdKind::Event, raw));
    let mut payload = Vec::new();
    for event_id in &events {
        let alert = json!({ "event": "on_dm_message", "note": "directory sync" });
        let item = make_sealed_alert_item(&ks, event_id, "dm", &alert, false)?;
        payload.extend(format_sse_inbox_frame(&item)?);
    }
    let server = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: ks.agent_id.clone().unwrap_or_default(),
        device_id: ks.device_id.clone().unwrap_or_default(),
        sse_scripts: vec![SseScript::SendAndClose {
            delay_ms: 0,
            payload,
        }],
        ..UnreadMockConfig::default()
    })
    .await?;
    let (_, pass_path) = repin_and_save_keystore(&dir, &mut ks, &server.http_url(), PASS)?;

    let failed_dir = dir.join("failed");
    let failed_path = failed_dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("cursor").join("watch-cursor.json");
    let hooks_path = dir.join("hooks.toml");
    fs::create_dir(&failed_dir)?;
    write_private(
        &hooks_path,
        format!(
            "[watch]\nlanes = [\"dm\"]\ndebounce_ms = 0\ndead_letter_path = {failed_path:?}\ncursor_path = {cursor_path:?}\n\n[watch.routes.default]\ncommand = [\"/usr/bin/false\"]\ntimeout_ms = 5000\n",
        )
        .as_bytes(),
    )?;

    set_mode(&failed_dir, 0o300)?;
    let out = run_hgy(
        &dir,
        &server.http_url(),
        &ks_path,
        &pass_path,
        &[
            "--hooks-config",
            &hooks_path.to_string_lossy(),
            "watch",
            "--once",
        ],
        &[],
    )
    .await;
    set_mode(&failed_dir, 0o700)?;
    let out = out?;
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(out.status.success(), "watch must go on: {stderr}");
    let rows = fs::read_to_string(&failed_path)?;
    for event_id in &events {
        assert!(rows.contains(event_id), "{event_id} must be kept: {rows}");
    }
    let cursor: Value = serde_json::from_slice(&fs::read(&cursor_path)?)?;
    assert_eq!(cursor["cursor"].as_str(), Some(events[1].as_str()));
    assert_eq!(stderr.matches(WARNING).count(), 1, "one warning: {stderr}");
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn unread_ack_saves_its_markers_and_exits_with_success() -> TestResult {
    let dir = unread_temp_dir("dir-sync-unread")?;
    let (ks_path, _, mut ks) =
        seed_enrolled_agent(&dir, "http://127.0.0.1:9", PASS, "dir_sync_unread")?;
    let event_id = format_typed_id(IdKind::Event, 503);
    let alert = json!({ "event": "on_mention", "note": "directory sync" });
    let item = make_sealed_alert_item(&ks, &event_id, "social", &alert, false)?;
    let server = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: ks.agent_id.clone().unwrap_or_default(),
        device_id: ks.device_id.clone().unwrap_or_default(),
        inbox_by_lane: HashMap::from([("social".to_string(), vec![item])]),
        ..UnreadMockConfig::default()
    })
    .await?;
    let (_, pass_path) = repin_and_save_keystore(&dir, &mut ks, &server.http_url(), PASS)?;

    set_mode(&dir, 0o300)?;
    let out = run_hgy(
        &dir,
        &server.http_url(),
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack"],
        &[],
    )
    .await;
    set_mode(&dir, 0o700)?;
    let out = out?;
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(out.status.success(), "the ack is saved: {stderr}");
    let state = fs::read_to_string(dir.join("unread-state.json"))?;
    assert!(state.contains(&event_id), "marker of {event_id}: {state}");
    assert_eq!(stderr.matches(WARNING).count(), 1, "one warning: {stderr}");
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
