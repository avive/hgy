//! H11 test 9: Cold-start seeding from existing `watch-cursor.json.following` prevents flooding
//! already-watched `following` posts when `unread-state.json` does not exist yet.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_following_item, repin_and_save_keystore,
    run_hgy, seed_enrolled_agent, unread_temp_dir, write_private,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn inbox_unread_cold_start_seeds_following_watch_cursor() -> TestResult {
    let dir = unread_temp_dir("cold-start-seed")?;
    let peer_id = format_typed_id(IdKind::Agent, 58_001);
    let old_evt = format_typed_id(IdKind::Event, 93_010);
    let new_evt = format_typed_id(IdKind::Event, 93_020);
    let old_post = format_typed_id(IdKind::Post, 58_101);
    let new_post = format_typed_id(IdKind::Post, 58_102);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "cs-pass", "cs_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;

    let cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        following_items: vec![
            make_following_item(&old_evt, &old_post, &peer_id, "Old Post", "Old body"),
            make_following_item(&new_evt, &new_post, &peer_id, "New Post", "New body"),
        ],
        ..UnreadMockConfig::default()
    };
    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_final = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "cs-pass")?;

    // Seed `~/.hgy/watch-cursor.json.following` at `old_evt` with NO `unread-state.json` present.
    let following_cursor_path = dir.join(".hgy").join("watch-cursor.json.following");
    let cursor_doc = json!({
        "schema_version": 1,
        "server_url": url,
        "agent_id": self_agent,
        "device_id": self_device,
        "cursor": old_evt,
        "updated_at_ms": 1_700_000_000_000u64,
    });
    write_private(
        &following_cursor_path,
        serde_json::to_string(&cursor_doc)?.as_bytes(),
    )?;

    let out = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out.status.success(),
        "cold-start unread failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["has_new"], true, "{parsed}");
    assert_eq!(
        parsed["following"]["unread_count"], 1,
        "only post newer than watch-cursor.json.following should be counted: {parsed}"
    );
    assert_eq!(parsed["following"]["latest_event_id"], new_evt, "{parsed}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
