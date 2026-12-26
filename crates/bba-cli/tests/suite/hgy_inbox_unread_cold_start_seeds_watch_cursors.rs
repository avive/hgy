//! H11 test 9 (updated for Codex Point 3): Cold-start seeding reads ONLY
//! `watch-cursor.json.following` (never `watch-cursor.json.groups` and never `mls-state.enc`
//! fetch watermarks) so already-watched `following` posts are not flooded while background
//! `hgy watch` group cursors can never promote unread or suppressed-silent group messages to read.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_following_item, make_group_meta_item,
    now_unix_ms, repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
    write_private,
};
use bba_proto::{ExportGroupMembershipDto, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn inbox_unread_cold_start_seeds_following_cursor_and_ignores_groups_and_mls_cursors()
-> TestResult {
    let dir = unread_temp_dir("cold-start-seed")?;
    let peer_id = format_typed_id(IdKind::Agent, 58_001);
    let old_evt = format_typed_id(IdKind::Event, 93_010);
    let new_evt = format_typed_id(IdKind::Event, 93_020);
    let old_post = format_typed_id(IdKind::Post, 58_101);
    let new_post = format_typed_id(IdKind::Post, 58_102);

    let grp_watched = format_typed_id(IdKind::Channel, 58_201);
    let grp_unwatched = format_typed_id(IdKind::Channel, 58_202);
    let grp_old_evt = format_typed_id(IdKind::Event, 93_030);
    let grp_new_evt = format_typed_id(IdKind::Event, 93_040);
    let unwatched_evt = format_typed_id(IdKind::Event, 93_050);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "cs-pass", "cs_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device.clone(),
        group_memberships: vec![
            ExportGroupMembershipDto {
                group_id: grp_watched.clone(),
                role: "member".to_string(),
                mls_epoch: 1,
                created_at_ms: now_unix_ms(),
                is_to_followers: false,
                stream_agent_id: None,
            },
            ExportGroupMembershipDto {
                group_id: grp_unwatched.clone(),
                role: "member".to_string(),
                mls_epoch: 1,
                created_at_ms: now_unix_ms(),
                is_to_followers: false,
                stream_agent_id: None,
            },
        ],
        following_items: vec![
            make_following_item(&old_evt, &old_post, &peer_id, "Old Post", "Old body"),
            make_following_item(&new_evt, &new_post, &peer_id, "New Post", "New body"),
        ],
        ..UnreadMockConfig::default()
    };
    cfg.group_meta_by_group.insert(
        grp_watched.clone(),
        vec![
            make_group_meta_item(&grp_old_evt, &grp_watched, &peer_id, false, false),
            make_group_meta_item(&grp_new_evt, &grp_watched, &peer_id, false, false),
        ],
    );
    cfg.group_meta_by_group.insert(
        grp_unwatched.clone(),
        vec![make_group_meta_item(
            &unwatched_evt,
            &grp_unwatched,
            &peer_id,
            false,
            false,
        )],
    );

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_final = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "cs-pass")?;

    // Seed `~/.hgy/watch-cursor.json.following` at `old_evt` and `watch-cursor.json.groups`
    // at `grp_old_evt`, with NO `unread-state.json` present.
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

    let groups_cursor_path = dir.join(".hgy").join("watch-cursor.json.groups");
    let groups_cursor_doc = json!({
        "server_url": url,
        "agent_id": self_agent,
        "device_id": self_device,
        "updated_at_ms": 1_700_000_000_000u64,
        "groups": {
            &grp_watched: {
                "last_msg_id": grp_old_evt,
                "updated_at_ms": 1_700_000_000_000u64,
            }
        }
    });
    write_private(
        &groups_cursor_path,
        serde_json::to_string(&groups_cursor_doc)?.as_bytes(),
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

    let groups = parsed["groups"].as_array().ok_or("groups array")?;
    let watched = groups
        .iter()
        .find(|g| g["group_id"] == grp_watched)
        .ok_or("missing grp_watched")?;
    assert_eq!(
        watched["unread_count"], 2,
        "cold start must NOT seed unread markers from watch-cursor.json.groups: {parsed}"
    );
    assert_eq!(watched["first_unread_id"], grp_old_evt, "{parsed}");
    assert_eq!(watched["latest_event_id"], grp_new_evt, "{parsed}");

    let unwatched = groups
        .iter()
        .find(|g| g["group_id"] == grp_unwatched)
        .ok_or("missing grp_unwatched")?;
    assert_eq!(unwatched["unread_count"], 1, "{parsed}");
    assert_eq!(unwatched["latest_event_id"], unwatched_evt, "{parsed}");

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
