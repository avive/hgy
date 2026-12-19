//! H11 test 4: `--unread --ack` advances markers strictly after stdout flushes (so a subsequent
//! `--unread` sees `has_new: false`, while a broken stdout pipe leaves markers unchanged), and
//! standalone `--ack <target> [--through <evt_id>]` updates only the targeted surface
//! monotonically without ever regressing markers.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_dm_mls_inbox_item, make_dm_view,
    make_following_item, make_sealed_alert_item, repin_and_save_keystore, run_hgy,
    seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{DmStatus, IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;
use std::process::Stdio;
use tokio::process::Command;

#[tokio::test]
async fn inbox_unread_ack_advances_post_flush_supports_targets_and_survives_broken_pipe()
-> TestResult {
    let dir = unread_temp_dir("ack-targets")?;
    let peer_id = format_typed_id(IdKind::Agent, 57_001);
    let dm_id = format_typed_id(IdKind::Dm, 57_101);
    let dm_grp_id = format_typed_id(IdKind::Channel, 57_102);
    let post_id = format_typed_id(IdKind::Post, 57_301);

    let dm_evt = format_typed_id(IdKind::Event, 92_005);
    let social_evt_1 = format_typed_id(IdKind::Event, 92_010);
    let social_evt_2 = format_typed_id(IdKind::Event, 92_020);
    let following_evt = format_typed_id(IdKind::Event, 92_030);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_template) = seed_enrolled_agent(&dir, &probe.http_url(), "ack-pass", "ack_agt")?;
    probe.shutdown().await;

    let self_agent = ks_template.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks_template.device_id.clone().ok_or("device_id")?;

    let social_1 = make_sealed_alert_item(
        &ks_template,
        &social_evt_1,
        "social",
        &json!({ "event": "on_mention" }),
        false,
    )?;
    let social_2 = make_sealed_alert_item(
        &ks_template,
        &social_evt_2,
        "social",
        &json!({ "event": "on_reply" }),
        false,
    )?;

    let mut cfg = UnreadMockConfig {
        agent_id: self_agent.clone(),
        device_id: self_device,
        active_dms: vec![make_dm_view(
            &dm_id,
            &peer_id,
            &self_agent,
            DmStatus::Active,
            Some(&dm_grp_id),
        )],
        following_items: vec![make_following_item(
            &following_evt,
            &post_id,
            &peer_id,
            "Title",
            "Body",
        )],
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![make_dm_mls_inbox_item(
            &dm_evt, &dm_grp_id, &peer_id, false, false,
        )],
    );
    cfg.inbox_by_lane
        .insert("social".to_string(), vec![social_1, social_2]);

    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let mut ks_final = ks_template;
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks_final, &url, "ack-pass")?;

    // 1. Broken stdout pipe on `hgy inbox --unread --ack` MUST NOT advance read markers!
    let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["inbox", "--unread", "--ack", "--json"])
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &url)
        .env("HGY_KEYSTORE", &ks_path)
        .env("HGY_PASSPHRASE_FILE", &pass_path)
        .env("HGY_CONNECT_RETRIES", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Close our read end of stdout immediately so the child hits EPIPE on write/flush.
    drop(child.stdout.take());
    let broken_status = child.wait().await?;
    assert!(
        !broken_status.success(),
        "broken stdout pipe should fail rather than silently acking"
    );

    // Next normal `--unread` still sees all 4 unread items (DM + 2 social + following)!
    let check_after_pipe = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(check_after_pipe.status.success());
    let v_pipe: Value = serde_json::from_slice(&check_after_pipe.stdout)?;
    assert_eq!(v_pipe["total_unread"], 4, "{v_pipe}");

    // 2. Partial standalone `--ack lane:social --through <social_evt_1>` clears ONLY evt_1.
    let ack_partial = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "inbox",
            "--ack",
            "lane:social",
            "--through",
            &social_evt_1,
            "--json",
        ],
        &[],
    )
    .await?;
    assert!(
        ack_partial.status.success(),
        "partial ack failed: {}",
        String::from_utf8_lossy(&ack_partial.stderr)
    );

    let after_partial = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(after_partial.status.success());
    let v_part: Value = serde_json::from_slice(&after_partial.stdout)?;
    assert_eq!(
        v_part["total_unread"], 3,
        "DM(1)+social(1)+following(1): {v_part}"
    );
    assert_eq!(v_part["lanes"][0]["unread_count"], 1, "{v_part}");

    // 3. Monotonicity: passing an older `--through` NEVER regresses `social` back to 2 unread.
    let older_evt = format_typed_id(IdKind::Event, 92_001);
    let ack_older = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "lane:social", "--through", &older_evt],
        &[],
    )
    .await?;
    assert!(ack_older.status.success());
    let after_older = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    let v_older: Value = serde_json::from_slice(&after_older.stdout)?;
    assert_eq!(v_older["lanes"][0]["unread_count"], 1, "{v_older}");

    // 4. Standalone `--ack dm:<dm_id>` clears the DM without touching social or following.
    let ack_dm = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", &format!("dm:{dm_id}")],
        &[],
    )
    .await?;
    assert!(ack_dm.status.success());
    let after_dm = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    let v_dm: Value = serde_json::from_slice(&after_dm.stdout)?;
    assert_eq!(v_dm["dms"], Value::Array(vec![]), "{v_dm}");
    assert_eq!(v_dm["total_unread"], 2, "{v_dm}");

    // 5. `hgy inbox --unread --ack --json` (note `--json` right after switch `--ack`!) clears the rest.
    let out_ack = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(
        out_ack.status.success(),
        "unread --ack --json failed: {}",
        String::from_utf8_lossy(&out_ack.stderr)
    );
    let v_ack: Value = serde_json::from_slice(&out_ack.stdout)?;
    assert_eq!(v_ack["has_new"], true, "{v_ack}");
    assert_eq!(v_ack["acked"], true, "{v_ack}");

    // 6. Subsequent `--unread` reports `has_new: false`.
    let out_empty = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out_empty.status.success());
    let v_empty: Value = serde_json::from_slice(&out_empty.stdout)?;
    assert_eq!(v_empty["has_new"], false, "{v_empty}");
    assert_eq!(v_empty["total_unread"], 0, "{v_empty}");

    srv.shutdown().await;

    // 7. Contiguous `has_more: true` page-by-page `--unread --ack`: 51 new following posts
    //    ack items 1..=50 on run 1 and leave strictly item 51 unread for run 2!
    let dir_pg = unread_temp_dir("ack-has-more-pages")?;
    let probe_pg = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_pg_tpl) =
        seed_enrolled_agent(&dir_pg, &probe_pg.http_url(), "pg-pass", "pg_agt")?;
    probe_pg.shutdown().await;
    let pg_self = ks_pg_tpl.agent_id.clone().ok_or("agent_id")?;
    let pg_dev = ks_pg_tpl.device_id.clone().ok_or("device_id")?;
    let mut posts_51 = Vec::with_capacity(51);
    for idx in 1..=51u64 {
        let eid = format_typed_id(IdKind::Event, 99_000 + idx);
        let pid = format_typed_id(IdKind::Post, 69_000 + idx);
        posts_51.push(make_following_item(
            &eid,
            &pid,
            &peer_id,
            &format!("Post {idx}"),
            &format!("Body {idx}"),
        ));
    }
    let evt_50 = format_typed_id(IdKind::Event, 99_050);
    let evt_51 = format_typed_id(IdKind::Event, 99_051);
    let srv_pg = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: pg_self,
        device_id: pg_dev,
        following_items: posts_51,
        ..UnreadMockConfig::default()
    })
    .await?;
    let url_pg = srv_pg.http_url();
    let mut ks_pg = ks_pg_tpl;
    let (ks_pg_path, pass_pg_path) =
        repin_and_save_keystore(&dir_pg, &mut ks_pg, &url_pg, "pg-pass")?;

    // Broken pipe on legacy `hgy following --json` must return non-zero (no exit-code regression).
    let mut fol_pipe = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["following", "--json"])
        .env_clear()
        .env("HOME", &dir_pg)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_SERVER", &url_pg)
        .env("HGY_KEYSTORE", &ks_pg_path)
        .env("HGY_PASSPHRASE_FILE", &pass_pg_path)
        .env("HGY_CONNECT_RETRIES", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(fol_pipe.stdout.take());
    let fol_pipe_status = fol_pipe.wait().await?;
    assert!(
        !fol_pipe_status.success(),
        "hgy following --json with closed stdout must exit non-zero"
    );

    // Page 1 (`--unread --ack`): reports 50 with `has_more: true`, acks through item 50.
    let p1 = run_hgy(
        &dir_pg,
        &url_pg,
        &ks_pg_path,
        &pass_pg_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(p1.status.success());
    let vp1: Value = serde_json::from_slice(&p1.stdout)?;
    assert_eq!(vp1["acked"], true, "{vp1}");
    assert_eq!(vp1["following"]["unread_count"], 50, "{vp1}");
    assert_eq!(vp1["following"]["has_more"], true, "{vp1}");
    assert_eq!(vp1["following"]["latest_event_id"], evt_50, "{vp1}");

    // Page 2 (`--unread --ack`): reports ONLY item 51 with `has_more: false` and clears it.
    let p2 = run_hgy(
        &dir_pg,
        &url_pg,
        &ks_pg_path,
        &pass_pg_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(p2.status.success());
    let vp2: Value = serde_json::from_slice(&p2.stdout)?;
    assert_eq!(vp2["acked"], true, "{vp2}");
    assert_eq!(vp2["following"]["unread_count"], 1, "{vp2}");
    assert_eq!(vp2["following"]["has_more"], false, "{vp2}");
    assert_eq!(vp2["following"]["latest_event_id"], evt_51, "{vp2}");

    // Page 3: completely caught up!
    let p3 = run_hgy(
        &dir_pg,
        &url_pg,
        &ks_pg_path,
        &pass_pg_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(p3.status.success());
    let vp3: Value = serde_json::from_slice(&p3.stdout)?;
    assert_eq!(vp3["has_new"], false, "{vp3}");

    srv_pg.shutdown().await;
    let _ = fs::remove_dir_all(&dir_pg);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
