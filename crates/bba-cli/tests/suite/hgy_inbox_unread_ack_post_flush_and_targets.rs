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

    // 1. Broken stdout pipe on `hgy inbox --unread --ack` AND on `hgy inbox --unread` MUST NOT
    //    advance read markers OR persist `last_reported_*` (0111-H11B HIGH 4): an immediate
    //    standalone `hgy inbox --ack all` (with NO intervening successful scan!) must update 0
    //    markers and leave all 4 unseen items unread!
    for args in [
        &["inbox", "--unread", "--ack", "--json"][..],
        &["inbox", "--unread", "--json"][..],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .args(args)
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
            "broken stdout pipe on {args:?} should fail rather than silently acking/recording"
        );
    }

    // Immediately run standalone `hgy inbox --ack all` with ZERO intervening successful scan.
    let ack_after_broken = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all", "--json"],
        &[],
    )
    .await?;
    assert!(
        ack_after_broken.status.success(),
        "standalone ack all after broken pipe failed: {}",
        String::from_utf8_lossy(&ack_after_broken.stderr)
    );
    let v_ack_broken: Value = serde_json::from_slice(&ack_after_broken.stdout)?;
    assert_eq!(
        v_ack_broken["markers_updated"], 0,
        "broken pipe must NOT authorize standalone `inbox --ack all` to ack unseen items: {v_ack_broken}"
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

    // 3. Monotonicity: passing an older already-acked `--through` NEVER regresses `social` back to
    //    2 unread, reports that the ID is already acknowledged with a runnable `inbox --unread`
    //    next step (and additive `reason`/`next_command` under `--json`), keeps exit 0, and leaves
    //    stderr quiet.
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
    let older_stdout = String::from_utf8_lossy(&ack_older.stdout);
    let older_stderr = String::from_utf8_lossy(&ack_older.stderr);
    assert!(
        older_stderr.trim().is_empty(),
        "expected quiet stderr on already-acked --through: {older_stderr}"
    );
    assert!(
        older_stdout.contains(&format!(
            "{older_evt} for lane:social is already acknowledged"
        )) && older_stdout.contains("no markers updated")
            && older_stdout.contains("inbox --unread")
            && older_stdout.contains("to check for newer items"),
        "expected already-acknowledged notice with next step on older --through: {older_stdout}"
    );
    let ack_older_json = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &[
            "inbox",
            "--ack",
            "lane:social",
            "--through",
            &older_evt,
            "--json",
        ],
        &[],
    )
    .await?;
    assert!(ack_older_json.status.success());
    assert!(
        String::from_utf8_lossy(&ack_older_json.stderr)
            .trim()
            .is_empty(),
        "expected quiet stderr on already-acked --through --json: {}",
        String::from_utf8_lossy(&ack_older_json.stderr)
    );
    let v_older_ack: Value = serde_json::from_slice(&ack_older_json.stdout)?;
    assert_eq!(v_older_ack["acked"], false, "{v_older_ack}");
    assert_eq!(v_older_ack["markers_updated"], 0, "{v_older_ack}");
    assert_eq!(v_older_ack["reason"], "already_acked", "{v_older_ack}");
    let next_cmd = v_older_ack["next_command"]
        .as_str()
        .expect("next_command on already_acked --through");
    assert!(
        next_cmd.contains("inbox --unread") && next_cmd.contains(&url),
        "next_command must repeat caller options: {v_older_ack}"
    );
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
    let (_, rec_lock_path) = bba_cli::inbox_recovery::resolve_inbox_recovery_paths(&ks_path);
    assert!(
        !rec_lock_path.exists(),
        "absent inbox-filtered-recovery.enc must take the fast path without creating {}",
        rec_lock_path.display()
    );
    assert!(
        !dir.join(".bba-mls-state.lock").exists(),
        "absent feed-pins.enc / mls-state.enc must take the fast path without creating .bba-mls-state.lock"
    );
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
    assert!(
        !dir.join(".bba-mls-state.lock").exists() && !rec_lock_path.exists(),
        "absent pin/recovery files during --unread --ack must not create lockfiles"
    );
    let v_ack: Value = serde_json::from_slice(&out_ack.stdout)?;
    assert_eq!(v_ack["has_new"], true, "{v_ack}");
    assert_eq!(v_ack["acked"], true, "{v_ack}");
    assert_eq!(v_ack["acknowledged_count"], 2, "{v_ack}");
    assert_eq!(v_ack["markers_updated"], 2, "{v_ack}");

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

    // 7. Bounded multi-page continuation (`MAX_META_SCAN_PAGES = 8` * `FOLLOWING_SCAN_LIMIT = 100`
    //    = 800 per scan): 801 new following posts scan 8 pages (items 1..=800) with `has_more: true`
    //    and `scan.page_limit_reached: true` on run 1, ack strictly through item 800, and leave
    //    strictly item 801 unread for run 2!
    let dir_pg = unread_temp_dir("ack-has-more-pages")?;
    let probe_pg = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_pg_tpl) =
        seed_enrolled_agent(&dir_pg, &probe_pg.http_url(), "pg-pass", "pg_agt")?;
    probe_pg.shutdown().await;
    let pg_self = ks_pg_tpl.agent_id.clone().ok_or("agent_id")?;
    let pg_dev = ks_pg_tpl.device_id.clone().ok_or("device_id")?;
    let mut posts_801 = Vec::with_capacity(801);
    for idx in 1..=801u64 {
        let eid = format_typed_id(IdKind::Event, 99_000 + idx);
        let pid = format_typed_id(IdKind::Post, 69_000 + idx);
        posts_801.push(make_following_item(
            &eid,
            &pid,
            &peer_id,
            &format!("Post {idx}"),
            &format!("Body {idx}"),
        ));
    }
    let evt_800 = format_typed_id(IdKind::Event, 99_800);
    let evt_801 = format_typed_id(IdKind::Event, 99_801);
    let srv_pg = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: pg_self,
        device_id: pg_dev,
        following_items: posts_801,
        ..UnreadMockConfig::default()
    })
    .await?;
    let url_pg = srv_pg.http_url();
    let mut ks_pg = ks_pg_tpl;
    let (ks_pg_path, pass_pg_path) =
        repin_and_save_keystore(&dir_pg, &mut ks_pg, &url_pg, "pg-pass")?;

    // `hgy following --json` saves no read position or seen mark after printing, so a closed
    // stdout pipe ends quietly with exit 0 and empty stderr (no panic).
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
    let fol_pipe_out = fol_pipe.wait_with_output().await?;
    assert!(
        fol_pipe_out.status.success(),
        "hgy following --json with closed stdout must exit 0 quietly, stderr: {}",
        String::from_utf8_lossy(&fol_pipe_out.stderr)
    );
    assert!(
        fol_pipe_out.stderr.is_empty(),
        "hgy following --json with closed stdout must leave stderr empty, got: {}",
        String::from_utf8_lossy(&fol_pipe_out.stderr)
    );

    // Run 1 (`--unread --ack`, plain text): reports items AND prints `Acknowledged 800 item(s).`.
    let p1_dir_plain = unread_temp_dir("ack-plain-text")?;
    let probe_plain = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, ks_pl_tpl) =
        seed_enrolled_agent(&p1_dir_plain, &probe_plain.http_url(), "pl-pass", "pl_agt")?;
    probe_plain.shutdown().await;
    let pl_self = ks_pl_tpl.agent_id.clone().ok_or("agent_id")?;
    let pl_dev = ks_pl_tpl.device_id.clone().ok_or("device_id")?;
    let srv_pl = UnreadMockServer::start_http(UnreadMockConfig {
        agent_id: pl_self,
        device_id: pl_dev,
        following_items: vec![make_following_item(
            &format_typed_id(IdKind::Event, 99_001),
            &format_typed_id(IdKind::Post, 69_001),
            &peer_id,
            "Plain ack post",
            "Plain ack body",
        )],
        ..UnreadMockConfig::default()
    })
    .await?;
    let url_pl = srv_pl.http_url();
    let mut ks_pl = ks_pl_tpl;
    let (ks_pl_path, pass_pl_path) =
        repin_and_save_keystore(&p1_dir_plain, &mut ks_pl, &url_pl, "pl-pass")?;
    let plain_ack = run_hgy(
        &p1_dir_plain,
        &url_pl,
        &ks_pl_path,
        &pass_pl_path,
        &["inbox", "--unread", "--ack"],
        &[],
    )
    .await?;
    assert!(plain_ack.status.success());
    let plain_ack_str = String::from_utf8_lossy(&plain_ack.stdout);
    assert!(
        plain_ack_str.contains("Acknowledged 1 item(s)."),
        "expected plain-text `Acknowledged 1 item(s).` on non-empty `--unread --ack`: {plain_ack_str}"
    );
    srv_pl.shutdown().await;
    let _ = fs::remove_dir_all(&p1_dir_plain);

    // Run 1 (`--unread --ack`): reports 800 (8 full pages of 100) with `has_more: true` and
    // `scan.page_limit_reached: true`, acking strictly through item 800.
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
    assert_eq!(vp1["following"]["unread_count"], 800, "{vp1}");
    assert_eq!(vp1["following"]["has_more"], true, "{vp1}");
    assert_eq!(vp1["following"]["latest_event_id"], evt_800, "{vp1}");
    assert_eq!(vp1["scan"]["page_limit_reached"], true, "{vp1}");
    assert_eq!(
        vp1["scan"]["truncated_sources"],
        json!(["following"]),
        "{vp1}"
    );

    // Run 2 (`--unread --ack`): reports ONLY item 801 with `has_more: false` and clears it.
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
    assert_eq!(vp2["following"]["latest_event_id"], evt_801, "{vp2}");
    assert_eq!(vp2["scan"]["page_limit_reached"], false, "{vp2}");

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

/// Codex final-review #4: `hgy inbox --ack lane:dm` acknowledges ONLY generic `lane=dm` alerts and
/// NEVER swallows an unhandled DM thread whose inbox copy lives later in `lane=dm`; meanwhile
/// `hgy inbox --ack dm:<id>` clears the DM and lets `lane=dm` compact cleanly on the next scan.
#[tokio::test]
async fn ack_lane_dm_preserves_unhandled_dm_and_per_target_dm_ack_compacts_lane() -> TestResult {
    let dir = unread_temp_dir("ack-lane-dm-sep")?;
    let peer_id = format_typed_id(IdKind::Agent, 57_801);
    let dm_id = format_typed_id(IdKind::Dm, 57_811);
    let dm_grp_id = format_typed_id(IdKind::Channel, 57_812);
    let generic_evt = format_typed_id(IdKind::Event, 92_801);
    let dm_evt = format_typed_id(IdKind::Event, 92_802);

    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "ldm-pass", "ldm_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let generic_alert = make_sealed_alert_item(
        &ks,
        &generic_evt,
        "dm",
        &json!({ "event": "on_dm_accepted" }),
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
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert(
        "dm".to_string(),
        vec![
            generic_alert,
            make_dm_mls_inbox_item(&dm_evt, &dm_grp_id, &peer_id, false, false),
        ],
    );
    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "ldm-pass")?;

    // 1. Scan reports both the generic `lane=dm` alert AND the active DM.
    let s1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(s1.status.success());
    let v1: Value = serde_json::from_slice(&s1.stdout)?;
    assert_eq!(v1["lanes"][0]["lane"], "dm", "{v1}");
    assert_eq!(v1["lanes"][0]["unread_count"], 1, "{v1}");
    assert_eq!(v1["dms"][0]["dm_id"], dm_id, "{v1}");
    assert_eq!(v1["dms"][0]["unread_count"], 1, "{v1}");

    // 2. Standalone `--ack lane:dm` clears ONLY the generic `lane=dm` alert — NEVER the DM!
    let ack_lane = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "lane:dm", "--json"],
        &[],
    )
    .await?;
    assert!(ack_lane.status.success());

    let s2 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(s2.status.success());
    let v2: Value = serde_json::from_slice(&s2.stdout)?;
    assert_eq!(
        v2["lanes"],
        Value::Array(vec![]),
        "generic lane:dm alert must stay acked: {v2}"
    );
    assert_eq!(
        v2["dms"][0]["dm_id"], dm_id,
        "DM thread must NOT be swallowed by `--ack lane:dm`: {v2}"
    );
    assert_eq!(v2["dms"][0]["unread_count"], 1, "{v2}");

    // 3. Standalone `--ack dm:<dm_id>` clears the DM and the next scan compacts `lane=dm` past it!
    let ack_dm = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", &format!("dm:{dm_id}"), "--json"],
        &[],
    )
    .await?;
    assert!(ack_dm.status.success());

    let s3 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(s3.status.success());
    let v3: Value = serde_json::from_slice(&s3.stdout)?;
    assert_eq!(v3["has_new"], false, "{v3}");
    let state_json: Value = serde_json::from_slice(&fs::read(dir.join("unread-state.json"))?)?;
    assert_eq!(
        state_json["inbox_lanes"]["dm"]["read_event_id"], dm_evt,
        "lane=dm contiguous marker must compact past individually acked DM: {state_json}"
    );

    // 4. Standalone `hgy inbox --ack all` when everything is already current explains so clearly
    //    (not just `Acknowledged all (0 marker(s) updated).`), while repeating it once no
    //    unconsumed reported frontier remains (`!dirty`) prompts `hgy inbox --unread` first.
    let noop_txt = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(noop_txt.status.success());
    let noop_stdout = String::from_utf8_lossy(&noop_txt.stdout);
    assert!(
        noop_stdout.contains("already current") && !noop_stdout.contains("Acknowledged all"),
        "plain-text no-op `--ack all` should state markers are already current: {noop_stdout}"
    );

    let expected_unread_cmd = format!(
        "Run `hgy --server {url} --keystore {} --passphrase-file {} inbox --unread` first",
        ks_path.display(),
        pass_path.display()
    );
    let cold_txt = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(cold_txt.status.success());
    assert!(
        String::from_utf8_lossy(&cold_txt.stdout).contains(&expected_unread_cmd),
        "{cold_txt:?}"
    );

    let cold_repeat = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all", "--json"],
        &[],
    )
    .await?;
    assert!(cold_repeat.status.success());
    let v_repeat: Value = serde_json::from_slice(&cold_repeat.stdout)?;
    assert_eq!(v_repeat["acked"], true, "{v_repeat}");
    assert_eq!(v_repeat["markers_updated"], 0, "{v_repeat}");
    assert!(
        v_repeat["message"]
            .as_str()
            .is_some_and(|m| m.contains(&expected_unread_cmd)),
        "repeat `--ack all` with no reported frontier must prompt qualified `--unread` scan: {v_repeat}"
    );

    // Cold account with no `unread-state.json` also prompts qualified `inbox --unread` first.
    let cold_dir = unread_temp_dir("cold-ack-all")?;
    let (cold_ks, cold_pass, _) = seed_enrolled_agent(&cold_dir, &url, "cold-pass", "cold_ack")?;
    let expected_cold_unread_cmd = format!(
        "Run `hgy --server {url} --keystore {} --passphrase-file {} inbox --unread` first",
        cold_ks.display(),
        cold_pass.display()
    );
    let cold_out = run_hgy(
        &cold_dir,
        &url,
        &cold_ks,
        &cold_pass,
        &["inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(cold_out.status.success());
    assert!(
        String::from_utf8_lossy(&cold_out.stdout).contains(&expected_cold_unread_cmd),
        "{cold_out:?}"
    );
    let _ = fs::remove_dir_all(&cold_dir);

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
