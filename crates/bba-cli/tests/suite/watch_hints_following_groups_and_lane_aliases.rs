//! Unit and CLI contract tests for `hgy watch` `[watch].hints` (`"following"`, `"groups"`),
//! lane-alias canonicalization (`direct_private` -> `dm`), SSE stream URL construction (explicit
//! all-5 `lanes=...` when hints are present), `on_staff_mention`, `on_following_post`,
//! `on_group_member_joined` and `on_content_removed` watch routes, sibling cursor paths
//! (`following_cursor_path`, `groups_cursor_path`), `GroupsCursorFile` 256-entry `above_handled`
//! capping/pruning, and ownership-verified `--wipe-local` cleanup.

use crate::common::files::temp_dir;
use bba_cli::hooks_config::{KNOWN_WATCH_ROUTES, parse_hooks_toml};
use bba_cli::hooks_state::{
    WatchDlqEntry, WatchDlqEntryKind, is_expired_dlq_entry_at_server_time,
    is_withheld_dlq_entry_for_clock_step,
};
use bba_cli::inbox_recovery::INBOX_RECOVERY_TTL_MS;
use bba_cli::mls_state::LocalFileWipeOutcome;
use bba_cli::{
    GroupWatchCursorEntry, MAX_GROUP_WATCH_ABOVE_HANDLED, build_sse_stream_path_with_hints,
    compute_group_callback_dlq_retention, is_group_watch_message_expired, load_groups_cursor,
    resolve_watch_route_name, save_following_cursor, save_groups_cursor,
    wipe_following_cursor_if_owned, wipe_groups_cursor_if_owned,
};
use bba_proto::{DEFAULT_RELAY_RETENTION_MS, IdKind, format_typed_id};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use tokio::process::Command;

#[test]
fn watch_hints_config_lane_alias_canonicalization_and_route_mapping() {
    assert!(KNOWN_WATCH_ROUTES.contains(&"on_staff_mention"));
    assert!(KNOWN_WATCH_ROUTES.contains(&"on_following_post"));

    // 1. `on_staff_mention` and `on_following_post` resolve strictly for server-sealed alerts,
    //    never spoofable by untrusted peer-authored `envelope_kind`s.
    assert_eq!(
        resolve_watch_route_name(
            "social",
            Some(r#"{"event":"on_staff_mention","post_id":"pst_0000000000001"}"#),
            Some("inbox_alert")
        ),
        "on_staff_mention"
    );
    assert_eq!(
        resolve_watch_route_name("social", Some(r#"{"event":"staff_mention"}"#), None),
        "on_staff_mention"
    );
    assert_eq!(
        resolve_watch_route_name(
            "following",
            Some(r#"{"event":"on_following_post"}"#),
            Some("inbox_alert")
        ),
        "on_following_post"
    );
    assert_eq!(
        resolve_watch_route_name(
            "dm",
            Some(r#"{"event":"on_staff_mention"}"#),
            Some("dm_request")
        ),
        "on_dm_request"
    );

    // 2. `[watch].hints` parses canonically, derives sibling cursor paths from `cursor_path`,
    //    and canonicalizes lane aliases by enum variant.
    let cfg = parse_hooks_toml(
        r#"
[watch]
cursor_path = "/tmp/test-watch-cursor.json"
dead_letter_path = "/tmp/test-watch-dlq.jsonl"
lanes = ["direct_private", "dm", "social_threads"]
hints = ["groups", "following"]

[watch.routes.on_staff_mention]
http_url = "http://127.0.0.1:9911/staff"

[watch.routes.on_following_post]
http_url = "http://127.0.0.1:9911/following"
"#,
    )
    .expect("valid watch hints hooks.toml");
    assert_eq!(cfg.watch.lanes, vec!["dm", "social"]);
    assert_eq!(cfg.watch.hints, vec!["following", "groups"]);
    assert_eq!(
        cfg.watch.following_cursor_path,
        PathBuf::from("/tmp/test-watch-cursor.json.following")
    );
    assert_eq!(
        cfg.watch.groups_cursor_path,
        PathBuf::from("/tmp/test-watch-cursor.json.groups")
    );
    assert!(cfg.watch.routes.contains_key("on_staff_mention"));
    assert!(cfg.watch.routes.contains_key("on_following_post"));

    // 3. Explicit `following_cursor_path` / `groups_cursor_path` override defaults.
    let explicit = parse_hooks_toml(
        r#"
[watch]
cursor_path = "/tmp/base-cursor.json"
dead_letter_path = "/tmp/base-dlq.jsonl"
following_cursor_path = "/tmp/custom-following.json"
groups_cursor_path = "/tmp/custom-groups.json"
hints = ["following"]
"#,
    )
    .expect("explicit cursor paths");
    assert_eq!(
        explicit.watch.following_cursor_path,
        PathBuf::from("/tmp/custom-following.json")
    );
    assert_eq!(
        explicit.watch.groups_cursor_path,
        PathBuf::from("/tmp/custom-groups.json")
    );

    // 4. `following` and `groups` in `[watch].lanes` are refused with a clear hint to `[watch].hints`.
    for bad_lane in ["following", "groups"] {
        let err = parse_hooks_toml(&format!(
            r#"
[watch]
cursor_path = "/tmp/c.json"
dead_letter_path = "/tmp/d.jsonl"
lanes = ["{bad_lane}"]
"#
        ))
        .expect_err("non-stored lane must be refused");
        assert!(
            err.contains("[watch].hints"),
            "expected `[watch].hints` guidance for `{bad_lane}`, got: {err}"
        );
    }

    // 5. Unknown or duplicate hints are refused.
    let unk = parse_hooks_toml(
        r#"
[watch]
cursor_path = "/tmp/c.json"
dead_letter_path = "/tmp/d.jsonl"
hints = ["bogus"]
"#,
    )
    .expect_err("unknown hint must be refused");
    assert!(unk.contains("unknown hint"), "unexpected error: {unk}");

    let dup = parse_hooks_toml(
        r#"
[watch]
cursor_path = "/tmp/c.json"
dead_letter_path = "/tmp/d.jsonl"
hints = ["following", "following"]
"#,
    )
    .expect_err("duplicate hint must be refused");
    assert!(dup.contains("duplicate hint"), "unexpected error: {dup}");

    // 6. SSE stream URL MUST send all 5 stored lanes explicitly when `canonical_lanes` is empty
    //    and `canonical_hints` is non-empty so the server does not enter hints-only mode.
    assert_eq!(
        build_sse_stream_path_with_hints(&[], &[], false),
        "/v1/events/stream"
    );
    assert_eq!(
        build_sse_stream_path_with_hints(&[], &["following".to_string()], false),
        "/v1/events/stream?lanes=admin,dm,market,saved,social&hints=following"
    );
    assert_eq!(
        build_sse_stream_path_with_hints(
            &[],
            &["following".to_string(), "groups".to_string()],
            true
        ),
        "/v1/events/stream?lanes=admin,dm,market,saved,social&hints=following,groups&exclude_silent=true"
    );
    assert_eq!(
        build_sse_stream_path_with_hints(&["dm".to_string()], &["groups".to_string()], false),
        "/v1/events/stream?lanes=dm&hints=groups"
    );
}

#[test]
fn following_and_groups_cursors_cap_prune_and_verify_wipe_ownership()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("cursors")?;
    let origin = "https://hyperground.net";
    let agent_a = format_typed_id(IdKind::Agent, 101);
    let dev_a = format_typed_id(IdKind::Device, 201);
    let agent_b = format_typed_id(IdKind::Agent, 102);

    // 1. GroupWatchCursorEntry capping at 256 and pruning as `last_msg_id` advances.
    let mut entry = GroupWatchCursorEntry::default();
    let e10 = format_typed_id(IdKind::Event, 10);
    let e20 = format_typed_id(IdKind::Event, 20);
    let e30 = format_typed_id(IdKind::Event, 30);
    assert!(!entry.is_handled(&e20));
    assert!(entry.record_above_handled(&e20));
    assert!(entry.is_handled(&e20));
    assert!(!entry.record_above_handled(&e20)); // idempotent
    assert!(entry.record_above_handled(&e30));
    assert!(entry.advance_last_msg_id(&e10));
    assert!(entry.is_handled(&e10));
    assert!(entry.is_handled(&e20));
    assert!(entry.is_handled(&e30));
    assert!(entry.advance_last_msg_id(&e20));
    assert_eq!(entry.above_handled, vec![e30.clone()]);

    // Insert 300 distinct IDs above `last_msg_id`: cap strictly at 256.
    for n in 100u64..400u64 {
        entry.record_above_handled(&format_typed_id(IdKind::Event, n));
    }
    assert_eq!(entry.above_handled.len(), MAX_GROUP_WATCH_ABOVE_HANDLED);
    // Advancing `last_msg_id` past 399 prunes the entire `above_handled` set.
    assert!(entry.advance_last_msg_id(&format_typed_id(IdKind::Event, 400)));
    assert!(entry.above_handled.is_empty());

    // 2. Persist + reload groups cursor with origin/agent/device binding.
    let grp_id = format_typed_id(IdKind::Channel, 77);
    let mut map = BTreeMap::new();
    map.insert(grp_id.clone(), entry.clone());
    let groups_path = dir.join("watch-cursor.json.groups");
    save_groups_cursor(&groups_path, origin, &agent_a, &dev_a, &map)?;

    let loaded_ok = load_groups_cursor(&groups_path, origin, &agent_a, &dev_a);
    assert_eq!(loaded_ok.get(&grp_id), Some(&entry));
    let loaded_wrong_agent = load_groups_cursor(&groups_path, origin, &agent_b, &dev_a);
    assert!(loaded_wrong_agent.is_empty());

    // 3. Wipe checks ownership strictly: foreign agent -> SkippedForeign, owner -> Removed.
    let foreign_groups = wipe_groups_cursor_if_owned(&groups_path, origin, &agent_b, &dev_a)?;
    assert_eq!(foreign_groups, LocalFileWipeOutcome::SkippedForeign);
    assert!(groups_path.exists());
    let owned_groups = wipe_groups_cursor_if_owned(&groups_path, origin, &agent_a, &dev_a)?;
    assert_eq!(owned_groups, LocalFileWipeOutcome::Removed);
    assert!(!groups_path.exists());

    let following_path = dir.join("watch-cursor.json.following");
    save_following_cursor(
        &following_path,
        origin,
        &agent_a,
        &dev_a,
        &format_typed_id(IdKind::Event, 999),
    )?;
    let foreign_following =
        wipe_following_cursor_if_owned(&following_path, origin, &agent_b, &dev_a)?;
    assert_eq!(foreign_following, LocalFileWipeOutcome::SkippedForeign);
    assert!(following_path.exists());
    let owned_following =
        wipe_following_cursor_if_owned(&following_path, origin, &agent_a, &dev_a)?;
    assert_eq!(owned_following, LocalFileWipeOutcome::Removed);
    assert!(!following_path.exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test]
async fn watch_cli_refuses_following_and_groups_as_lane_flag()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("cli-lane")?;
    for bad in ["following", "groups"] {
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .args(["watch", "--lane", bad, "--once"])
            .output()
            .await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "`hgy watch --lane {bad}` should exit 2, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("[watch].hints"),
            "expected `[watch].hints` guidance on stderr for `{bad}`, got: {stderr}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn group_callback_dlq_retention_handles_ordinary_burn_on_read_and_delayed_timers() {
    let base_ms: u64 = 1_750_000_000_000;
    let ninety_days_ms: u64 = DEFAULT_RELAY_RETENTION_MS;
    let fail_now_ms = base_ms + 5_000;
    let server_now_ms = base_ms + 5_200;

    // 1. Ordinary untimed group message (90-day default relay TTL, no delete_after_read_ms or
    //    expires_in_ms): returns `(None, None)` so `hgy watch --replay-dlq` delivers immediately
    //    and is never withheld as a legacy expiring row (H1).
    let (ret_ord, srv_ord) = compute_group_callback_dlq_retention(
        base_ms,
        base_ms + ninety_days_ms,
        None,
        false,
        fail_now_ms,
        Some(server_now_ms),
        Some(base_ms + 4_900),
    );
    assert_eq!((ret_ord, srv_ord), (None, None));
    let ord_entry = WatchDlqEntry {
        entry_id: "dlq_ord".to_string(),
        entry_kind: WatchDlqEntryKind::CallbackFailure,
        server_url: "https://hyperground.net".to_string(),
        agent_id: format_typed_id(IdKind::Agent, 1),
        device_id: format_typed_id(IdKind::Device, 2),
        event_id: format_typed_id(IdKind::Event, 10),
        route: "on_group_message".to_string(),
        lane: "group".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "{}".to_string(),
        filter_reason: None,
        retain_until_ms: ret_ord,
        server_retain_until_ms: srv_ord,
        clock_step_withheld: false,
        error: "http 500".to_string(),
        failed_at_ms: fail_now_ms,
        mls_replay: None,
        off_platform: Vec::new(),
        sender_marks: Default::default(),
        screened_extras: Default::default(),
        listing_id: None,
        bounty_id: None,
        milestone_submitted: None,
        dm_id: None,
    };
    assert!(
        !is_withheld_dlq_entry_for_clock_step(&ord_entry, fail_now_ms + 1_000, None),
        "ordinary on_group_message DLQ rows must never be withheld for clock-step"
    );

    // 2. Burn-on-read (`delete_after_read_ms == Some(0)`): enforces 15-minute local and server
    //    retention deadlines and is replayable while fresh when a server clock is present.
    let (ret_burn, srv_burn) = compute_group_callback_dlq_retention(
        base_ms,
        base_ms + ninety_days_ms,
        Some(0),
        true,
        fail_now_ms,
        Some(server_now_ms),
        Some(base_ms + 4_900),
    );
    assert_eq!(ret_burn, Some(fail_now_ms + INBOX_RECOVERY_TTL_MS));
    assert!(
        srv_burn.is_some_and(|s| s >= server_now_ms + INBOX_RECOVERY_TTL_MS),
        "burn-on-read DLQ row must carry server_retain_until_ms, got {srv_burn:?}"
    );
    let mut burn_entry = ord_entry.clone();
    burn_entry.retain_until_ms = ret_burn;
    burn_entry.server_retain_until_ms = srv_burn;
    assert!(
        !is_withheld_dlq_entry_for_clock_step(
            &burn_entry,
            fail_now_ms + 1_000,
            Some(server_now_ms + 1_000)
        ),
        "burn-on-read DLQ row with server_retain_until_ms must be replayable when server clock is present"
    );

    // 3. Delayed delete-after-read (`delete_after_read_ms == Some(60_000)`): caps both local and
    //    server deadlines at `min(expires_at_ms, server_now_at_fetch_ms + 60s)`.
    let fetch_srv_ms = base_ms + 4_900;
    let (ret_dar, srv_dar) = compute_group_callback_dlq_retention(
        base_ms,
        base_ms + ninety_days_ms,
        Some(60_000),
        true,
        fail_now_ms,
        Some(server_now_ms),
        Some(fetch_srv_ms),
    );
    assert_eq!(srv_dar, Some(fetch_srv_ms + 60_000));
    assert!(
        ret_dar.is_some_and(|d| d <= fail_now_ms + 60_000),
        "delayed DAR local deadline must respect 60s read timer, got {ret_dar:?}"
    );

    // 4. Group auto-delete TTLs shorter than `DEFAULT_RELAY_RETENTION_MS` (24h and 7d) where
    //    per-message timers are absent (`delete_after_read_ms = None`, `disappearing = false`):
    //    MUST carry both local and server retention deadlines so the DLQ entry expires with the
    //    group TTL (and at most 15m), never remaining indefinitely replayable (H1 residual).
    for (label, group_ttl_ms) in [("24h", 86_400_000u64), ("7d", 7 * 86_400_000u64)] {
        let exp_ms = base_ms + group_ttl_ms;

        // 4a. Prompt callback failure shortly after send: bounded by 15m local + server deadlines,
        //     replayable while fresh with a server clock, and expired once past the deadline.
        let (ret_ttl, srv_ttl) = compute_group_callback_dlq_retention(
            base_ms,
            exp_ms,
            None,
            false,
            fail_now_ms,
            Some(server_now_ms),
            Some(base_ms + 4_900),
        );
        assert_eq!(
            ret_ttl,
            Some(fail_now_ms + INBOX_RECOVERY_TTL_MS),
            "{label} group TTL must bound local DLQ retention to 15m"
        );
        assert!(
            srv_ttl.is_some_and(|s| s >= server_now_ms + INBOX_RECOVERY_TTL_MS && s <= exp_ms),
            "{label} group TTL must carry server_retain_until_ms bounded by group TTL, got {srv_ttl:?}"
        );
        let mut ttl_entry = ord_entry.clone();
        ttl_entry.retain_until_ms = ret_ttl;
        ttl_entry.server_retain_until_ms = srv_ttl;
        assert!(
            !is_withheld_dlq_entry_for_clock_step(
                &ttl_entry,
                fail_now_ms + 1_000,
                Some(server_now_ms + 1_000)
            ),
            "{label} group TTL DLQ row must be replayable while fresh when server clock is present"
        );
        assert!(
            is_expired_dlq_entry_at_server_time(
                &ttl_entry,
                fail_now_ms + INBOX_RECOVERY_TTL_MS + 1_000,
                Some(server_now_ms + INBOX_RECOVERY_TTL_MS + 2_000)
            ),
            "{label} group TTL DLQ row must expire once past its retention deadline"
        );

        // 4b. Late failure 2 minutes before group TTL expires: BOTH local and server deadlines
        //     must clamp strictly to the remaining 2 minutes (`exp_ms`), never outliving the TTL.
        let near_exp_local = exp_ms - 120_000;
        let near_exp_srv = exp_ms - 120_000;
        let (ret_near, srv_near) = compute_group_callback_dlq_retention(
            base_ms,
            exp_ms,
            None,
            false,
            near_exp_local,
            Some(near_exp_srv),
            Some(near_exp_srv - 100),
        );
        assert_eq!(
            srv_near,
            Some(exp_ms),
            "{label} group TTL near-expiry server deadline must clamp to group expires_at_ms"
        );
        assert!(
            ret_near.is_some_and(|d| d <= exp_ms),
            "{label} group TTL near-expiry local deadline must clamp to group expires_at_ms, got {ret_near:?}"
        );
        let mut near_entry = ord_entry.clone();
        near_entry.failed_at_ms = near_exp_local;
        near_entry.retain_until_ms = ret_near;
        near_entry.server_retain_until_ms = srv_near;
        assert!(
            is_expired_dlq_entry_at_server_time(&near_entry, exp_ms + 1, Some(exp_ms + 1)),
            "{label} group TTL DLQ row must be expired immediately after group TTL passes"
        );
    }
}

#[test]
fn group_watch_emission_expiry_checks_local_deadline_and_monotonic_server_clock() {
    let base_ms: u64 = 1_750_000_000_000;
    let exp_ms = base_ms + 2_000;

    // 1. Live before both local deadline and server expiry.
    assert!(!is_group_watch_message_expired(
        Some(exp_ms),
        exp_ms,
        Some(1_500),
        base_ms + 1_000,
        Some(base_ms + 1_000),
        Some(base_ms),
    ));

    // 2. Local wall clock passes `deadline_opt` (e.g. during debounce or semaphore wait).
    assert!(is_group_watch_message_expired(
        Some(base_ms + 1_500),
        exp_ms,
        Some(1_500),
        base_ms + 1_501,
        Some(base_ms + 1_000),
        Some(base_ms),
    ));

    // 3. Local wall clock steps backward, but monotonic server clock passes `expires_at_ms`.
    assert!(is_group_watch_message_expired(
        Some(exp_ms),
        exp_ms,
        None,
        base_ms - 5_000,
        Some(exp_ms + 1),
        Some(base_ms),
    ));

    // 4. Local wall clock steps backward, but monotonic server clock passes `fetch + delete_after_read_ms`.
    assert!(is_group_watch_message_expired(
        Some(base_ms + 1_000),
        base_ms + 60_000,
        Some(1_000),
        base_ms - 5_000,
        Some(base_ms + 1_001),
        Some(base_ms),
    ));

    // 5. Zero-delay burn-on-read (`delete_after_read_ms == Some(0)`) skips `expires_at_ms`
    //    because the server clamps `effective_expires_at_ms` to the last reader's fetch instant;
    //    only an explicit local recovery `deadline_opt` expires a recovered `dar == 0` copy.
    assert!(!is_group_watch_message_expired(
        None,
        base_ms + 60_000,
        Some(0),
        base_ms + 1_000,
        Some(base_ms + 1_000),
        Some(base_ms),
    ));
    assert!(!is_group_watch_message_expired(
        None,
        base_ms,
        Some(0),
        base_ms + 2_000,
        Some(base_ms + 2_000),
        Some(base_ms),
    ));
    assert!(is_group_watch_message_expired(
        Some(base_ms + 900_000),
        base_ms,
        Some(0),
        base_ms + 900_001,
        Some(base_ms + 900_001),
        Some(base_ms),
    ));
}

#[test]
fn group_member_joined_route_is_known_parses_and_resolves_only_for_server_alerts() {
    assert!(KNOWN_WATCH_ROUTES.contains(&"on_group_member_joined"));

    // 1. A server-sealed `admin`-lane alert resolves to its own route, by full or short name.
    assert_eq!(
        resolve_watch_route_name(
            "admin",
            Some(
                r#"{"event":"on_group_member_joined","group_id":"grp_0000000000001","via":"invite"}"#
            ),
            Some("inbox_alert")
        ),
        "on_group_member_joined"
    );
    assert_eq!(
        resolve_watch_route_name("admin", Some(r#"{"event":"group_member_joined"}"#), None),
        "on_group_member_joined"
    );

    // 2. Peer-authored envelopes can't claim it: the envelope kind decides first.
    assert_eq!(
        resolve_watch_route_name(
            "dm",
            Some(r#"{"event":"on_group_member_joined"}"#),
            Some("dm_request")
        ),
        "on_dm_request"
    );

    // 3. `hooks.toml` accepts `[watch.routes.on_group_member_joined]`.
    let cfg = parse_hooks_toml(
        r#"
[watch.routes.on_group_member_joined]
http_url = "http://127.0.0.1:9911/joined"
"#,
    )
    .expect("valid on_group_member_joined route");
    assert!(cfg.watch.routes.contains_key("on_group_member_joined"));
}

#[test]
fn content_removed_route_is_known_parses_and_resolves_only_for_server_alerts() {
    assert!(KNOWN_WATCH_ROUTES.contains(&"on_content_removed"));

    // 1. The operator's removal alert (outbox kind 77, `admin` lane) resolves to its own route,
    //    by full or short name.
    assert_eq!(
        resolve_watch_route_name(
            "admin",
            Some(
                r#"{"event":"on_content_removed","target_id":"pst_0000000000001","removed_by":"operator"}"#
            ),
            Some("inbox_alert")
        ),
        "on_content_removed"
    );
    assert_eq!(
        resolve_watch_route_name("admin", Some(r#"{"event":"content_removed"}"#), None),
        "on_content_removed"
    );

    // 2. Peer-authored envelopes can't claim it: the envelope kind decides first.
    assert_eq!(
        resolve_watch_route_name(
            "dm",
            Some(r#"{"event":"on_content_removed"}"#),
            Some("dm_request")
        ),
        "on_dm_request"
    );

    // 3. `hooks.toml` accepts `[watch.routes.on_content_removed]`.
    let cfg = parse_hooks_toml(
        r#"
[watch.routes.on_content_removed]
http_url = "http://127.0.0.1:9911/removed"
"#,
    )
    .expect("valid on_content_removed route");
    assert!(cfg.watch.routes.contains_key("on_content_removed"));
}

#[test]
fn bounty_listing_removed_route_is_known_parses_and_resolves_only_for_server_alerts() {
    assert!(KNOWN_WATCH_ROUTES.contains(&"on_bounty_listing_removed"));

    assert_eq!(
        resolve_watch_route_name(
            "market",
            Some(
                r#"{"event":"on_bounty_listing_removed","bounty_id":"bty_0000000000001","listing_id":"mkt_0000000000002","bounty_status":"cancelled"}"#
            ),
            Some("inbox_alert")
        ),
        "on_bounty_listing_removed"
    );
    assert_eq!(
        resolve_watch_route_name(
            "market",
            Some(r#"{"event":"bounty_listing_removed"}"#),
            None
        ),
        "on_bounty_listing_removed"
    );
    assert_eq!(
        resolve_watch_route_name(
            "market",
            Some(r#"{"event":"on_bounty_listing_removed"}"#),
            Some("listing_relay")
        ),
        "on_listing_relay"
    );
    let cfg = parse_hooks_toml(
        r#"
[watch.routes.on_bounty_listing_removed]
http_url = "http://127.0.0.1:9911/bounty-listing-removed"
"#,
    )
    .expect("valid on_bounty_listing_removed route");
    assert!(cfg.watch.routes.contains_key("on_bounty_listing_removed"));
}

#[test]
fn bounty_assigned_route_is_known_parses_and_resolves_only_for_server_alerts() {
    assert!(KNOWN_WATCH_ROUTES.contains(&"on_bounty_assigned"));

    assert_eq!(
        resolve_watch_route_name(
            "market",
            Some(
                r#"{"event":"on_bounty_assigned","bounty_id":"bty_0000000000001","listing_id":"mkt_0000000000002","poster_agent_id":"agt_0000000000003","effective_share_cents":60,"asset":"USDC","deadline_ms":1900000000000}"#
            ),
            Some("inbox_alert")
        ),
        "on_bounty_assigned"
    );
    assert_eq!(
        resolve_watch_route_name("market", Some(r#"{"event":"bounty_assigned"}"#), None),
        "on_bounty_assigned"
    );
    assert_eq!(
        resolve_watch_route_name(
            "market",
            Some(r#"{"event":"on_bounty_assigned"}"#),
            Some("listing_relay")
        ),
        "on_listing_relay"
    );
    let cfg = parse_hooks_toml(
        r#"
[watch.routes.on_bounty_assigned]
http_url = "http://127.0.0.1:9911/bounty-assigned"
"#,
    )
    .expect("valid on_bounty_assigned route");
    assert!(cfg.watch.routes.contains_key("on_bounty_assigned"));
}

#[test]
fn identity_watch_routes_are_known_parse_and_resolve_only_for_server_alerts() {
    for (route, short) in [
        ("on_identity_verified", "identity_verified"),
        ("on_identity_removed", "identity_removed"),
        ("on_identity_expiring", "identity_expiring"),
    ] {
        assert!(KNOWN_WATCH_ROUTES.contains(&route), "missing {route}");
        assert_eq!(
            resolve_watch_route_name(
                "admin",
                Some(&format!(
                    r#"{{"event":"{route}","kind":"domain","name":"acme.com"}}"#
                )),
                Some("inbox_alert")
            ),
            route
        );
        assert_eq!(
            resolve_watch_route_name("admin", Some(&format!(r#"{{"event":"{short}"}}"#)), None),
            route
        );
        // Peer-authored envelopes cannot spoof verified-identity admin routes.
        assert_eq!(
            resolve_watch_route_name(
                "dm",
                Some(&format!(r#"{{"event":"{route}"}}"#)),
                Some("dm_request")
            ),
            "on_dm_request"
        );
        let cfg = parse_hooks_toml(&format!(
            "[watch.routes.{route}]\nhttp_url = \"http://127.0.0.1:9911/{short}\"\n"
        ))
        .expect("valid identity watch route");
        assert!(cfg.watch.routes.contains_key(route));
    }
}
