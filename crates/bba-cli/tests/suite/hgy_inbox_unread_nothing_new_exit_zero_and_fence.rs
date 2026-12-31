//! H11 test 1: `hgy inbox --unread` with nothing new returns exit `0`, `"has_new": false` in
//! `--json`, `Nothing new.` inside a single outer `NonceFence` in plain text (`--unsafe-raw`
//! strips the outer fence), creates `unread-state.json` at `0o600`, and advertises all new H11
//! flags in `--help`.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, make_sealed_alert_item,
    repin_and_save_keystore, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use bba_proto::{IdKind, format_typed_id};
use serde_json::{Value, json};
use std::fs;

#[tokio::test]
async fn inbox_unread_nothing_new_exits_zero_fenced_and_help_lists_flags() -> TestResult {
    let dir = unread_temp_dir("nothing-new")?;
    let mut cfg = UnreadMockConfig::default();
    let srv_placeholder = UnreadMockServer::start_http(cfg.clone()).await?;
    let url = srv_placeholder.http_url();
    let (_, _, ks) = seed_enrolled_agent(&dir, &url, "unread-empty-pass", "empty_agt")?;
    srv_placeholder.shutdown().await;

    cfg.agent_id = ks.agent_id.clone().ok_or("agent_id")?;
    cfg.device_id = ks.device_id.clone().ok_or("device_id")?;
    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    // Re-seed keystore pinned to actual listening port.
    let (ks_path, pass_path, _) =
        seed_enrolled_agent(&dir, &url, "unread-empty-pass", "empty_agt")?;

    // 1. `--json` empty response.
    let out_json = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_json.status.success(),
        "inbox --unread --json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(parsed["has_new"], false, "{parsed}");
    assert_eq!(parsed["acked"], false, "{parsed}");
    assert!(parsed.get("acknowledged_count").is_none(), "{parsed}");
    assert!(parsed.get("markers_updated").is_none(), "{parsed}");
    assert_eq!(parsed["needs_reply_count"], 0, "{parsed}");
    assert_eq!(parsed["total_unread"], 0, "{parsed}");
    assert_eq!(
        parsed["needs_reply_items"],
        Value::Array(vec![]),
        "{parsed}"
    );
    assert_eq!(parsed["dms"], Value::Array(vec![]), "{parsed}");
    assert_eq!(parsed["groups"], Value::Array(vec![]), "{parsed}");
    assert_eq!(parsed["lanes"], Value::Array(vec![]), "{parsed}");
    assert_eq!(parsed["scan"]["groups_total"], 0, "{parsed}");

    // Verify `unread-state.json` exists beside `keystore.json` with 0o600 permissions.
    let state_path = dir.join("unread-state.json");
    assert!(state_path.exists(), "expected {}", state_path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&state_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "unread-state.json must be mode 0600");
    }

    // 2. Plain text empty response inside a single outer NonceFence.
    let out_txt = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(
        out_txt.status.success(),
        "inbox --unread text failed: {}",
        String::from_utf8_lossy(&out_txt.stderr)
    );
    let stdout = String::from_utf8_lossy(&out_txt.stdout);
    assert!(
        stdout.contains("<bba-untrusted-data nonce=\"")
            && stdout.contains("source=\"inbox_unread\"")
            && stdout.contains("Nothing new.")
            && stdout.contains("</bba-untrusted-data nonce=\""),
        "expected fenced Nothing new.: {stdout}"
    );
    assert_eq!(
        stdout.matches("<bba-untrusted-data ").count(),
        1,
        "must have exactly one outer NonceFence: {stdout}"
    );

    // 3. `--unsafe-raw` strips outer fence cleanly.
    let out_raw = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--unsafe-raw", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(out_raw.status.success());
    let raw_stdout = String::from_utf8_lossy(&out_raw.stdout);
    assert!(raw_stdout.contains("Nothing new."), "{raw_stdout}");
    assert!(!raw_stdout.contains("<bba-untrusted-data"), "{raw_stdout}");

    // 3a. F60: standalone `hgy inbox --ack all` right after `--unread` printed `Nothing new.`
    //     reports that unread markers are already current (not `No reported items to acknowledge`),
    //     while repeating `--ack all` without a fresh `--unread` still prompts `--unread` first.
    let ack_after_empty = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all"],
        &[],
    )
    .await?;
    assert!(ack_after_empty.status.success());
    let ack_after_empty_out = String::from_utf8_lossy(&ack_after_empty.stdout);
    assert!(
        ack_after_empty_out.contains("already current")
            && !ack_after_empty_out.contains("No reported items to acknowledge"),
        "expected already-current message right after empty --unread: {ack_after_empty_out}"
    );

    let ack_repeat_json = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all", "--json"],
        &[],
    )
    .await?;
    assert!(ack_repeat_json.status.success());
    let v_ack_repeat: Value = serde_json::from_slice(&ack_repeat_json.stdout)?;
    assert_eq!(v_ack_repeat["markers_updated"], 0, "{v_ack_repeat}");
    let expected_unread_cmd = format!(
        "Run `hgy --server {url} --keystore {} --passphrase-file {} inbox --unread` first",
        ks_path.display(),
        pass_path.display()
    );
    assert!(
        v_ack_repeat["message"]
            .as_str()
            .is_some_and(|m| m.contains(&expected_unread_cmd)),
        "repeat --ack all without a new scan must prompt qualified --unread first: {v_ack_repeat}"
    );

    let rescan_empty = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(rescan_empty.status.success());
    let ack_after_rescan_json = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all", "--json"],
        &[],
    )
    .await?;
    assert!(ack_after_rescan_json.status.success());
    let v_rescan_ack: Value = serde_json::from_slice(&ack_after_rescan_json.stdout)?;
    assert_eq!(v_rescan_ack["acked"], true, "{v_rescan_ack}");
    assert_eq!(v_rescan_ack["markers_updated"], 0, "{v_rescan_ack}");
    assert!(
        v_rescan_ack["message"]
            .as_str()
            .is_some_and(|m| m.contains("already current")),
        "JSON --ack all right after empty --unread must report already current: {v_rescan_ack}"
    );

    // 4. `--help` lists all new flags on `inbox`, `dm read`, and `group read`.
    for (args, expected) in [
        (
            vec!["inbox", "--help"],
            vec![
                "--unread",
                "--wait",
                "--max-groups",
                "--ack",
                "--through",
                "--include-silent",
                "hgy social stream read",
            ],
        ),
        (vec!["dm", "read", "--help"], vec!["--unread"]),
        (vec!["group", "read", "--help"], vec!["--unread"]),
    ] {
        let help = run_hgy(&dir, &url, &ks_path, &pass_path, &args, &[]).await?;
        assert!(help.status.success(), "help {args:?} failed");
        let text = String::from_utf8_lossy(&help.stdout);
        for flag in expected {
            assert!(
                text.contains(flag),
                "missing {flag} in `hgy {args:?}`: {text}"
            );
        }
    }

    // 5. Codex FINAL-D: standalone `--ack` extra-flag refusal separates `--ack all` from
    //    `--through <evt_id>` so callers are never shown invalid `--ack all --through`.
    let bad_ack = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--ack", "all", "--lane", "social"],
        &[],
    )
    .await?;
    assert_eq!(bad_ack.status.code(), Some(2));
    let bad_ack_err = String::from_utf8_lossy(&bad_ack.stderr);
    let expected_ack_all = format!(
        "hgy --server {url} --keystore {} --passphrase-file {} inbox --ack all",
        ks_path.display(),
        pass_path.display()
    );
    assert!(
        bad_ack_err.contains(&expected_ack_all) && !bad_ack_err.contains("--ack <all|following"),
        "expected separated --ack all / --through hint: {bad_ack_err}"
    );

    // 6. Empty `--unread --ack` keeps ONLY `"Nothing new."` in plain text (never
    //    `Acknowledged 0 item(s).`), while `--json` includes `acknowledged_count: 0` and
    //    `markers_updated: 0`.
    let empty_ack_json = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack", "--json"],
        &[],
    )
    .await?;
    assert!(empty_ack_json.status.success());
    let v_empty_ack: Value = serde_json::from_slice(&empty_ack_json.stdout)?;
    assert_eq!(v_empty_ack["has_new"], false, "{v_empty_ack}");
    assert_eq!(v_empty_ack["acked"], true, "{v_empty_ack}");
    assert_eq!(v_empty_ack["acknowledged_count"], 0, "{v_empty_ack}");
    assert_eq!(v_empty_ack["markers_updated"], 0, "{v_empty_ack}");

    let empty_ack_txt = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack"],
        &[],
    )
    .await?;
    assert!(empty_ack_txt.status.success());
    let empty_txt_str = String::from_utf8_lossy(&empty_ack_txt.stdout);
    assert!(
        empty_txt_str.contains("Nothing new.") && !empty_txt_str.contains("Acknowledged"),
        "empty `--unread --ack` plain text must print only `Nothing new.`: {empty_txt_str}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Item 9: On first run (no `unread-state.json` on disk) with unread items and no `--ack`, plain
/// text prints a one-line `Note:` explaining counts include existing history, advising to review
/// the report first and set a baseline with `hgy inbox --ack all` before turning on a schedule
/// (never `--unread --ack`), and `--json` sets `"scan": { ..., "first_run": true }`. Subsequent
/// unacked runs omit the first-run note and name only `hgy inbox --ack <target> --through <id>`
/// (never `--ack all` or `--unread --ack`). Both notices are omitted on `--unread --ack`.
#[tokio::test]
async fn first_run_baseline_notice_shown_only_on_first_unacked_nonempty_run() -> TestResult {
    let dir = unread_temp_dir("first-run-note")?;
    let probe = UnreadMockServer::start_http(UnreadMockConfig::default()).await?;
    let (_, _, mut ks) = seed_enrolled_agent(&dir, &probe.http_url(), "fr-pass", "fr_agt")?;
    probe.shutdown().await;

    let self_agent = ks.agent_id.clone().ok_or("agent_id")?;
    let self_device = ks.device_id.clone().ok_or("device_id")?;
    let alert_evt = format_typed_id(IdKind::Event, 90_901);
    let alert = make_sealed_alert_item(
        &ks,
        &alert_evt,
        "social",
        &json!({ "event": "on_mention" }),
        false,
    )?;
    let mut cfg = UnreadMockConfig {
        agent_id: self_agent,
        device_id: self_device,
        ..UnreadMockConfig::default()
    };
    cfg.inbox_by_lane.insert("social".to_string(), vec![alert]);
    let srv = UnreadMockServer::start_http(cfg).await?;
    let url = srv.http_url();
    let (ks_path, pass_path) = repin_and_save_keystore(&dir, &mut ks, &url, "fr-pass")?;

    // 1. First plain-text run (no `unread-state.json`): prints baseline Note:.
    let run1 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(run1.status.success());
    let expected_prefix = format!(
        "hgy --server {url} --keystore {} --passphrase-file {}",
        ks_path.display(),
        pass_path.display()
    );
    let txt1 = String::from_utf8_lossy(&run1.stdout);
    assert!(
        txt1.contains("Note: first run with no saved unread markers")
            && txt1.contains(&format!("`{expected_prefix} inbox --ack all`"))
            && !txt1.contains("--unread --ack"),
        "expected first-run baseline Note naming --ack all without --unread --ack on run 1:\n{txt1}"
    );

    // 2. Second plain-text run (`unread-state.json` now exists): omits first-run Note: and names
    //    only per-ID `--ack <target> --through <id>` (never `--ack all` or `--unread --ack`).
    let run2 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(run2.status.success());
    let txt2 = String::from_utf8_lossy(&run2.stdout);
    assert!(
        !txt2.contains("first run with no saved unread markers"),
        "must not repeat first-run Note on run 2:\n{txt2}"
    );
    assert!(
        txt2.contains(&format!(
            "`{expected_prefix} inbox --ack <target> --through <id>`"
        )) && txt2.contains("that item and everything before it")
            && !txt2.contains("--ack all")
            && !txt2.contains("--unread --ack"),
        "later-run footer must name inclusive per-ID --through ack and omit --ack all / --unread --ack:\n{txt2}"
    );

    // 3. Remove `unread-state.json` and run `--json`: `scan.first_run == true`.
    fs::remove_file(dir.join("unread-state.json"))?;
    let run3 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["--json", "inbox", "--unread"],
        &[],
    )
    .await?;
    assert!(run3.status.success());
    let v3: Value = serde_json::from_slice(&run3.stdout)?;
    assert_eq!(v3["scan"]["first_run"], true, "{v3}");

    // 4. Remove `unread-state.json` and run plain text with `--ack`: already setting baseline, so
    //    no first-run baseline Note: or unacked footer appears.
    fs::remove_file(dir.join("unread-state.json"))?;
    let run4 = run_hgy(
        &dir,
        &url,
        &ks_path,
        &pass_path,
        &["inbox", "--unread", "--ack"],
        &[],
    )
    .await?;
    assert!(run4.status.success());
    let txt4 = String::from_utf8_lossy(&run4.stdout);
    assert!(
        !txt4.contains("first run with no saved unread markers")
            && !txt4.contains("Reading an item doesn't clear it here."),
        "must not print baseline Note or unacked footer when --ack was already passed:\n{txt4}"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
