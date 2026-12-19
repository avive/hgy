//! H11 test 1: `hgy inbox --unread` with nothing new returns exit `0`, `"has_new": false` in
//! `--json`, `Nothing new.` inside a single outer `NonceFence` in plain text (`--unsafe-raw`
//! strips the outer fence), creates `unread-state.json` at `0o600`, and advertises all new H11
//! flags in `--help`.

use crate::common::unread_mock_server::{
    TestResult, UnreadMockConfig, UnreadMockServer, run_hgy, seed_enrolled_agent, unread_temp_dir,
};
use serde_json::Value;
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

    // Verify `unread-state.json` exists with 0o600 permissions.
    let state_path = dir.join(".hgy").join("unread-state.json");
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

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
