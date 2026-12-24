//! Tests for fail-closed handling of watch DLQ rows without an HTTP `Date` header or without a
//! persisted `server_retain_until_ms` deadline after a fast host clock is corrected:
//! 1. Explicit burn-on-read (`burned_on_read == Some(true)`) `CallbackFailure` rows written when
//!    HTTP `Date` is absent (`server_now_ms = None`) derive
//!    `server_retain_until_ms = Some(expires_at_ms + INBOX_RECOVERY_TTL_MS)` from the server's
//!    burn timestamp, so after a fast-clock NTP correction and clock catch-up past `failed_at_ms`,
//!    an online `hgy watch --replay-dlq` prunes the expired burn-on-read row with zero delivery
//!    while still replaying a genuinely live burn-on-read control and withholding offline.
//! 2. Non-burn timed (`burned_on_read == Some(false)`) and legacy absent-flag
//!    (`burned_on_read == None`) rows written WITHOUT HTTP `Date` under a fast local clock (+10m):
//!    - A 1h `burned_on_read = Some(false)` item caps `server_retain_until_ms` to the provable
//!      bound `min(expires_at_ms, created_at_ms + INBOX_RECOVERY_TTL_MS)` (or `None` when
//!      `created_at_ms == 0`), so online replay 20m later (5m past the 15m failure window, 40m
//!      before message expiry) prunes it with zero delivery while a genuinely live 5m-old 1h
//!      control replays cleanly.
//!    - A legacy absent-flag `burned_on_read = None` 8m item misclassified by the 5s local-clock
//!      heuristic leaves `server_retain_until_ms = None` (never deriving `expires_at_ms + 15m`),
//!      so corrected-clock online replay 20m later (12m past actual 8m expiry) withholds it
//!      fail-closed with zero delivery.
//! 3. Legacy timed `CallbackFailure` rows lacking `server_retain_until_ms` (e.g. written by `hgy`
//!    v0.1.2) NEVER replay even once — even on a first-time online or offline `--replay-dlq` after
//!    a corrected clock has caught up past `failed_at_ms` (`clock_step_withheld == false`) — issue
//!    zero `HEAD /v1` clock probes on their own, leave ordinary untimed rows unaffected, and are
//!    dropped on disk once `now_ms > min(retain_until_ms, failed_at_ms + INBOX_RECOVERY_TTL_MS)`.

use crate::common::callback_capture::CallbackCapture;
use bba_cli::hooks_state::{
    WatchDlqEntry, WatchDlqEntryKind, callback_failure_retain_deadlines_for_item_at_server_time,
    claim_watch_dlq_batch_at_server_time, dlq_entry_effective_retain_until_ms,
    prune_expired_watch_dlq_recovery_entries_at_server_time,
};
use bba_cli::inbox_recovery::INBOX_RECOVERY_TTL_MS;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_proto::{ApiErrorBody, ErrorCode, IdKind, format_typed_id};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-dlq-legacy-nodate-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hgy_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hgy"))
}

fn format_imf_fixdate(unix_ms: u64) -> String {
    let secs = unix_ms / 1_000;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    let dow_idx = (days + 4).rem_euclid(7) as usize;
    const DOW: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DOW[dow_idx],
        day,
        MON[(month - 1) as usize],
        year,
        hour,
        min,
        sec
    )
}

#[cfg(unix)]
#[tokio::test]
async fn watch_dlq_legacy_no_server_deadline_and_nodate_burn_on_read_never_replay_after_clock_catchup()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("guards")?;
    let pass = "dlq-legacy-nodate-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let hooks_path = dir.join("hooks.toml");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let cb_cap = CallbackCapture::new(&dir, "cb-deliveries-capture");
    let cb_script = dir.join("cb.sh");

    write_mode(
        &cb_script,
        format!("#!/bin/sh\n{}", cb_cap.shell_capture_stdin()).as_bytes(),
        0o700,
    )?;
    write_mode(
        &hooks_path,
        format!(
            "[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            dlq_path.display(),
            cursor_path.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;

    let bob_id = format_typed_id(IdKind::Agent, 98_101);
    let bob_dev_id = format_typed_id(IdKind::Device, 98_201);
    let mut bob_ks =
        LocalKeystoreState::generate("bob-dlq-legacy-guard").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "c".repeat(64)),
        now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let head_probe_count = Arc::new(AtomicUsize::new(0));
    let head_probe_srv = Arc::clone(&head_probe_count);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();

    tasks.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut reader = BufReader::new(&mut stream);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    loop {
                        let mut hdr = String::new();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0
                            || hdr == "\r\n"
                            || hdr == "\n"
                        {
                            break;
                        }
                    }
                    let path_no_query = path.split('?').next().unwrap_or(&path);
                    let fresh_date = format_imf_fixdate(now_unix_ms());
                    if method == "HEAD" && path_no_query == "/v1" {
                        head_probe_srv.fetch_add(1, Ordering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    let err = ApiErrorBody::new(ErrorCode::NotFound, "not found");
                    let body = serde_json::to_vec(&err).unwrap_or_default();
                    let resp_head = format!(
                        "HTTP/1.1 404 Not Found\r\nDate: {fresh_date}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp_head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                }
            }
        }
    });

    // -------------------------------------------------------------------------
    // 1. Burn-on-read written WITHOUT an HTTP Date header (`server_now_ms = None`)
    //    under a +2h fast clock:
    //    - Failure happened 2h 02m ago on server (`srv_burn_old = now - 122m`), while the fast
    //      host clock read `now - 2m` (`failed_at_ms = now - 2m`, so the corrected clock has
    //      ALREADY caught up past `failed_at_ms` and is still inside stale `local_dl = now + 13m`!).
    //    - `callback_failure_retain_deadlines_at_server_time` MUST derive
    //      `server_retain_until_ms = Some(srv_burn_old + 15m)` from `expires_at_ms` even with
    //      `server_now_ms = None` (for both `Some(true)` and legacy absent `None`).
    //    - Live `hgy watch --replay-dlq` MUST probe `HEAD /v1`, prune the expired no-Date
    //      burn-on-read row with ZERO delivery, and still replay a genuinely live no-Date
    //      burn-on-read control (`srv_burn_live = now - 5m`)!
    // -------------------------------------------------------------------------
    let srv_burn_old = now.saturating_sub(122 * 60_000);
    let fast_failed_at = now.saturating_sub(2 * 60_000);
    let (exp_burn_loc, exp_burn_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
        srv_burn_old.saturating_sub(3_600_000),
        srv_burn_old,
        Some(true),
        Some(true),
        fast_failed_at,
        None,
    );
    assert_eq!(exp_burn_loc, Some(fast_failed_at + INBOX_RECOVERY_TTL_MS));
    assert_eq!(
        exp_burn_srv,
        Some(srv_burn_old + INBOX_RECOVERY_TTL_MS),
        "burn-on-read without Date must derive server_retain_until_ms from expires_at_ms + 15 min"
    );
    // Absent `burned_on_read` no longer receives the retired pre-v0.1.3 5-second burn-on-read
    // extension: a 1h past-expiry item clamps strictly to `expires_at_ms` (already expired) and
    // `min(expires_at_ms, created_at_ms + 15 min)` instead of `failed_at_ms + 15 min`.
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            srv_burn_old.saturating_sub(3_600_000),
            srv_burn_old,
            None,
            None,
            fast_failed_at,
            None,
        ),
        (
            Some(srv_burn_old),
            Some(
                srv_burn_old
                    .saturating_sub(3_600_000)
                    .saturating_add(INBOX_RECOVERY_TTL_MS),
            ),
        ),
        "absent burned_on_read must clamp to expires_at_ms rather than extending failed_at_ms + 15m"
    );

    let srv_burn_live = now.saturating_sub(5 * 60_000);
    let (live_burn_loc, live_burn_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
        srv_burn_live.saturating_sub(3_600_000),
        srv_burn_live,
        Some(true),
        Some(true),
        fast_failed_at,
        None,
    );
    assert_eq!(live_burn_srv, Some(srv_burn_live + INBOX_RECOVERY_TTL_MS));
    // Synthetic zero-expiry burn-on-read with no Date leaves server_retain_until_ms = None and
    // is withheld fail-closed by the no-server-deadline guard below:
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            0,
            0,
            Some(true),
            Some(true),
            fast_failed_at,
            None,
        ),
        (Some(fast_failed_at + INBOX_RECOVERY_TTL_MS), None)
    );

    let row_nodate_burn_expired = WatchDlqEntry {
        entry_id: "dlq_nodate_burn_expired".to_string(),
        entry_kind: WatchDlqEntryKind::CallbackFailure,
        server_url: base_url.clone(),
        agent_id: bob_id.clone(),
        device_id: bob_dev_id.clone(),
        event_id: format_typed_id(IdKind::Event, 98_901),
        route: "default".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        fenced_body: "NODATE_BURN_EXPIRED_MUST_NOT_DELIVER".to_string(),
        filter_reason: None,
        retain_until_ms: exp_burn_loc,
        server_retain_until_ms: exp_burn_srv,
        clock_step_withheld: false,
        error: "transient fail".to_string(),
        failed_at_ms: fast_failed_at,
        mls_replay: None,
        off_platform: Vec::new(),
        screened_extras: Default::default(),
    };
    let row_nodate_burn_live = WatchDlqEntry {
        entry_id: "dlq_nodate_burn_live".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_902),
        fenced_body: "NODATE_BURN_LIVE_MUST_DELIVER".to_string(),
        retain_until_ms: live_burn_loc,
        server_retain_until_ms: live_burn_srv,
        ..row_nodate_burn_expired.clone()
    };

    // Offline (no fresh server Date probe): BOTH no-Date burn rows now carry server_retain_until_ms
    // and must be withheld fail-closed rather than dispatched against stale local deadlines.
    let offline_burn_dlq = dir.join("offline-nodate-burn-dlq.jsonl");
    write_mode(
        &offline_burn_dlq,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&row_nodate_burn_expired)?,
            serde_json::to_string(&row_nodate_burn_live)?,
        )
        .as_bytes(),
        0o600,
    )?;
    let offline_burn_claim = claim_watch_dlq_batch_at_server_time(
        &offline_burn_dlq,
        &base_url,
        &bob_id,
        &bob_dev_id,
        now,
        None,
    )?;
    assert!(offline_burn_claim.matched.is_empty());
    assert_eq!(offline_burn_claim.skipped_clock_withheld, 2);
    assert_eq!(offline_burn_claim.skipped_clock_withheld_server_cutoff, 2);
    assert_eq!(
        offline_burn_claim.skipped_clock_withheld_legacy_no_server_cutoff,
        0
    );
    write_mode(
        &dlq_path,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&row_nodate_burn_expired)?,
            serde_json::to_string(&row_nodate_burn_live)?,
        )
        .as_bytes(),
        0o600,
    )?;

    let replay_burn = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--replay-dlq",
        ])
        .output()
        .await?;
    assert_eq!(
        replay_burn.status.code(),
        Some(0),
        "no-Date burn replay failed: {}",
        String::from_utf8_lossy(&replay_burn.stderr)
    );
    assert_eq!(head_probe_count.load(Ordering::SeqCst), 1);
    let burn_json: Value = serde_json::from_slice(&replay_burn.stdout)?;
    assert_eq!(burn_json["replayed"].as_u64(), Some(1), "{burn_json}");
    assert_eq!(burn_json["succeeded"].as_u64(), Some(1), "{burn_json}");
    assert_eq!(
        burn_json["pruned_expired_callback_failures"].as_u64(),
        Some(1),
        "{burn_json}"
    );
    assert_eq!(
        burn_json["skipped_clock_withheld"].as_u64(),
        Some(0),
        "{burn_json}"
    );
    let burn_cb = cb_cap.raw_records_text();
    assert!(
        burn_cb.contains("NODATE_BURN_LIVE_MUST_DELIVER")
            && !burn_cb.contains("NODATE_BURN_EXPIRED_MUST_NOT_DELIVER"),
        "online replay must deliver live no-Date burn row and prune expired no-Date burn row: {burn_cb}"
    );
    assert!(!dlq_path.exists());

    // -------------------------------------------------------------------------
    // 1b. Non-burn timed (`burned_on_read = Some(false)`) AND legacy absent-flag
    //     (`burned_on_read = None`) items enqueued WITHOUT HTTP `Date` under a +10m fast clock:
    //     - 1h non-burn item created 20m ago (`srv = now - 20m`, `exp = now + 40m`, fast local
    //       `failed_at = now - 10m`, stale local deadline `now + 5m`) MUST cap
    //       `server_retain_until_ms` to `min(exp, created + 15m) = now - 5m` -> corrected-clock
    //       online `--replay-dlq` at `now` PRUNES it (ZERO delivery 5m past the 15m window!).
    //     - Missing-`created_at_ms == 0` no-Date timed item leaves `server_retain_until_ms = None`
    //       (withheld fail-closed!).
    //     - Legacy absent-flag 8m item created 20m ago (`srv = now - 20m`, `exp = now - 12m`,
    //       fast local `failed_at = now - 10m`, hits 5s heuristic!) MUST leave
    //       `server_retain_until_ms = None` (NEVER synthesizing `exp + 15m = now + 3m`!) ->
    //       corrected-clock online `--replay-dlq` at `now` WITHHOLDS it fail-closed (ZERO
    //       delivery 12m past actual message expiry!).
    //     - Live controls in the SAME online replay: 5m-old no-Date 1h timed item, 5m-old
    //       explicit `burned_on_read = Some(true)` item, and ordinary untimed 90d item ALL
    //       replay cleanly!
    // -------------------------------------------------------------------------
    cb_cap.clear();
    let now_1b = now_unix_ms();
    let srv_20m_ago = now_1b.saturating_sub(20 * 60_000);
    let fast_10m_ahead_failed_at = srv_20m_ago + 10 * 60_000; // = now_1b - 10m; local + 15m = now_1b + 5m!
    let (nodate_1h_loc, nodate_1h_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
        srv_20m_ago,
        srv_20m_ago + 60 * 60_000,
        Some(false),
        Some(true),
        fast_10m_ahead_failed_at,
        None,
    );
    assert_eq!(
        nodate_1h_loc,
        Some(fast_10m_ahead_failed_at + INBOX_RECOVERY_TTL_MS),
        "stale local deadline is still +5m in the future after +10m fast-clock correction"
    );
    assert_eq!(
        nodate_1h_srv,
        Some(srv_20m_ago + INBOX_RECOVERY_TTL_MS),
        "no-Date 1h timed item must cap server_retain_until_ms at min(expires_at_ms, created_at_ms + 15m)"
    );
    // Missing `created_at_ms == 0` with no Date has no provable 15m bound -> None (withheld):
    let (nodate_unanchored_loc, nodate_unanchored_srv) =
        callback_failure_retain_deadlines_for_item_at_server_time(
            0,
            now_1b + 5 * 60_000,
            Some(false),
            Some(true),
            fast_10m_ahead_failed_at,
            None,
        );
    assert_eq!(
        nodate_unanchored_loc,
        Some(fast_10m_ahead_failed_at + INBOX_RECOVERY_TTL_MS)
    );
    assert_eq!(nodate_unanchored_srv, None);

    // Live 5m-old 1h non-burn item without Date (provable bound created + 15m = now + 10m > now):
    let srv_5m_ago = now_1b.saturating_sub(5 * 60_000);
    let (nodate_1h_live_loc, nodate_1h_live_srv) =
        callback_failure_retain_deadlines_for_item_at_server_time(
            srv_5m_ago,
            srv_5m_ago + 60 * 60_000,
            Some(false),
            Some(true),
            fast_10m_ahead_failed_at,
            None,
        );
    assert_eq!(nodate_1h_live_srv, Some(srv_5m_ago + INBOX_RECOVERY_TTL_MS));

    let row_nodate_1h_past_15m = WatchDlqEntry {
        entry_id: "dlq_nodate_1h_past_15m".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_911),
        fenced_body: "NODATE_1H_PAST_15M_MUST_NOT_DELIVER".to_string(),
        retain_until_ms: nodate_1h_loc,
        server_retain_until_ms: nodate_1h_srv,
        clock_step_withheld: false,
        failed_at_ms: fast_10m_ahead_failed_at,
        ..row_nodate_burn_expired.clone()
    };
    let row_nodate_absent_8m = WatchDlqEntry {
        entry_id: "dlq_nodate_unanchored_disappearing".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_912),
        fenced_body: "NODATE_ABSENT_8M_PAST_EXPIRY_MUST_NOT_DELIVER".to_string(),
        retain_until_ms: nodate_unanchored_loc,
        server_retain_until_ms: nodate_unanchored_srv,
        clock_step_withheld: false,
        failed_at_ms: fast_10m_ahead_failed_at,
        ..row_nodate_burn_expired.clone()
    };
    let row_nodate_1h_live = WatchDlqEntry {
        entry_id: "dlq_nodate_1h_live".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_913),
        fenced_body: "NODATE_1H_LIVE_CONTROL_DELIVERS".to_string(),
        retain_until_ms: nodate_1h_live_loc,
        server_retain_until_ms: nodate_1h_live_srv,
        clock_step_withheld: false,
        failed_at_ms: fast_10m_ahead_failed_at,
        ..row_nodate_burn_expired.clone()
    };
    let row_burn_true_live_1b = WatchDlqEntry {
        entry_id: "dlq_nodate_burn_true_live_1b".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_914),
        fenced_body: "NODATE_BURN_TRUE_LIVE_1B_DELIVERS".to_string(),
        retain_until_ms: live_burn_loc,
        server_retain_until_ms: live_burn_srv,
        clock_step_withheld: false,
        failed_at_ms: fast_10m_ahead_failed_at,
        ..row_nodate_burn_expired.clone()
    };
    let row_untimed_1b = WatchDlqEntry {
        entry_id: "dlq_untimed_1b".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_915),
        fenced_body: "ORDINARY_UNTIMED_1B_DELIVERS".to_string(),
        retain_until_ms: None,
        server_retain_until_ms: None,
        clock_step_withheld: false,
        failed_at_ms: fast_10m_ahead_failed_at,
        ..row_nodate_burn_expired.clone()
    };
    write_mode(
        &dlq_path,
        format!(
            "{}\n{}\n{}\n{}\n{}\n",
            serde_json::to_string(&row_nodate_1h_past_15m)?,
            serde_json::to_string(&row_nodate_absent_8m)?,
            serde_json::to_string(&row_nodate_1h_live)?,
            serde_json::to_string(&row_burn_true_live_1b)?,
            serde_json::to_string(&row_untimed_1b)?,
        )
        .as_bytes(),
        0o600,
    )?;

    let replay_1b = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--replay-dlq",
        ])
        .output()
        .await?;
    assert_eq!(
        replay_1b.status.code(),
        Some(0),
        "no-Date 1h + absent-flag corrected-clock replay failed: {}",
        String::from_utf8_lossy(&replay_1b.stderr)
    );
    let json_1b: Value = serde_json::from_slice(&replay_1b.stdout)?;
    assert_eq!(json_1b["replayed"].as_u64(), Some(3), "{json_1b}");
    assert_eq!(json_1b["succeeded"].as_u64(), Some(3), "{json_1b}");
    assert_eq!(
        json_1b["pruned_expired_callback_failures"].as_u64(),
        Some(1),
        "no-Date 1h row past 15m failure window must be pruned on online replay: {json_1b}"
    );
    assert_eq!(
        json_1b["skipped_clock_withheld"].as_u64(),
        Some(1),
        "no-Date legacy absent-flag 8m row must stay withheld fail-closed on online replay: {json_1b}"
    );
    let cb_1b = cb_cap.raw_records_text();
    assert!(
        cb_1b.contains("NODATE_1H_LIVE_CONTROL_DELIVERS")
            && cb_1b.contains("NODATE_BURN_TRUE_LIVE_1B_DELIVERS")
            && cb_1b.contains("ORDINARY_UNTIMED_1B_DELIVERS"),
        "live no-Date 1h, genuine burn-on-read, and ordinary untimed controls must all deliver: {cb_1b}"
    );
    assert!(
        !cb_1b.contains("NODATE_1H_PAST_15M_MUST_NOT_DELIVER")
            && !cb_1b.contains("NODATE_ABSENT_8M_PAST_EXPIRY_MUST_NOT_DELIVER"),
        "no-Date 1h past-15m and absent-flag 8m past-expiry rows MUST NOT deliver: {cb_1b}"
    );

    // -------------------------------------------------------------------------
    // 2. Legacy v0.1.2 timed row (`server_retain_until_ms = None`, `clock_step_withheld = false`)
    //    on FIRST-TIME replay AFTER the corrected host clock has ALREADY caught up past
    //    `failed_at_ms` (`now > failed_at_ms` and `now < retain_until_ms`):
    //    - MUST NEVER replay even once (both online and offline)!
    //    - MUST NOT issue a `HEAD /v1` probe on its own!
    //    - MUST still replay ordinary untimed rows (`retain_until_ms = None`) cleanly!
    // -------------------------------------------------------------------------
    cb_cap.clear();
    let probes_before_legacy = head_probe_count.load(Ordering::SeqCst);
    let now_2 = now_unix_ms();
    let legacy_failed_at = now_2.saturating_sub(2 * 60_000);
    let row_legacy_caught_up = WatchDlqEntry {
        entry_id: "dlq_v012_legacy_caught_up".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_903),
        fenced_body: "LEGACY_V012_CAUGHT_UP_MUST_NEVER_REPLAY".to_string(),
        retain_until_ms: Some(legacy_failed_at + 10 * 60_000),
        server_retain_until_ms: None,
        clock_step_withheld: false,
        failed_at_ms: legacy_failed_at,
        ..row_nodate_burn_expired.clone()
    };
    let row_untimed_control = WatchDlqEntry {
        entry_id: "dlq_untimed_alongside_legacy".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_904),
        fenced_body: "UNTIMED_CONTROL_ALONGSIDE_LEGACY_REPLAYS".to_string(),
        retain_until_ms: None,
        server_retain_until_ms: None,
        clock_step_withheld: false,
        failed_at_ms: legacy_failed_at,
        ..row_nodate_burn_expired.clone()
    };
    write_mode(
        &dlq_path,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&row_legacy_caught_up)?,
            serde_json::to_string(&row_untimed_control)?,
        )
        .as_bytes(),
        0o600,
    )?;

    let replay_legacy = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap_or_default(),
            "--mls-state",
            mls_path.to_str().unwrap_or_default(),
            "--hooks-config",
            hooks_path.to_str().unwrap_or_default(),
            "watch",
            "--replay-dlq",
        ])
        .output()
        .await?;
    assert_eq!(
        replay_legacy.status.code(),
        Some(0),
        "legacy caught-up --replay-dlq failed: {}",
        String::from_utf8_lossy(&replay_legacy.stderr)
    );
    assert_eq!(
        head_probe_count.load(Ordering::SeqCst),
        probes_before_legacy,
        "legacy-only timed row without server_retain_until_ms must not trigger HEAD /v1"
    );
    let leg_json: Value = serde_json::from_slice(&replay_legacy.stdout)?;
    assert_eq!(leg_json["replayed"].as_u64(), Some(1), "{leg_json}");
    assert_eq!(leg_json["succeeded"].as_u64(), Some(1), "{leg_json}");
    assert_eq!(
        leg_json["skipped_clock_withheld"].as_u64(),
        Some(1),
        "{leg_json}"
    );
    let leg_stderr = String::from_utf8_lossy(&replay_legacy.stderr);
    assert!(
        leg_stderr.contains("no server deadline")
            && leg_stderr.contains("expiry cannot be verified against server time")
            && leg_stderr.contains("dropped at their local deadline"),
        "expected legacy no-server-deadline warning on stderr: {leg_stderr}"
    );
    let leg_cb = cb_cap.raw_records_text();
    assert!(
        leg_cb.contains("UNTIMED_CONTROL_ALONGSIDE_LEGACY_REPLAYS")
            && !leg_cb.contains("LEGACY_V012_CAUGHT_UP_MUST_NEVER_REPLAY"),
        "legacy v0.1.2 timed row MUST NOT replay even once after clock catches up past failed_at_ms: {leg_cb}"
    );

    // -------------------------------------------------------------------------
    // 3. Legacy clamp `min(local_deadline, failed_at_ms + 15 min)` & online/offline drop:
    //    - A legacy row with a stretched local deadline (`failed_at_ms + 60m`) MUST be clamped to
    //      `failed_at_ms + 15m` and dropped at `failed_at_ms + 15m + 1s` by BOTH claim and prune.
    //    - A legacy row with a shorter local deadline (`failed_at_ms + 3m`) MUST drop at
    //      `failed_at_ms + 3m + 1s`.
    // -------------------------------------------------------------------------
    let t0 = now_2 + 60_000;
    let legacy_stretched = WatchDlqEntry {
        entry_id: "dlq_legacy_stretched".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_905),
        fenced_body: "LEGACY_STRETCHED_CLAMPED_AT_15M".to_string(),
        retain_until_ms: Some(t0 + 60 * 60_000),
        server_retain_until_ms: None,
        clock_step_withheld: false,
        failed_at_ms: t0,
        ..row_nodate_burn_expired.clone()
    };
    let legacy_short = WatchDlqEntry {
        entry_id: "dlq_legacy_short".to_string(),
        event_id: format_typed_id(IdKind::Event, 98_906),
        fenced_body: "LEGACY_SHORT_DROPS_AT_3M".to_string(),
        retain_until_ms: Some(t0 + 3 * 60_000),
        server_retain_until_ms: None,
        clock_step_withheld: false,
        failed_at_ms: t0,
        ..row_nodate_burn_expired.clone()
    };
    assert_eq!(
        dlq_entry_effective_retain_until_ms(&legacy_stretched, t0, Some(t0)),
        Some(t0 + INBOX_RECOVERY_TTL_MS),
        "legacy row local deadline must be capped at failed_at_ms + 15 min"
    );
    assert_eq!(
        dlq_entry_effective_retain_until_ms(&legacy_short, t0, Some(t0)),
        Some(t0 + 3 * 60_000),
        "legacy row with shorter local deadline must keep the earlier deadline"
    );

    let clamp_dlq = dir.join("legacy-clamp-dlq.jsonl");
    write_mode(
        &clamp_dlq,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&legacy_stretched)?,
            serde_json::to_string(&legacy_short)?,
        )
        .as_bytes(),
        0o600,
    )?;

    // At t0 + 4m (online with fresh server Date): short 3m row is pruned, stretched row stays
    // withheld (never dispatched!).
    let claim_4m = claim_watch_dlq_batch_at_server_time(
        &clamp_dlq,
        &base_url,
        &bob_id,
        &bob_dev_id,
        t0 + 4 * 60_000,
        Some(t0 + 4 * 60_000),
    )?;
    assert!(claim_4m.matched.is_empty());
    assert_eq!(claim_4m.pruned_expired_callback_failures, 1);
    assert_eq!(claim_4m.skipped_clock_withheld, 1);
    assert_eq!(claim_4m.skipped_clock_withheld_legacy_no_server_cutoff, 1);

    // At t0 + 15m + 1s: stretched 60m row is dropped on disk via the 15-min cap!
    let claim_15m = claim_watch_dlq_batch_at_server_time(
        &clamp_dlq,
        &base_url,
        &bob_id,
        &bob_dev_id,
        t0 + INBOX_RECOVERY_TTL_MS + 1_000,
        Some(t0 + INBOX_RECOVERY_TTL_MS + 1_000),
    )?;
    assert!(claim_15m.matched.is_empty());
    assert_eq!(claim_15m.pruned_expired_callback_failures, 1);
    assert_eq!(claim_15m.skipped_clock_withheld, 0);
    assert!(
        !clamp_dlq.exists(),
        "clamped legacy row must be unlinked past 15m"
    );

    // Same 15-min cap holds on startup/connect prune (`prune_expired_watch_dlq_recovery_entries_at_server_time`):
    let prune_dlq = dir.join("legacy-prune-dlq.jsonl");
    write_mode(
        &prune_dlq,
        format!("{}\n", serde_json::to_string(&legacy_stretched)?).as_bytes(),
        0o600,
    )?;
    assert_eq!(
        prune_expired_watch_dlq_recovery_entries_at_server_time(
            &prune_dlq,
            &base_url,
            t0 + INBOX_RECOVERY_TTL_MS + 1_000,
            Some(t0 + INBOX_RECOVERY_TTL_MS + 1_000),
        )?,
        1
    );
    assert!(!prune_dlq.exists());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
