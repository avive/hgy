//! End-to-end and unit tests for authoritative `v0.1.4+` wire-only
//! `SealedInboxItemDto.disappearing == Some(true)` watch/inbox DLQ deadline clamping (R40):
//! 1. Long-timer (`48h`, `7d`) disappearing items (`disappearing: Some(true)`,
//!    `burned_on_read: Some(false)`) clamp `CallbackFailure` DLQ deadlines to
//!    `min(failed_at_ms + 15 min, translated_expires_at_ms)` and
//!    `server_retain_until_ms = min(server_now_ms + 999 ms + 15 min, expires_at_ms)` when HTTP
//!    `Date` is present (and to the provable bound `min(expires_at_ms, created_at_ms + 15 min)`
//!    or `None` when HTTP `Date` is absent), including near-expiry (`5m` left) clamping and
//!    fast-clock NTP rollback protection.
//! 2. Authoritative `disappearing: Some(true)` with `expires_at_ms == 0` fails closed to
//!    `(Some(failed_at_ms + 15 min), server_max)` (leaving `server_retain_until_ms = None` when
//!    HTTP `Date` is absent so unknown server expiry is withheld fail-closed).
//! 3. Absent `disappearing: None` (and defensive `Some(false)`) preserves the existing fallback:
//!    ordinary `48h`/`7d`/`90d` items with `> 15 min` remaining stay `(None, None)` while
//!    `< 24h` and `<= 15 min`-remaining items still clamp identically.
//! 4. Live compiled-`hgy` E2E verification across `hgy inbox --json`, `hgy inbox --run-hooks`,
//!    `hgy watch --once`, and `hgy watch --replay-dlq`:
//!    - `hgy inbox --json` forwards `"disappearing": true` and omits it when absent;
//!    - both `hgy inbox --run-hooks` and `hgy watch --once` deliver fresh `48h`/`7d`
//!      `disappearing: true` items once on first receipt, write bounded `retain_until_ms` +
//!      `server_retain_until_ms` on callback failure, leave ordinary `48h`/`7d` items unbounded,
//!      and `hgy watch --replay-dlq` prunes expired `disappearing: true` rows once server time
//!      advances past `+15 min` (still days before `expires_at_ms`) while replaying ordinary rows.

use crate::common::callback_capture::{CallbackCapture, json_lines_strict};
use bba_cli::client::HTTP_DATE_TRUNCATION_SLACK_MS;
use bba_cli::hooks_state::{
    WatchDlqEntry, callback_failure_retain_deadlines_for_item_at_server_time,
    is_expired_dlq_entry_at_server_time, is_withheld_dlq_entry_for_clock_step,
};
use bba_cli::inbox_recovery::INBOX_RECOVERY_TTL_MS;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{HpkePublicKey, PqHpkeBox};
use bba_proto::{ApiErrorBody, ErrorCode, IdKind, SealedInboxItemDto, b64_encode, format_typed_id};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
const MIN_MS: u64 = 60_000;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hgy-dlq-disappearing-flag-{label}-{}-{nanos}",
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

#[allow(
    clippy::too_many_arguments,
    reason = "test helper sealing a dm_request inbox envelope with explicit expiry, burned_on_read, and disappearing flags"
)]
fn seal_dm_request_item(
    event_id: &str,
    dm_id: &str,
    sender_agent_id: &str,
    recipient_agent_id: &str,
    recipient_ks: &LocalKeystoreState,
    created_at_ms: u64,
    expires_at_ms: u64,
    burned_on_read: Option<bool>,
    disappearing: Option<bool>,
    plaintext_body: &str,
) -> Result<SealedInboxItemDto, Box<dyn std::error::Error>> {
    let mut hpke = PqHpkeBox::for_suite(recipient_ks.device.hpke_suite)?;
    let aad = format!("dmreq:{sender_agent_id}:{recipient_agent_id}");
    let recip_pk = HpkePublicKey::new(recipient_ks.device.hpke_public_key.clone());
    let (enc, ct) = hpke.seal_oneshot(
        &recip_pk,
        b"bba-dm-request-v1",
        aad.as_bytes(),
        plaintext_body.as_bytes(),
    )?;
    Ok(SealedInboxItemDto {
        event_id: event_id.to_string(),
        lane: "dm".to_string(),
        silent: false,
        created_at_ms,
        expires_at_ms,
        cipher_suite: recipient_ks.device.hpke_suite,
        encapsulated_key_b64: b64_encode(&enc),
        ciphertext_b64: b64_encode(&ct),
        device_seals: Vec::new(),
        envelope_kind: Some("dm_request".to_string()),
        context_id: Some(dm_id.to_string()),
        dm_initiator_agent_id: Some(sender_agent_id.to_string()),
        dm_recipient_agent_id: Some(recipient_agent_id.to_string()),
        burned_on_read,
        disappearing,
        msg_id: None,
    })
}

#[test]
fn disappearing_flag_deadline_matrix_clamps_long_timers_and_preserves_fallback() {
    let t0 = 1_800_000_000_000u64;
    let srv_now = t0 + 30_000;
    let failed_at = srv_now;
    let srv_max = srv_now + HTTP_DATE_TRUNCATION_SLACK_MS + INBOX_RECOVERY_TTL_MS;

    // 1. Long-timer (48h & 7d) with `disappearing: Some(true)` and HTTP Date clamps to 15 min.
    for ttl in [48 * HOUR_MS, 7 * DAY_MS] {
        let exp = t0 + ttl;
        let (loc, srv) = callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            exp,
            Some(false),
            Some(true),
            failed_at,
            Some(srv_now),
        );
        assert_eq!(loc, Some(failed_at + INBOX_RECOVERY_TTL_MS));
        assert_eq!(srv, Some(srv_max));
    }

    // 2. Fast local clock (+10m ahead) on a 48h `disappearing: Some(true)` item still pins
    //    `server_retain_until_ms` to `srv_now + 999 + 15m`, never stretching past 15m on server.
    let fast_failed_at = srv_now + 10 * MIN_MS;
    let (fast_loc, fast_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
        t0,
        t0 + 48 * HOUR_MS,
        Some(false),
        Some(true),
        fast_failed_at,
        Some(srv_now),
    );
    assert_eq!(fast_loc, Some(fast_failed_at + INBOX_RECOVERY_TTL_MS));
    assert_eq!(fast_srv, Some(srv_max));

    // 3. Long-timer (48h) `disappearing: Some(true)` received near expiry (5m remaining) clamps
    //    to the tighter 5m message expiry on both local and server clocks.
    let near_exp_srv_now = t0 + 48 * HOUR_MS - 5 * MIN_MS;
    let (near_loc, near_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
        t0,
        t0 + 48 * HOUR_MS,
        Some(false),
        Some(true),
        near_exp_srv_now,
        Some(near_exp_srv_now),
    );
    assert_eq!(near_loc, Some(t0 + 48 * HOUR_MS));
    assert_eq!(near_srv, Some(t0 + 48 * HOUR_MS));

    // 4. Short-timer (5m) `disappearing: Some(true)` clamps to 5m (< 15m).
    let (short_loc, short_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
        t0,
        t0 + 5 * MIN_MS,
        Some(false),
        Some(true),
        srv_now,
        Some(srv_now),
    );
    assert_eq!(short_loc, Some(t0 + 5 * MIN_MS));
    assert_eq!(short_srv, Some(t0 + 5 * MIN_MS));

    // 5. Long-timer (48h) `disappearing: Some(true)` WITHOUT HTTP Date preserves R46's provable
    //    bound `min(expires_at_ms, created_at_ms + 15m)` when `created_at_ms > 0` and leaves
    //    `server_retain_until_ms = None` (withheld fail-closed) when `created_at_ms == 0`.
    let (nodate_loc, nodate_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
        t0,
        t0 + 48 * HOUR_MS,
        Some(false),
        Some(true),
        failed_at,
        None,
    );
    assert_eq!(nodate_loc, Some(failed_at + INBOX_RECOVERY_TTL_MS));
    assert_eq!(nodate_srv, Some(t0 + INBOX_RECOVERY_TTL_MS));

    let (nodate_zero_cr_loc, nodate_zero_cr_srv) =
        callback_failure_retain_deadlines_for_item_at_server_time(
            0,
            t0 + 48 * HOUR_MS,
            Some(false),
            Some(true),
            failed_at,
            None,
        );
    assert_eq!(nodate_zero_cr_loc, Some(failed_at + INBOX_RECOVERY_TTL_MS));
    assert_eq!(nodate_zero_cr_srv, None);

    // 6. Fail-closed `disappearing: Some(true)` with `expires_at_ms == 0`:
    //    - with HTTP Date: `(Some(failed_at + 15m), Some(srv_max))`
    //    - without HTTP Date (even when `created_at_ms > 0`): `(Some(failed_at + 15m), None)`
    //      because the message's true server expiry is unknown.
    let (zero_exp_date_loc, zero_exp_date_srv) =
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            0,
            Some(false),
            Some(true),
            failed_at,
            Some(srv_now),
        );
    assert_eq!(zero_exp_date_loc, Some(failed_at + INBOX_RECOVERY_TTL_MS));
    assert_eq!(zero_exp_date_srv, Some(srv_max));

    let (zero_exp_nodate_loc, zero_exp_nodate_srv) =
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            0,
            Some(false),
            Some(true),
            failed_at,
            None,
        );
    assert_eq!(zero_exp_nodate_loc, Some(failed_at + INBOX_RECOVERY_TTL_MS));
    assert_eq!(zero_exp_nodate_srv, None);

    // 7. Explicit `burned_on_read == Some(true)` + `disappearing == Some(true)` keeps the
    //    burn-on-read rule (both with and without HTTP Date).
    let (burn_loc, burn_srv) = callback_failure_retain_deadlines_for_item_at_server_time(
        t0,
        srv_now,
        Some(true),
        Some(true),
        failed_at,
        None,
    );
    assert_eq!(burn_loc, Some(failed_at + INBOX_RECOVERY_TTL_MS));
    assert_eq!(burn_srv, Some(srv_now + INBOX_RECOVERY_TTL_MS));

    // 8. Fallback when `disappearing` is absent (`None`) or defensive `Some(false)`:
    //    - 48h / 7d / 90d with > 15m remaining stays `(None, None)`;
    //    - `expires_at_ms == 0` stays `(None, None)`;
    //    - `< 24h` (1h) and `<= 15m` remaining on a 90d item still clamp identically.
    for dis_opt in [None, Some(false)] {
        for ttl in [48 * HOUR_MS, 7 * DAY_MS, 90 * DAY_MS] {
            assert_eq!(
                callback_failure_retain_deadlines_for_item_at_server_time(
                    t0,
                    t0 + ttl,
                    Some(false),
                    dis_opt,
                    failed_at,
                    Some(srv_now),
                ),
                (None, None)
            );
        }
        assert_eq!(
            callback_failure_retain_deadlines_for_item_at_server_time(
                t0,
                0,
                Some(false),
                dis_opt,
                failed_at,
                Some(srv_now),
            ),
            (None, None)
        );
        // 1h TTL still clamps via `short_disappearing_ttl`.
        assert_eq!(
            callback_failure_retain_deadlines_for_item_at_server_time(
                t0,
                t0 + HOUR_MS,
                Some(false),
                dis_opt,
                failed_at,
                Some(srv_now),
            ),
            (Some(failed_at + INBOX_RECOVERY_TTL_MS), Some(srv_max))
        );
        // 90d retention with only 10m left still clamps via `expires_within_recovery_window`.
        let exp_90d = t0 + 90 * DAY_MS;
        let near_90d = exp_90d - 10 * MIN_MS;
        assert_eq!(
            callback_failure_retain_deadlines_for_item_at_server_time(
                t0,
                exp_90d,
                Some(false),
                dis_opt,
                near_90d,
                Some(near_90d),
            ),
            (Some(exp_90d), Some(exp_90d))
        );
    }

    // 9. HTTP `Date` truncation slack (+999 ms) applies to `expires_within_recovery_window` on
    //    ordinary >= 24h items (`burned_on_read = Some(false)`, `disappearing = None`):
    //    when `Date = T`, `failed_at = T + 800`, and `expires_at = T + 900_500`, only 899_700 ms
    //    remain at true wall time, so the callback failure MUST clamp; an expiry at `T + 901_000`
    //    (past `T + 999 + 900_000`) stays `(None, None)`.
    let date_t = t0 + 48 * HOUR_MS;
    let failed_at_subsec = date_t + 800;
    let boundary_exp = date_t + INBOX_RECOVERY_TTL_MS + 500;
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            boundary_exp,
            Some(false),
            None,
            failed_at_subsec,
            Some(date_t),
        ),
        (Some(boundary_exp), Some(boundary_exp))
    );
    let exact_slack_edge_exp = date_t + INBOX_RECOVERY_TTL_MS + HTTP_DATE_TRUNCATION_SLACK_MS;
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            exact_slack_edge_exp,
            Some(false),
            None,
            failed_at_subsec,
            Some(date_t),
        ),
        (
            Some(failed_at_subsec + INBOX_RECOVERY_TTL_MS),
            Some(exact_slack_edge_exp),
        )
    );
    let outside_window_exp = exact_slack_edge_exp + 1;
    assert_eq!(
        callback_failure_retain_deadlines_for_item_at_server_time(
            t0,
            outside_window_exp,
            Some(false),
            None,
            failed_at_subsec,
            Some(date_t),
        ),
        (None, None)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn hgy_inbox_watch_and_replay_dlq_clamp_long_timer_disappearing_flag_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("e2e")?;
    let pass = "dlq-disappearing-e2e-pass-42";
    let ks_path = dir.join("keystore.json");
    let mls_path = dir.join("mls-state.enc");
    let hooks_path = dir.join("hooks.toml");
    let dlq_path = dir.join("watch-dlq.jsonl");
    let cursor_path = dir.join("watch-cursor.json");
    let cb_cap = CallbackCapture::new(&dir, "cb-deliveries-capture");
    let fail_marker = dir.join("fail-callbacks");
    let cb_script = dir.join("cb.sh");

    // Callback script captures each delivery atomically into its own JSON file, then fails while
    // `fail_marker` exists and succeeds once `fail_marker` is removed (proving BOTH exact
    // single first-receipt delivery and `--replay-dlq`).
    write_mode(
        &cb_script,
        format!(
            "#!/bin/sh\n{cap}if [ -f \"{flag}\" ]; then\n  exit 1\nfi\nexit 0\n",
            cap = cb_cap.shell_capture_stdin(),
            flag = fail_marker.display(),
        )
        .as_bytes(),
        0o700,
    )?;
    fs::write(&fail_marker, b"fail")?;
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

    let alice_id = format_typed_id(IdKind::Agent, 99_101);
    let bob_id = format_typed_id(IdKind::Agent, 99_102);
    let bob_dev_id = format_typed_id(IdKind::Device, 99_202);
    let mut bob_ks = LocalKeystoreState::generate("bob-r40-e2e").map_err(std::io::Error::other)?;
    bob_ks.agent_id = Some(bob_id.clone());
    bob_ks.device_id = Some(bob_dev_id.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base_url = format!("http://{}", listener.local_addr()?);
    let base_now = now_unix_ms();
    bob_ks
        .bind_trusted_origin(&base_url, true)
        .map_err(std::io::Error::other)?;
    bob_ks.set_session(
        &base_url,
        format!("bba_sess_{}", "d".repeat(64)),
        base_now + 3_600_000,
    );
    save_keystore(&ks_path, pass.as_bytes(), &bob_ks).map_err(std::io::Error::other)?;

    let evt_inbox_disappearing = format_typed_id(IdKind::Event, 700_001);
    let evt_inbox_ordinary = format_typed_id(IdKind::Event, 700_002);
    let evt_inbox_zero_exp_disappearing = format_typed_id(IdKind::Event, 700_003);
    let evt_watch_disappearing = format_typed_id(IdKind::Event, 700_004);
    let evt_watch_ordinary = format_typed_id(IdKind::Event, 700_005);

    let dm_a = format_typed_id(IdKind::Dm, 800_001);
    let dm_b = format_typed_id(IdKind::Dm, 800_002);
    let dm_z = format_typed_id(IdKind::Dm, 800_003);
    let dm_c = format_typed_id(IdKind::Dm, 800_004);
    let dm_d = format_typed_id(IdKind::Dm, 800_005);

    let exp_48h = base_now + 48 * HOUR_MS;
    let exp_7d = base_now + 7 * DAY_MS;

    let inbox_items = vec![
        seal_dm_request_item(
            &evt_inbox_disappearing,
            &dm_a,
            &alice_id,
            &bob_id,
            &bob_ks,
            base_now,
            exp_48h,
            Some(false),
            Some(true),
            "48h disappearing inbox dm request",
        )?,
        seal_dm_request_item(
            &evt_inbox_ordinary,
            &dm_b,
            &alice_id,
            &bob_id,
            &bob_ks,
            base_now,
            exp_48h,
            Some(false),
            None,
            "48h ordinary inbox dm request",
        )?,
        seal_dm_request_item(
            &evt_inbox_zero_exp_disappearing,
            &dm_z,
            &alice_id,
            &bob_id,
            &bob_ks,
            base_now,
            0,
            Some(false),
            Some(true),
            "zero-expiry disappearing inbox dm request",
        )?,
    ];
    let watch_items = vec![
        seal_dm_request_item(
            &evt_watch_disappearing,
            &dm_c,
            &alice_id,
            &bob_id,
            &bob_ks,
            base_now,
            exp_7d,
            Some(false),
            Some(true),
            "7d disappearing watch dm request",
        )?,
        seal_dm_request_item(
            &evt_watch_ordinary,
            &dm_d,
            &alice_id,
            &bob_id,
            &bob_ks,
            base_now,
            exp_7d,
            Some(false),
            None,
            "7d ordinary watch dm request",
        )?,
    ];

    let inbox_json_bytes = Arc::new(serde_json::to_vec(&inbox_items)?);
    let sse_body = {
        let mut s = String::new();
        for item in &watch_items {
            let line = serde_json::to_string(item)?;
            s.push_str(&format!("id: {}\ndata: {line}\n\n", item.event_id));
        }
        Arc::new(s)
    };
    let server_clock_offset_ms = Arc::new(AtomicI64::new(0));
    let head_probe_count = Arc::new(AtomicUsize::new(0));
    let inbox_body_srv = Arc::clone(&inbox_json_bytes);
    let sse_body_srv = Arc::clone(&sse_body);
    let clock_offset_srv = Arc::clone(&server_clock_offset_ms);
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
                    let offset = clock_offset_srv.load(Ordering::SeqCst);
                    let srv_now = now_unix_ms().saturating_add_signed(offset);
                    let fresh_date = format_imf_fixdate(srv_now);

                    if method == "HEAD" && path_no_query == "/v1" {
                        head_probe_srv.fetch_add(1, Ordering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    if method == "GET" && path_no_query == "/v1/inbox" {
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            inbox_body_srv.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.write_all(&inbox_body_srv).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    if method == "GET" && path_no_query == "/v1/events/stream" {
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            sse_body_srv.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.write_all(sse_body_srv.as_bytes()).await;
                        let _ = stream.flush().await;
                        continue;
                    }
                    if method == "GET" && path_no_query == "/v1/mls/key-packages/count" {
                        let body = br#"{"available_count":32}"#;
                        let resp_head = format!(
                            "HTTP/1.1 200 OK\r\nDate: {fresh_date}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp_head.as_bytes()).await;
                        let _ = stream.write_all(body).await;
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
    // 1. `hgy inbox --lane dm --json --run-hooks`:
    //    - JSON stdout forwards `"disappearing": true` on the 48h disappearing item and omits it
    //      on the 48h ordinary item;
    //    - both items are delivered once to the callback on first receipt;
    //    - on callback failure, `watch-dlq.jsonl` clamps ONLY the `disappearing: true` item to
    //      `~failed_at + 15m` (local & server) while leaving the ordinary 48h item unbounded.
    // -------------------------------------------------------------------------
    let inbox_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "--hooks-config",
            hooks_path.to_str().unwrap(),
            "--json",
            "inbox",
            "--lane",
            "dm",
            "--no-filter",
            "--run-hooks",
        ])
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .output()
        .await?;
    assert!(
        inbox_out.status.success(),
        "hgy inbox --run-hooks failed: stderr={}",
        String::from_utf8_lossy(&inbox_out.stderr)
    );
    let inbox_stdout: Vec<Value> = serde_json::from_slice(&inbox_out.stdout)?;
    assert_eq!(inbox_stdout.len(), 3);
    let json_dis = inbox_stdout
        .iter()
        .find(|v| v["event_id"] == evt_inbox_disappearing)
        .expect("disappearing inbox item in --json output");
    let json_ord = inbox_stdout
        .iter()
        .find(|v| v["event_id"] == evt_inbox_ordinary)
        .expect("ordinary inbox item in --json output");
    let json_zero_exp = inbox_stdout
        .iter()
        .find(|v| v["event_id"] == evt_inbox_zero_exp_disappearing)
        .expect("zero-expiry disappearing inbox item in --json output");
    assert_eq!(
        json_dis.get("disappearing"),
        Some(&Value::Bool(true)),
        "hgy inbox --json must preserve disappearing: true: {json_dis}"
    );
    assert_eq!(
        json_zero_exp.get("disappearing"),
        Some(&Value::Bool(true)),
        "hgy inbox --json must preserve disappearing: true on expires_at_ms == 0 item: {json_zero_exp}"
    );
    assert!(
        json_ord.get("disappearing").is_none(),
        "hgy inbox --json must omit disappearing when absent: {json_ord}"
    );

    // -------------------------------------------------------------------------
    // 2. `hgy watch --once`:
    //    - delivers both 7d SSE items once to the callback on first receipt;
    //    - on callback failure, clamps ONLY the 7d `disappearing: true` item to ~15m (local &
    //      server) while leaving the 7d ordinary item unbounded.
    // -------------------------------------------------------------------------
    let watch_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "--hooks-config",
            hooks_path.to_str().unwrap(),
            "watch",
            "--once",
            "--no-filter",
        ])
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .output()
        .await?;
    assert!(
        watch_out.status.success(),
        "hgy watch --once failed: stderr={}",
        String::from_utf8_lossy(&watch_out.stderr)
    );

    // Confirm all 5 items were delivered strictly ONCE on first receipt before failing into DLQ.
    let first_deliveries = cb_cap.records();
    let first_delivery_events: Vec<String> = first_deliveries
        .iter()
        .map(|v| {
            v["event_id"]
                .as_str()
                .unwrap_or_else(|| panic!("callback delivery missing event_id: {v}"))
                .to_string()
        })
        .collect();
    assert_eq!(
        first_delivery_events.len(),
        5,
        "expected exactly 5 first-receipt callback deliveries total: {first_delivery_events:?}"
    );
    for id in [
        &evt_inbox_disappearing,
        &evt_inbox_ordinary,
        &evt_inbox_zero_exp_disappearing,
        &evt_watch_disappearing,
        &evt_watch_ordinary,
    ] {
        let count = first_delivery_events.iter().filter(|e| *e == id).count();
        assert_eq!(
            count, 1,
            "first receipt must deliver {id} strictly once to callback (got {count}): {first_delivery_events:?}"
        );
    }

    // Inspect persisted `watch-dlq.jsonl` rows directly.
    let dlq_raw = fs::read_to_string(&dlq_path)
        .map_err(|e| format!("read dlq {}: {e}", dlq_path.display()))?;
    let dlq_rows: Vec<WatchDlqEntry> = dlq_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(dlq_rows.len(), 5, "expected 5 failed callback DLQ rows");

    let row_by_event = |id: &str| -> &WatchDlqEntry {
        dlq_rows
            .iter()
            .find(|r| r.event_id == id)
            .unwrap_or_else(|| panic!("missing DLQ row for {id}"))
    };
    let dis_48h_row = row_by_event(&evt_inbox_disappearing);
    let ord_48h_row = row_by_event(&evt_inbox_ordinary);
    let dis_zero_exp_row = row_by_event(&evt_inbox_zero_exp_disappearing);
    let dis_7d_row = row_by_event(&evt_watch_disappearing);
    let ord_7d_row = row_by_event(&evt_watch_ordinary);

    for (label, row, full_exp) in [
        ("48h disappearing", dis_48h_row, exp_48h),
        ("7d disappearing", dis_7d_row, exp_7d),
        (
            "zero-expiry disappearing",
            dis_zero_exp_row,
            base_now + 48 * HOUR_MS,
        ),
    ] {
        let loc_dl = row
            .retain_until_ms
            .unwrap_or_else(|| panic!("{label} must carry retain_until_ms"));
        let srv_dl = row
            .server_retain_until_ms
            .unwrap_or_else(|| panic!("{label} must carry server_retain_until_ms"));
        assert!(
            loc_dl <= row.failed_at_ms + INBOX_RECOVERY_TTL_MS + 5_000,
            "{label} local deadline must clamp to ~15m from failure, got {loc_dl} vs failed_at {}",
            row.failed_at_ms
        );
        assert!(
            loc_dl + 24 * HOUR_MS < full_exp,
            "{label} local deadline must be days shorter than full expiry {full_exp}, got {loc_dl}"
        );
        assert!(
            srv_dl + 24 * HOUR_MS < full_exp,
            "{label} server deadline must be days shorter than full expiry {full_exp}, got {srv_dl}"
        );
        // Offline check: timed disappearing row MUST be withheld when server clock is unavailable.
        assert!(
            is_withheld_dlq_entry_for_clock_step(row, row.failed_at_ms + MIN_MS, None),
            "{label} must withhold fail-closed offline"
        );
        // At +16m server time (still days before `full_exp`), row MUST be expired on server clock!
        assert!(
            is_expired_dlq_entry_at_server_time(
                row,
                row.failed_at_ms + MIN_MS,
                Some(srv_dl + MIN_MS),
            ),
            "{label} must expire on server clock past 15m even if local clock lags"
        );
    }
    for (label, row) in [("48h ordinary", ord_48h_row), ("7d ordinary", ord_7d_row)] {
        assert_eq!(
            row.retain_until_ms, None,
            "{label} without disappearing flag must stay unbounded locally"
        );
        assert_eq!(
            row.server_retain_until_ms, None,
            "{label} without disappearing flag must stay unbounded on server clock"
        );
    }

    // -------------------------------------------------------------------------
    // 2b. Live fail-closed check when `[pre_send]` refuses `HEAD /v1`:
    //     - ALL 3 `disappearing: true` rows (`48h`, `7d`, `expires_at_ms == 0`) are withheld
    //       (`skipped_clock_withheld: 3`) with ZERO callback delivery;
    //     - BOTH ordinary rows still attempt replay (failing against `fail_marker` so they remain
    //       in the DLQ for step 3).
    // -------------------------------------------------------------------------
    let deny_script = dir.join("deny-head.sh");
    let hooks_deny_path = dir.join("hooks-deny-head.toml");
    write_mode(&deny_script, b"#!/bin/sh\nexit 1\n", 0o700)?;
    write_mode(
        &hooks_deny_path,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n\n[watch]\nlanes = [\"dm\"]\ndead_letter_path = \"{}\"\ncursor_path = \"{}\"\n\n[watch.routes.default]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            deny_script.display(),
            dlq_path.display(),
            cursor_path.display(),
            cb_script.display(),
        )
        .as_bytes(),
        0o600,
    )?;
    cb_cap.clear();
    let withheld_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "--hooks-config",
            hooks_deny_path.to_str().unwrap(),
            "watch",
            "--replay-dlq",
        ])
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .output()
        .await?;
    assert_eq!(
        withheld_out.status.code(),
        Some(1),
        "expected exit 1 with 2 failing ordinary replays: stdout={} stderr={}",
        String::from_utf8_lossy(&withheld_out.stdout),
        String::from_utf8_lossy(&withheld_out.stderr)
    );
    let withheld_summary: Value = serde_json::from_slice(&withheld_out.stdout)?;
    assert_eq!(
        withheld_summary["skipped_clock_withheld"], 3,
        "{withheld_summary}"
    );
    assert_eq!(withheld_summary["replayed"], 2, "{withheld_summary}");
    assert_eq!(withheld_summary["failed"], 2, "{withheld_summary}");
    let withheld_cb = cb_cap.raw_records_text();
    for id in [
        &evt_inbox_disappearing,
        &evt_inbox_zero_exp_disappearing,
        &evt_watch_disappearing,
    ] {
        assert!(
            !withheld_cb.contains(id),
            "withheld disappearing row {id} MUST NOT replay when HEAD /v1 is refused: {withheld_cb}"
        );
    }

    // -------------------------------------------------------------------------
    // 3. Advance server `HEAD /v1` clock by +16 minutes (still ~47h44m / ~6d23h44m before full
    //    `expires_at_ms`!) and run `hgy watch --replay-dlq` with healthy callbacks:
    //    - ALL 3 `disappearing: true` rows are pruned with ZERO replay delivery;
    //    - BOTH ordinary rows replay and succeed cleanly.
    // -------------------------------------------------------------------------
    fs::remove_file(&fail_marker)?;
    cb_cap.clear();
    server_clock_offset_ms.store((16 * MIN_MS) as i64, Ordering::SeqCst);

    let replay_out = Command::new(hgy_bin())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &base_url,
            "--keystore",
            ks_path.to_str().unwrap(),
            "--mls-state",
            mls_path.to_str().unwrap(),
            "--hooks-config",
            hooks_path.to_str().unwrap(),
            "watch",
            "--replay-dlq",
        ])
        .env("HGY_PASSPHRASE", pass)
        .env("HOME", &dir)
        .output()
        .await?;
    assert!(
        replay_out.status.success(),
        "hgy watch --replay-dlq failed: stdout={} stderr={}",
        String::from_utf8_lossy(&replay_out.stdout),
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let summary: Value = serde_json::from_slice(&replay_out.stdout)?;
    assert_eq!(summary["pruned_expired_callback_failures"], 3, "{summary}");
    assert_eq!(summary["replayed"], 2, "{summary}");
    assert_eq!(summary["succeeded"], 2, "{summary}");
    assert_eq!(summary["failed"], 0, "{summary}");
    assert_eq!(summary["skipped_clock_withheld"], 0, "{summary}");
    assert!(
        head_probe_count.load(Ordering::SeqCst) >= 1,
        "online --replay-dlq must probe HEAD /v1 for timed disappearing DLQ entries"
    );

    let replayed_deliveries = cb_cap.records();
    let replayed_events: Vec<String> = replayed_deliveries
        .iter()
        .map(|v| {
            v["event_id"]
                .as_str()
                .unwrap_or_else(|| panic!("replayed callback missing event_id: {v}"))
                .to_string()
        })
        .collect();
    assert_eq!(
        replayed_events.len(),
        2,
        "expected exactly 2 replayed callback deliveries total: {replayed_events:?}"
    );
    for (label, id) in [
        ("expired 48h disappearing", &evt_inbox_disappearing),
        (
            "expired zero-expiry disappearing",
            &evt_inbox_zero_exp_disappearing,
        ),
        ("expired 7d disappearing", &evt_watch_disappearing),
    ] {
        assert_eq!(
            replayed_events.iter().filter(|e| *e == id).count(),
            0,
            "{label} item MUST NOT replay: {replayed_events:?}"
        );
    }
    for (label, id) in [
        ("48h ordinary", &evt_inbox_ordinary),
        ("7d ordinary", &evt_watch_ordinary),
    ] {
        assert_eq!(
            replayed_events.iter().filter(|e| *e == id).count(),
            1,
            "{label} item MUST replay strictly once: {replayed_events:?}"
        );
    }

    assert!(
        json_lines_strict(&dlq_path).is_empty(),
        "DLQ should be empty after pruning expired disappearing rows and replaying ordinary rows"
    );

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
