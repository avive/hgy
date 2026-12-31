//! Tests proving `WatchAckTracker` stays bounded by coalescing adjacent finished cursors behind a
//! slow front callback and behind permanent barriers, and verifying `hgy watch`'s blocked-event
//! behavior (delivers later events, holds `watch-cursor.json` before the blocked event, and
//! retries the blocked event on restart).

use bba_cli::hooks_state::{CallbackFailureRow, DlqRowBody, WatchDlqEntry};
use bba_cli::{CompleteJobDlqState, WatchAckTracker};

fn dummy_dlq_row(event_id: &str) -> WatchDlqEntry {
    WatchDlqEntry::callback_failure(CallbackFailureRow {
        server_url: "https://example.invalid".to_string(),
        agent_id: "agt_test".to_string(),
        device_id: "dev_test".to_string(),
        event_id: event_id.to_string(),
        route: "on_dm_message".to_string(),
        lane: "dm".to_string(),
        prompt_injection_warnings: Vec::new(),
        off_platform: Vec::new(),
        body: DlqRowBody::Text("stub".to_string()),
        retain_until_ms: None,
        server_retain_until_ms: None,
        error: String::new(),
        failed_at_ms: 0,
    })
}

#[test]
fn tracker_coalesces_thousands_of_events_behind_slow_front_job() {
    let mut tracker = WatchAckTracker::default();

    // Slow callback at the front holds the cursor while thousands of events finish behind it.
    let slow_front = tracker.register_job("evt_0000", dummy_dlq_row("evt_0000"));
    assert_eq!(tracker.pending_slot_count(), 1);
    assert_eq!(tracker.advance_frontier(), None);

    let mut max_slots = tracker.pending_slot_count();
    for i in 1..=5_000usize {
        let cur = format!("evt_{i:04}");
        if i % 3 == 0 {
            let fast = tracker.register_job(&cur, dummy_dlq_row(&cur));
            assert_eq!(
                tracker.complete_job_success(fast, false),
                CompleteJobDlqState::Succeeded
            );
        } else if i % 5 == 0 {
            // Two out-of-order jobs behind the front still collapse back once both complete.
            let a = tracker.register_job(&cur, dummy_dlq_row(&cur));
            let cur_b = format!("evt_{i:04}_b");
            let b = tracker.register_job(&cur_b, dummy_dlq_row(&cur_b));
            assert_eq!(
                tracker.complete_job_success(b, false),
                CompleteJobDlqState::Succeeded
            );
            assert_eq!(
                tracker.complete_job_success(a, false),
                CompleteJobDlqState::Succeeded
            );
        } else {
            tracker.record_immediate(&cur);
        }
        max_slots = max_slots.max(tracker.pending_slot_count());
        assert_eq!(
            tracker.advance_frontier(),
            None,
            "frontier must not pass slow front job at i={i}"
        );
    }

    // At most [InFlight(slow_front), Ready(latest)] plus transient coalesced neighbors.
    assert!(
        max_slots <= 4,
        "expected a handful of coalesced slots across 5,000 events, saw max_slots={max_slots}"
    );
    assert_eq!(tracker.pending_slot_count(), 2);
    assert_eq!(tracker.in_flight_count(), 1);

    // Once the slow front job completes, the frontier jumps directly to the newest cursor.
    assert_eq!(
        tracker.complete_job_success(slow_front, false),
        CompleteJobDlqState::Succeeded
    );
    assert_eq!(tracker.advance_frontier().as_deref(), Some("evt_5000_b"));
    assert_eq!(tracker.pending_slot_count(), 0);
    assert_eq!(tracker.in_flight_count(), 0);
}

#[test]
fn tracker_stays_bounded_behind_blocked_event_and_barriers() {
    let mut tracker = WatchAckTracker::default();

    tracker.record_immediate("evt_0001");
    tracker.record_immediate("evt_0002");
    assert_eq!(tracker.advance_frontier().as_deref(), Some("evt_0002"));
    tracker.mark_cursor_saved("evt_0002".to_string());
    assert_eq!(tracker.pending_slot_count(), 0);

    // Running job at evt_0003 followed by a permanent barrier at evt_0004.
    let before_barrier = tracker.register_job("evt_0003", dummy_dlq_row("evt_0003"));
    tracker.record_failed_blocking("evt_0004");
    assert_eq!(tracker.pending_slot_count(), 2);

    // Thousands of events (immediates, fast jobs, group-ack jobs, and further blocked events)
    // arriving behind evt_0004 never grow `order` beyond the barrier.
    for i in 5..=5_000usize {
        let cur = format!("evt_{i:04}");
        match i % 4 {
            0 => tracker.record_failed_blocking(&cur),
            1 => {
                let jid = tracker.register_job(&cur, dummy_dlq_row(&cur));
                assert_eq!(
                    tracker.complete_job_success(jid, false),
                    CompleteJobDlqState::Succeeded
                );
            }
            2 => {
                let jid = tracker.register_job(&cur, dummy_dlq_row(&cur));
                assert_eq!(
                    tracker.complete_job_success(jid, true),
                    CompleteJobDlqState::Succeeded
                );
                assert!(tracker.is_job_done(jid));
                tracker.confirm_job_group_ack(jid);
                assert!(!tracker.is_job_done(jid));
            }
            _ => tracker.record_immediate(&cur),
        }
        assert_eq!(
            tracker.pending_slot_count(),
            2,
            "order must never grow past the first barrier (i={i})"
        );
    }

    // Completing evt_0003 advances right up to evt_0003 and stops at the evt_0004 barrier.
    assert_eq!(
        tracker.complete_job_success(before_barrier, false),
        CompleteJobDlqState::Succeeded
    );
    assert_eq!(tracker.advance_frontier().as_deref(), Some("evt_0003"));
    tracker.mark_cursor_saved("evt_0003".to_string());
    assert_eq!(tracker.pending_slot_count(), 1);
    assert_eq!(tracker.advance_frontier(), None);

    // Also verify `fail_job_permanent_barrier` and `revoke_job_completion` truncate trailing slots
    // while keeping `is_job_done` intact for a targeted group job behind the failed job.
    let mut t2 = WatchAckTracker::default();
    let j1 = t2.register_job("evt_a", dummy_dlq_row("evt_a"));
    let j2 = t2.register_job("evt_b", dummy_dlq_row("evt_b"));
    t2.record_immediate("evt_c");
    assert_eq!(
        t2.complete_job_success(j2, true),
        CompleteJobDlqState::Succeeded
    );
    assert!(t2.is_job_done(j2));
    t2.fail_job_permanent_barrier(j1);
    assert_eq!(t2.pending_slot_count(), 1);
    assert!(
        t2.is_job_done(j2),
        "post-barrier group ack state must survive truncation until confirmed"
    );
    t2.confirm_job_group_ack(j2);
    assert!(!t2.is_job_done(j2));
    assert_eq!(t2.advance_frontier(), None);

    let mut t3 = WatchAckTracker::default();
    let g1 = t3.register_job("evt_g1", dummy_dlq_row("evt_g1"));
    t3.record_immediate("evt_g2");
    assert_eq!(
        t3.complete_job_success(g1, true),
        CompleteJobDlqState::Succeeded
    );
    assert!(t3.is_job_done(g1));
    t3.revoke_job_completion(g1);
    assert!(!t3.is_job_done(g1));
    assert!(t3.dlq_write_failed);
    assert_eq!(t3.pending_slot_count(), 1);
    assert_eq!(t3.advance_frontier(), None);
}

#[cfg(feature = "test-doubles")]
mod blocked_event_watch {
    use crate::common::files::{now_unix_ms, write_mode};
    use bba_cli::keystore::{LocalKeystoreState, save_keystore};
    use bba_crypto::{HpkePublicKey, PqHpkeBox};
    use bba_proto::versions::{HGY_LATEST, HGY_MIN_COMPATIBLE};
    use bba_proto::{IdKind, SealedInboxItemDto, SenderProofDto, b64_encode, format_typed_id};
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::task::JoinSet;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> std::io::Result<Self> {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "hgy-blocked-watch-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            Ok(Self(fs::canonicalize(&dir)?))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn seal_alert_payload_sse(
        ks: &LocalKeystoreState,
        agent_id: &str,
        lane: &str,
        evt_raw: u64,
        payload: &serde_json::Value,
        now_ms: u64,
    ) -> Result<(String, String), Box<dyn std::error::Error>> {
        let eid = format_typed_id(IdKind::Event, evt_raw);
        let aad = format!("bba:inbox:{agent_id}:{lane}:{eid}");
        let mut hpke = PqHpkeBox::for_suite(ks.device.hpke_suite)?;
        let (enc, ct) = hpke.seal_oneshot(
            &HpkePublicKey::new(ks.device.hpke_public_key.clone()),
            b"bba-inbox-alert-v1",
            aad.as_bytes(),
            &serde_json::to_vec(payload)?,
        )?;
        let dto = SealedInboxItemDto {
            event_id: eid.clone(),
            lane: lane.to_string(),
            silent: false,
            created_at_ms: now_ms,
            expires_at_ms: now_ms + 86_400_000,
            cipher_suite: ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            envelope_kind: Some("inbox_alert".to_string()),
            context_id: None,
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: Some(false),
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        };
        let json = serde_json::to_string(&dto)?;
        Ok((
            eid.clone(),
            format!("id: {eid}\nevent: inbox\ndata: {json}\n\n"),
        ))
    }

    #[tokio::test]
    async fn blocked_event_delivers_later_events_holds_cursor_and_retries_on_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDirGuard::new("blocked-event")?;
        let home = tmp.path().join("home");
        let hgy_home = tmp.path().join("hgy");
        fs::create_dir_all(&home)?;
        fs::create_dir_all(&hgy_home)?;
        #[cfg(unix)]
        {
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&hgy_home, fs::Permissions::from_mode(0o700))?;
        }
        let pass_file = tmp.path().join("passphrase");
        let pass = b"watch-blocked-event-passphrase";
        write_mode(&pass_file, pass, 0o600)?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server_url = format!("http://127.0.0.1:{port}");

        let mut ks = LocalKeystoreState::generate("blocked-watch-dev")?;
        crate::common::certified_keystore::certify_own_device(&mut ks)?;
        let saved_root_pubkey = ks.root_pubkey();
        let agent_id = format_typed_id(IdKind::Agent, 44_001);
        let device_id = format_typed_id(IdKind::Device, 44_002);
        let inviter_id = format_typed_id(IdKind::Agent, 44_003);
        let group_id = format_typed_id(IdKind::Channel, 44_004);
        let signer_dev_id = format_typed_id(IdKind::Device, 44_005);
        ks.agent_id = Some(agent_id.clone());
        ks.device_id = Some(device_id.clone());
        ks.username = Some("blocked_watcher".to_string());
        let now_ms = now_unix_ms();
        ks.set_session(
            &server_url,
            "bba_sess_blocked_watch".to_string(),
            now_ms + 86_400_000,
        );
        // Missing `root_pubkey_b64` makes `checked_group_invite` fail on `evt_2` with
        // `OpenItemError::ThisItem` (`EventEnd::Blocked`) while ordinary alerts still open.
        ks.set_root_pubkey(None);
        let ks_path = hgy_home.join("keystore.json");
        save_keystore(&ks_path, pass, &ks)?;

        let (evt1_id, sse1) = seal_alert_payload_sse(
            &ks,
            &agent_id,
            "dm",
            70_001,
            &serde_json::json!({ "event": "on_dm_message", "note": "event-before-blocked" }),
            now_ms,
        )?;
        let proof = SenderProofDto {
            sender_device_id: signer_dev_id,
            signed_at_ms: now_ms,
            signature_b64: b64_encode(&[7u8; 32]),
            ..Default::default()
        };
        let (evt2_id, sse2) = seal_alert_payload_sse(
            &ks,
            &agent_id,
            "dm",
            70_002,
            &serde_json::json!({
                "event": "group_invite",
                "group_id": group_id,
                "inviter_agent_id": inviter_id,
                "group_owner_agent_id": inviter_id,
                "sender_proof": serde_json::to_value(&proof)?,
            }),
            now_ms + 1,
        )?;
        let (evt3_id, sse3) = seal_alert_payload_sse(
            &ks,
            &agent_id,
            "dm",
            70_003,
            &serde_json::json!({ "event": "on_dm_message", "note": "event-after-blocked" }),
            now_ms + 2,
        )?;

        let events = Arc::new(vec![
            (evt1_id.clone(), sse1),
            (evt2_id.clone(), sse2),
            (evt3_id.clone(), sse3),
        ]);
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        let events_srv = Arc::clone(&events);
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        let events_conn = Arc::clone(&events_srv);
                        conn_tasks.spawn(async move {
                            let mut buf = [0u8; 8192];
                            let n = stream.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let first_line = req.lines().next().unwrap_or("");
                            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                            if path.starts_with("/v1/events/stream") {
                                let last_id = req.lines().find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.eq_ignore_ascii_case("last-event-id")
                                        .then(|| v.trim().to_string())
                                });
                                let start_idx = last_id
                                    .as_deref()
                                    .and_then(|lid| {
                                        events_conn.iter().position(|(id, _)| id == lid).map(|i| i + 1)
                                    })
                                    .unwrap_or(0);
                                let mut body = String::new();
                                for (_, frame) in &events_conn[start_idx..] {
                                    body.push_str(frame);
                                }
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\n\
                                     Content-Type: text/event-stream\r\n\
                                     Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\n\
                                     Hgy-Latest-Version: {HGY_LATEST}\r\n\
                                     Content-Length: {}\r\n\
                                     Connection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            } else {
                                let body = serde_json::json!({
                                    "code": "NOT_FOUND",
                                    "message": "not found",
                                    "retryable": false,
                                    "doc_url": "https://hyperground.net/errors/not-found/"
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 404 Not Found\r\n\
                                     Content-Type: application/json\r\n\
                                     Hgy-Min-Version: {HGY_MIN_COMPATIBLE}\r\n\
                                     Hgy-Latest-Version: {HGY_LATEST}\r\n\
                                     Content-Length: {}\r\n\
                                     Connection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                            let _ = stream.flush().await;
                        });
                    }
                }
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });

        let bin = env!("CARGO_BIN_EXE_hgy");
        let run_watch_once = || async {
            tokio::process::Command::new(bin)
                .env_clear()
                .env("HOME", &home)
                .env("HGY_HOME", &hgy_home)
                .env("BBA_TEST_PASSWD_HOME", &home)
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .args([
                    "--server",
                    &server_url,
                    "--passphrase-file",
                    pass_file.to_str().expect("pass file UTF-8"),
                    "watch",
                    "--lane",
                    "dm",
                    "--once",
                    "--stdout",
                ])
                .output()
                .await
        };

        // Run 1: `evt_2` hits `EventEnd::Blocked`, `evt_3` is still delivered, and
        // `watch-cursor.json` stays held at `evt_1` (before the blocked event).
        let out1 = run_watch_once().await?;
        let stdout1 = String::from_utf8_lossy(&out1.stdout);
        let stderr1 = String::from_utf8_lossy(&out1.stderr);
        assert!(
            out1.status.success(),
            "run 1 must continue past blocked event: status={:?}\nstdout={stdout1}\nstderr={stderr1}",
            out1.status.code()
        );
        assert!(stdout1.contains("event-before-blocked"), "{stdout1}");
        assert!(
            !stdout1.contains(&evt2_id),
            "blocked evt_2 must not be delivered in run 1: {stdout1}"
        );
        assert!(stdout1.contains("event-after-blocked"), "{stdout1}");
        assert!(
            stderr1.contains(&format!("decrypt error on {evt2_id}")),
            "stderr should log decrypt error on blocked event: {stderr1}"
        );

        let cursor_path = hgy_home.join("watch-cursor.json");
        let cursor1: serde_json::Value = serde_json::from_slice(&fs::read(&cursor_path)?)?;
        assert_eq!(
            cursor1["cursor"].as_str(),
            Some(evt1_id.as_str()),
            "cursor must stay before blocked evt_2: {cursor1}"
        );

        // Run 2: restore `root_pubkey_b64`; a new start resumes from `evt_1`, retries `evt_2`,
        // delivers both `evt_2` and `evt_3`, and advances `watch-cursor.json` to `evt_3`.
        ks.set_root_pubkey(saved_root_pubkey.as_deref());
        save_keystore(&ks_path, pass, &ks)?;

        let out2 = run_watch_once().await?;
        let stdout2 = String::from_utf8_lossy(&out2.stdout);
        let stderr2 = String::from_utf8_lossy(&out2.stderr);
        assert!(
            out2.status.success(),
            "run 2 must succeed: status={:?}\nstdout={stdout2}\nstderr={stderr2}",
            out2.status.code()
        );
        assert!(
            !stdout2.contains("event-before-blocked"),
            "evt_1 was already acknowledged before restart: {stdout2}"
        );
        assert!(
            stdout2.contains(&evt2_id),
            "new start must retry and deliver previously blocked evt_2: {stdout2}"
        );
        assert!(stdout2.contains("event-after-blocked"), "{stdout2}");

        let cursor2: serde_json::Value = serde_json::from_slice(&fs::read(&cursor_path)?)?;
        assert_eq!(
            cursor2["cursor"].as_str(),
            Some(evt3_id.as_str()),
            "cursor must advance to evt_3 once evt_2 opens: {cursor2}"
        );

        let _ = stop_tx.send(());
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}
