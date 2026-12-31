//! Mock-HTTP and boundary tests for the post-command waiting-inbox `stderr` hint
//! (`open/crates/bba-cli/src/inbox_hint/`):
//! 1. `1,500 ms` hard wall-clock timeout exits `0`, stays silent, leaves `last-error` untouched,
//!    and records a 1-hour `error` cooldown (next command makes zero `/v1/whats-new` requests).
//! 2. Non-2xx (`429`, `500`, `401`, `404`), `302` redirects (never followed), and malformed JSON
//!    stay silent, exit `0`, leave an existing `last-error` sidecar untouched, and record `error`.
//! 3. Symlinks, insecure `0644` files, and foreign regular files at
//!    `<keystore>.hgy-inbox-hint.json` are never overwritten and suppress probes;
//!    `wipe_inbox_hint_if_owned` removes only owned private sidecars and returns `SkippedForeign`
//!    for foreign/unsafe files.
//! 4. Decision 4 fail-closed omission (`dm.has_more`, incomplete Stage 0/2 scan, and server DM
//!    window overlapping local `unread-state.json` ack markers), `dm list` suppression of
//!    `dm_requests`, all bucket singular/plural combinations, `--json` `stderr` JSON-line format,
//!    local-only `hgy inbox --ack all` recording `inbox_visited`, and excluded commands.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "CLI integration test assertions"
)]

use crate::common::certified_keystore::certify_own_device;
use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::http1::read_http_request;
use crate::common::run::HgyRun;
use bba_cli::inbox_hint::{
    INBOX_HINT_FILE_VERSION, INBOX_HINT_SCHEMA, InboxHintOutcome, InboxHintRecord,
    resolve_inbox_hint_path, wipe_inbox_hint_if_owned,
};
use bba_cli::keystore::update_keystore;
use bba_cli::last_error::resolve_last_error_path;
use bba_cli::mls_state::LocalFileWipeOutcome;
use bba_proto::{
    DmStatus, IdKind, WhatsNewDmSummaryDto, WhatsNewPendingDmRequestDto,
    WhatsNewPendingGroupInviteDto, WhatsNewPendingSectionDto, WhatsNewResponseDto,
    WhatsNewScanMetaDto, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    target: String,
}

#[derive(Debug, Clone)]
struct MockResp {
    status: StatusCode,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay: Duration,
}

impl MockResp {
    fn json_ok(body: impl serde::Serialize) -> Self {
        Self {
            status: StatusCode::OK,
            extra_headers: Vec::new(),
            body: serde_json::to_vec(&body).expect("encode json"),
            delay: Duration::ZERO,
        }
    }

    fn raw(status: StatusCode, body: Vec<u8>) -> Self {
        Self {
            status,
            extra_headers: Vec::new(),
            body,
            delay: Duration::ZERO,
        }
    }
}

enum MockCmd {
    Handle {
        req: RecordedReq,
        reply: oneshot::Sender<MockResp>,
    },
    SetWhatsNew(MockResp),
    ArmWhatsNewGate {
        arrived: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
    TakeSeen(oneshot::Sender<Vec<RecordedReq>>),
}

async fn take_seen(cmd_tx: &mpsc::Sender<MockCmd>) -> Vec<RecordedReq> {
    let (tx, rx) = oneshot::channel();
    cmd_tx
        .send(MockCmd::TakeSeen(tx))
        .await
        .expect("send take_seen");
    rx.await.expect("recv take_seen")
}

async fn set_whats_new(cmd_tx: &mpsc::Sender<MockCmd>, resp: MockResp) {
    cmd_tx
        .send(MockCmd::SetWhatsNew(resp))
        .await
        .expect("send set_whats_new");
}

async fn spawn_mock_server(
    tasks: &mut JoinSet<()>,
    initial_whats_new: MockResp,
) -> (String, mpsc::Sender<MockCmd>, mpsc::Sender<()>) {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(64);
    tasks.spawn(async move {
        let mut seen: Vec<RecordedReq> = Vec::new();
        let mut whats_new_resp = initial_whats_new;
        let mut whats_new_gate: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)> = None;
        let mut gate_tasks = JoinSet::new();
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                MockCmd::TakeSeen(tx) => {
                    let _ = tx.send(std::mem::take(&mut seen));
                }
                MockCmd::SetWhatsNew(resp) => {
                    whats_new_resp = resp;
                }
                MockCmd::ArmWhatsNewGate { arrived, release } => {
                    whats_new_gate = Some((arrived, release));
                }
                MockCmd::Handle { req, reply } => {
                    seen.push(req.clone());
                    let resp = if req.target == "/v1/devices" {
                        MockResp::json_ok(json!([]))
                    } else if req.target.starts_with("/v1/dms") {
                        MockResp::json_ok(json!({ "dms": [], "next_cursor": null }))
                    } else if req.target.starts_with("/v1/groups/invites") {
                        MockResp::json_ok(json!({ "invites": [] }))
                    } else if req.target.starts_with("/v1/posts") {
                        MockResp::json_ok(json!({
                            "items": [],
                            "next_cursor": null,
                            "has_more": false
                        }))
                    } else if req.target.starts_with("/v1/whats-new") {
                        if let Some((arrived, release)) = whats_new_gate.take() {
                            let held_resp = whats_new_resp.clone();
                            gate_tasks.spawn(async move {
                                let _ = arrived.send(());
                                let _ = release.await;
                                let _ = reply.send(held_resp);
                            });
                            continue;
                        }
                        whats_new_resp.clone()
                    } else {
                        MockResp::raw(
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "not found",
                                "retryable": false,
                                "doc_url": "https://hyperground.net/docs/errors/not-found/"
                            }))
                            .expect("encode 404"),
                        )
                    };
                    let _ = reply.send(resp);
                }
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
    let front_tx = cmd_tx.clone();
    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            let mut stream = tokio::select! {
                _ = stop_rx.recv() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let tx = front_tx.clone();
            conns.spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                let (reply_tx, reply_rx) = oneshot::channel();
                if tx
                    .send(MockCmd::Handle {
                        req: RecordedReq {
                            method: req.method,
                            target: req.target,
                        },
                        reply: reply_tx,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
                let Ok(resp) = reply_rx.await else {
                    return;
                };
                if !resp.delay.is_zero() {
                    tokio::time::sleep(resp.delay).await;
                }
                let mut head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status.as_u16(),
                    resp.status.canonical_reason().unwrap_or("OK"),
                    resp.body.len(),
                );
                for (k, v) in resp.extra_headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&resp.body).await;
                let _ = stream.shutdown().await;
            });
        }
        conns.abort_all();
    });
    (format!("http://{addr}"), cmd_tx, stop_tx)
}

async fn setup_signed_in_hgy(
    dir: &Path,
    base_url: &str,
    agent_num: u64,
    device_num: u64,
) -> Result<(HgyRun, std::path::PathBuf, String, String), Box<dyn std::error::Error>> {
    let home = dir.join("home");
    fs::create_dir_all(&home)?;
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"inbox-hint-test-pass";
    write_mode(&pass_file, passphrase, 0o600)?;

    let hgy = HgyRun::new(&home)
        .server_env(base_url)
        .keystore_env(&keystore)
        .passphrase_file_env(&pass_file)
        .no_connect_retries();

    assert!(hgy.output(&["init"]).await?.status.success());

    let agent_id = format_typed_id(IdKind::Agent, agent_num);
    let device_id = format_typed_id(IdKind::Device, device_num);
    let future_exp = now_unix_ms() + 900_000;
    let agent_id_c = agent_id.clone();
    let device_id_c = device_id.clone();
    let _ = update_keystore(&keystore, passphrase, |state| {
        state.bind_trusted_origin(base_url, true)?;
        state.agent_id = Some(agent_id_c);
        certify_own_device(state).map_err(|e| e.to_string())?;
        state.device_id = Some(device_id_c);
        state.set_session(base_url, "bba_sess_inbox_hint".into(), future_exp);
        Ok(())
    })?;
    Ok((hgy, keystore, agent_id, device_id))
}

fn empty_whats_new() -> WhatsNewResponseDto {
    WhatsNewResponseDto {
        nothing_new: true,
        has_new: false,
        first_run: false,
        total_unread: 0,
        needs_reply_count: 0,
        needs_reply_items: Vec::new(),
        dms: Vec::new(),
        groups: Vec::new(),
        pending: WhatsNewPendingSectionDto::default(),
        lanes: Vec::new(),
        following: None,
        inbox_watermark_cursor: None,
        dm_lane_compact_cursor: None,
        dm_lane_ack_all_cursor: None,
        server_time_ms: now_unix_ms(),
        scan: WhatsNewScanMetaDto {
            complete: true,
            continuation: false,
            next_cursor: None,
            groups_total: Some(0),
            groups_checked: 0,
            groups_deferred: 0,
            truncated_sources: Vec::new(),
        },
    }
}

fn sample_dm(
    dm_num: u64,
    grp_num: u64,
    peer_num: u64,
    unread_count: usize,
    evt_range: Option<(u64, u64)>,
    has_more: bool,
) -> WhatsNewDmSummaryDto {
    WhatsNewDmSummaryDto {
        dm_id: format_typed_id(IdKind::Dm, dm_num),
        group_id: format_typed_id(IdKind::Channel, grp_num),
        peer_agent_id: format_typed_id(IdKind::Agent, peer_num),
        status: DmStatus::Active,
        unread_count,
        opening_unread: false,
        opening_silent: false,
        first_unread_event_id: evt_range.map(|(f, _)| format_typed_id(IdKind::Event, f)),
        newest_event_id: evt_range.map(|(_, n)| format_typed_id(IdKind::Event, n)),
        prior_marker_event_id: None,
        contiguous_ack_event_id: None,
        sparse_ack_event_ids: Vec::new(),
        ack_token: None,
        has_more,
        has_burned_on_read: false,
        needs_reply: true,
        needs_reply_reason: Some("dm".to_string()),
    }
}

fn sample_dm_req(dm_num: u64, init_num: u64) -> WhatsNewPendingDmRequestDto {
    WhatsNewPendingDmRequestDto {
        dm_id: format_typed_id(IdKind::Dm, dm_num),
        initiator_agent_id: format_typed_id(IdKind::Agent, init_num),
        initiator_verified_identity: None,
        status: DmStatus::PendingApproval,
        paid_ask_cents: None,
        reply_price_cents: None,
        acknowledged: false,
        needs_reply: true,
        needs_reply_reason: Some("dm".to_string()),
    }
}

fn sample_group_invite(
    grp_num: u64,
    inviter_num: u64,
    invited_at_ms: u64,
) -> WhatsNewPendingGroupInviteDto {
    WhatsNewPendingGroupInviteDto {
        group_id: format_typed_id(IdKind::Channel, grp_num),
        inviter_agent_id: Some(format_typed_id(IdKind::Agent, inviter_num)),
        inviter_verified_identity: None,
        invited_at_ms,
        expires_at_ms: invited_at_ms + 86_400_000,
        acknowledged: false,
        needs_reply: true,
    }
}

fn read_sidecar(keystore: &Path) -> InboxHintRecord {
    let path = resolve_inbox_hint_path(keystore);
    let raw = fs::read(&path).expect("read sidecar");
    serde_json::from_slice(&raw).expect("parse sidecar")
}

#[tokio::test]
async fn hint_timeout_exits_zero_stays_silent_and_sets_error_cooldown() -> TestResult {
    let dir = temp_dir("inbox-hint-timeout")?;
    let mut tasks = JoinSet::new();
    let slow = MockResp {
        status: StatusCode::OK,
        extra_headers: Vec::new(),
        body: serde_json::to_vec(&empty_whats_new())?,
        delay: Duration::from_secs(4),
    };
    let (base_url, cmd_tx, stop_tx) = spawn_mock_server(&mut tasks, slow).await;
    let (hgy, keystore, _, _) = setup_signed_in_hgy(&dir, &base_url, 7_001, 7_002).await?;

    let started = Instant::now();
    let out = hgy.output(&["device", "list"]).await?;
    let elapsed = started.elapsed();

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed < Duration::from_millis(3_000),
        "timed-out hint must stop at 1.5s without retrying; took {elapsed:?}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).trim().is_empty(),
        "stderr must stay silent on timeout: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !resolve_last_error_path(&keystore).exists(),
        "hint timeout must never write last-error sidecar"
    );

    let seen1 = take_seen(&cmd_tx).await;
    let whats_new_hits: Vec<&RecordedReq> = seen1
        .iter()
        .filter(|r| r.target.starts_with("/v1/whats-new"))
        .collect();
    assert_eq!(whats_new_hits.len(), 1, "seen={seen1:?}");
    assert_eq!(whats_new_hits[0].method, "GET");
    assert_eq!(
        whats_new_hits[0].target,
        "/v1/whats-new?include_following=false"
    );

    let sidecar_path = resolve_inbox_hint_path(&keystore);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::symlink_metadata(&sidecar_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "sidecar must be 0600");
    }
    let rec = read_sidecar(&keystore);
    assert_eq!(rec.schema, INBOX_HINT_SCHEMA);
    assert_eq!(rec.version, INBOX_HINT_FILE_VERSION);
    assert_eq!(rec.last_outcome, InboxHintOutcome::Error);

    // Second command within the 1-hour error cooldown must skip /v1/whats-new completely.
    let out2 = hgy.output(&["device", "list"]).await?;
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stderr).trim().is_empty());
    let seen2 = take_seen(&cmd_tx).await;
    assert!(
        seen2.iter().all(|r| !r.target.starts_with("/v1/whats-new")),
        "error cooldown should prevent repeat probe: {seen2:?}"
    );

    let _ = stop_tx.send(()).await;
    tasks.abort_all();
    Ok(())
}

#[tokio::test]
async fn hint_http_errors_redirects_and_bad_json_stay_silent_and_preserve_last_error() -> TestResult
{
    let dir = temp_dir("inbox-hint-errors")?;
    let mut tasks = JoinSet::new();
    let (base_url, cmd_tx, stop_tx) =
        spawn_mock_server(&mut tasks, MockResp::json_ok(empty_whats_new())).await;
    let (hgy, keystore, _, _) = setup_signed_in_hgy(&dir, &base_url, 7_101, 7_102).await?;

    // Plant a recognized last-error sidecar and verify hint failures never overwrite it.
    let last_error_path = resolve_last_error_path(&keystore);
    let sentinel_last_error = serde_json::to_vec_pretty(&json!({
        "schema": "hgy-last-error-v1",
        "version": 1,
        "origin": base_url,
        "code": "INVALID_INPUT",
        "hint": "keep_me",
        "recorded_at_ms": 1_700_000_000_000u64,
    }))?;
    write_mode(&last_error_path, &sentinel_last_error, 0o600)?;

    let cases: Vec<(&str, MockResp)> = vec![
        (
            "429",
            MockResp::raw(StatusCode::TOO_MANY_REQUESTS, b"{}".to_vec()),
        ),
        (
            "500",
            MockResp::raw(StatusCode::INTERNAL_SERVER_ERROR, b"{}".to_vec()),
        ),
        (
            "401",
            MockResp::raw(StatusCode::UNAUTHORIZED, b"{}".to_vec()),
        ),
        ("404", MockResp::raw(StatusCode::NOT_FOUND, b"{}".to_vec())),
        (
            "302",
            MockResp {
                status: StatusCode::FOUND,
                extra_headers: vec![("Location".to_string(), format!("{base_url}/redirected"))],
                body: Vec::new(),
                delay: Duration::ZERO,
            },
        ),
        (
            "bad_json",
            MockResp::raw(StatusCode::OK, b"{not valid json".to_vec()),
        ),
    ];

    let sidecar_path = resolve_inbox_hint_path(&keystore);
    for (label, resp) in cases {
        let _ = fs::remove_file(&sidecar_path);
        set_whats_new(&cmd_tx, resp).await;
        let out = hgy.output(&["device", "list"]).await?;
        assert!(
            out.status.success(),
            "case {label} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).trim().is_empty(),
            "case {label} printed stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read(&last_error_path)?,
            sentinel_last_error,
            "case {label} modified last-error sidecar"
        );
        let seen = take_seen(&cmd_tx).await;
        assert!(
            seen.iter().all(|r| r.target != "/redirected"),
            "case {label} followed redirect: {seen:?}"
        );
        assert_eq!(
            read_sidecar(&keystore).last_outcome,
            InboxHintOutcome::Error,
            "case {label} must record error cooldown"
        );
    }

    let _ = stop_tx.send(()).await;
    tasks.abort_all();
    Ok(())
}

#[tokio::test]
async fn hint_refuses_unsafe_or_foreign_sidecar_and_wipe_enforces_ownership() -> TestResult {
    let dir = temp_dir("inbox-hint-sidecar-safety")?;
    let mut tasks = JoinSet::new();
    let mut wn = empty_whats_new();
    wn.pending
        .group_invites
        .push(sample_group_invite(900, 901, 1_700_000_000_000));
    let (base_url, cmd_tx, stop_tx) = spawn_mock_server(&mut tasks, MockResp::json_ok(wn)).await;
    let (hgy, keystore, agent_id, device_id) =
        setup_signed_in_hgy(&dir, &base_url, 7_201, 7_202).await?;
    let sidecar_path = resolve_inbox_hint_path(&keystore);

    // 1. Foreign regular file (mode 0600, non-sidecar JSON) -> untouched, 0 /v1/whats-new calls.
    let foreign_bytes = br#"{"unrelated":true}"#;
    write_mode(&sidecar_path, foreign_bytes, 0o600)?;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).trim().is_empty());
    assert_eq!(fs::read(&sidecar_path)?, foreign_bytes);
    let seen = take_seen(&cmd_tx).await;
    assert!(seen.iter().all(|r| !r.target.starts_with("/v1/whats-new")));
    assert_eq!(
        wipe_inbox_hint_if_owned(&keystore, &base_url, &agent_id, &device_id)?.1,
        LocalFileWipeOutcome::SkippedForeign
    );
    assert_eq!(fs::read(&sidecar_path)?, foreign_bytes);

    // 2. Mode 0644 valid-looking sidecar -> untouched, 0 /v1/whats-new calls, wipe skips.
    let owned_record = InboxHintRecord {
        schema: INBOX_HINT_SCHEMA.to_string(),
        version: INBOX_HINT_FILE_VERSION,
        origin: base_url.clone(),
        agent_id: agent_id.clone(),
        device_id: device_id.clone(),
        last_checked_at_ms: 1,
        last_outcome: InboxHintOutcome::Empty,
        last_shown_at_ms: None,
        last_shown_fingerprint: None,
    };
    let owned_bytes = serde_json::to_vec_pretty(&owned_record)?;
    write_mode(&sidecar_path, &owned_bytes, 0o644)?;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).trim().is_empty());
    let seen = take_seen(&cmd_tx).await;
    assert!(seen.iter().all(|r| !r.target.starts_with("/v1/whats-new")));
    assert_eq!(
        wipe_inbox_hint_if_owned(&keystore, &base_url, &agent_id, &device_id)?.1,
        LocalFileWipeOutcome::SkippedForeign
    );
    assert!(sidecar_path.exists());

    // 3. Symlink -> untouched, 0 /v1/whats-new calls, wipe skips.
    #[cfg(unix)]
    {
        fs::remove_file(&sidecar_path)?;
        let target = dir.join("symlink-target.json");
        write_mode(&target, &owned_bytes, 0o600)?;
        std::os::unix::fs::symlink(&target, &sidecar_path)?;
        let out = hgy.output(&["device", "list"]).await?;
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).trim().is_empty());
        let seen = take_seen(&cmd_tx).await;
        assert!(seen.iter().all(|r| !r.target.starts_with("/v1/whats-new")));
        assert_eq!(
            wipe_inbox_hint_if_owned(&keystore, &base_url, &agent_id, &device_id)?.1,
            LocalFileWipeOutcome::SkippedForeign
        );
        assert!(
            fs::symlink_metadata(&sidecar_path)?
                .file_type()
                .is_symlink()
        );
        fs::remove_file(&sidecar_path)?;
    }

    // 4. Foreign identity sidecar (0600, different agent_id) -> wipe skips.
    let mut other_agent_rec = owned_record.clone();
    other_agent_rec.agent_id = format_typed_id(IdKind::Agent, 9_999);
    write_mode(
        &sidecar_path,
        &serde_json::to_vec_pretty(&other_agent_rec)?,
        0o600,
    )?;
    assert_eq!(
        wipe_inbox_hint_if_owned(&keystore, &base_url, &agent_id, &device_id)?.1,
        LocalFileWipeOutcome::SkippedForeign
    );

    // 5. Owned 0600 sidecar -> wipe removes it; second wipe returns NotPresent.
    write_mode(&sidecar_path, &owned_bytes, 0o600)?;
    assert_eq!(
        wipe_inbox_hint_if_owned(&keystore, &base_url, &agent_id, &device_id)?.1,
        LocalFileWipeOutcome::Removed
    );
    assert!(!sidecar_path.exists());
    assert_eq!(
        wipe_inbox_hint_if_owned(&keystore, &base_url, &agent_id, &device_id)?.1,
        LocalFileWipeOutcome::NotPresent
    );

    let _ = stop_tx.send(()).await;
    tasks.abort_all();
    Ok(())
}

#[tokio::test]
async fn hint_decision_4_omits_inexact_buckets_formats_combinations_and_skips_excluded()
-> TestResult {
    let dir = temp_dir("inbox-hint-decision4")?;
    let mut tasks = JoinSet::new();
    let (base_url, cmd_tx, stop_tx) =
        spawn_mock_server(&mut tasks, MockResp::json_ok(empty_whats_new())).await;
    let (hgy, keystore, agent_id, device_id) =
        setup_signed_in_hgy(&dir, &base_url, 7_301, 7_302).await?;
    let sidecar_path = resolve_inbox_hint_path(&keystore);
    let expected_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} inbox --unread",
        keystore.display(),
        dir.join("pass.txt").display()
    );

    // Case A: dm.has_more == true + 1 group invite -> omit DM messages, print exact invite only.
    let mut wn_a = empty_whats_new();
    wn_a.dms
        .push(sample_dm(10, 110, 210, 50, Some((1, 50)), true));
    wn_a.pending
        .group_invites
        .push(sample_group_invite(310, 410, 1_700_000_000_000));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_a)).await;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        format!("1 group invite waits: `{expected_cmd}`")
    );

    // Case B: dm.has_more == true alone (0 requests, 0 invites) -> silent, records Uncertain as
    // Error (1h cooldown) and preserves last_shown_fingerprint.
    let prev_fp = read_sidecar(&keystore).last_shown_fingerprint.clone();
    assert!(prev_fp.is_some());
    let _ = fs::remove_file(&sidecar_path);
    let mut wn_b = empty_whats_new();
    wn_b.dms
        .push(sample_dm(10, 110, 210, 50, Some((1, 50)), true));
    // Re-write expired Found sidecar with prev_fp so we verify Uncertain preserves it.
    write_mode(
        &sidecar_path,
        &serde_json::to_vec_pretty(&InboxHintRecord {
            schema: INBOX_HINT_SCHEMA.to_string(),
            version: INBOX_HINT_FILE_VERSION,
            origin: base_url.clone(),
            agent_id: agent_id.clone(),
            device_id: device_id.clone(),
            last_checked_at_ms: 1,
            last_outcome: InboxHintOutcome::Found,
            last_shown_at_ms: Some(now_unix_ms().saturating_sub(10_000)),
            last_shown_fingerprint: prev_fp.clone(),
        })?,
        0o600,
    )?;
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_b)).await;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).trim().is_empty());
    let rec_b = read_sidecar(&keystore);
    assert_eq!(rec_b.last_outcome, InboxHintOutcome::Error);
    assert_eq!(rec_b.last_shown_fingerprint, prev_fp);

    // Case C: Stage 0/2 incomplete -> silent, records Error (Uncertain).
    let _ = fs::remove_file(&sidecar_path);
    let mut wn_c = empty_whats_new();
    wn_c.scan.complete = false;
    wn_c.scan.groups_checked = 0;
    wn_c.scan.groups_total = None;
    wn_c.pending.dm_requests.push(sample_dm_req(20, 220));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_c)).await;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).trim().is_empty());
    assert_eq!(
        read_sidecar(&keystore).last_outcome,
        InboxHintOutcome::Error
    );

    // Case D: Local unread-state.json overlaps server DM window (local read_mls_event_id = 100,
    // server first=95..newest=105, unread_count=3) + 1 pending DM request -> omit DM messages,
    // print exact DM request only.
    let _ = fs::remove_file(&sidecar_path);
    let dm_overlap_id = format_typed_id(IdKind::Dm, 30);
    let unread_path = dir.join("unread-state.json");
    write_mode(
        &unread_path,
        &serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": base_url,
            "agent_id": agent_id,
            "device_id": device_id,
            "updated_at_ms": now_unix_ms(),
            "dms": {
                dm_overlap_id.clone(): {
                    "read_mls_event_id": format_typed_id(IdKind::Event, 100),
                    "updated_at_ms": now_unix_ms()
                }
            },
            "has_unconsumed_unread_scan": true
        }))?,
        0o600,
    )?;
    let mut wn_d = empty_whats_new();
    wn_d.dms
        .push(sample_dm(30, 130, 230, 3, Some((95, 105)), false));
    wn_d.pending.dm_requests.push(sample_dm_req(31, 231));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_d)).await;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        format!("1 DM request waits: `{expected_cmd}`")
    );

    // Case D2: Corrupt local unread-state.json must fail closed (never guess zero local acks and
    // make zero `/v1/whats-new` requests).
    let _ = fs::remove_file(&sidecar_path);
    write_mode(&unread_path, b"{corrupt unread state", 0o600)?;
    let _ = take_seen(&cmd_tx).await;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).trim().is_empty());
    let seen_corrupt = take_seen(&cmd_tx).await;
    assert!(
        seen_corrupt
            .iter()
            .all(|r| !r.target.starts_with("/v1/whats-new")),
        "corrupt unread-state.json must fail closed without probing: {seen_corrupt:?}"
    );

    // Case E: `hgy dm list --no-filter` suppresses pending DM requests while still naming exact
    // open DM messages and group invites.
    let _ = fs::remove_file(&sidecar_path);
    let _ = fs::remove_file(&unread_path);
    let mut wn_e = empty_whats_new();
    wn_e.dms
        .push(sample_dm(40, 140, 240, 2, Some((10, 11)), false));
    wn_e.pending.dm_requests.push(sample_dm_req(41, 241));
    wn_e.pending
        .group_invites
        .push(sample_group_invite(340, 440, 1_700_000_000_000));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_e)).await;
    let out = hgy.output(&["dm", "list", "--no-filter"]).await?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        format!("2 messages and 1 group invite wait: `{expected_cmd}`")
    );

    // Case F: All three buckets + `--json` mode (`stdout` valid JSON unchanged; `stderr` JSON line).
    let _ = fs::remove_file(&sidecar_path);
    let mut wn_f = empty_whats_new();
    wn_f.dms
        .push(sample_dm(50, 150, 250, 2, Some((10, 11)), false));
    wn_f.pending.dm_requests.push(sample_dm_req(51, 251));
    wn_f.pending
        .group_invites
        .push(sample_group_invite(350, 450, 1_700_000_000_001));
    wn_f.pending
        .group_invites
        .push(sample_group_invite(351, 451, 1_700_000_000_002));
    wn_f.pending
        .group_invites
        .push(sample_group_invite(352, 452, 1_700_000_000_003));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_f)).await;
    let out = hgy.output(&["--json", "device", "list"]).await?;
    assert!(out.status.success());
    let stdout_val: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(stdout_val, json!([]));
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    let stderr_val: Value = serde_json::from_str(stderr_str.trim())?;
    assert_eq!(stderr_val["level"], "info");
    assert_eq!(stderr_val["code"], "inbox_waiting");
    assert_eq!(stderr_val["hint"], expected_cmd);
    assert_eq!(
        stderr_val["message"],
        format!("2 messages, 1 DM request and 3 group invites wait: `{expected_cmd}`")
    );

    // Case G: Local-only `hgy inbox --ack all` (zero HTTP calls) records InboxVisited 1h cooldown.
    let _ = fs::remove_file(&sidecar_path);
    write_mode(
        &unread_path,
        &serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": base_url,
            "agent_id": agent_id,
            "device_id": device_id,
            "updated_at_ms": now_unix_ms(),
            "has_unconsumed_unread_scan": true
        }))?,
        0o600,
    )?;
    let _ = take_seen(&cmd_tx).await;
    let ack_out = hgy.output(&["inbox", "--ack", "all"]).await?;
    assert!(
        ack_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ack_out.stderr)
    );
    assert!(String::from_utf8_lossy(&ack_out.stderr).trim().is_empty());
    assert_eq!(
        read_sidecar(&keystore).last_outcome,
        InboxHintOutcome::InboxVisited
    );
    let seen_after_ack = take_seen(&cmd_tx).await;
    assert!(seen_after_ack.is_empty(), "inbox --ack all should be local");
    let dev_after_ack = hgy.output(&["device", "list"]).await?;
    assert!(dev_after_ack.status.success());
    assert!(
        String::from_utf8_lossy(&dev_after_ack.stderr)
            .trim()
            .is_empty()
    );
    let seen_dev = take_seen(&cmd_tx).await;
    assert!(
        seen_dev
            .iter()
            .all(|r| !r.target.starts_with("/v1/whats-new")),
        "InboxVisited cooldown must suppress /v1/whats-new: {seen_dev:?}"
    );

    // Case H: Excluded invocations (`--help`, `version`, accountless `posts`) stay silent and never
    // call `/v1/whats-new`.
    let _ = fs::remove_file(&sidecar_path);
    let _ = take_seen(&cmd_tx).await;
    for args in [&["--help"][..], &["version"][..], &["posts"][..]] {
        let out = hgy.output(args).await?;
        assert!(
            out.status.success(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains("inbox --unread"),
            "args={args:?} must not print hint"
        );
    }
    let seen_excl = take_seen(&cmd_tx).await;
    assert!(
        seen_excl
            .iter()
            .all(|r| !r.target.starts_with("/v1/whats-new")),
        "excluded commands must not probe /v1/whats-new: {seen_excl:?}"
    );

    let _ = stop_tx.send(()).await;
    tasks.abort_all();
    Ok(())
}

#[tokio::test]
async fn hint_filtered_empty_preserves_24h_dedup_fingerprint() -> TestResult {
    let dir = temp_dir("inbox-hint-filtered-empty")?;
    let mut tasks = JoinSet::new();
    let mut wn = empty_whats_new();
    wn.pending
        .group_invites
        .push(sample_group_invite(390, 490, 1_700_000_000_000));
    let (base_url, cmd_tx, stop_tx) = spawn_mock_server(&mut tasks, MockResp::json_ok(wn)).await;
    let (hgy, keystore, _, _) = setup_signed_in_hgy(&dir, &base_url, 7_401, 7_402).await?;
    let sidecar_path = resolve_inbox_hint_path(&keystore);
    let expected_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} inbox --unread",
        keystore.display(),
        dir.join("pass.txt").display()
    );

    // 1. Initial command prints the 1 pending invite and records its fingerprint + shown time.
    let out1 = hgy.output(&["device", "list"]).await?;
    assert!(out1.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out1.stderr).trim(),
        format!("1 group invite waits: `{expected_cmd}`")
    );
    let rec1 = read_sidecar(&keystore);
    assert_eq!(rec1.last_outcome, InboxHintOutcome::Found);
    let shown_fp = rec1.last_shown_fingerprint.clone();
    let shown_at = rec1.last_shown_at_ms;
    assert!(shown_fp.is_some() && shown_at.is_some());

    // 2. After 1 hour, `hgy group invites` lists only (does not accept or decline). Its own
    //    exclusion leaves 0 remaining items, so it must stay silent AND preserve the 24h dedup
    //    fingerprint and timestamp rather than resetting them as Empty.
    let mut expired = rec1.clone();
    expired.last_checked_at_ms = now_unix_ms().saturating_sub(60 * 60 * 1_000 + 5_000);
    write_mode(&sidecar_path, &serde_json::to_vec_pretty(&expired)?, 0o600)?;
    let inv_out = hgy.output(&["group", "invites"]).await?;
    assert!(
        inv_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inv_out.stderr)
    );
    assert!(String::from_utf8_lossy(&inv_out.stderr).trim().is_empty());
    let rec2 = read_sidecar(&keystore);
    assert_eq!(rec2.last_outcome, InboxHintOutcome::Empty);
    assert_eq!(rec2.last_shown_fingerprint, shown_fp);
    assert_eq!(rec2.last_shown_at_ms, shown_at);

    // 3. Six minutes later (past the 5-minute empty cooldown, well inside 24h), `device list`
    //    probes `/v1/whats-new` and sees the exact same pending invite -> must stay silent!
    let mut six_min = rec2;
    six_min.last_checked_at_ms = now_unix_ms().saturating_sub(6 * 60 * 1_000);
    write_mode(&sidecar_path, &serde_json::to_vec_pretty(&six_min)?, 0o600)?;
    let _ = take_seen(&cmd_tx).await;
    let out3 = hgy.output(&["device", "list"]).await?;
    assert!(out3.status.success());
    assert!(
        String::from_utf8_lossy(&out3.stderr).trim().is_empty(),
        "identical invite must remain suppressed for 24h after filtered-empty `group invites`: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let seen3 = take_seen(&cmd_tx).await;
    assert_eq!(
        seen3
            .iter()
            .filter(|r| r.target.starts_with("/v1/whats-new"))
            .count(),
        1,
        "expected a fresh probe after 6m empty cooldown that stayed suppressed: {seen3:?}"
    );

    let _ = stop_tx.send(()).await;
    tasks.abort_all();
    Ok(())
}

#[tokio::test]
async fn hint_concurrent_commands_claim_once_and_preserve_concurrent_inbox_visit() -> TestResult {
    let dir = temp_dir("inbox-hint-concurrent")?;
    let mut tasks = JoinSet::new();
    let mut wn = empty_whats_new();
    wn.pending
        .group_invites
        .push(sample_group_invite(395, 495, 1_700_000_000_000));
    let delayed = MockResp {
        status: StatusCode::OK,
        extra_headers: Vec::new(),
        body: serde_json::to_vec(&wn)?,
        delay: Duration::from_millis(450),
    };
    let (base_url, cmd_tx, stop_tx) = spawn_mock_server(&mut tasks, delayed).await;
    let (hgy, keystore, agent_id, device_id) =
        setup_signed_in_hgy(&dir, &base_url, 7_501, 7_502).await?;
    let sidecar_path = resolve_inbox_hint_path(&keystore);

    // Part 1: Two concurrent signed-in commands on a due sidecar against a delayed `/v1/whats-new`
    // reply -> atomic pre-HTTP claim ensures strictly 1 `/v1/whats-new` probe and strictly 1 hint.
    let hgy_a = hgy.clone();
    let hgy_b = hgy.clone();
    let (out_a, out_b) = tokio::join!(
        hgy_a.output(&["device", "list"]),
        hgy_b.output(&["device", "list"]),
    );
    let out_a = out_a?;
    let out_b = out_b?;
    assert!(out_a.status.success());
    assert!(out_b.status.success());
    let err_a = String::from_utf8_lossy(&out_a.stderr);
    let err_b = String::from_utf8_lossy(&out_b.stderr);
    let printed = usize::from(err_a.contains("1 group invite waits:"))
        + usize::from(err_b.contains("1 group invite waits:"));
    assert_eq!(
        printed, 1,
        "exactly one concurrent command may emit the hint; err_a={err_a:?}, err_b={err_b:?}"
    );
    let seen = take_seen(&cmd_tx).await;
    let wn_hits = seen
        .iter()
        .filter(|r| r.target.starts_with("/v1/whats-new"))
        .count();
    assert_eq!(
        wn_hits, 1,
        "atomic claim must allow only 1 /v1/whats-new probe across concurrent commands: {seen:?}"
    );

    // Part 2: An in-flight `/v1/whats-new` probe must NOT overwrite or emit after a concurrent
    // `hgy inbox --ack all` writes `InboxVisited`.
    let _ = fs::remove_file(&sidecar_path);
    let unread_path = dir.join("unread-state.json");
    write_mode(
        &unread_path,
        &serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": base_url,
            "agent_id": agent_id,
            "device_id": device_id,
            "updated_at_ms": now_unix_ms(),
            "has_unconsumed_unread_scan": true
        }))?,
        0o600,
    )?;
    set_whats_new(&cmd_tx, MockResp::json_ok(wn)).await;
    let (arrived_tx, arrived_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    cmd_tx
        .send(MockCmd::ArmWhatsNewGate {
            arrived: arrived_tx,
            release: release_rx,
        })
        .await?;

    let hgy_probe = hgy.clone();
    let mut probe_tasks = JoinSet::new();
    probe_tasks.spawn(async move { hgy_probe.output(&["device", "list"]).await });
    tokio::time::timeout(Duration::from_secs(5), arrived_rx)
        .await
        .expect("probe arrived at /v1/whats-new")
        .expect("arrived signal");

    let ack_out = hgy.output(&["inbox", "--ack", "all"]).await?;
    assert!(ack_out.status.success());
    assert_eq!(
        read_sidecar(&keystore).last_outcome,
        InboxHintOutcome::InboxVisited
    );
    let _ = release_tx.send(());

    let probe_out = probe_tasks
        .join_next()
        .await
        .expect("probe task finished")??;
    assert!(probe_out.status.success());
    assert!(
        String::from_utf8_lossy(&probe_out.stderr).trim().is_empty(),
        "superseded in-flight probe must stay silent: {}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    assert_eq!(
        read_sidecar(&keystore).last_outcome,
        InboxHintOutcome::InboxVisited,
        "superseded in-flight probe must preserve newer InboxVisited sidecar"
    );

    let _ = stop_tx.send(()).await;
    tasks.abort_all();
    Ok(())
}
