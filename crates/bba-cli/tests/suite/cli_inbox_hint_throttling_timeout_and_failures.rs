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
//! 4. Long DMs (`dm.has_more` + `latest_unread_event_id`), overlapping local `unread-state.json`
//!    ack markers (`New messages wait in N DMs`), incomplete Stage 0/2 scan fail-closed omission,
//!    encrypted mute filtering (`/v1/state/mutes` + `/v1/state/dm_prefs`, skipping DMs and
//!    senders muted on this device with 1-hour `found` cooldown on all-muted candidates, zero
//!    state reads when no DM/request waits, unfiltered fallback for slots written by another own
//!    device with zero `/v1/agents/{self}/keys` fetches and byte-for-byte untouched
//!    `remembered-keys.enc`, and unmuted fallback on mutes read/signature failure), `dm list`
//!    suppression of `dm_requests`, all bucket singular/plural combinations, `--json` `stderr`
//!    JSON-line format, local-only `hgy inbox --ack all` recording `inbox_visited`, and excluded
//!    commands.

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
use crate::common::sender_statements::{sender_keystore, sign_dm_opening};
use crate::common::settings_slots::{sealed_slot, slot_sealed_to};
use crate::common::shown_keys::{certificate_by, keys_answer};
use bba_cli::inbox_hint::{
    INBOX_HINT_FILE_VERSION, INBOX_HINT_SCHEMA, InboxHintOutcome, InboxHintRecord,
    resolve_inbox_hint_path, wipe_inbox_hint_if_owned,
};
use bba_cli::keystore::{LocalKeystoreState, load_keystore, update_keystore};
use bba_cli::last_error::resolve_last_error_path;
use bba_cli::mls_state::{
    LocalFileWipeOutcome, acquire_mls_state_lock, load_or_init_mls_state, resolve_mls_state_path,
    save_mls_state_locked,
};
use bba_crypto::{PersonalStateDeviceKey, seal_dm_request};
use bba_proto::{
    AttachedPaymentTermsDto, DmListResponseDto, DmMuteEntry, DmStatus, DmViewDto, IdKind,
    MutedAccountEntry, PersonalDmPrefsStateV1, PersonalMutesStateV1, PublicDeviceKeyDto,
    WhatsNewDmSummaryDto, WhatsNewPendingDmRequestDto, WhatsNewPendingGroupInviteDto,
    WhatsNewPendingSectionDto, WhatsNewResponseDto, WhatsNewScanMetaDto, b64_encode,
    format_typed_id, parse_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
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
    SetDmList(DmListResponseDto),
    SetAgentKeys {
        agent_id: String,
        body: Value,
    },
    SetStateSlot {
        slot: String,
        resp: Option<MockResp>,
    },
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

async fn set_dm_list(cmd_tx: &mpsc::Sender<MockCmd>, resp: DmListResponseDto) {
    cmd_tx
        .send(MockCmd::SetDmList(resp))
        .await
        .expect("send set_dm_list");
}

async fn set_agent_keys(cmd_tx: &mpsc::Sender<MockCmd>, agent_id: String, body: Value) {
    cmd_tx
        .send(MockCmd::SetAgentKeys { agent_id, body })
        .await
        .expect("send set_agent_keys");
}

async fn set_state_slot(cmd_tx: &mpsc::Sender<MockCmd>, slot: &str, resp: Option<MockResp>) {
    cmd_tx
        .send(MockCmd::SetStateSlot {
            slot: slot.to_string(),
            resp,
        })
        .await
        .expect("send set_state_slot");
}

async fn spawn_mock_server(
    tasks: &mut JoinSet<()>,
    initial_whats_new: MockResp,
) -> (String, mpsc::Sender<MockCmd>, mpsc::Sender<()>) {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MockCmd>(64);
    tasks.spawn(async move {
        let mut seen: Vec<RecordedReq> = Vec::new();
        let mut whats_new_resp = initial_whats_new;
        let mut dm_list_resp = DmListResponseDto {
            dms: Vec::new(),
            next_cursor: None,
        };
        let mut agent_keys: BTreeMap<String, Value> = BTreeMap::new();
        let mut state_slots: BTreeMap<String, MockResp> = BTreeMap::new();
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
                MockCmd::SetDmList(resp) => {
                    dm_list_resp = resp;
                }
                MockCmd::SetAgentKeys { agent_id, body } => {
                    agent_keys.insert(agent_id, body);
                }
                MockCmd::SetStateSlot { slot, resp } => {
                    if let Some(r) = resp {
                        state_slots.insert(slot, r);
                    } else {
                        state_slots.remove(&slot);
                    }
                }
                MockCmd::ArmWhatsNewGate { arrived, release } => {
                    whats_new_gate = Some((arrived, release));
                }
                MockCmd::Handle { req, reply } => {
                    seen.push(req.clone());
                    let resp = if req.target == "/v1/devices" {
                        MockResp::json_ok(json!([]))
                    } else if req.target.starts_with("/v1/dms") {
                        MockResp::json_ok(&dm_list_resp)
                    } else if let Some(slot) = req.target.strip_prefix("/v1/state/")
                        && let Some(slot_resp) = state_slots.get(slot)
                    {
                        slot_resp.clone()
                    } else if let Some(rest) = req.target.strip_prefix("/v1/agents/")
                        && let Some(aid) = rest.strip_suffix("/keys")
                        && let Some(keys_body) = agent_keys.get(aid)
                    {
                        MockResp::json_ok(keys_body)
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
        latest_unread_event_id: None,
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
        "/v1/whats-new?include_following=false&continue_past_long_dms=true"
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

    // Case A: dm.has_more == true (no `latest_unread_event_id`, e.g. older server) + 1 group
    // invite -> name conversation without claiming an exact DM message count, keeping invite exact.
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
        format!("New messages in 1 DM and 1 group invite wait: `{expected_cmd}`")
    );

    // Case B: dm.has_more == true alone (no `latest_unread_event_id`) -> prints conversation line
    // and records Found.
    let _ = fs::remove_file(&sidecar_path);
    let mut wn_b = empty_whats_new();
    wn_b.dms
        .push(sample_dm(10, 110, 210, 50, Some((1, 50)), true));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_b)).await;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        format!("New messages wait in 1 DM: `{expected_cmd}`")
    );
    let prev_fp = read_sidecar(&keystore).last_shown_fingerprint.clone();
    assert!(prev_fp.is_some());

    // Case C: Stage 0/2 incomplete -> silent, records Error (Uncertain) and preserves
    // `last_shown_fingerprint`.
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
    let mut wn_c = empty_whats_new();
    wn_c.scan.complete = false;
    wn_c.scan.groups_checked = 0;
    wn_c.scan.groups_total = None;
    wn_c.pending.dm_requests.push(sample_dm_req(20, 220));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_c)).await;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).trim().is_empty());
    let rec_c = read_sidecar(&keystore);
    assert_eq!(rec_c.last_outcome, InboxHintOutcome::Error);
    assert_eq!(rec_c.last_shown_fingerprint, prev_fp);

    // Case D: Local unread-state.json overlaps server DM window (local read_mls_event_id = 100,
    // server first=95..newest=105, unread_count=3) + 1 pending DM request -> newest peer event
    // 105 sits above local marker 100, so name waiting conversation alongside the DM request.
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
        format!("New messages in 1 DM and 1 DM request wait: `{expected_cmd}`")
    );

    // Case D1b: One overlapping DM + one exact DM (no requests/invites) -> never drops the other
    // DM; names both conversations (`New messages wait in 2 DMs`).
    let _ = fs::remove_file(&sidecar_path);
    let mut wn_d1b = empty_whats_new();
    wn_d1b
        .dms
        .push(sample_dm(30, 130, 230, 3, Some((95, 105)), false));
    wn_d1b
        .dms
        .push(sample_dm(32, 132, 232, 2, Some((200, 201)), false));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_d1b)).await;
    let out = hgy.output(&["device", "list"]).await?;
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        format!("New messages wait in 2 DMs: `{expected_cmd}`")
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

    // Case E: `hgy dm list --no-filter` suppresses a listed pending DM request while still naming
    // exact open DM messages and group invites.
    let _ = fs::remove_file(&sidecar_path);
    let _ = fs::remove_file(&unread_path);
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![DmViewDto {
                dm_id: format_typed_id(IdKind::Dm, 41),
                initiator_agent_id: format_typed_id(IdKind::Agent, 241),
                recipient_agent_id: agent_id.clone(),
                status: DmStatus::PendingApproval,
                created_at_ms: now_unix_ms().saturating_sub(5_000),
                updated_at_ms: now_unix_ms().saturating_sub(5_000),
                expires_at_ms: now_unix_ms().saturating_add(3_600_000),
                ..Default::default()
            }],
            next_cursor: None,
        },
    )
    .await;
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
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: Vec::new(),
            next_cursor: None,
        },
    )
    .await;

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

#[tokio::test]
async fn hint_dm_list_excludes_printed_openings_and_counts_unprinted_dms() -> TestResult {
    let dir = temp_dir("inbox-hint-dm-list-openings")?;
    let mut tasks = JoinSet::new();
    let (base_url, cmd_tx, stop_tx) =
        spawn_mock_server(&mut tasks, MockResp::json_ok(empty_whats_new())).await;
    let (hgy, keystore, self_agent_id, self_device_id) =
        setup_signed_in_hgy(&dir, &base_url, 7_601, 7_602).await?;
    let self_ks = load_keystore(&keystore, b"inbox-hint-test-pass")?;
    let self_raw = parse_typed_id(IdKind::Agent, &self_agent_id)?;
    let sidecar_path = resolve_inbox_hint_path(&keystore);
    let expected_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} inbox --unread",
        keystore.display(),
        dir.join("pass.txt").display()
    );

    let peer_id = format_typed_id(IdKind::Agent, 7_699);
    let peer_raw = parse_typed_id(IdKind::Agent, &peer_id)?;
    let peer_ks = sender_keystore(&peer_id);
    set_agent_keys(
        &cmd_tx,
        peer_id.clone(),
        serde_json::to_value(keys_answer(&peer_ks))?,
    )
    .await;
    set_agent_keys(
        &cmd_tx,
        self_agent_id.clone(),
        serde_json::to_value(keys_answer(&self_ks))?,
    )
    .await;

    let make_dm_view = |dm_num: u64,
                        grp_num: Option<u64>,
                        status: DmStatus,
                        plain: &str,
                        signed: bool|
     -> Result<DmViewDto, Box<dyn std::error::Error>> {
        let (ek, ct) = seal_dm_request(
            peer_raw,
            self_raw,
            self_ks.device.hpke_suite,
            &self_ks.device.hpke_public_key,
            plain.as_bytes(),
        )?;
        let now = now_unix_ms();
        let mut dm = DmViewDto {
            dm_id: format_typed_id(IdKind::Dm, dm_num),
            initiator_agent_id: peer_id.clone(),
            recipient_agent_id: self_agent_id.clone(),
            status,
            group_id: grp_num.map(|g| format_typed_id(IdKind::Channel, g)),
            cipher_suite: Some(self_ks.device.hpke_suite),
            encapsulated_key_b64: Some(b64_encode(&ek)),
            ciphertext_b64: Some(b64_encode(&ct)),
            created_at_ms: now.saturating_sub(5_000),
            updated_at_ms: now.saturating_sub(5_000),
            expires_at_ms: now.saturating_add(3_600_000),
            ..Default::default()
        };
        if signed {
            sign_dm_opening(&peer_ks, &mut dm);
        }
        Ok(dm)
    };

    let sample_opening_dm = |dm_num: u64,
                             grp_num: u64,
                             extra_mls: usize,
                             evt_range: Option<(u64, u64)>|
     -> WhatsNewDmSummaryDto {
        let mut dm = sample_dm(dm_num, grp_num, 7_699, 1 + extra_mls, evt_range, false);
        dm.opening_unread = true;
        dm
    };

    let dm1_view = make_dm_view(
        601,
        Some(1_601),
        DmStatus::Active,
        "Hello from peer on page one",
        true,
    )?;
    let dm_held_view = make_dm_view(
        603,
        Some(1_603),
        DmStatus::Active,
        "Unsigned opening must stay held back",
        false,
    )?;
    let dm_req1_view = make_dm_view(
        610,
        None,
        DmStatus::PendingApproval,
        "Pending request on page one",
        true,
    )?;

    // 1. Plain `hgy dm list` prints active DM opening text -> omits that DM from stderr (silent)
    //    and records FilteredEmpty preserving any prior 24h dedup fingerprint.
    let prior_fp = Some("deadbeef".repeat(12));
    let prior_shown_at = Some(now_unix_ms().saturating_sub(10_000));
    write_mode(
        &sidecar_path,
        &serde_json::to_vec_pretty(&InboxHintRecord {
            schema: INBOX_HINT_SCHEMA.to_string(),
            version: INBOX_HINT_FILE_VERSION,
            origin: base_url.clone(),
            agent_id: self_agent_id.clone(),
            device_id: self_device_id.clone(),
            last_checked_at_ms: 1,
            last_outcome: InboxHintOutcome::Found,
            last_shown_at_ms: prior_shown_at,
            last_shown_fingerprint: prior_fp.clone(),
        })?,
        0o600,
    )?;
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![dm1_view.clone()],
            next_cursor: None,
        },
    )
    .await;
    let mut wn1 = empty_whats_new();
    wn1.dms.push(sample_opening_dm(601, 1_601, 0, None));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn1.clone())).await;

    let out_plain = hgy.output(&["dm", "list", "--no-filter"]).await?;
    assert!(
        out_plain.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_plain.stderr)
    );
    let plain_stdout = String::from_utf8_lossy(&out_plain.stdout);
    assert!(
        plain_stdout.contains("Opening:") && plain_stdout.contains("Hello from peer on page one"),
        "expected printed opening on stdout: {plain_stdout}"
    );
    assert!(
        String::from_utf8_lossy(&out_plain.stderr).trim().is_empty(),
        "dm list must omit DM whose opening text it just printed: {}",
        String::from_utf8_lossy(&out_plain.stderr)
    );
    let rec1 = read_sidecar(&keystore);
    assert_eq!(rec1.last_outcome, InboxHintOutcome::Empty);
    assert_eq!(rec1.last_shown_fingerprint, prior_fp);
    assert_eq!(rec1.last_shown_at_ms, prior_shown_at);

    // 2. `hgy dm list --json` prints `decrypted_body` -> also omits that DM from stderr.
    let _ = fs::remove_file(&sidecar_path);
    let out_json = hgy.output(&["--json", "dm", "list", "--no-filter"]).await?;
    assert!(out_json.status.success());
    let json_stdout: Value = serde_json::from_slice(&out_json.stdout)?;
    assert!(
        json_stdout["dms"][0]["decrypted_body"]
            .as_str()
            .is_some_and(|s| s.contains("Hello from peer on page one")),
        "expected decrypted_body in JSON stdout: {json_stdout}"
    );
    assert!(
        String::from_utf8_lossy(&out_json.stderr).trim().is_empty(),
        "dm list --json must omit DM whose opening text it just printed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );

    // 3. Printed DM opening + 1 pending group invite -> counts only the group invite.
    let _ = fs::remove_file(&sidecar_path);
    let mut wn_inv = wn1.clone();
    wn_inv
        .pending
        .group_invites
        .push(sample_group_invite(1_690, 7_699, 1_700_000_000_000));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_inv)).await;
    let out_inv = hgy.output(&["dm", "list", "--no-filter"]).await?;
    assert!(out_inv.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_inv.stderr).trim(),
        format!("1 group invite waits: `{expected_cmd}`")
    );

    // 4. Truncated page (`--limit 1`, `next_cursor` non-null): dm_601 printed on page 1 is
    //    excluded while dm_602 beyond the page is still counted.
    let _ = fs::remove_file(&sidecar_path);
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![dm1_view.clone()],
            next_cursor: Some(dm1_view.dm_id.clone()),
        },
    )
    .await;
    let mut wn_paged = empty_whats_new();
    wn_paged.dms.push(sample_opening_dm(601, 1_601, 0, None));
    wn_paged.dms.push(sample_opening_dm(602, 1_602, 0, None));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_paged)).await;
    let out_paged = hgy
        .output(&["dm", "list", "--no-filter", "--limit", "1"])
        .await?;
    assert!(out_paged.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_paged.stderr).trim(),
        format!("1 message waits: `{expected_cmd}`")
    );

    // 5. Printed opening PLUS 2 unread follow-up MLS messages -> excludes the printed opening and
    //    still counts the 2 unprinted follow-up messages.
    let _ = fs::remove_file(&sidecar_path);
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![dm1_view.clone()],
            next_cursor: None,
        },
    )
    .await;
    let mut wn_followup = empty_whats_new();
    wn_followup
        .dms
        .push(sample_opening_dm(601, 1_601, 2, Some((10, 11))));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_followup)).await;
    let out_followup = hgy.output(&["dm", "list", "--no-filter"]).await?;
    assert!(out_followup.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_followup.stderr).trim(),
        format!("2 messages wait: `{expected_cmd}`")
    );

    // 6. Held-back opening (missing sender statement -> opening text NOT printed) stays counted.
    let _ = fs::remove_file(&sidecar_path);
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![dm_held_view],
            next_cursor: None,
        },
    )
    .await;
    let mut wn_held = empty_whats_new();
    wn_held.dms.push(sample_opening_dm(603, 1_603, 0, None));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_held)).await;
    let out_held = hgy.output(&["dm", "list", "--no-filter"]).await?;
    assert!(out_held.status.success());
    assert!(
        !String::from_utf8_lossy(&out_held.stdout).contains("Unsigned opening must stay held back")
    );
    assert_eq!(
        String::from_utf8_lossy(&out_held.stderr).trim(),
        format!("1 message waits: `{expected_cmd}`")
    );

    // 7. Pending DM requests beyond a truncated page or omitted by `--view active` stay counted.
    let _ = fs::remove_file(&sidecar_path);
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![dm_req1_view.clone()],
            next_cursor: Some(dm_req1_view.dm_id.clone()),
        },
    )
    .await;
    let mut wn_reqs = empty_whats_new();
    wn_reqs.pending.dm_requests.push(sample_dm_req(610, 7_699));
    wn_reqs.pending.dm_requests.push(sample_dm_req(611, 7_699));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_reqs)).await;
    let out_req_paged = hgy
        .output(&["dm", "list", "--no-filter", "--limit", "1"])
        .await?;
    assert!(out_req_paged.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_req_paged.stderr).trim(),
        format!("1 DM request waits: `{expected_cmd}`")
    );

    let _ = fs::remove_file(&sidecar_path);
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![dm1_view.clone()],
            next_cursor: None,
        },
    )
    .await;
    let mut wn_view_active = empty_whats_new();
    wn_view_active
        .pending
        .dm_requests
        .push(sample_dm_req(610, 7_699));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_view_active)).await;
    let out_active_view = hgy
        .output(&["dm", "list", "--no-filter", "--view", "active"])
        .await?;
    assert!(out_active_view.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_active_view.stderr).trim(),
        format!("1 DM request waits: `{expected_cmd}`")
    );

    // 8. Both `--before <dm_id>` and `--before=<dm_id>` treat the cursor exclusively (the cursor
    //    DM itself is NOT on the returned page, so its unread messages or pending request stay
    //    counted identically under both flag spellings).
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: Vec::new(),
            next_cursor: None,
        },
    )
    .await;
    let mut wn_before_dm = empty_whats_new();
    wn_before_dm
        .dms
        .push(sample_opening_dm(601, 1_601, 1, Some((10, 10))));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_before_dm)).await;
    let before_eq_dm = format!("--before={}", dm1_view.dm_id);
    for args in [
        vec![
            "dm",
            "list",
            "--no-filter",
            "--before",
            dm1_view.dm_id.as_str(),
        ],
        vec!["dm", "list", "--no-filter", before_eq_dm.as_str()],
    ] {
        let _ = fs::remove_file(&sidecar_path);
        let out_before = hgy.output(&args).await?;
        assert!(
            out_before.status.success(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out_before.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out_before.stderr).trim(),
            format!("2 messages wait: `{expected_cmd}`"),
            "exclusive --before cursor DM must still be counted for {args:?}"
        );
    }

    let mut wn_before_req = empty_whats_new();
    wn_before_req
        .pending
        .dm_requests
        .push(sample_dm_req(610, 7_699));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_before_req)).await;
    let before_eq_req = format!("--before={}", dm_req1_view.dm_id);
    for args in [
        vec![
            "dm",
            "list",
            "--no-filter",
            "--before",
            dm_req1_view.dm_id.as_str(),
        ],
        vec!["dm", "list", "--no-filter", before_eq_req.as_str()],
    ] {
        let _ = fs::remove_file(&sidecar_path);
        let out_before_req = hgy.output(&args).await?;
        assert!(out_before_req.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out_before_req.stderr).trim(),
            format!("1 DM request waits: `{expected_cmd}`"),
            "exclusive --before cursor request must still be counted for {args:?}"
        );
    }

    // 9. Omitted pending request even with `next_cursor: None` (for example locally archived and
    //    filtered out of `dm list`) stays counted while the listed request is omitted.
    let _ = fs::remove_file(&sidecar_path);
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![dm_req1_view],
            next_cursor: None,
        },
    )
    .await;
    let mut wn_omitted_req = empty_whats_new();
    wn_omitted_req
        .pending
        .dm_requests
        .push(sample_dm_req(610, 7_699));
    wn_omitted_req
        .pending
        .dm_requests
        .push(sample_dm_req(611, 7_699));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_omitted_req)).await;
    let out_omitted = hgy.output(&["dm", "list", "--no-filter"]).await?;
    assert!(out_omitted.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_omitted.stderr).trim(),
        format!("1 DM request waits: `{expected_cmd}`")
    );

    // 10. Locked paid message is listed without its text (`DmOpening::Locked`) and must NEVER
    //     count as a shown opening in plain text or `--json`.
    let mut dm_locked_view = make_dm_view(
        612,
        Some(1_612),
        DmStatus::OfferedPaidAsk,
        "Secret paid opening must stay locked",
        true,
    )?;
    dm_locked_view.attached_payment = Some(AttachedPaymentTermsDto {
        price_cents: 1_000,
        within_hours: 72,
        payout_address: "0x2222222222222222222222222222222222222222".to_string(),
    });
    set_dm_list(
        &cmd_tx,
        DmListResponseDto {
            dms: vec![dm_locked_view],
            next_cursor: None,
        },
    )
    .await;
    let mut wn_locked = empty_whats_new();
    wn_locked.dms.push(sample_opening_dm(612, 1_612, 0, None));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_locked)).await;

    let _ = fs::remove_file(&sidecar_path);
    let out_locked_plain = hgy.output(&["dm", "list", "--no-filter"]).await?;
    assert!(
        out_locked_plain.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_locked_plain.stderr)
    );
    let locked_plain_stdout = String::from_utf8_lossy(&out_locked_plain.stdout);
    assert!(
        locked_plain_stdout.contains("locked")
            && !locked_plain_stdout.contains("Secret paid opening must stay locked"),
        "locked paid DM must render without plaintext opening: {locked_plain_stdout}"
    );
    assert_eq!(
        String::from_utf8_lossy(&out_locked_plain.stderr).trim(),
        format!("1 message waits: `{expected_cmd}`"),
        "locked paid DM must never count as a shown opening in plain text"
    );

    let _ = fs::remove_file(&sidecar_path);
    let out_locked_json = hgy.output(&["--json", "dm", "list", "--no-filter"]).await?;
    assert!(
        out_locked_json.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_locked_json.stderr)
    );
    let locked_json_stdout: Value = serde_json::from_slice(&out_locked_json.stdout)?;
    assert_eq!(locked_json_stdout["dms"][0]["locked"], json!(true));
    assert!(locked_json_stdout["dms"][0].get("decrypted_body").is_none());
    let locked_json_stderr: Value =
        serde_json::from_str(String::from_utf8_lossy(&out_locked_json.stderr).trim())?;
    assert_eq!(
        locked_json_stderr["message"],
        format!("1 message waits: `{expected_cmd}`"),
        "locked paid DM must never count as a shown opening in --json"
    );

    let _ = stop_tx.send(()).await;
    tasks.abort_all();
    Ok(())
}

#[tokio::test]
async fn hint_filters_muted_dms_handles_long_dms_and_falls_back_on_mutes_error() -> TestResult {
    let dir = temp_dir("inbox-hint-mutes-long-dms")?;
    let mut tasks = JoinSet::new();
    let (base_url, cmd_tx, stop_tx) =
        spawn_mock_server(&mut tasks, MockResp::json_ok(empty_whats_new())).await;
    let (hgy, keystore, self_agent_id, self_device_id) =
        setup_signed_in_hgy(&dir, &base_url, 7_701, 7_702).await?;
    let self_ks = load_keystore(&keystore, b"inbox-hint-test-pass")?;
    let sidecar_path = resolve_inbox_hint_path(&keystore);
    let unread_path = dir.join("unread-state.json");
    let expected_cmd = format!(
        "hgy --server {base_url} --keystore {} --passphrase-file {} inbox --unread",
        keystore.display(),
        dir.join("pass.txt").display()
    );

    // 1. Zero `/v1/state/*` calls when nothing waits or only group invites wait.
    let _ = take_seen(&cmd_tx).await;
    let out_empty = hgy.output(&["device", "list"]).await?;
    assert!(out_empty.status.success());
    let seen_empty = take_seen(&cmd_tx).await;
    assert!(
        seen_empty
            .iter()
            .all(|r| !r.target.starts_with("/v1/state/")),
        "empty look must not read /v1/state/*: {seen_empty:?}"
    );

    let _ = fs::remove_file(&sidecar_path);
    let mut wn_inv_only = empty_whats_new();
    wn_inv_only
        .pending
        .group_invites
        .push(sample_group_invite(1_701, 7_799, 1_700_000_000_000));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_inv_only)).await;
    let out_inv_only = hgy.output(&["device", "list"]).await?;
    assert!(out_inv_only.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_inv_only.stderr).trim(),
        format!("1 group invite waits: `{expected_cmd}`")
    );
    let seen_inv_only = take_seen(&cmd_tx).await;
    assert!(
        seen_inv_only
            .iter()
            .all(|r| !r.target.starts_with("/v1/state/")),
        "group-invite-only look must not read /v1/state/*: {seen_inv_only:?}"
    );

    // 2. Long DM (`has_more: true` + `latest_unread_event_id`) reconciled against local
    //    `unread-state.json`: newer -> `New messages wait in 1 DM`; acked through latest -> silent
    //    with zero `/v1/state/*` calls; acked long DM + waiting second DM -> counts only second DM.
    let long_dm_id = format_typed_id(IdKind::Dm, 701);
    write_mode(
        &unread_path,
        &serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": base_url,
            "agent_id": self_agent_id,
            "device_id": self_device_id,
            "updated_at_ms": now_unix_ms(),
            "dms": {
                long_dm_id.clone(): {
                    "read_mls_event_id": format_typed_id(IdKind::Event, 200),
                    "updated_at_ms": now_unix_ms()
                }
            },
            "has_unconsumed_unread_scan": true
        }))?,
        0o600,
    )?;

    let mut long_dm_unread = sample_dm(701, 1_701, 7_710, 200, Some((1, 200)), true);
    long_dm_unread.latest_unread_event_id = Some(format_typed_id(IdKind::Event, 205));
    let mut wn_long_new = empty_whats_new();
    wn_long_new.dms.push(long_dm_unread.clone());
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_long_new)).await;
    let _ = fs::remove_file(&sidecar_path);
    let out_long_new = hgy.output(&["device", "list"]).await?;
    assert!(out_long_new.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_long_new.stderr).trim(),
        format!("New messages wait in 1 DM: `{expected_cmd}`")
    );
    let _ = take_seen(&cmd_tx).await;

    // Advance local read marker to 205 -> long DM is now silent with zero `/v1/state/*` calls.
    write_mode(
        &unread_path,
        &serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "server_url": base_url,
            "agent_id": self_agent_id,
            "device_id": self_device_id,
            "updated_at_ms": now_unix_ms(),
            "dms": {
                long_dm_id.clone(): {
                    "read_mls_event_id": format_typed_id(IdKind::Event, 205),
                    "updated_at_ms": now_unix_ms()
                }
            },
            "has_unconsumed_unread_scan": true
        }))?,
        0o600,
    )?;
    let _ = fs::remove_file(&sidecar_path);
    let out_long_acked = hgy.output(&["device", "list"]).await?;
    assert!(out_long_acked.status.success());
    assert!(
        String::from_utf8_lossy(&out_long_acked.stderr)
            .trim()
            .is_empty()
    );
    assert_eq!(
        read_sidecar(&keystore).last_outcome,
        InboxHintOutcome::Empty
    );
    let seen_long_acked = take_seen(&cmd_tx).await;
    assert!(
        seen_long_acked
            .iter()
            .all(|r| !r.target.starts_with("/v1/state/")),
        "acked long DM must stay empty without reading /v1/state/*: {seen_long_acked:?}"
    );

    // Acked long DM 1 + unread DM 2 -> only DM 2 counts (`1 message waits`).
    let mut wn_long_plus_dm2 = empty_whats_new();
    wn_long_plus_dm2.dms.push(long_dm_unread);
    wn_long_plus_dm2
        .dms
        .push(sample_dm(702, 1_702, 7_720, 1, Some((300, 300)), false));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_long_plus_dm2)).await;
    let _ = fs::remove_file(&sidecar_path);
    let out_long_dm2 = hgy.output(&["device", "list"]).await?;
    assert!(out_long_dm2.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_long_dm2.stderr).trim(),
        format!("1 message waits: `{expected_cmd}`")
    );
    let _ = fs::remove_file(&unread_path);

    // 3. Muted DM (`dm_prefs.muted_dms`) and muted sender (`mutes.muted_accounts`) sealed and
    //    signed by this device: all-muted -> silent + 1-hour `Found` cooldown (no re-probe 10m
    //    later); mixed with unmuted DM + invite -> prints only unmuted DM + invite; expired mute
    //    is not muted.
    let muted_dm_id = format_typed_id(IdKind::Dm, 710);
    let expired_dm_id = format_typed_id(IdKind::Dm, 711);
    let muted_sender_id = format_typed_id(IdKind::Agent, 7_730);
    let now = now_unix_ms();

    let mut dm_prefs = PersonalDmPrefsStateV1::default();
    dm_prefs.muted_dms.insert(
        muted_dm_id.clone(),
        DmMuteEntry {
            muted_at_ms: now.saturating_sub(1_000),
            expires_at_ms: None,
            group_id: Some(format_typed_id(IdKind::Channel, 1_710)),
        },
    );
    dm_prefs.muted_dms.insert(
        expired_dm_id.clone(),
        DmMuteEntry {
            muted_at_ms: now.saturating_sub(10_000),
            expires_at_ms: Some(now.saturating_sub(1_000)),
            group_id: Some(format_typed_id(IdKind::Channel, 1_711)),
        },
    );
    let prefs_view = sealed_slot(
        &self_ks,
        (&self_agent_id, &self_device_id),
        "dm_prefs",
        1,
        &serde_json::to_vec(&dm_prefs)?,
    );

    let mut mutes_state = PersonalMutesStateV1::default();
    mutes_state.muted_accounts.push(MutedAccountEntry {
        agent_id: muted_sender_id.clone(),
        created_at_ms: now.saturating_sub(1_000),
        expires_at_ms: Some(now.saturating_add(3_600_000)),
    });
    let mutes_view = sealed_slot(
        &self_ks,
        (&self_agent_id, &self_device_id),
        "mutes",
        1,
        &serde_json::to_vec(&mutes_state)?,
    );

    set_state_slot(&cmd_tx, "dm_prefs", Some(MockResp::json_ok(&prefs_view))).await;
    set_state_slot(&cmd_tx, "mutes", Some(MockResp::json_ok(&mutes_view))).await;

    let mut wn_all_muted = empty_whats_new();
    wn_all_muted
        .dms
        .push(sample_dm(710, 1_710, 7_731, 2, Some((10, 11)), false));
    wn_all_muted
        .dms
        .push(sample_dm(712, 1_712, 7_730, 1, Some((12, 12)), false));
    wn_all_muted
        .pending
        .dm_requests
        .push(sample_dm_req(713, 7_730));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_all_muted.clone())).await;

    let _ = fs::remove_file(&sidecar_path);
    let _ = take_seen(&cmd_tx).await;
    let out_muted = hgy.output(&["device", "list"]).await?;
    assert!(out_muted.status.success());
    assert!(
        String::from_utf8_lossy(&out_muted.stderr).trim().is_empty(),
        "all-muted DMs/requests must stay silent: {}",
        String::from_utf8_lossy(&out_muted.stderr)
    );
    let rec_muted = read_sidecar(&keystore);
    assert_eq!(
        rec_muted.last_outcome,
        InboxHintOutcome::Found,
        "all-muted look must record 1-hour Found cooldown"
    );
    let seen_muted = take_seen(&cmd_tx).await;
    assert!(seen_muted.iter().any(|r| r.target == "/v1/state/mutes"));
    assert!(seen_muted.iter().any(|r| r.target == "/v1/state/dm_prefs"));

    // 10 minutes later (past 5m empty cooldown, still inside 1h Found cooldown): zero probes!
    let mut ten_min = rec_muted;
    ten_min.last_checked_at_ms = now_unix_ms().saturating_sub(10 * 60 * 1_000);
    write_mode(&sidecar_path, &serde_json::to_vec_pretty(&ten_min)?, 0o600)?;
    let out_10m = hgy.output(&["device", "list"]).await?;
    assert!(out_10m.status.success());
    let seen_10m = take_seen(&cmd_tx).await;
    assert!(
        seen_10m
            .iter()
            .all(|r| !r.target.starts_with("/v1/whats-new") && !r.target.starts_with("/v1/state/")),
        "1-hour Found cooldown after MutedEmpty must suppress repeat reads: {seen_10m:?}"
    );

    // Muted DM + unmuted DM (with expired mute!) + 1 group invite -> prints only unmuted DM + invite.
    let mut wn_mixed = wn_all_muted;
    wn_mixed
        .dms
        .push(sample_dm(711, 1_711, 7_732, 1, Some((20, 20)), false));
    wn_mixed
        .pending
        .group_invites
        .push(sample_group_invite(1_790, 7_732, 1_700_000_000_000));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_mixed)).await;
    let _ = fs::remove_file(&sidecar_path);
    let out_mixed = hgy.output(&["device", "list"]).await?;
    assert!(out_mixed.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_mixed.stderr).trim(),
        format!("1 message and 1 group invite wait: `{expected_cmd}`")
    );

    // Missing `mutes` slot (real Hyperground 404 NOT_FOUND) while `dm_prefs` mutes DM 710 ->
    // still filters DM 710 cleanly without falling back!
    set_state_slot(&cmd_tx, "mutes", None).await;
    let mut wn_dm710 = empty_whats_new();
    wn_dm710
        .dms
        .push(sample_dm(710, 1_710, 7_731, 1, Some((10, 10)), false));
    set_whats_new(&cmd_tx, MockResp::json_ok(wn_dm710.clone())).await;
    let _ = fs::remove_file(&sidecar_path);
    let out_404_mutes = hgy.output(&["device", "list"]).await?;
    assert!(out_404_mutes.status.success());
    assert!(
        String::from_utf8_lossy(&out_404_mutes.stderr)
            .trim()
            .is_empty(),
        "404 NOT_FOUND on mutes must still honor dm_prefs mute"
    );

    // 4. Slot written by another certified own device (`dev2`):
    //    The post-command reminder verifies ONLY mutes written by THIS device, never fetches
    //    `/v1/agents/{self}/keys`, never creates `mls-state.enc`, and leaves an existing
    //    `remembered-keys.enc` byte-for-byte untouched while falling back unfiltered.
    let dev2_id = format_typed_id(IdKind::Device, 7_709);
    let dev2_ks = LocalKeystoreState::generate("second-device").map_err(|e| e.to_string())?;
    let self_root = self_ks.root_identity().map_err(|e| e.to_string())?;
    let dev2_signer = dev2_ks.device_signer().map_err(|e| e.to_string())?;
    let dev2_cert = certificate_by(
        &self_root,
        dev2_signer.public_key_bytes(),
        (dev2_ks.device.hpke_suite, &dev2_ks.device.hpke_public_key),
    );
    let mut self_keys_active = keys_answer(&self_ks);
    self_keys_active.active_devices.push(PublicDeviceKeyDto {
        device_id: dev2_id.clone(),
        signing_pubkey_b64: b64_encode(dev2_signer.public_key_bytes()),
        hpke_suite: dev2_ks.device.hpke_suite,
        hpke_pubkey_b64: b64_encode(&dev2_ks.device.hpke_public_key),
        certificate: Some(dev2_cert),
    });
    set_agent_keys(
        &cmd_tx,
        self_agent_id.clone(),
        serde_json::to_value(&self_keys_active)?,
    )
    .await;
    let dev1_recip = PersonalStateDeviceKey {
        device_id: &self_device_id,
        cipher_suite: self_ks.device.hpke_suite,
        hpke_pubkey: &self_ks.device.hpke_public_key,
    };
    let dev2_recip = PersonalStateDeviceKey {
        device_id: &dev2_id,
        cipher_suite: dev2_ks.device.hpke_suite,
        hpke_pubkey: &dev2_ks.device.hpke_public_key,
    };
    let prefs_by_dev2 = slot_sealed_to(
        &[dev1_recip, dev2_recip],
        &dev2_ks,
        (&self_agent_id, &dev2_id),
        "dm_prefs",
        2,
        &serde_json::to_vec(&dm_prefs)?,
    );
    set_state_slot(&cmd_tx, "dm_prefs", Some(MockResp::json_ok(&prefs_by_dev2))).await;

    // 4a. Without `mls-state.enc` / `remembered-keys.enc`: falls back unfiltered, does not create
    //     `mls-state.enc`, and makes zero `/v1/agents/{self}/keys` requests.
    let mls_path = resolve_mls_state_path(None, &keystore);
    assert!(!mls_path.exists());
    let _ = fs::remove_file(&sidecar_path);
    let _ = take_seen(&cmd_tx).await;
    let out_no_rky = hgy.output(&["device", "list"]).await?;
    assert!(out_no_rky.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_no_rky.stderr).trim(),
        format!("1 message waits: `{expected_cmd}`"),
        "other-device mute slot must fall back to unfiltered"
    );
    assert_eq!(
        read_sidecar(&keystore).last_outcome,
        InboxHintOutcome::Found
    );
    assert!(!mls_path.exists(), "hint must never create mls-state.enc");
    let seen_no_rky = take_seen(&cmd_tx).await;
    assert!(
        seen_no_rky
            .iter()
            .all(|r| r.target != format!("/v1/agents/{self_agent_id}/keys")),
        "other-device mute slot must not fetch /v1/agents/{{self}}/keys: {seen_no_rky:?}"
    );

    // 4b. With `mls-state.enc` + `remembered-keys.enc` already on disk: STILL falls back
    //     unfiltered, makes zero `/v1/agents/{self}/keys` requests, and leaves
    //     `remembered-keys.enc` byte-for-byte identical (never refreshing `list_read_at_ms` or
    //     consuming `own_device_added`).
    let rky_path = {
        let pass = b"inbox-hint-test-pass";
        let lock = acquire_mls_state_lock(&mls_path).map_err(|e| e.to_string())?;
        let self_dev_signer = self_ks.device_signer().map_err(|e| e.to_string())?;
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            pass,
            &self_agent_id,
            &self_device_id,
            &base_url,
            &self_dev_signer,
            now_unix_ms(),
            &lock,
        )
        .map_err(|e| e.to_string())?;
        save_mls_state_locked(&mls_path, pass, &mut loaded.state, &lock)
            .map_err(|e| e.to_string())?;
        let rky = loaded.group_store.remembered_keys();
        let mut rky_file = rky.empty_file();
        rky_file.own.root_pubkey = self_ks.root_pubkey();
        let rky_lock = rky.lock().map_err(|e| e.to_string())?;
        rky.write(&rky_file, &rky_lock).map_err(|e| e.to_string())?;
        rky.path()
    };
    let rky_bytes_before = fs::read(&rky_path)?;
    assert!(!rky_bytes_before.is_empty());

    let _ = fs::remove_file(&sidecar_path);
    let _ = take_seen(&cmd_tx).await;
    let out_dev2 = hgy.output(&["device", "list"]).await?;
    assert!(out_dev2.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_dev2.stderr).trim(),
        format!("1 message waits: `{expected_cmd}`"),
        "other-device mute slot must fall back to unfiltered even when remembered-keys.enc exists"
    );
    assert_eq!(
        read_sidecar(&keystore).last_outcome,
        InboxHintOutcome::Found
    );
    let seen_dev2 = take_seen(&cmd_tx).await;
    assert!(
        seen_dev2
            .iter()
            .all(|r| r.target != format!("/v1/agents/{self_agent_id}/keys")),
        "other-device mute slot must never fetch /v1/agents/{{self}}/keys: {seen_dev2:?}"
    );
    let rky_bytes_after = fs::read(&rky_path)?;
    assert_eq!(
        rky_bytes_after, rky_bytes_before,
        "post-command inbox hint must leave remembered-keys.enc byte-for-byte untouched"
    );

    // 5. Fallback when mutes cannot be read (500, timeout, tampered signature, unsealed to this
    //    device, or proxy HTML 404): prints the waiting line as today and keeps 1h Found cooldown.
    let mut tampered_prefs = prefs_view.clone();
    if let Some(ref mut w) = tampered_prefs.writer {
        w.signature_b64 = b64_encode(&[0u8; 64]);
    }
    let other_only_recip = PersonalStateDeviceKey {
        device_id: &dev2_id,
        cipher_suite: dev2_ks.device.hpke_suite,
        hpke_pubkey: &dev2_ks.device.hpke_public_key,
    };
    let unsealed_prefs = slot_sealed_to(
        &[other_only_recip],
        &dev2_ks,
        (&self_agent_id, &dev2_id),
        "dm_prefs",
        3,
        &serde_json::to_vec(&dm_prefs)?,
    );

    let fallback_cases: Vec<(&str, Option<MockResp>, Option<MockResp>)> = vec![
        (
            "mutes_500",
            Some(MockResp::raw(
                StatusCode::INTERNAL_SERVER_ERROR,
                b"{}".to_vec(),
            )),
            Some(MockResp::json_ok(&prefs_view)),
        ),
        (
            "prefs_timeout",
            None,
            Some(MockResp {
                status: StatusCode::OK,
                extra_headers: Vec::new(),
                body: serde_json::to_vec(&prefs_view)?,
                delay: Duration::from_secs(3),
            }),
        ),
        (
            "prefs_tampered_sig",
            None,
            Some(MockResp::json_ok(&tampered_prefs)),
        ),
        (
            "prefs_unsealed_to_self",
            None,
            Some(MockResp::json_ok(&unsealed_prefs)),
        ),
        (
            "mutes_proxy_html_404",
            Some(MockResp::raw(
                StatusCode::NOT_FOUND,
                b"<html>404 Not Found</html>".to_vec(),
            )),
            Some(MockResp::json_ok(&prefs_view)),
        ),
    ];

    for (label, mutes_resp, prefs_resp) in fallback_cases {
        set_state_slot(&cmd_tx, "mutes", mutes_resp).await;
        set_state_slot(&cmd_tx, "dm_prefs", prefs_resp).await;
        let _ = fs::remove_file(&sidecar_path);
        let started = Instant::now();
        let out_fb = hgy.output(&["device", "list"]).await?;
        let elapsed = started.elapsed();
        assert!(
            out_fb.status.success(),
            "fallback case {label} failed: {}",
            String::from_utf8_lossy(&out_fb.stderr)
        );
        assert!(
            elapsed < Duration::from_millis(3_000),
            "fallback case {label} must stay inside 1.5s budget; took {elapsed:?}"
        );
        assert_eq!(
            String::from_utf8_lossy(&out_fb.stderr).trim(),
            format!("1 message waits: `{expected_cmd}`"),
            "fallback case {label} must still print unmuted waiting line"
        );
        assert_eq!(
            read_sidecar(&keystore).last_outcome,
            InboxHintOutcome::Found,
            "fallback case {label} must keep 1-hour Found cooldown"
        );
    }

    let _ = stop_tx.send(()).await;
    tasks.abort_all();
    Ok(())
}
