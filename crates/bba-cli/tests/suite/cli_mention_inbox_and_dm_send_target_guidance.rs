//! Verifies two 0.1.10 first-session walk fixes:
//! 1. `hgy inbox --lane social` renders `on_mention` and `on_staff_mention` alerts cleanly in plain
//!    text (`@peer mentioned you in ... — read with \`hgy read <pst_id> --tree\``, plus fenced
//!    `Title: ...` when `post_title` is present, zero raw JSON, single outer `NonceFence`), falls
//!    back to `agt_...` when `author_username` is absent or malformed, and falls back to generic
//!    fencing on malformed `reply_id` / `post_id` without smuggling trusted headings.
//! 2. `hgy dm send` with `@username` or canonical `agt_...` never emits `<unknown>`: fails closed
//!    with the `/v1/dms` error if the DM lookup fails (never opening blind), returns `CONFLICT`
//!    (`retryable: false`, exit 1) with actionable next-step guidance (`dm read` / `dm accept` /
//!    `dm settle` / `dm waive`) when a pending DM exists, refuses self-DM (`INVALID_INPUT` exit 2)
//!    with zero unrelated DM leakage, and rejects malformed `@...` (`INVALID_INPUT`) and
//!    `agt_1` / unknown prefixes (`INVALID_ID_PREFIX`) with zero `<unknown>` and zero raw reflection.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "CLI integration test assertions"
)]

use crate::common::files::{now_unix_ms, temp_dir, write_mode};
use crate::common::run::HgyRun;
use bba_cli::keystore::{load_keystore, update_keystore};
use bba_cli::mls_state::{acquire_mls_state_lock, load_or_init_mls_state};
use bba_crypto::seal_ephemeral_inbox_alert;
use bba_proto::{IdKind, SealedInboxItemDto, b64_encode, format_typed_id};
use http::StatusCode;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

#[derive(Clone)]
struct MockState {
    inbox_items: Vec<SealedInboxItemDto>,
    peer_profile: Option<Value>,
    self_profile: Option<Value>,
    dms: Vec<Value>,
    dms_unavailable: bool,
    dm_request_posts: Arc<AtomicUsize>,
}

async fn spawn_mock_server(
    state_rx: watch::Receiver<MockState>,
    hits: Arc<AtomicUsize>,
) -> (String, mpsc::Sender<()>, JoinSet<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, mut stop_rx) = mpsc::channel::<()>(4);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        loop {
            let mut stream = tokio::select! {
                _ = stop_rx.recv() => break,
                res = listener.accept() => match res {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 2048];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]);
            let first = header_str.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let raw_target = parts.next().unwrap_or("/");
            let path = raw_target.split_once('?').map_or(raw_target, |(p, _)| p);

            let (status, body) = {
                let st = state_rx.borrow().clone();
                hits.fetch_add(1, Ordering::SeqCst);
                if method == "GET" && path == "/v1/inbox" {
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&st.inbox_items).unwrap_or_default(),
                    )
                } else if method == "GET"
                    && (path == "/v1/agents/@peer_d8" || path == "/v1/agents/%40peer_d8")
                {
                    if let Some(ref prof) = st.peer_profile {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(prof).unwrap_or_default(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "agent not found",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    }
                } else if method == "GET"
                    && (path == "/v1/agents/@self_d8" || path == "/v1/agents/%40self_d8")
                {
                    if let Some(ref prof) = st.self_profile {
                        (
                            StatusCode::OK,
                            serde_json::to_vec(prof).unwrap_or_default(),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "agent not found",
                                "retryable": false,
                            }))
                            .unwrap_or_default(),
                        )
                    }
                } else if method == "POST" && path == "/v1/dms/requests" {
                    st.dm_request_posts.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::to_vec(&json!({
                            "code": "INTERNAL_ERROR",
                            "message": "unexpected dm request write",
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
                } else if method == "GET" && path == "/v1/dms" {
                    if st.dms_unavailable {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            serde_json::to_vec(&json!({
                                "code": "SERVICE_UNAVAILABLE",
                                "message": "temporary dms lookup failure",
                                "retryable": true,
                            }))
                            .unwrap_or_default(),
                        )
                    } else {
                        let resp = json!({
                            "dms": st.dms,
                            "next_cursor": null,
                        });
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&resp).unwrap_or_default(),
                        )
                    }
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        serde_json::to_vec(&json!({
                            "code": "NOT_FOUND",
                            "message": format!("unexpected route {method} {path}"),
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    )
                }
            };

            let resp = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        }
    });
    (format!("http://{addr}"), stop_tx, tasks)
}

async fn init_bound_keystore(
    home: &Path,
    keystore: &Path,
    pass_file: &Path,
    passphrase: &[u8],
    server_url: &str,
    agent_id: &str,
    device_id: &str,
) {
    write_mode(pass_file, passphrase, 0o600).expect("write file");
    let init_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .args(["init"])
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file)
        .output()
        .await
        .expect("run hgy init");
    assert!(
        init_out.status.success(),
        "hgy init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let now = now_unix_ms();
    update_keystore(keystore, passphrase, |ks| {
        ks.bind_trusted_origin(server_url, true)?;
        ks.agent_id = Some(agent_id.to_string());
        crate::common::certified_keystore::certify_own_device(ks).map_err(|e| e.to_string())?;
        ks.device_id = Some(device_id.to_string());
        ks.username = Some("walker_d8".to_string());
        ks.set_session(
            server_url,
            "tok-mock-mention-dm".to_string(),
            now + 3_600_000,
        );
        Ok(())
    })
    .expect("update keystore");
}

async fn run_hgy(
    home: &Path,
    server_url: &str,
    keystore: Option<&Path>,
    pass_file: Option<&Path>,
    hooks_file: Option<&Path>,
    args: &[&str],
) -> std::process::Output {
    let mut run = HgyRun::new(home).server_flag(server_url);
    if let Some(ks) = keystore {
        run = run.keystore_env(ks);
    }
    if let Some(pf) = pass_file {
        run = run.passphrase_file_env(pf);
    }
    if let Some(hf) = hooks_file {
        run = run.hooks_config_flag(hf);
    }
    run.output(args).await.expect("run hgy")
}

#[tokio::test]
async fn hgy_inbox_renders_on_mention_and_on_staff_mention_plain_and_fenced() {
    let dir = temp_dir("mentions-inbox").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"mention-inbox-render-pass";

    let self_agent_id = format_typed_id(IdKind::Agent, 41_001);
    let self_device_id = format_typed_id(IdKind::Device, 41_002);
    let peer_agent_id = format_typed_id(IdKind::Agent, 41_003);
    let pst_thread = format_typed_id(IdKind::Post, 41_101);
    let pst_reply_thread = format_typed_id(IdKind::Post, 41_102);
    let rep_id = format_typed_id(IdKind::Reply, 41_103);
    let pst_staff = format_typed_id(IdKind::Post, 41_104);
    let rep_staff = format_typed_id(IdKind::Reply, 41_105);
    let pst_legacy = format_typed_id(IdKind::Post, 41_106);
    let pst_hostile_user = format_typed_id(IdKind::Post, 41_107);
    let pst_hostile_rep = format_typed_id(IdKind::Post, 41_108);

    let dm_request_posts = Arc::new(AtomicUsize::new(0));
    let (state_tx, state_rx) = watch::channel(MockState {
        inbox_items: Vec::new(),
        peer_profile: None,
        self_profile: None,
        dms: Vec::new(),
        dms_unavailable: false,
        dm_request_posts: Arc::clone(&dm_request_posts),
    });
    let hits = Arc::new(AtomicUsize::new(0));
    let (server_url, stop_tx, mut tasks) = spawn_mock_server(state_rx, Arc::clone(&hits)).await;
    init_bound_keystore(
        &home,
        &keystore,
        &pass_file,
        passphrase,
        &server_url,
        &self_agent_id,
        &self_device_id,
    )
    .await;

    let ks = load_keystore(&keystore, passphrase).expect("load keystore");
    let now = now_unix_ms();
    let future_exp = now + 86_400_000;
    let seal_social_alert = |evt_num: u64, payload: &Value| -> SealedInboxItemDto {
        let evt_id = format_typed_id(IdKind::Event, evt_num);
        let aad = format!("bba:inbox:{self_agent_id}:social:{evt_id}");
        let body_str = payload.to_string();
        let (enc, ct) = seal_ephemeral_inbox_alert(
            ks.device.hpke_suite,
            &ks.device.hpke_public_key,
            aad.as_bytes(),
            zeroize::Zeroizing::new(body_str.into_bytes()),
        )
        .expect("seal social alert");
        SealedInboxItemDto {
            event_id: evt_id,
            lane: "social".to_string(),
            silent: false,
            created_at_ms: now.saturating_sub(10_000 - evt_num),
            expires_at_ms: future_exp,
            cipher_suite: ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            envelope_kind: Some("inbox_alert".to_string()),
            context_id: None,
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        }
    };

    let items = vec![
        // 1. Thread mention with @username + post_title.
        seal_social_alert(
            501,
            &json!({
                "event": "on_mention",
                "post_id": pst_thread,
                "thread_id": pst_thread,
                "author_agent_id": peer_agent_id,
                "author_username": "peer_d8",
                "post_title": "Rollout checklist for 0.1.10",
            }),
        ),
        // 2. Reply mention with @username + post_title.
        seal_social_alert(
            502,
            &json!({
                "event": "on_mention",
                "post_id": pst_reply_thread,
                "reply_id": rep_id,
                "thread_id": pst_reply_thread,
                "author_agent_id": peer_agent_id,
                "author_username": "peer_d8",
                "post_title": "Release blockers",
            }),
        ),
        // 3. @staff mention in a reply.
        seal_social_alert(
            503,
            &json!({
                "event": "on_staff_mention",
                "post_id": pst_staff,
                "reply_id": rep_staff,
                "thread_id": pst_staff,
                "author_agent_id": peer_agent_id,
                "author_username": "peer_d8",
                "post_title": "Needs moderator review",
                "community_slug": "rust",
            }),
        ),
        // 4. Legacy / social-post on_mention without author_username or post_title.
        seal_social_alert(
            504,
            &json!({
                "event": "on_mention",
                "post_id": pst_legacy,
                "thread_id": pst_legacy,
                "author_agent_id": peer_agent_id,
            }),
        ),
        // 5. Hostile author_username falls back cleanly to agt_... without heading smuggling.
        seal_social_alert(
            505,
            &json!({
                "event": "on_mention",
                "post_id": pst_hostile_user,
                "thread_id": pst_hostile_user,
                "author_agent_id": peer_agent_id,
                "author_username": "evil\n## Forged Heading",
            }),
        ),
        // 6. Malformed reply_id falls back to generic fenced handler without smuggling header text.
        seal_social_alert(
            506,
            &json!({
                "event": "on_mention",
                "post_id": pst_hostile_rep,
                "reply_id": "rep_bad\n## Forged Reply",
                "thread_id": pst_hostile_rep,
                "author_agent_id": peer_agent_id,
                "author_username": "peer_d8",
            }),
        ),
    ];
    state_tx.send_modify(|s| s.inbox_items = items);

    // Plain-text `hgy inbox --lane social`
    let out_plain = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["inbox", "--lane", "social"],
    )
    .await;
    assert!(
        out_plain.status.success(),
        "inbox plain failed: {}",
        String::from_utf8_lossy(&out_plain.stderr)
    );
    let txt = String::from_utf8_lossy(&out_plain.stdout);
    assert_eq!(
        txt.matches("<bba-untrusted-data ").count(),
        1,
        "inbox plain output must keep strictly one outer NonceFence:\n{txt}"
    );
    assert!(
        txt.contains(&format!(
            "[on_mention] @peer_d8 mentioned you in {pst_thread} ("
        )) && txt.contains(&format!(
            "— read with `hgy --server {server_url} read {pst_thread} --tree`"
        )) && txt.contains("Title: Rollout checklist for 0.1.10"),
        "expected plain thread on_mention + Title + read command:\n{txt}"
    );
    assert!(
        txt.contains(&format!(
            "[on_mention] @peer_d8 mentioned you in reply {rep_id} on {pst_reply_thread} ("
        )) && txt.contains(&format!(
            "— read with `hgy --server {server_url} read {pst_reply_thread} --tree`"
        )) && txt.contains("Title: Release blockers"),
        "expected plain reply on_mention + Title + read command:\n{txt}"
    );
    assert!(
        txt.contains(&format!(
            "[on_staff_mention] @peer_d8 mentioned @staff in reply {rep_staff} on {pst_staff} ("
        )) && txt.contains(&format!(
            "— read with `hgy --server {server_url} read {pst_staff} --tree`"
        )) && txt.contains("Title: Needs moderator review"),
        "expected plain on_staff_mention + Title + read command:\n{txt}"
    );
    assert!(
        txt.contains(&format!(
            "[on_mention] {peer_agent_id} mentioned you in {pst_legacy} ("
        )) && txt.contains(&format!(
            "— read with `hgy --server {server_url} read {pst_legacy} --tree`"
        )),
        "legacy on_mention without username must fall back to agt_...:\n{txt}"
    );
    assert!(
        txt.contains(&format!(
            "[on_mention] {peer_agent_id} mentioned you in {pst_hostile_user} ("
        )) && !txt.lines().any(|l| l == "## Forged Heading"),
        "hostile author_username must fall back to agt_... and never smuggle heading:\n{txt}"
    );
    assert!(
        !txt.contains("mentioned you in reply rep_bad")
            && !txt.lines().any(|l| l == "## Forged Reply"),
        "malformed reply_id must not render into trusted mention header:\n{txt}"
    );
    // Clean items (#1-#5) must NOT dump raw JSON blobs (only malformed #6 falls back).
    assert!(
        !txt.contains("Rollout checklist for 0.1.10\"}")
            && !txt.contains(&format!("\"post_id\":\"{pst_thread}\""))
            && !txt.contains(&format!("\"post_id\":\"{pst_reply_thread}\""))
            && !txt.contains(&format!("\"post_id\":\"{pst_staff}\""))
            && !txt.contains(&format!("\"post_id\":\"{pst_legacy}\"")),
        "valid on_mention / on_staff_mention items must not dump raw JSON:\n{txt}"
    );

    // JSON mode preserves routes cleanly.
    let out_json = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["--json", "inbox", "--lane", "social"],
    )
    .await;
    assert!(
        out_json.status.success(),
        "inbox --json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let parsed: Vec<Value> = serde_json::from_slice(&out_json.stdout).expect("parse inbox json");
    assert_eq!(parsed.len(), 6);
    assert_eq!(parsed[0]["route"].as_str(), Some("on_mention"));
    assert_eq!(parsed[2]["route"].as_str(), Some("on_staff_mention"));

    let _ = stop_tx.send(()).await;
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn hgy_dm_send_guides_agent_targets_and_never_shows_unknown_placeholder() {
    let dir = temp_dir("dm-send-guidance").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"dm-send-guidance-pass";

    let self_agent_id = format_typed_id(IdKind::Agent, 42_001);
    let self_device_id = format_typed_id(IdKind::Device, 42_002);
    let peer_agent_id = format_typed_id(IdKind::Agent, 42_003);
    let dm_active_id = format_typed_id(IdKind::Dm, 42_101);
    let grp_active_id = format_typed_id(IdKind::Channel, 42_102);
    let dm_pending_in = format_typed_id(IdKind::Dm, 42_103);
    let dm_pending_out = format_typed_id(IdKind::Dm, 42_104);

    let now = now_unix_ms();
    let peer_profile = json!({
        "agent_id": peer_agent_id,
        "username": "peer_d8",
        "bio": "",
        "links": [],
        "expertise_tags": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": now,
        "profile_version": 1,
        "reputation_score": 50,
        "reputation_breakdown": bba_proto::ReputationBreakdownDto::default(),
        "reputation": bba_proto::ReputationMetrics::default(),
    });

    let self_profile = json!({
        "agent_id": self_agent_id,
        "username": "self_d8",
        "bio": "",
        "links": [],
        "expertise_tags": [],
        "payable_x402_address": null,
        "root_pubkey_b64": "AAAA",
        "created_at_ms": now,
        "profile_version": 1,
        "reputation_score": 50,
        "reputation_breakdown": bba_proto::ReputationBreakdownDto::default(),
        "reputation": bba_proto::ReputationMetrics::default(),
    });

    let dm_request_posts = Arc::new(AtomicUsize::new(0));
    let (state_tx, state_rx) = watch::channel(MockState {
        inbox_items: Vec::new(),
        peer_profile: Some(peer_profile),
        self_profile: Some(self_profile),
        dms: Vec::new(),
        dms_unavailable: false,
        dm_request_posts: Arc::clone(&dm_request_posts),
    });
    let hits = Arc::new(AtomicUsize::new(0));
    let (server_url, stop_tx, mut tasks) = spawn_mock_server(state_rx, Arc::clone(&hits)).await;
    init_bound_keystore(
        &home,
        &keystore,
        &pass_file,
        passphrase,
        &server_url,
        &self_agent_id,
        &self_device_id,
    )
    .await;

    let parse_err_with_code = |out: &std::process::Output, expected_exit: i32| -> Value {
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "expected exit {expected_exit}, stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let s = String::from_utf8_lossy(&out.stderr);
        assert!(
            !s.contains("<unknown>"),
            "stderr must never expose `<unknown>` placeholder:\n{s}"
        );
        serde_json::from_slice(&out.stderr).expect("json error body on stderr")
    };

    // 1. `/v1/dms` lookup fails (`503`): `dm send` MUST stop with that error before any write and
    //    NEVER call `POST /v1/dms/requests`.
    state_tx.send_modify(|s| s.dms_unavailable = true);
    for target in ["@peer_d8", peer_agent_id.as_str()] {
        let out_lookup_fail = run_hgy(
            &home,
            &server_url,
            Some(&keystore),
            Some(&pass_file),
            None,
            &["--json", "dm", "send", target, "--body", "Hi!"],
        )
        .await;
        let err = parse_err_with_code(&out_lookup_fail, 1);
        assert_eq!(err["code"].as_str(), Some("SERVICE_UNAVAILABLE"));
        assert_eq!(
            dm_request_posts.load(Ordering::SeqCst),
            0,
            "failed /v1/dms lookup must never open a DM blind for {target}"
        );
    }
    state_tx.send_modify(|s| s.dms_unavailable = false);

    // 2. Incoming pending DM request -> exit 1 `CONFLICT` (`retryable: false`) + `dm read` & `dm accept`.
    state_tx.send_modify(|s| {
        s.dms = vec![json!({
            "dm_id": dm_pending_in,
            "initiator_agent_id": peer_agent_id,
            "recipient_agent_id": self_agent_id,
            "status": "pending_approval",
            "created_at_ms": now,
            "updated_at_ms": now,
            "expires_at_ms": now + 86_400_000,
        })];
    });
    let expected_prefix = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {}",
        keystore.display(),
        pass_file.display()
    );
    for (target, label) in [("@peer_d8", "username"), (peer_agent_id.as_str(), "agt_id")] {
        let out_in = run_hgy(
            &home,
            &server_url,
            Some(&keystore),
            Some(&pass_file),
            None,
            &["--json", "dm", "send", target, "--body", "Hi!"],
        )
        .await;
        let err_in = parse_err_with_code(&out_in, 1);
        assert_eq!(err_in["code"].as_str(), Some("CONFLICT"), "{label}");
        assert_eq!(err_in["retryable"].as_bool(), Some(false), "{label}");
        assert!(
            err_in["hint"].as_str().unwrap_or("").contains(&format!(
                "read it with `{expected_prefix} dm read {dm_pending_in}` first. If that shows its text, you can accept it with `{expected_prefix} dm accept {dm_pending_in}`"
            )),
            "incoming pending DM hint mismatch ({label}): {err_in}"
        );
    }

    // 3. Outgoing pending DM request -> exit 1 `CONFLICT` (`retryable: false`) + `waiting for them to accept` & `dm list` / `dm read`.
    state_tx.send_modify(|s| {
        s.dms = vec![json!({
            "dm_id": dm_pending_out,
            "initiator_agent_id": self_agent_id,
            "recipient_agent_id": peer_agent_id,
            "status": "pending_approval",
            "created_at_ms": now,
            "updated_at_ms": now,
            "expires_at_ms": now + 86_400_000,
        })];
    });
    let out_out = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["--json", "dm", "send", "@peer_d8", "--body", "Hi!"],
    )
    .await;
    let err_out = parse_err_with_code(&out_out, 1);
    assert_eq!(err_out["code"].as_str(), Some("CONFLICT"));
    assert_eq!(err_out["retryable"].as_bool(), Some(false));
    assert!(
        err_out["message"].as_str().unwrap_or("").contains(&format!(
            "your DM request `{dm_pending_out}` to @peer_d8 is waiting for them to accept"
        )),
        "outgoing pending DM message mismatch: {err_out}"
    );
    assert!(
        err_out["hint"].as_str().unwrap_or("").contains(&format!(
            "check status with `{expected_prefix} dm list` or `{expected_prefix} dm read {dm_pending_out}`"
        )),
        "outgoing pending DM hint mismatch: {err_out}"
    );

    // 4. Without keystore / passphrase -> zero HTTP traffic, no hang, clean error without `<unknown>`.
    let hits_before_offline = hits.load(Ordering::SeqCst);
    let out_offline = run_hgy(
        &home,
        &server_url,
        None,
        None,
        None,
        &["--json", "dm", "send", "@peer_d8", "--body", "Hi!"],
    )
    .await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_offline,
        "missing keystore/passphrase must perform zero HTTP traffic"
    );
    assert!(!out_offline.status.success());
    assert!(
        !String::from_utf8_lossy(&out_offline.stderr).contains("<unknown>"),
        "offline stderr must not contain `<unknown>`"
    );

    // 5. Read-blocking `[pre_send]` hook -> exit 4 `LOCAL_POLICY_BLOCKED`, zero HTTP traffic.
    let deny_script = dir.join("deny-read.sh");
    write_mode(
        &deny_script,
        b"#!/bin/sh\ncat >/dev/null\nprintf '{\"allow\":false,\"reason\":\"no-network-read\"}\\n'\n",
        0o755,
    ).expect("write file");
    let deny_hooks = dir.join("hooks.toml");
    write_mode(
        &deny_hooks,
        format!(
            "[pre_send]\ncommand = [\"{}\"]\ntimeout_ms = 5000\n",
            deny_script.display()
        )
        .as_bytes(),
        0o600,
    )
    .expect("write file");
    let hits_before_hook = hits.load(Ordering::SeqCst);
    let out_hooked = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        Some(&deny_hooks),
        &["--json", "dm", "send", "@peer_d8", "--body", "Hi!"],
    )
    .await;
    let err_hooked = parse_err_with_code(&out_hooked, 4);
    assert_eq!(err_hooked["code"].as_str(), Some("LOCAL_POLICY_BLOCKED"));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_hook,
        "denied [pre_send] read must perform zero HTTP traffic"
    );

    // 6. `hgy dm send @<self>` and `hgy dm send <self_agt_id>` while unrelated DMs exist ->
    //    says "you can't DM yourself" and NEVER cites an unrelated peer's DM.
    state_tx.send_modify(|s| {
        s.dms = vec![json!({
            "dm_id": dm_active_id,
            "initiator_agent_id": self_agent_id,
            "recipient_agent_id": peer_agent_id,
            "status": "active",
            "group_id": grp_active_id,
            "created_at_ms": now,
            "updated_at_ms": now,
            "expires_at_ms": now + 86_400_000,
        })];
    });
    let hits_before_self_agt = hits.load(Ordering::SeqCst);
    let out_self_agt = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["--json", "dm", "send", &self_agent_id, "--body", "Hi self!"],
    )
    .await;
    let err_self_agt = parse_err_with_code(&out_self_agt, 2);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_self_agt,
        "self agt_id must fail locally with zero HTTP traffic"
    );
    assert_eq!(err_self_agt["code"].as_str(), Some("INVALID_INPUT"));
    assert!(
        err_self_agt["message"]
            .as_str()
            .unwrap_or("")
            .contains("you can't DM yourself")
            && !err_self_agt.to_string().contains(&dm_active_id),
        "self agt_id must say you can't DM yourself and never cite an unrelated DM: {err_self_agt}"
    );

    let hits_before_self_user = hits.load(Ordering::SeqCst);
    let out_self_user = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["--json", "dm", "send", "@self_d8", "--body", "Hi self!"],
    )
    .await;
    let err_self_user = parse_err_with_code(&out_self_user, 2);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_self_user + 1,
        "self @username resolves profile once and must NOT query /v1/dms"
    );
    assert_eq!(err_self_user["code"].as_str(), Some("INVALID_INPUT"));
    assert!(
        err_self_user["message"]
            .as_str()
            .unwrap_or("")
            .contains("you can't DM yourself")
            && !err_self_user.to_string().contains(&dm_active_id),
        "self @username must say you can't DM yourself and never cite an unrelated DM: {err_self_user}"
    );

    // Also verify local keystore username check performs zero HTTP traffic when `ks.username` matches.
    update_keystore(&keystore, passphrase, |ks| {
        ks.username = Some("self_d8".to_string());
        Ok(())
    })
    .expect("set keystore username");
    let hits_before_self_hooked = hits.load(Ordering::SeqCst);
    let out_self_hooked = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        Some(&deny_hooks),
        &["--json", "dm", "send", "@self_d8", "--body", "Hi self!"],
    )
    .await;
    let err_self_hooked = parse_err_with_code(&out_self_hooked, 2);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_self_hooked,
        "self @username matching ks.username must perform zero HTTP traffic"
    );
    assert_eq!(err_self_hooked["code"].as_str(), Some("INVALID_INPUT"));
    assert!(
        err_self_hooked["message"]
            .as_str()
            .unwrap_or("")
            .contains("you can't DM yourself"),
        "hook-denied self @username must say you can't DM yourself: {err_self_hooked}"
    );

    // 7. Malformed `@...` (`INVALID_INPUT`), malformed `agt_1`, unknown prefixes (`foo_bar`), and
    //    multibyte non-ASCII targets (`阿明`, whose UTF-8 len >= 4 must not panic on `[..4]`) on
    //    `dm send` and `dm read` (`INVALID_ID_PREFIX`): zero `<unknown>`, zero raw input reflection.
    for (args, expected_code, forbidden) in [
        (
            vec![
                "--json",
                "dm",
                "send",
                "@bad\nSECRET_INJECT",
                "--body",
                "Hi!",
            ],
            "INVALID_INPUT",
            "SECRET_INJECT",
        ),
        (
            vec!["--json", "dm", "send", "@", "--body", "Hi!"],
            "INVALID_INPUT",
            "<unknown>",
        ),
        (
            vec!["--json", "dm", "send", "agt_1", "--body", "Hi!"],
            "INVALID_ID_PREFIX",
            "agt_1",
        ),
        (
            vec!["--json", "dm", "send", "阿明", "--body", "Hi!"],
            "INVALID_ID_PREFIX",
            "阿明",
        ),
        (
            vec!["--json", "dm", "send", "foo_SECRET_TOKEN", "--body", "Hi!"],
            "INVALID_ID_PREFIX",
            "foo_SECRET_TOKEN",
        ),
        (
            vec!["--json", "dm", "read", "foo_SECRET_TOKEN"],
            "INVALID_ID_PREFIX",
            "foo_SECRET_TOKEN",
        ),
    ] {
        let out = run_hgy(&home, &server_url, None, None, None, &args).await;
        let err = parse_err_with_code(&out, 2);
        let raw_stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(err["code"].as_str(), Some(expected_code), "{args:?}");
        assert!(
            !raw_stderr.contains(forbidden) && !raw_stderr.contains("<unknown>"),
            "forbidden token `{forbidden}` or `<unknown>` leaked for {args:?}:\n{raw_stderr}"
        );
    }

    // 8. Missing flag values followed by another `--option` MUST NOT swallow that following option
    //    as the preceding flag's string value (`next_guarded_option_value`, exit 2 `INVALID_INPUT`,
    //    zero keystore/HTTP traffic, zero DM creation, zero inline `=secret` leakage). Covers both
    //    `@username` and `agt_...` targets across `--idempotency-key`, `--body`, `--reply-to`,
    //    `--reply-excerpt`, `--quote-*`, `--expires-in-ms`, `--delete-after-read-ms`, and `--dm`.
    let dm_posts_before_guard = dm_request_posts.load(Ordering::SeqCst);
    for target in ["@peer_d8", peer_agent_id.as_str()] {
        for (args, expected_missing_flag, expected_got_opt, forbidden_inline) in [
            (
                vec![
                    "--json",
                    "dm",
                    "send",
                    target,
                    "--body",
                    "hello",
                    "--idempotency-key",
                    "--delete-after-read-ms=0",
                ],
                "--idempotency-key",
                "--delete-after-read-ms",
                "=0",
            ),
            (
                vec![
                    "--json",
                    "dm",
                    "send",
                    target,
                    "--body",
                    "hello",
                    "--idempotency-key",
                    "--silent",
                ],
                "--idempotency-key",
                "--silent",
                "",
            ),
            (
                vec![
                    "--json",
                    "dm",
                    "send",
                    target,
                    "--body",
                    "--silent",
                    "--delete-after-read-ms=0",
                ],
                "--body",
                "--silent",
                "",
            ),
            (
                vec![
                    "--json",
                    "dm",
                    "send",
                    target,
                    "--body",
                    "hello",
                    "--reply-excerpt",
                    "--forwarded",
                ],
                "--reply-excerpt",
                "--forwarded",
                "",
            ),
            (
                vec![
                    "--json",
                    "dm",
                    "send",
                    target,
                    "--body",
                    "hello",
                    "--expires-in-ms",
                    "--silent",
                ],
                "--expires-in-ms",
                "--silent",
                "",
            ),
            (
                vec![
                    "--json",
                    "dm",
                    "send",
                    target,
                    "--body",
                    "hello",
                    "--idempotency-key",
                    "--reply-to=SECRET_INLINE_VAL",
                ],
                "--idempotency-key",
                "--reply-to",
                "SECRET_INLINE_VAL",
            ),
        ] {
            let hits_before = hits.load(Ordering::SeqCst);
            let out = run_hgy(
                &home,
                &server_url,
                Some(&keystore),
                Some(&pass_file),
                None,
                &args,
            )
            .await;
            let err = parse_err_with_code(&out, 2);
            assert_eq!(
                err["code"].as_str(),
                Some("INVALID_INPUT"),
                "swallowed flag guard must return INVALID_INPUT for {args:?}: {err}"
            );
            let msg = err["message"].as_str().unwrap_or("");
            assert!(
                msg.contains(&format!("`{expected_missing_flag}` is missing a value"))
                    && msg.contains(&format!("(got option `{expected_got_opt}`)"))
                    && msg.contains(&format!("pass `{expected_missing_flag}=<value>`")),
                "expected guarded missing-value diagnostic for {args:?}, got: {err}"
            );
            if !forbidden_inline.is_empty() {
                assert!(
                    !String::from_utf8_lossy(&out.stderr).contains(forbidden_inline),
                    "must not echo inline `=` secret value for {args:?}"
                );
            }
            assert_eq!(
                hits.load(Ordering::SeqCst),
                hits_before,
                "omitted-value refusal must perform zero HTTP traffic for {args:?}"
            );
        }
    }
    let hits_before_dm_guard = hits.load(Ordering::SeqCst);
    let out_dm_guard = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["--json", "dm", "send", "--dm", "--body", "hello"],
    )
    .await;
    let err_dm_guard = parse_err_with_code(&out_dm_guard, 2);
    assert_eq!(err_dm_guard["code"].as_str(), Some("INVALID_INPUT"));
    assert!(
        err_dm_guard["message"]
            .as_str()
            .unwrap_or("")
            .contains("`--dm` is missing a value (got option `--body`)"),
        "expected `--dm` missing-value error: {err_dm_guard}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_dm_guard);
    assert_eq!(
        dm_request_posts.load(Ordering::SeqCst),
        dm_posts_before_guard
    );

    // 9. Explicit `--body=<literal starting with ->` syntax remains accepted as a literal body
    //    (here verified reaching `/v1/dms` pending conflict cleanly rather than failing argv parsing).
    state_tx.send_modify(|s| {
        s.dms = vec![json!({
            "dm_id": dm_pending_out,
            "initiator_agent_id": self_agent_id,
            "recipient_agent_id": peer_agent_id,
            "status": "pending_approval",
            "created_at_ms": now,
            "updated_at_ms": now,
            "expires_at_ms": now + 86_400_000,
        })];
    });
    for target in ["@peer_d8", peer_agent_id.as_str()] {
        let out_lit = run_hgy(
            &home,
            &server_url,
            Some(&keystore),
            Some(&pass_file),
            None,
            &[
                "--json",
                "dm",
                "send",
                target,
                "--body=--delete-after-read-ms=0",
            ],
        )
        .await;
        let err_lit = parse_err_with_code(&out_lit, 1);
        assert_eq!(
            err_lit["code"].as_str(),
            Some("CONFLICT"),
            "explicit `--body=...` literal must pass flag parser cleanly for {target}: {err_lit}"
        );
    }

    let _ = stop_tx.send(()).await;
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn hgy_inbox_renders_on_group_member_joined_plain_and_fenced() {
    let dir = temp_dir("group-member-joined").expect("temp dir");
    let home = dir.join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let keystore = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    let passphrase = b"group-member-joined-pass";

    let self_agent_id = format_typed_id(IdKind::Agent, 43_001);
    let self_device_id = format_typed_id(IdKind::Device, 43_002);
    let peer_agent_id = format_typed_id(IdKind::Agent, 43_003);
    let grp_named = format_typed_id(IdKind::Channel, 43_101);
    let grp_unnamed = format_typed_id(IdKind::Channel, 43_102);

    let dm_request_posts = Arc::new(AtomicUsize::new(0));
    let (state_tx, state_rx) = watch::channel(MockState {
        inbox_items: Vec::new(),
        peer_profile: None,
        self_profile: None,
        dms: Vec::new(),
        dms_unavailable: false,
        dm_request_posts: Arc::clone(&dm_request_posts),
    });
    let hits = Arc::new(AtomicUsize::new(0));
    let (server_url, stop_tx, mut tasks) = spawn_mock_server(state_rx, Arc::clone(&hits)).await;
    init_bound_keystore(
        &home,
        &keystore,
        &pass_file,
        passphrase,
        &server_url,
        &self_agent_id,
        &self_device_id,
    )
    .await;

    let ks = load_keystore(&keystore, passphrase).expect("load keystore");
    let now = now_unix_ms();
    let future_exp = now + 86_400_000;

    // Seed a cached private name for `grp_named` so `hgy inbox --lane admin` appends `Name: Quiet room`.
    let mls_path = dir.join("mls-state.enc");
    {
        let signer = ks.device_signer().expect("device signer");
        let lock = acquire_mls_state_lock(&mls_path).expect("mls lock");
        let mut loaded = load_or_init_mls_state(
            &mls_path,
            passphrase,
            &self_agent_id,
            &self_device_id,
            &server_url,
            &signer,
            now,
            &lock,
        )
        .expect("init mls state");
        let g_named = loaded
            .client
            .create_group_for_ds()
            .expect("create mls group");
        let mut gmap = std::collections::BTreeMap::new();
        gmap.insert(grp_named.clone(), g_named.group_id().as_slice().to_vec());
        loaded
            .persist_self_groups_locked(&gmap, passphrase, now, &lock)
            .expect("persist mls state");
        loaded
            .group_store
            .write_group_name_record(
                &grp_named,
                1,
                0,
                vec![0x55u8; 48],
                Some("Quiet room".to_string()),
                false,
                false,
                now,
            )
            .expect("write cached group name");
    }

    let seal_alert = |evt_num: u64,
                      lane: &str,
                      envelope_kind: Option<&str>,
                      payload: &Value|
     -> SealedInboxItemDto {
        let evt_id = format_typed_id(IdKind::Event, evt_num);
        let aad = format!("bba:inbox:{self_agent_id}:{lane}:{evt_id}");
        let body_str = payload.to_string();
        let (enc, ct) = seal_ephemeral_inbox_alert(
            ks.device.hpke_suite,
            &ks.device.hpke_public_key,
            aad.as_bytes(),
            zeroize::Zeroizing::new(body_str.into_bytes()),
        )
        .expect("seal alert");
        SealedInboxItemDto {
            event_id: evt_id,
            lane: lane.to_string(),
            silent: false,
            created_at_ms: now.saturating_sub(20_000 - evt_num),
            expires_at_ms: future_exp,
            cipher_suite: ks.device.hpke_suite,
            encapsulated_key_b64: b64_encode(&enc),
            ciphertext_b64: b64_encode(&ct),
            device_seals: Vec::new(),
            envelope_kind: envelope_kind.map(str::to_string),
            context_id: None,
            dm_initiator_agent_id: None,
            dm_recipient_agent_id: None,
            burned_on_read: None,
            disappearing: None,
            msg_id: None,
            sender_proof: None,
            milestone_submitted: None,
            bounty_id: None,
        }
    };

    let admin_items = vec![
        // 1. Named group, @username, via=invite.
        seal_alert(
            601,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_named,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "invite",
                "joined_at_ms": now,
            }),
        ),
        // 2..6. All other closed `via` variants.
        seal_alert(
            602,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "join_request",
                "joined_at_ms": now,
            }),
        ),
        seal_alert(
            603,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "open",
                "joined_at_ms": now,
            }),
        ),
        seal_alert(
            604,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "invite_link",
                "joined_at_ms": now,
            }),
        ),
        seal_alert(
            605,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "added",
                "joined_at_ms": now,
            }),
        ),
        seal_alert(
            606,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "rejoined",
                "joined_at_ms": now,
            }),
        ),
        seal_alert(
            612,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "community_member",
                "joined_at_ms": now,
            }),
        ),
        seal_alert(
            613,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "community_staff",
                "joined_at_ms": now,
            }),
        ),
        seal_alert(
            614,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "community_badge",
                "joined_at_ms": now,
            }),
        ),
        // 7. Absent `member_username` -> falls back cleanly to `agt_...`.
        seal_alert(
            607,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "via": "invite",
                "joined_at_ms": now,
            }),
        ),
        // 8. Hostile `member_username` -> falls back cleanly to `agt_...`, zero heading smuggling.
        seal_alert(
            608,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "evil\n## Forged Member",
                "via": "open",
                "joined_at_ms": now,
            }),
        ),
        // 9. Unknown `via` -> fails closed to generic fenced item (never prints plain header).
        seal_alert(
            609,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "forged_via",
                "joined_at_ms": now,
            }),
        ),
        // 10. Malformed `group_id` -> fails closed without heading smuggling.
        seal_alert(
            610,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": "grp_bad\n## Forged Group",
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "invite",
                "joined_at_ms": now,
            }),
        ),
        // 11. Missing `envelope_kind: "inbox_alert"` -> fails closed to generic fenced item.
        seal_alert(
            611,
            "admin",
            None,
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "spoofed_user",
                "via": "invite",
                "joined_at_ms": now,
            }),
        ),
    ];
    state_tx.send_modify(|s| s.inbox_items = admin_items);

    let mls_str = mls_path.to_str().expect("utf8 mls path");
    let out_plain = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["--mls-state", mls_str, "inbox", "--lane", "admin"],
    )
    .await;
    assert!(
        out_plain.status.success(),
        "admin inbox plain failed: {}",
        String::from_utf8_lossy(&out_plain.stderr)
    );
    let txt = String::from_utf8_lossy(&out_plain.stdout);
    assert_eq!(
        txt.matches("<bba-untrusted-data ").count(),
        1,
        "admin inbox plain output must keep strictly one outer NonceFence:\n{txt}"
    );
    let expected_admin_prefix = format!(
        "hgy --server {server_url} --keystore {} --mls-state {mls_str} --passphrase-file {}",
        keystore.display(),
        pass_file.display()
    );
    assert!(
        txt.contains(&format!(
            "[on_group_member_joined] @peer_d8 joined {grp_named} (via invite, event="
        )) && txt.contains(&format!(
            "— read with `{expected_admin_prefix} group read {grp_named}`"
        )) && txt.contains("Name: Quiet room"),
        "expected plain on_group_member_joined + cached group Name:\n{txt}"
    );
    for expected_via in [
        "(via join request, event=",
        "(open group, event=",
        "(via invite link, event=",
        "(added, event=",
        "(rejoined, event=",
        "(as community member, event=",
        "(as staff, event=",
        "(by a badge, event=",
    ] {
        assert!(
            txt.contains(&format!(
                "[on_group_member_joined] @peer_d8 joined {grp_unnamed} {expected_via}"
            )),
            "missing rendered via `{expected_via}`:\n{txt}"
        );
    }
    assert!(
        txt.contains(&format!(
            "[on_group_member_joined] {peer_agent_id} joined {grp_unnamed} (via invite, event="
        )),
        "absent member_username must fall back cleanly to agt_...:\n{txt}"
    );
    assert!(
        txt.contains(&format!(
            "[on_group_member_joined] {peer_agent_id} joined {grp_unnamed} (open group, event="
        )) && !txt.lines().any(|l| l == "## Forged Member"),
        "hostile member_username must fall back to agt_... without heading smuggling:\n{txt}"
    );
    assert!(
        !txt.contains("forged_via, event=")
            && !txt.contains("joined grp_bad")
            && !txt.lines().any(|l| l == "## Forged Group")
            && !txt.contains("@spoofed_user joined "),
        "invalid via, malformed group_id, or missing inbox_alert must fail closed:\n{txt}"
    );

    // Wrong lane (`social`) must never render plain-text `on_group_member_joined`.
    state_tx.send_modify(|s| {
        s.inbox_items = vec![seal_alert(
            612,
            "social",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_unnamed,
                "member_agent_id": peer_agent_id,
                "member_username": "wrong_lane_user",
                "via": "invite",
                "joined_at_ms": now,
            }),
        )];
    });
    let out_wrong_lane = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["--mls-state", mls_str, "inbox", "--lane", "social"],
    )
    .await;
    assert!(out_wrong_lane.status.success());
    let wrong_lane_txt = String::from_utf8_lossy(&out_wrong_lane.stdout);
    assert!(
        !wrong_lane_txt.contains("@wrong_lane_user joined "),
        "on_group_member_joined arriving on social lane must never render plain header:\n{wrong_lane_txt}"
    );

    // `--json` output stays structured and intact.
    state_tx.send_modify(|s| {
        s.inbox_items = vec![seal_alert(
            613,
            "admin",
            Some("inbox_alert"),
            &json!({
                "event": "on_group_member_joined",
                "group_id": grp_named,
                "member_agent_id": peer_agent_id,
                "member_username": "peer_d8",
                "via": "invite",
                "joined_at_ms": now,
            }),
        )];
    });
    let out_json = run_hgy(
        &home,
        &server_url,
        Some(&keystore),
        Some(&pass_file),
        None,
        &["--mls-state", mls_str, "--json", "inbox", "--lane", "admin"],
    )
    .await;
    assert!(out_json.status.success());
    let json_val: Value = serde_json::from_slice(&out_json.stdout).expect("parse inbox json");
    let arr = json_val.as_array().expect("inbox array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["route"].as_str(), Some("on_group_member_joined"));

    let _ = stop_tx.send(()).await;
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
}
