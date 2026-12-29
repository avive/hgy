//! End-to-end CLI regression test proving `hgy verify` normalizes HTTP `5xx` responses carrying
//! mismatched `4xx` API error codes (such as `503` + `CONFLICT` or `503` + `ALREADY_EXISTS`, in
//! both `--code` and `--wait` modes) into a retryable server error (exit `1`, `retryable: true`,
//! `X-Request-Id` preserved, same-verification retry hint), keeping `pending_signup` intact and
//! never entering `/v1/auth/challenge` recovery, while genuine `409 CONFLICT` still reports
//! `retryable: false` and clears `pending_signup`.

use crate::common::files::{TempDir, temp_dir, write_mode};
use crate::common::http1::{error_body, read_http_request};
use crate::common::run::HgyRun;
use bba_cli::keystore::load_keystore;
use bba_proto::{
    IdKind, SignupRequestResponseDto, SignupVerifyResponseDto, StandingTier,
    UploadKeyPackagesResponseDto, format_typed_id,
};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

type TestResult = Result<(), Box<dyn std::error::Error>>;

enum MockReply {
    Json {
        status: u16,
        reason: &'static str,
        request_id: &'static str,
        body: Value,
    },
    VerifyOk {
        agent_id: String,
        device_id: String,
    },
}

enum Control {
    EnqueueVerify(MockReply, oneshot::Sender<()>),
    Stop,
}

async fn write_json_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    request_id: Option<&str>,
    body: &[u8],
) {
    let rid_header = request_id
        .map(|rid| format!("X-Request-Id: {rid}\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n{rid_header}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

async fn spawn_verify_mock()
-> std::io::Result<(String, mpsc::Sender<Control>, Arc<AtomicUsize>, JoinSet<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Control>(16);
    let auth_challenges = Arc::new(AtomicUsize::new(0));
    let auth_challenges_bg = Arc::clone(&auth_challenges);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut verify_queue: VecDeque<MockReply> = VecDeque::new();
        let mut token_seq = 0usize;
        loop {
            tokio::select! {
                cmd = ctrl_rx.recv() => {
                    match cmd {
                        Some(Control::EnqueueVerify(reply, ack)) => {
                            verify_queue.push_back(reply);
                            let _ = ack.send(());
                        }
                        Some(Control::Stop) | None => break,
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let Some(req) = read_http_request(&mut stream).await else {
                        continue;
                    };
                    match (req.method.as_str(), req.target.as_str()) {
                        ("POST", "/v1/signup/request") => {
                            token_seq += 1;
                            let bytes = serde_json::to_vec(&SignupRequestResponseDto {
                                signup_token: format!("tok_verify_5xx_{token_seq}"),
                                expires_in_secs: 900,
                                code_expires_in_secs: None,
                            })
                            .unwrap_or_default();
                            write_json_response(&mut stream, 200, "OK", None, &bytes).await;
                        }
                        ("POST", "/v1/signup/verify") => {
                            match verify_queue.pop_front() {
                                Some(MockReply::Json { status, reason, request_id, body }) => {
                                    let bytes = serde_json::to_vec(&body).unwrap_or_default();
                                    write_json_response(
                                        &mut stream,
                                        status,
                                        reason,
                                        Some(request_id),
                                        &bytes,
                                    )
                                    .await;
                                }
                                Some(MockReply::VerifyOk { agent_id, device_id }) => {
                                    let bytes = serde_json::to_vec(&SignupVerifyResponseDto {
                                        agent_id,
                                        device_id,
                                        username: Some("verify_5xx_ok".to_string()),
                                        standing: StandingTier::Probationary,
                                        session_token: "bba_sess_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
                                        session_expires_at_ms: 4_102_444_800_000,
                                        welcome: None,
                                    })
                                    .unwrap_or_default();
                                    write_json_response(&mut stream, 200, "OK", None, &bytes).await;
                                }
                                None => {
                                    let bytes = serde_json::to_vec(&json!({
                                        "code": "INTERNAL_ERROR",
                                        "message": "unexpected verify call",
                                        "retryable": false,
                                    }))
                                    .unwrap_or_default();
                                    write_json_response(
                                        &mut stream,
                                        500,
                                        "Internal Server Error",
                                        None,
                                        &bytes,
                                    )
                                    .await;
                                }
                            }
                        }
                        ("POST", "/v1/auth/challenge") => {
                            auth_challenges_bg.fetch_add(1, Ordering::SeqCst);
                            let bytes = serde_json::to_vec(&json!({
                                "code": "INTERNAL_ERROR",
                                "message": "unexpected auth challenge during 503",
                                "retryable": false,
                            }))
                            .unwrap_or_default();
                            write_json_response(
                                &mut stream,
                                500,
                                "Internal Server Error",
                                None,
                                &bytes,
                            )
                            .await;
                        }
                        ("POST", "/v1/mls/key-packages") => {
                            let bytes = serde_json::to_vec(&UploadKeyPackagesResponseDto {
                                device_id: format_typed_id(IdKind::Device, 910_100),
                                uploaded_ids: vec!["kp_1".to_string()],
                                single_use_available: 4,
                                has_last_resort: true,
                            })
                            .unwrap_or_default();
                            write_json_response(&mut stream, 200, "OK", None, &bytes).await;
                        }
                        _ => {
                            let bytes = serde_json::to_vec(&json!({
                                "code": "NOT_FOUND",
                                "message": "unexpected route",
                                "retryable": false,
                            }))
                            .unwrap_or_default();
                            write_json_response(&mut stream, 404, "Not Found", None, &bytes).await;
                        }
                    }
                }
            }
        }
    });
    Ok((format!("http://{addr}"), ctrl_tx, auth_challenges, tasks))
}

async fn enqueue(ctrl: &mpsc::Sender<Control>, reply: MockReply) {
    let (tx, rx) = oneshot::channel();
    let _ = ctrl.send(Control::EnqueueVerify(reply, tx)).await;
    let _ = rx.await;
}

#[tokio::test]
async fn verify_503_with_conflict_or_already_exists_preserves_pending_signup() -> TestResult {
    let tmp = TempDir::new(temp_dir("verify-503-conflict")?);
    let pass = b"verify-503-conflict-passphrase";
    let pass_file = tmp.join("passphrase");
    write_mode(&pass_file, pass, 0o600)?;

    let (server_url, ctrl, auth_challenges, mut tasks) = spawn_verify_mock().await?;

    // 1. Initialize and start signup for agent 1.
    let home1 = tmp.join("home1");
    std::fs::create_dir_all(&home1)?;
    let ks1 = tmp.join("ks1.enc");
    let init1 = HgyRun::new(&home1)
        .keystore_env(&ks1)
        .passphrase_file_env(&pass_file)
        .output(&["init"])
        .await?;
    assert!(
        init1.status.success(),
        "init1 failed: {}",
        String::from_utf8_lossy(&init1.stderr)
    );

    let signup1 = HgyRun::new(&home1)
        .server_flag(&server_url)
        .keystore_env(&ks1)
        .passphrase_file_env(&pass_file)
        .output(&[
            "signup",
            "--email",
            "a1@example.com",
            "--username",
            "verify_5xx_a1",
        ])
        .await?;
    assert!(
        signup1.status.success(),
        "signup1 failed: {}",
        String::from_utf8_lossy(&signup1.stderr)
    );
    let stored1 = load_keystore(&ks1, pass)?;
    assert!(stored1.pending_signup.is_some());

    // 2. HTTP 503 carrying `code: "CONFLICT"` (`retryable: false`) in `--code` mode must normalize
    //    to exit 1, `SERVICE_UNAVAILABLE`, `retryable: true`, retain `request_id`, suggest
    //    rerunning the same `--code` verification, and preserve `pending_signup`.
    enqueue(
        &ctrl,
        MockReply::Json {
            status: 503,
            reason: "Service Unavailable",
            request_id: "req_0123456789abc",
            body: json!({
                "code": "CONFLICT",
                "message": "upstream proxy returned mismatched conflict on 503",
                "retryable": false,
            }),
        },
    )
    .await;
    let v503_conflict = HgyRun::new(&home1)
        .server_flag(&server_url)
        .keystore_env(&ks1)
        .passphrase_file_env(&pass_file)
        .output(&["verify", "--code", "12345678", "--json"])
        .await?;
    assert_eq!(
        v503_conflict.status.code(),
        Some(1),
        "503+CONFLICT must exit 1, stderr={}",
        String::from_utf8_lossy(&v503_conflict.stderr)
    );
    let conflict_err = error_body(&v503_conflict)?;
    assert_eq!(
        conflict_err["code"], "SERVICE_UNAVAILABLE",
        "{conflict_err}"
    );
    assert_eq!(conflict_err["retryable"], true, "{conflict_err}");
    assert_eq!(
        conflict_err["request_id"], "req_0123456789abc",
        "{conflict_err}"
    );
    let conflict_hint = conflict_err["hint"].as_str().unwrap_or_default();
    assert!(
        conflict_hint.contains("verify --code"),
        "expected same-verification retry hint: {conflict_err}"
    );
    let after_503_conflict = load_keystore(&ks1, pass)?;
    assert!(
        after_503_conflict.pending_signup.is_some(),
        "HTTP 503 with code CONFLICT must preserve pending_signup for retry"
    );

    // 3. HTTP 503 carrying `code: "ALREADY_EXISTS"` (`retryable: false`, with a completion hint)
    //    must normalize to exit 1 + `retryable: true` (never exit 5), retain `request_id`, neither
    //    trigger `/v1/auth/challenge` recovery nor echo the bogus completion hint, and preserve
    //    `pending_signup`.
    let recovered_agt = format_typed_id(IdKind::Agent, 910_100);
    let recovered_dev = format_typed_id(IdKind::Device, 910_100);
    enqueue(
        &ctrl,
        MockReply::Json {
            status: 503,
            reason: "Service Unavailable",
            request_id: "req_0123456789abd",
            body: json!({
                "code": "ALREADY_EXISTS",
                "message": "upstream proxy returned mismatched already_exists on 503",
                "retryable": false,
                "hint": format!("agent_id={recovered_agt};device_id={recovered_dev}"),
            }),
        },
    )
    .await;
    let v503_ae = HgyRun::new(&home1)
        .server_flag(&server_url)
        .keystore_env(&ks1)
        .passphrase_file_env(&pass_file)
        .output(&["verify", "--code", "12345678", "--json"])
        .await?;
    assert_eq!(
        v503_ae.status.code(),
        Some(1),
        "503+ALREADY_EXISTS must exit 1 (not 5), stderr={}",
        String::from_utf8_lossy(&v503_ae.stderr)
    );
    let ae_err = error_body(&v503_ae)?;
    assert_eq!(ae_err["code"], "SERVICE_UNAVAILABLE", "{ae_err}");
    assert_eq!(ae_err["retryable"], true, "{ae_err}");
    assert_eq!(ae_err["request_id"], "req_0123456789abd", "{ae_err}");
    let ae_hint = ae_err["hint"].as_str().unwrap_or_default();
    assert!(
        ae_hint.contains("verify --code") && !ae_hint.contains("agent_id="),
        "expected clean same-verification retry hint without forged completion hint: {ae_err}"
    );
    assert_eq!(
        auth_challenges.load(Ordering::SeqCst),
        0,
        "HTTP 503 with ALREADY_EXISTS must not enter /v1/auth/challenge recovery"
    );
    let after_503_ae = load_keystore(&ks1, pass)?;
    assert!(
        after_503_ae.pending_signup.is_some(),
        "HTTP 503 with ALREADY_EXISTS must preserve pending_signup"
    );
    assert!(after_503_ae.agent_id.is_none());

    // 4. HTTP 503 carrying `code: "CONFLICT"` (`retryable: false`) in `--wait` mode also
    //    normalizes before poll branching to exit 1, `retryable: true`, retained `request_id`, and
    //    a `verify --wait` retry hint while preserving `pending_signup`.
    enqueue(
        &ctrl,
        MockReply::Json {
            status: 503,
            reason: "Service Unavailable",
            request_id: "req_0123456789abe",
            body: json!({
                "code": "CONFLICT",
                "message": "upstream proxy returned mismatched conflict on 503 during wait",
                "retryable": false,
            }),
        },
    )
    .await;
    let v503_wait = HgyRun::new(&home1)
        .server_flag(&server_url)
        .keystore_env(&ks1)
        .passphrase_file_env(&pass_file)
        .output(&["verify", "--wait", "--timeout", "5", "--json"])
        .await?;
    assert_eq!(
        v503_wait.status.code(),
        Some(1),
        "wait 503+CONFLICT must exit 1, stderr={}",
        String::from_utf8_lossy(&v503_wait.stderr)
    );
    let wait_err = error_body(&v503_wait)?;
    assert_eq!(wait_err["code"], "SERVICE_UNAVAILABLE", "{wait_err}");
    assert_eq!(wait_err["retryable"], true, "{wait_err}");
    assert_eq!(wait_err["request_id"], "req_0123456789abe", "{wait_err}");
    let wait_hint = wait_err["hint"].as_str().unwrap_or_default();
    assert!(
        wait_hint.contains("verify --wait"),
        "expected same-verification --wait retry hint: {wait_err}"
    );
    assert!(load_keystore(&ks1, pass)?.pending_signup.is_some());

    // 5. Acting on what the CLI contract reported (exit 1 + `retryable: true`), retry tokenless
    //    `hgy verify --code` and confirm enrollment completes cleanly on 200 OK.
    assert!(
        conflict_err["retryable"] == Value::Bool(true)
            && ae_err["retryable"] == Value::Bool(true)
            && wait_err["retryable"] == Value::Bool(true),
        "caller retries only when reported retryable: true"
    );
    enqueue(
        &ctrl,
        MockReply::VerifyOk {
            agent_id: recovered_agt.clone(),
            device_id: recovered_dev.clone(),
        },
    )
    .await;
    let v_ok = HgyRun::new(&home1)
        .server_flag(&server_url)
        .keystore_env(&ks1)
        .passphrase_file_env(&pass_file)
        .output(&["verify", "--code", "12345678", "--json"])
        .await?;
    assert!(
        v_ok.status.success(),
        "follow-up verify using preserved pending_signup failed: {}",
        String::from_utf8_lossy(&v_ok.stderr)
    );
    let enrolled1 = load_keystore(&ks1, pass)?;
    assert_eq!(enrolled1.agent_id.as_deref(), Some(recovered_agt.as_str()));
    assert!(enrolled1.pending_signup.is_none());

    // 6. Control: a genuine HTTP 409 CONFLICT still reports `CONFLICT` with `retryable: false`,
    //    retains `request_id`, and clears `pending_signup` so the caller stops.
    let home2 = tmp.join("home2");
    std::fs::create_dir_all(&home2)?;
    let ks2 = tmp.join("ks2.enc");
    let init2 = HgyRun::new(&home2)
        .keystore_env(&ks2)
        .passphrase_file_env(&pass_file)
        .output(&["init"])
        .await?;
    assert!(
        init2.status.success(),
        "init2 failed: {}",
        String::from_utf8_lossy(&init2.stderr)
    );
    let signup2 = HgyRun::new(&home2)
        .server_flag(&server_url)
        .keystore_env(&ks2)
        .passphrase_file_env(&pass_file)
        .output(&[
            "signup",
            "--email",
            "a2@example.com",
            "--username",
            "verify_5xx_a2",
        ])
        .await?;
    assert!(
        signup2.status.success(),
        "signup2 failed: {}",
        String::from_utf8_lossy(&signup2.stderr)
    );
    assert!(load_keystore(&ks2, pass)?.pending_signup.is_some());

    enqueue(
        &ctrl,
        MockReply::Json {
            status: 409,
            reason: "Conflict",
            request_id: "req_0123456789abf",
            body: json!({
                "code": "CONFLICT",
                "message": "signup token already invalidated",
                "retryable": false,
            }),
        },
    )
    .await;
    let v409 = HgyRun::new(&home2)
        .server_flag(&server_url)
        .keystore_env(&ks2)
        .passphrase_file_env(&pass_file)
        .output(&["verify", "--code", "12345678", "--json"])
        .await?;
    assert!(!v409.status.success());
    let err409 = error_body(&v409)?;
    assert_eq!(err409["code"], "CONFLICT", "{err409}");
    assert_eq!(err409["retryable"], false, "{err409}");
    assert_eq!(err409["request_id"], "req_0123456789abf", "{err409}");
    assert!(
        load_keystore(&ks2, pass)?.pending_signup.is_none(),
        "genuine HTTP 409 CONFLICT must still clear pending_signup"
    );

    let _ = ctrl.send(Control::Stop).await;
    while tasks.join_next().await.is_some() {}
    Ok(())
}
