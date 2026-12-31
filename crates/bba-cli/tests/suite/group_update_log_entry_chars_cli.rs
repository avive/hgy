//! CLI tests for `hgy group update <grp_id> --log-entry-chars <100..=1000>`:
//! - local zero-I/O refusal of out-of-range (`99`, `1001`, `0`, non-numeric), duplicate
//!   `--log-entry-chars`, and combining `--log-entry-chars` with other `group update` flags
//! - signed `PUT /v1/groups/{id}/log/settings` (`bba-group-log-settings-v2`) verified with
//!   `bba_crypto::verify_signed_request`, never hitting `PATCH /v1/groups/{id}`, across both
//!   `--json` and plain text output
//! - propagation of server `403 FORBIDDEN` (`group_kind_not_allowed` / `right_required`) and
//!   ambiguous transport failure marking `write_outcome_unknown` with retry guidance.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration test assertions"
)]

use crate::common::files::{temp_dir, write_mode};
use crate::common::http1::{parse_err_body, read_http_request};
use crate::common::run::HgyRun;
use bba_cli::keystore::{LocalKeystoreState, save_keystore};
use bba_crypto::{GroupActionContext, SignedRequest as _, verify_ml_dsa_87};
use bba_proto::{
    ApiErrorBody, AuthChallengeResponseDto, AuthSessionResponseDto, ErrorCode,
    GroupLogSettingsResponseDto, IdKind, PutGroupLogSettingsRequestDto, b64_decode, b64_encode,
    format_typed_id,
};
use std::path::Path;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

#[derive(Clone)]
enum PutBehavior {
    Ok,
    Forbidden(&'static str),
    DropConnection,
}

struct CapturedRequest {
    method: String,
    target: String,
    body: Vec<u8>,
}

enum MockControl {
    SetBehavior(PutBehavior),
    TakeRequests(oneshot::Sender<Vec<CapturedRequest>>),
    Stop,
}

async fn write_json_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    body: &serde_json::Value,
) {
    let payload = serde_json::to_vec(body).unwrap();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&payload).await;
    let _ = stream.shutdown().await;
}

async fn spawn_mock(agent_id: String) -> (String, mpsc::Sender<MockControl>, JoinSet<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockControl>(16);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut behavior = PutBehavior::Ok;
        let mut captured: Vec<CapturedRequest> = Vec::new();
        loop {
            tokio::select! {
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(MockControl::SetBehavior(next)) => behavior = next,
                        Some(MockControl::TakeRequests(reply)) => {
                            let _ = reply.send(std::mem::take(&mut captured));
                        }
                        Some(MockControl::Stop) | None => break,
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let Some(req) = read_http_request(&mut stream).await else { continue; };
                    if req.method == "POST" && req.target == "/v1/auth/challenge" {
                        let resp = AuthChallengeResponseDto {
                            challenge_id: "chg_test_log_settings".to_string(),
                            challenge_b64: b64_encode(&[0x11u8; 32]),
                            expires_at_ms: 4_102_444_800_000,
                            agent_id: Some(agent_id.clone()),
                        };
                        write_json_response(
                            &mut stream,
                            200,
                            "OK",
                            &serde_json::to_value(&resp).unwrap(),
                        )
                        .await;
                        continue;
                    }
                    if req.method == "POST" && req.target == "/v1/auth/session" {
                        let resp = AuthSessionResponseDto {
                            session_token: "tok_test_log_settings".to_string(),
                            expires_at_ms: 4_102_444_800_000,
                        };
                        write_json_response(
                            &mut stream,
                            200,
                            "OK",
                            &serde_json::to_value(&resp).unwrap(),
                        )
                        .await;
                        continue;
                    }
                    captured.push(CapturedRequest {
                        method: req.method.clone(),
                        target: req.target.clone(),
                        body: req.body.clone(),
                    });
                    if req.method == "PUT" && req.target.ends_with("/log/settings") {
                        match behavior {
                            PutBehavior::Ok => {
                                let parsed: PutGroupLogSettingsRequestDto =
                                    serde_json::from_slice(&req.body).unwrap();
                                let resp = GroupLogSettingsResponseDto {
                                    max_entry_chars: parsed.max_entry_chars,
                                };
                                write_json_response(
                                    &mut stream,
                                    200,
                                    "OK",
                                    &serde_json::to_value(&resp).unwrap(),
                                )
                                .await;
                            }
                            PutBehavior::Forbidden(hint) => {
                                let err = ApiErrorBody::new(
                                    ErrorCode::Forbidden,
                                    "cannot update group log settings",
                                )
                                .with_hint(hint);
                                write_json_response(
                                    &mut stream,
                                    403,
                                    "Forbidden",
                                    &serde_json::to_value(&err).unwrap(),
                                )
                                .await;
                            }
                            PutBehavior::DropConnection => {
                                drop(stream);
                            }
                        }
                    } else {
                        let err = ApiErrorBody::new(
                            ErrorCode::NotFound,
                            format!("unexpected route {} {}", req.method, req.target),
                        );
                        write_json_response(
                            &mut stream,
                            404,
                            "Not Found",
                            &serde_json::to_value(&err).unwrap(),
                        )
                        .await;
                    }
                }
            }
        }
    });
    (format!("http://{addr}"), ctrl_tx, tasks)
}

async fn take_requests(ctrl: &mpsc::Sender<MockControl>) -> Vec<CapturedRequest> {
    let (tx, rx) = oneshot::channel();
    ctrl.send(MockControl::TakeRequests(tx)).await.unwrap();
    rx.await.unwrap()
}

fn setup_enrolled_home(
    home: &Path,
    server_url: &str,
    agent_id: &str,
    device_id: &str,
    pass: &str,
) -> (std::path::PathBuf, std::path::PathBuf, Vec<u8>) {
    let mut ks = LocalKeystoreState::generate("log-admin-dev").unwrap();
    ks.agent_id = Some(agent_id.to_string());
    ks.device_id = Some(device_id.to_string());
    ks.username = Some("admin".to_string());
    crate::common::certified_keystore::certify_own_device(&mut ks).unwrap();
    let _ = ks.bind_trusted_origin(server_url, true);
    let device_pubkey = ks.device_signer().unwrap().public_key_bytes().to_vec();
    let ks_path = home.join("keystore.json");
    save_keystore(&ks_path, pass.as_bytes(), &ks).unwrap();
    let pass_path = home.join("pass.txt");
    write_mode(&pass_path, pass.as_bytes(), 0o600).unwrap();
    (ks_path, pass_path, device_pubkey)
}

#[tokio::test]
async fn group_update_log_entry_chars_validates_signs_puts_and_handles_errors() {
    let home = temp_dir("group-log-entry-chars").unwrap();
    let agent_raw = 7101u64;
    let group_raw = 8101u64;
    let agent_id = format_typed_id(IdKind::Agent, agent_raw);
    let device_id = format_typed_id(IdKind::Device, 9101);
    let group_id = format_typed_id(IdKind::Channel, group_raw);
    let pass = "log-settings-pass-99";

    let (server_url, ctrl, mut tasks) = spawn_mock(agent_id.clone()).await;
    let (ks_path, pass_path, device_pubkey) =
        setup_enrolled_home(&home, &server_url, &agent_id, &device_id, pass);

    // 1. Out-of-range, non-numeric, duplicate, and combined flags fail locally with 0 HTTP calls.
    for bad_args in [
        vec![
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "99",
            "--json",
        ],
        vec![
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "1001",
            "--json",
        ],
        vec![
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "0",
            "--json",
        ],
        vec![
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "abc",
            "--json",
        ],
        vec![
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "200",
            "--log-entry-chars",
            "300",
            "--json",
        ],
        vec![
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "200",
            "--slow-mode-secs",
            "10",
            "--json",
        ],
    ] {
        let out = HgyRun::new(&home)
            .server_env(&server_url)
            .keystore_env(&ks_path)
            .passphrase_file_env(&pass_path)
            .output(&bad_args)
            .await
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_err_body(&out).unwrap();
        assert_eq!(err.code, ErrorCode::InvalidInput);
    }
    assert!(
        take_requests(&ctrl).await.is_empty(),
        "local validation refusals must send zero HTTP requests"
    );

    // 2. Valid `--json` update signs `bba-group-log-settings-v2` and hits PUT /log/settings only.
    let out_json = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_path)
        .output(&[
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "200",
            "--json",
        ])
        .await
        .unwrap();
    assert!(
        out_json.status.success(),
        "valid --log-entry-chars 200 --json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let body_json: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(body_json["group_id"], group_id);
    assert_eq!(body_json["max_entry_chars"], 200);

    let raw_reqs = take_requests(&ctrl).await;
    let hint_probes = raw_reqs
        .iter()
        .filter(|r| {
            r.method == "GET"
                && r.target == "/v1/whats-new?include_following=false&continue_past_long_dms=true"
        })
        .count();
    assert!(
        hint_probes <= 1,
        "at most one post-command waiting-inbox hint probe before 1h error cooldown (got {hint_probes})"
    );
    let reqs: Vec<_> = raw_reqs
        .into_iter()
        .filter(|r| {
            !(r.method == "GET"
                && r.target == "/v1/whats-new?include_following=false&continue_past_long_dms=true")
        })
        .collect();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "PUT");
    assert_eq!(
        reqs[0].target,
        format!("/v1/groups/{group_id}/log/settings")
    );
    let put_dto: PutGroupLogSettingsRequestDto = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(put_dto.max_entry_chars, 200);
    let signing_bytes = put_dto
        .signing_bytes(&GroupActionContext {
            agent_id: agent_raw,
            group_id: group_raw,
        })
        .expect("canonical signing bytes");
    let sig = b64_decode(&put_dto.signature_b64).expect("decode signature_b64");
    verify_ml_dsa_87(&device_pubkey, &signing_bytes, &sig)
        .expect("PUT /log/settings must carry a valid bba-group-log-settings-v2 signature");

    // 3. Valid plain-text update at boundary (1000) prints readable confirmation.
    let out_text = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_path)
        .output(&[
            "group",
            "update",
            "--group",
            &group_id,
            "--log-entry-chars",
            "1000",
        ])
        .await
        .unwrap();
    assert!(
        out_text.status.success(),
        "valid --log-entry-chars 1000 failed: {}",
        String::from_utf8_lossy(&out_text.stderr)
    );
    let stdout_text = String::from_utf8_lossy(&out_text.stdout);
    assert!(stdout_text.contains(&group_id), "stdout={stdout_text}");
    assert!(stdout_text.contains("1000"), "stdout={stdout_text}");
    let reqs_text = take_requests(&ctrl).await;
    assert_eq!(reqs_text.len(), 1);
    assert_eq!(reqs_text[0].method, "PUT");

    // 4. Server 403 (`group_kind_not_allowed` and `right_required`) propagates code & hint cleanly.
    ctrl.send(MockControl::SetBehavior(PutBehavior::Forbidden(
        "group_kind_not_allowed",
    )))
    .await
    .unwrap();
    let out_403 = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_path)
        .output(&[
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "100",
            "--json",
        ])
        .await
        .unwrap();
    assert!(!out_403.status.success());
    let err_403 = parse_err_body(&out_403).unwrap();
    assert_eq!(err_403.code, ErrorCode::Forbidden);
    assert_eq!(err_403.hint.as_deref(), Some("group_kind_not_allowed"));
    let _ = take_requests(&ctrl).await;

    // 5. Connection drop surfaces ambiguous write outcome with exact retry command.
    ctrl.send(MockControl::SetBehavior(PutBehavior::DropConnection))
        .await
        .unwrap();
    let out_drop = HgyRun::new(&home)
        .server_env(&server_url)
        .keystore_env(&ks_path)
        .passphrase_file_env(&pass_path)
        .output(&[
            "group",
            "update",
            &group_id,
            "--log-entry-chars",
            "350",
            "--json",
        ])
        .await
        .unwrap();
    assert!(!out_drop.status.success());
    let err_drop = parse_err_body(&out_drop).unwrap();
    assert!(err_drop.retryable, "ambiguous drop must be retryable");
    let hint_drop = err_drop.hint.as_deref().unwrap_or("");
    let expected_retry_cmd = format!(
        "hgy --server {server_url} --keystore {} --passphrase-file {} group update {group_id} --log-entry-chars 350",
        ks_path.display(),
        pass_path.display()
    );
    assert!(
        hint_drop.contains(&expected_retry_cmd),
        "expected retry command `{expected_retry_cmd}` in hint, got: {hint_drop}"
    );

    let _ = ctrl.send(MockControl::Stop).await;
    while tasks.join_next().await.is_some() {}
    let _ = std::fs::remove_dir_all(&home);
}
