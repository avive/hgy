//! End-to-end CLI tests for `hgy signup` origin binding:
//! - A failed connect or server rejection on a fresh unenrolled keystore leaves `trusted_origin`
//!   unbound so a follow-up `hgy --server <local> signup` succeeds immediately without extra steps.
//! - Once `POST /v1/signup/request` succeeds, `trusted_origin` is bound before returning.
//! - An explicit `hgy trust-origin` binding on an unenrolled keystore still refuses silent rebind
//!   via `hgy signup` against another origin (`403 FORBIDDEN`, exit `3`), keeping `message` free
//!   of `--force` while attaching a `hint` naming `hgy trust-origin --server <target> --force`.
//! - An enrolled keystore bound to another origin refuses `hgy signup` with neither `message` nor
//!   `hint` suggesting `--force`.

use bba_cli::keystore::{load_keystore, update_keystore};
use bba_crypto::{
    PROTOCOL_VERSION, canonical_signup_verify_bytes, canonical_signup_verify_confirmed_v2_bytes,
    verify_ml_dsa_87,
};
use bba_proto::{
    ApiErrorBody, CipherSuiteId, ErrorCode, IdKind, SignupRequestDto, SignupRequestResponseDto,
    SignupVerifyDto, SignupVerifyResponseDto, StandingTier, UploadKeyPackagesResponseDto,
    WIRE_PROTOCOL_VERSION_V2, b64_decode, format_typed_id,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

fn temp_dir(label: &str) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "bba-signup-origin-test-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
}

fn test_posix_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b'/' | b':' | b'@' | b'%' | b'+' | b',' | b'-'
                )
        })
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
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

async fn run_bba(
    home: &Path,
    server_url: Option<&str>,
    keystore: &Path,
    pass_file: &Path,
    extra_args: &[&str],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hgy"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", keystore)
        .env("HGY_PASSPHRASE_FILE", pass_file);
    if let Some(url) = server_url {
        cmd.arg("--server").arg(url);
    }
    cmd.args(extra_args);
    cmd.output().await
}

fn parse_err_body(out: &Output) -> Result<ApiErrorBody, Box<dyn std::error::Error>> {
    serde_json::from_slice(&out.stderr).map_err(|e| {
        format!(
            "expected structured ApiErrorBody on stderr ({e}), got: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into()
    })
}

enum NextAction {
    Normal,
    Fail503,
    DropResponse,
    CustomToken(String),
    HoldResponse {
        arrived: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
}

enum MockControl {
    SetNextAction(NextAction, oneshot::Sender<()>),
    ClearCount(oneshot::Sender<()>),
    Count(oneshot::Sender<usize>),
    Stop,
}

async fn spawn_signup_mock() -> std::io::Result<(String, mpsc::Sender<MockControl>, JoinSet<()>)> {
    spawn_signup_mock_on("127.0.0.1:0").await
}

async fn spawn_signup_mock_on(
    bind_addr: &str,
) -> std::io::Result<(String, mpsc::Sender<MockControl>, JoinSet<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let addr = listener.local_addr()?;
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<MockControl>(16);
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut next_action = NextAction::Normal;
        let mut req_count = 0usize;
        let mut token_seq = 0usize;
        let mut pending_signup: Option<(String, Vec<u8>)> = None;
        loop {
            let mut stream = tokio::select! {
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(MockControl::SetNextAction(action, ack)) => {
                        next_action = action;
                        let _ = ack.send(());
                        continue;
                    }
                    Some(MockControl::ClearCount(ack)) => {
                        req_count = 0;
                        let _ = ack.send(());
                        continue;
                    }
                    Some(MockControl::Count(reply)) => {
                        let _ = reply.send(req_count);
                        continue;
                    }
                    Some(MockControl::Stop) | None => break,
                },
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            let mut buf = Vec::with_capacity(8192);
            let mut tmp = [0u8; 4096];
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
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_str.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let mut content_len = 0usize;
            for line in lines {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let body_start = header_end + 4;
            let mut body_ok = true;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => {
                        body_ok = false;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            if !body_ok {
                continue;
            }
            let body_slice = &buf[body_start..body_start + content_len];
            req_count += 1;

            let action = std::mem::replace(&mut next_action, NextAction::Normal);
            let (status, resp_body) = if method == "POST" && target == "/v1/signup/request" {
                match action {
                    NextAction::DropResponse => {
                        let _ = stream.shutdown().await;
                        continue;
                    }
                    NextAction::Fail503 => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        serde_json::to_vec(&json!({
                            "code": "SERVICE_UNAVAILABLE",
                            "message": "temporary signup outage",
                            "retryable": true,
                        }))
                        .unwrap_or_default(),
                    ),
                    NextAction::CustomToken(custom_tok) => (
                        StatusCode::OK,
                        serde_json::to_vec(&SignupRequestResponseDto {
                            signup_token: custom_tok,
                            expires_in_secs: 900,
                        })
                        .unwrap_or_default(),
                    ),
                    NextAction::HoldResponse { arrived, release } => {
                        let _ = arrived.send(());
                        let _ = release.await;
                        match serde_json::from_slice::<SignupRequestDto>(body_slice) {
                            Ok(_dto) => {
                                token_seq += 1;
                                (
                                    StatusCode::OK,
                                    serde_json::to_vec(&SignupRequestResponseDto {
                                        signup_token: format!("tok_signup_ok_{token_seq}"),
                                        expires_in_secs: 900,
                                    })
                                    .unwrap_or_default(),
                                )
                            }
                            Err(e) => (
                                StatusCode::BAD_REQUEST,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_INPUT",
                                    "message": e.to_string(),
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            ),
                        }
                    }
                    NextAction::Normal => {
                        match serde_json::from_slice::<SignupRequestDto>(body_slice) {
                            Ok(dto) => {
                                token_seq += 1;
                                let tok = format!("tok_signup_ok_{token_seq}");
                                if let Ok(pk) = b64_decode(&dto.device_signing_pubkey_b64) {
                                    pending_signup = Some((tok.clone(), pk));
                                }
                                (
                                    StatusCode::OK,
                                    serde_json::to_vec(&SignupRequestResponseDto {
                                        signup_token: tok,
                                        expires_in_secs: 900,
                                    })
                                    .unwrap_or_default(),
                                )
                            }
                            Err(e) => (
                                StatusCode::BAD_REQUEST,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_INPUT",
                                    "message": e.to_string(),
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            ),
                        }
                    }
                }
            } else if method == "POST" && target == "/v1/signup/verify" {
                match serde_json::from_slice::<SignupVerifyDto>(body_slice) {
                    Ok(dto) => {
                        let sig_ok = pending_signup
                            .as_ref()
                            .filter(|(expected_tok, _)| *expected_tok == dto.signup_token)
                            .and_then(|(_, pk)| {
                                let sig = b64_decode(&dto.device_signature_b64).ok()?;
                                let code = dto.verification_code.as_deref()?;
                                let canonical = canonical_signup_verify_bytes(
                                    PROTOCOL_VERSION,
                                    CipherSuiteId::MlDsa87,
                                    &dto.signup_token,
                                    code,
                                );
                                verify_ml_dsa_87(pk, &canonical, &sig).ok()
                            })
                            .is_some();
                        if sig_ok {
                            (
                                StatusCode::OK,
                                serde_json::to_vec(&SignupVerifyResponseDto {
                                    agent_id: format_typed_id(IdKind::Agent, 730_100),
                                    device_id: format_typed_id(IdKind::Device, 830_100),
                                    username: Some("signup_ok_a".to_string()),
                                    standing: StandingTier::Probationary,
                                    session_token: "bba_sess_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
                                    session_expires_at_ms: 4_102_444_800_000,
                                    welcome: None,
                                })
                                .unwrap_or_default(),
                            )
                        } else {
                            (
                                StatusCode::UNAUTHORIZED,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_SIGNATURE",
                                    "message": "signup verify token or signature mismatch",
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            )
                        }
                    }
                    Err(e) => (
                        StatusCode::BAD_REQUEST,
                        serde_json::to_vec(&json!({
                            "code": "INVALID_INPUT",
                            "message": e.to_string(),
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    ),
                }
            } else if method == "POST" && target == "/v1/mls/key-packages" {
                (
                    StatusCode::OK,
                    serde_json::to_vec(&UploadKeyPackagesResponseDto {
                        device_id: format_typed_id(IdKind::Device, 830_100),
                        uploaded_ids: vec!["kp_1".to_string()],
                        single_use_available: 4,
                        has_last_resort: true,
                    })
                    .unwrap_or_default(),
                )
            } else {
                (
                    StatusCode::NOT_FOUND,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": "unexpected mock route",
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                )
            };

            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{addr}"), ctrl_tx, tasks))
}

async fn mock_count(tx: &mpsc::Sender<MockControl>) -> Result<usize, Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::Count(reply_tx))
        .await
        .map_err(|_| "send count control")?;
    reply_rx.await.map_err(|_| "receive count".into())
}

async fn mock_clear_count(
    tx: &mpsc::Sender<MockControl>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::ClearCount(reply_tx))
        .await
        .map_err(|_| "send clear control")?;
    reply_rx.await.map_err(|_| "receive clear ack".into())
}

async fn mock_set_next_action(
    tx: &mpsc::Sender<MockControl>,
    action: NextAction,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(MockControl::SetNextAction(action, reply_tx))
        .await
        .map_err(|_| "send next_action control")?;
    reply_rx.await.map_err(|_| "receive next_action ack".into())
}

#[tokio::test]
async fn signup_defers_origin_bind_until_response_and_guards_explicit_rebind()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("guard")?;
    let pass_str = "test-strong-signup-origin-passphrase";
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, format!("{pass_str}\n").as_bytes(), 0o600)?;

    let (mock_url, ctrl_tx, mut srv_tasks) = spawn_signup_mock().await?;

    // Obtain a deterministically unreachable loopback port (zero external network traffic).
    let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_url = format!("http://{}", dead_listener.local_addr()?);
    drop(dead_listener);

    // 1. Fresh unenrolled keystore: connect failure on `hgy signup` MUST leave `trusted_origin`
    //    unbound so the immediate follow-up `hgy --server <local> signup` succeeds with zero
    //    extra commands.
    let ks_a = dir.join("ks_a.json");
    let init_a = run_bba(&dir, None, &ks_a, &pass_file, &["init", "--label", "dev-a"]).await?;
    assert_eq!(init_a.status.code(), Some(0));

    let failed_connect = run_bba(
        &dir,
        Some(&dead_url),
        &ks_a,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-a@example.com",
            "--username",
            "signup_defer_a",
        ],
    )
    .await?;
    assert_eq!(failed_connect.status.code(), Some(1));
    let connect_err = parse_err_body(&failed_connect)?;
    let expected_transport_hint = "a verification code may have been mailed without a saved token; run `hgy signup` again on the same server and use only the newest code";
    assert_eq!(connect_err.code, ErrorCode::ServiceUnavailable);
    assert!(connect_err.retryable);
    assert_eq!(
        connect_err.hint.as_deref(),
        None,
        "pre-request TCP connect failure must not emit a false mail-sent hint: {connect_err:?}"
    );

    // Local pre-request TLS CA misconfiguration (`HGY_TLS_CA_FILE` pointing to a missing file)
    // must likewise never emit a false mail-sent hint.
    let bad_ca_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_CONNECT_RETRIES", "0")
        .env("HGY_TLS_CA_FILE", dir.join("missing-ca.pem"))
        .args([
            "--server",
            &mock_url,
            "--keystore",
            ks_a.to_str().ok_or("utf8 ks_a")?,
            "--passphrase-file",
            pass_file.to_str().ok_or("utf8 pass_file")?,
            "--non-interactive",
            "--json",
            "signup",
            "--email",
            "agent-a@example.com",
            "--username",
            "signup_defer_a",
        ])
        .output()
        .await?;
    assert!(!bad_ca_out.status.success());
    let bad_ca_err = parse_err_body(&bad_ca_out)?;
    assert_eq!(
        bad_ca_err.hint.as_deref(),
        None,
        "local HGY_TLS_CA_FILE failure must not emit a false mail-sent hint: {bad_ca_err:?}"
    );

    let state_after_connect_fail =
        load_keystore(&ks_a, pass_str.as_bytes()).map_err(|e| format!("load ks_a: {e}"))?;
    assert_eq!(
        state_after_connect_fail.effective_trusted_origin(),
        None,
        "connect failure on signup must leave trusted_origin unbound"
    );
    assert!(
        state_after_connect_fail.pending_signup.is_none(),
        "connect failure on signup must leave pending_signup empty"
    );

    // Dropped response after reaching the server leaves trusted_origin unbound and attaches the
    // rerun-signup transport hint (since the mailed code alone cannot resume without the token).
    mock_set_next_action(&ctrl_tx, NextAction::DropResponse).await?;
    let dropped_resp = run_bba(
        &dir,
        Some(&mock_url),
        &ks_a,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-a@example.com",
            "--username",
            "signup_defer_a",
        ],
    )
    .await?;
    assert_eq!(dropped_resp.status.code(), Some(1));
    let dropped_err = parse_err_body(&dropped_resp)?;
    assert_eq!(dropped_err.code, ErrorCode::ServiceUnavailable);
    assert_eq!(dropped_err.hint.as_deref(), Some(expected_transport_hint));
    let state_after_drop = load_keystore(&ks_a, pass_str.as_bytes())
        .map_err(|e| format!("load ks_a after drop: {e}"))?;
    assert_eq!(
        state_after_drop.effective_trusted_origin(),
        None,
        "dropped signup response must leave trusted_origin unbound"
    );
    assert!(
        state_after_drop.pending_signup.is_none(),
        "dropped signup response must leave pending_signup empty"
    );

    // Server 503 rejection on signup must also leave trusted_origin unbound (and NOT attach the
    // transport-only rerun hint since it is a parsed API error).
    mock_set_next_action(&ctrl_tx, NextAction::Fail503).await?;
    let failed_503 = run_bba(
        &dir,
        Some(&mock_url),
        &ks_a,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-a@example.com",
            "--username",
            "signup_defer_a",
        ],
    )
    .await?;
    assert_eq!(failed_503.status.code(), Some(1));
    let state_after_503 = load_keystore(&ks_a, pass_str.as_bytes())
        .map_err(|e| format!("load ks_a after 503: {e}"))?;
    assert_eq!(
        state_after_503.effective_trusted_origin(),
        None,
        "server error on signup must leave trusted_origin unbound"
    );
    assert!(
        state_after_503.pending_signup.is_none(),
        "server error on signup must leave pending_signup empty"
    );

    // Immediate next attempt against the local server succeeds with no `trust-origin` command.
    let ok_signup = run_bba(
        &dir,
        Some(&mock_url),
        &ks_a,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-a@example.com",
            "--username",
            "signup_defer_a",
        ],
    )
    .await?;
    assert_eq!(
        ok_signup.status.code(),
        Some(0),
        "signup after failed connect must succeed without extra commands: {}",
        String::from_utf8_lossy(&ok_signup.stderr)
    );
    let ok_stdout = String::from_utf8_lossy(&ok_signup.stdout);
    assert!(
        ok_stdout.contains(&format!(
            "hgy --server {mock_url} verify --code <8-char-code>"
        )),
        "expected printed verify command with non-default --server: {ok_stdout}"
    );
    let state_after_ok = load_keystore(&ks_a, pass_str.as_bytes())
        .map_err(|e| format!("load ks_a after ok: {e}"))?;
    assert_eq!(
        state_after_ok.effective_trusted_origin(),
        Some(mock_url.as_str()),
        "successful signup must persist trusted_origin before returning"
    );
    let pending_after_ok = state_after_ok
        .pending_signup
        .as_ref()
        .ok_or("successful signup must persist pending_signup in encrypted keystore")?;
    assert_eq!(pending_after_ok.token, "tok_signup_ok_1");
    assert_eq!(pending_after_ok.username, "signup_defer_a");
    assert_eq!(pending_after_ok.origin.as_deref(), Some(mock_url.as_str()));

    // 1b. `hgy verify` accepts `--signup-token` as an ergonomic alias for `--token`, refuses
    //     conflicting `--token` + `--signup-token` pairs locally before any HTTP call, validates
    //     syntax via the alias, and completes ML-DSA-87-signed verification end-to-end.
    mock_clear_count(&ctrl_tx).await?;
    let conflict_verify = run_bba(
        &dir,
        Some(&mock_url),
        &ks_a,
        &pass_file,
        &[
            "verify",
            "--token",
            "tok_signup_ok_1",
            "--signup-token",
            "tok_other",
            "--code",
            "ABCD2345",
        ],
    )
    .await?;
    assert_eq!(conflict_verify.status.code(), Some(2));
    assert_eq!(
        mock_count(&ctrl_tx).await?,
        0,
        "conflicting --token and --signup-token must fail locally with zero HTTP requests"
    );
    let conflict_err = parse_err_body(&conflict_verify)?;
    assert_eq!(conflict_err.code, ErrorCode::InvalidInput);

    let bad_alias_verify = run_bba(
        &dir,
        Some(&mock_url),
        &ks_a,
        &pass_file,
        &[
            "verify",
            "--signup-token",
            "bad token!",
            "--code",
            "ABCD2345",
        ],
    )
    .await?;
    assert_eq!(bad_alias_verify.status.code(), Some(2));
    assert_eq!(
        mock_count(&ctrl_tx).await?,
        0,
        "malformed --signup-token must fail validation locally with zero HTTP requests"
    );

    let ok_verify_alias = run_bba(
        &dir,
        Some(&mock_url),
        &ks_a,
        &pass_file,
        &[
            "verify",
            "--signup-token",
            "tok_signup_ok_1",
            "--code",
            "ABCD2345",
            "--json",
        ],
    )
    .await?;
    assert_eq!(
        ok_verify_alias.status.code(),
        Some(0),
        "hgy verify --signup-token must succeed end-to-end: {}",
        String::from_utf8_lossy(&ok_verify_alias.stderr)
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&ok_verify_alias.stdout)?;
    assert_eq!(verify_json["session_stored"], json!(true));
    assert_eq!(
        verify_json["agent_id"],
        json!(format_typed_id(IdKind::Agent, 730_100))
    );
    let state_after_verify = load_keystore(&ks_a, pass_str.as_bytes())
        .map_err(|e| format!("load ks_a after verify: {e}"))?;
    assert_eq!(
        state_after_verify.agent_id.as_deref(),
        Some(format_typed_id(IdKind::Agent, 730_100).as_str())
    );
    assert!(
        state_after_verify.has_cached_session(),
        "successful verify via --signup-token must persist encrypted session_token"
    );
    assert!(
        state_after_verify.pending_signup.is_none(),
        "successful verify must clear pending_signup"
    );

    // 2. Explicit `hgy trust-origin` on an unenrolled keystore still refuses silent rebind on a
    //    different-origin `hgy signup`, preserving message without `--force` while attaching a
    //    `hint` naming `hgy trust-origin --server <target> --force`.
    let ks_b = dir.join("ks_b.json");
    let init_b = run_bba(&dir, None, &ks_b, &pass_file, &["init", "--label", "dev-b"]).await?;
    assert_eq!(init_b.status.code(), Some(0));

    let bound_other = "http://127.0.0.1:19991";
    let trust_b = run_bba(
        &dir,
        Some(bound_other),
        &ks_b,
        &pass_file,
        &["trust-origin"],
    )
    .await?;
    assert_eq!(trust_b.status.code(), Some(0));

    mock_clear_count(&ctrl_tx).await?;
    let refused_unenrolled = run_bba(
        &dir,
        Some(&mock_url),
        &ks_b,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-b@example.com",
            "--username",
            "signup_rebind_b",
        ],
    )
    .await?;
    assert_eq!(refused_unenrolled.status.code(), Some(3));
    assert_eq!(
        mock_count(&ctrl_tx).await?,
        0,
        "refused cross-origin signup must send zero HTTP requests"
    );
    let err_b = parse_err_body(&refused_unenrolled)?;
    assert_eq!(err_b.code, ErrorCode::Forbidden);
    assert!(
        err_b.message.contains(&format!("--server {bound_other}"))
            && !err_b.message.contains("--force"),
        "message must name bound origin without --force: {}",
        err_b.message
    );
    let expected_rebind_cmd = format!("hgy trust-origin --server {mock_url} --force");
    assert!(
        err_b
            .hint
            .as_deref()
            .is_some_and(|h| h.contains(&expected_rebind_cmd)),
        "unenrolled mismatch hint must name `{expected_rebind_cmd}`, got: {:?}",
        err_b.hint
    );

    // Running the hinted command unblocks signup cleanly.
    let force_rebind = run_bba(
        &dir,
        Some(&mock_url),
        &ks_b,
        &pass_file,
        &["trust-origin", "--force"],
    )
    .await?;
    assert_eq!(force_rebind.status.code(), Some(0));
    let signup_b_ok = run_bba(
        &dir,
        Some(&mock_url),
        &ks_b,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-b@example.com",
            "--username",
            "signup_rebind_b",
        ],
    )
    .await?;
    assert_eq!(signup_b_ok.status.code(), Some(0));

    // 3. Control: enrolled keystore bound to origin A refuses cross-origin `hgy signup` WITHOUT
    //    `--force` in either `message` or `hint`, and sends zero HTTP requests.
    let ks_c = dir.join("ks_c.json");
    let init_c = run_bba(&dir, None, &ks_c, &pass_file, &["init", "--label", "dev-c"]).await?;
    assert_eq!(init_c.status.code(), Some(0));
    let agent_id = format_typed_id(IdKind::Agent, 730_001);
    let dev_id = format_typed_id(IdKind::Device, 830_001);
    let _ = update_keystore(&ks_c, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(bound_other, true)?;
        ks.agent_id = Some(agent_id.clone());
        ks.device_id = Some(dev_id.clone());
        Ok(())
    })
    .map_err(|e| format!("enroll ks_c fixture: {e}"))?;

    mock_clear_count(&ctrl_tx).await?;
    let refused_enrolled = run_bba(
        &dir,
        Some(&mock_url),
        &ks_c,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-c@example.com",
            "--username",
            "signup_enrolled_c",
        ],
    )
    .await?;
    assert_eq!(refused_enrolled.status.code(), Some(3));
    assert_eq!(mock_count(&ctrl_tx).await?, 0);
    let err_c = parse_err_body(&refused_enrolled)?;
    assert_eq!(err_c.code, ErrorCode::Forbidden);
    assert!(
        !err_c.message.contains("--force"),
        "enrolled refusal message must never suggest --force: {}",
        err_c.message
    );
    assert_eq!(
        err_c.hint, None,
        "enrolled refusal must not attach --force hint: {:?}",
        err_c.hint
    );

    // 4. Concurrent enrollment race: if another process finishes enrolling the keystore on another
    //    origin while `POST /v1/signup/request` is in flight, the post-response bind MUST refuse
    //    using the latest locked keystore state and MUST NOT attach a `--force` rebind hint.
    let ks_race = dir.join("ks_race.json");
    let init_race = run_bba(
        &dir,
        None,
        &ks_race,
        &pass_file,
        &["init", "--label", "dev-race"],
    )
    .await?;
    assert_eq!(init_race.status.code(), Some(0));

    let (arrived_tx, arrived_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    mock_set_next_action(
        &ctrl_tx,
        NextAction::HoldResponse {
            arrived: arrived_tx,
            release: release_rx,
        },
    )
    .await?;

    let mut race_child = Command::new(env!("CARGO_BIN_EXE_hgy"));
    race_child
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", &ks_race)
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args([
            "--server",
            &mock_url,
            "signup",
            "--email",
            "agent-race@example.com",
            "--username",
            "signup_race_d",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let spawned = race_child.spawn()?;

    arrived_rx
        .await
        .map_err(|_| "mock did not receive held signup request")?;
    let race_agent = format_typed_id(IdKind::Agent, 730_002);
    let race_dev = format_typed_id(IdKind::Device, 830_002);
    let _ = update_keystore(&ks_race, pass_str.as_bytes(), |ks| {
        ks.bind_trusted_origin(bound_other, true)?;
        ks.agent_id = Some(race_agent.clone());
        ks.device_id = Some(race_dev.clone());
        Ok(())
    })
    .map_err(|e| format!("concurrently enroll ks_race: {e}"))?;
    let _ = release_tx.send(());

    let race_out = spawned.wait_with_output().await?;
    assert_eq!(race_out.status.code(), Some(3));
    let err_race = parse_err_body(&race_out)?;
    assert_eq!(err_race.code, ErrorCode::Forbidden);
    assert!(
        !err_race.message.contains("--force"),
        "concurrently enrolled refusal message must not suggest --force: {}",
        err_race.message
    );
    assert_eq!(
        err_race.hint, None,
        "concurrently enrolled keystore must not receive --force hint from stale snapshot: {:?}",
        err_race.hint
    );

    // 7. `hgy signup --json` omits `signup_token` (keeping it encrypted in `pending_signup` inside
    //    the keystore) while emitting `expires_in_secs` and the exact same `next_command` that
    //    plain-text `hgy signup` prints.
    let fixed_token = "tok_exact_match_777";
    let ks_json = dir.join("ks_json.json");
    let init_json = run_bba(
        &dir,
        None,
        &ks_json,
        &pass_file,
        &["init", "--label", "dev-json"],
    )
    .await?;
    assert_eq!(init_json.status.code(), Some(0));
    mock_set_next_action(&ctrl_tx, NextAction::CustomToken(fixed_token.into())).await?;
    let signup_json_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_json,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-json@example.com",
            "--username",
            "signup_json_e",
            "--json",
        ],
    )
    .await?;
    assert_eq!(signup_json_out.status.code(), Some(0));
    let signup_json_stdout = String::from_utf8_lossy(&signup_json_out.stdout);
    let signup_json_stderr = String::from_utf8_lossy(&signup_json_out.stderr);
    assert!(
        !signup_json_stdout.contains(fixed_token) && !signup_json_stderr.contains(fixed_token),
        "hgy signup --json must not expose signup_token on stdout or stderr: stdout={signup_json_stdout} stderr={signup_json_stderr}"
    );
    let signup_json: serde_json::Value = serde_json::from_slice(&signup_json_out.stdout)?;
    assert!(
        signup_json.get("signup_token").is_none(),
        "hgy signup --json must omit signup_token: {signup_json}"
    );
    assert_eq!(signup_json["expires_in_secs"].as_u64(), Some(900));
    let expected_next = format!("hgy --server {mock_url} verify --code <8-char-code>");
    assert_eq!(
        signup_json["next_command"].as_str(),
        Some(expected_next.as_str()),
        "hgy signup --json must include exact next_command"
    );
    let loaded_json_ks =
        load_keystore(&ks_json, pass_str.as_bytes()).map_err(|e| format!("reload ks_json: {e}"))?;
    assert_eq!(
        loaded_json_ks
            .pending_signup
            .as_ref()
            .map(|p| p.token.as_str()),
        Some(fixed_token),
        "signup_token must remain stored in encrypted keystore pending_signup"
    );

    let ks_text = dir.join("ks_text.json");
    let init_text = run_bba(
        &dir,
        None,
        &ks_text,
        &pass_file,
        &["init", "--label", "dev-text"],
    )
    .await?;
    assert_eq!(init_text.status.code(), Some(0));
    mock_set_next_action(&ctrl_tx, NextAction::CustomToken(fixed_token.into())).await?;
    let signup_text_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_text,
        &pass_file,
        &[
            "signup",
            "--email",
            "agent-text@example.com",
            "--username",
            "signup_text_f",
        ],
    )
    .await?;
    assert_eq!(signup_text_out.status.code(), Some(0));
    let signup_text = String::from_utf8_lossy(&signup_text_out.stdout);
    let text_next = signup_text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("hgy ") && l.contains(" verify --code "))
        .ok_or("missing next command line in plain-text signup output")?;
    assert_eq!(
        text_next, expected_next,
        "plain-text signup output must equal JSON next_command byte-for-byte"
    );

    // 8. Hostile server returning a shell-injection, malformed, or outbound-DLP-rejected
    //    `signup_token` (e.g. `bba_sess_...` which `hgy verify` refuses via `scan_outbound_dlp`)
    //    MUST fail closed BEFORE binding `trusted_origin` and BEFORE printing stdout in BOTH
    //    `--json` AND plain-text output modes, without echoing the hostile token.
    for (idx, hostile_tok) in [
        "tok_$(touch /tmp/pwned)",
        "tok_12345678; id",
        "tok_12345678\nrm -rf /",
        " tok_12345678 ",
        "short",
        "bba_sess_12345678",
    ]
    .into_iter()
    .enumerate()
    {
        for (mode_label, extra_flags) in [("json", &["--json"][..]), ("text", &[][..])] {
            let ks_hostile = dir.join(format!("ks_hostile_{mode_label}_{idx}.json"));
            let init_h = run_bba(
                &dir,
                None,
                &ks_hostile,
                &pass_file,
                &["init", "--label", "dev-hostile"],
            )
            .await?;
            assert_eq!(init_h.status.code(), Some(0));
            mock_set_next_action(&ctrl_tx, NextAction::CustomToken(hostile_tok.into())).await?;
            let mut signup_args = vec![
                "signup",
                "--email",
                "hostile@example.com",
                "--username",
                "hostile_agent",
            ];
            signup_args.extend_from_slice(extra_flags);
            let out_h =
                run_bba(&dir, Some(&mock_url), &ks_hostile, &pass_file, &signup_args).await?;
            assert_eq!(
                out_h.status.code(),
                Some(1),
                "hostile signup_token `{hostile_tok}` ({mode_label}) must fail closed with exit 1"
            );
            assert!(
                out_h.stdout.is_empty(),
                "hostile signup_token `{hostile_tok}` ({mode_label}) must not emit stdout: {}",
                String::from_utf8_lossy(&out_h.stdout)
            );
            let err_h = parse_err_body(&out_h)?;
            assert_eq!(err_h.code, ErrorCode::InternalError);
            assert!(
                err_h.message.contains("malformed signup_token"),
                "unexpected error for hostile signup_token ({mode_label}): {}",
                err_h.message
            );
            assert!(
                !err_h.message.contains(hostile_tok),
                "error message ({mode_label}) must not echo hostile signup_token: {}",
                err_h.message
            );
            let loaded_h = load_keystore(&ks_hostile, pass_str.as_bytes())
                .map_err(|e| format!("reload hostile keystore: {e}"))?;
            assert_eq!(
                loaded_h.effective_trusted_origin(),
                None,
                "hostile signup_token `{hostile_tok}` ({mode_label}) must NOT bind trusted_origin"
            );
            assert!(
                loaded_h.pending_signup.is_none(),
                "hostile signup_token `{hostile_tok}` ({mode_label}) must NOT persist pending_signup"
            );
        }
    }

    // 9. Explicit relative `--keystore` (without `HGY_KEYSTORE`) is made absolute (parent
    //    canonicalized, filename preserved) and shell-quoted when containing `=`, `~`, spaces, or
    //    single quotes (preventing zsh `EQUALS` / tilde expansion or word splitting).
    let rel_parent = dir.join("=rel_agents").join("~sub dir");
    fs::create_dir_all(&rel_parent)?;
    let rel_ks_arg = "./=rel_agents/~sub dir/O'Brien.json";
    let abs_ks_expected = fs::canonicalize(&rel_parent)?.join("O'Brien.json");
    let init_rel = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args(["--keystore", rel_ks_arg, "init", "--label", "dev-rel"])
        .output()
        .await?;
    assert_eq!(
        init_rel.status.code(),
        Some(0),
        "init relative keystore failed: {}",
        String::from_utf8_lossy(&init_rel.stderr)
    );
    mock_set_next_action(&ctrl_tx, NextAction::CustomToken("tok_rel_ks_9999".into())).await?;
    let signup_rel = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args([
            "--server",
            &mock_url,
            "--keystore",
            rel_ks_arg,
            "signup",
            "--email",
            "rel-ks@example.com",
            "--username",
            "rel_ks_agent",
            "--json",
        ])
        .output()
        .await?;
    assert_eq!(
        signup_rel.status.code(),
        Some(0),
        "signup relative keystore failed: {}",
        String::from_utf8_lossy(&signup_rel.stderr)
    );
    let signup_rel_json: serde_json::Value = serde_json::from_slice(&signup_rel.stdout)?;
    let abs_ks_str = abs_ks_expected.to_str().ok_or("utf8 abs keystore path")?;
    let quoted_abs_ks = format!("'{}'", abs_ks_str.replace('\'', "'\\''"));
    let expected_rel_next =
        format!("hgy --server {mock_url} --keystore {quoted_abs_ks} verify --code <8-char-code>");
    assert_eq!(
        signup_rel_json["next_command"].as_str(),
        Some(expected_rel_next.as_str()),
        "relative --keystore with `=`, `~`, space, and `'` must be made absolute and single-quoted in next_command"
    );
    assert!(
        signup_rel.stderr.is_empty(),
        "safe explicit --keystore must not emit a stderr omission note: {}",
        String::from_utf8_lossy(&signup_rel.stderr)
    );

    // Also verify a standalone `=`-containing keystore path (`=agents/a.json`) and `~`-containing
    // keystore path (`~agents/a.json`) are both made absolute and single-quoted!
    for (dir_name, tok_name, uname) in [
        ("=eq_only", "tok_eq_ks_1111", "eq_ks_agent"),
        ("~tilde_only", "tok_tilde_ks_2222", "tilde_ks_agent"),
    ] {
        let sub_dir = dir.join(dir_name);
        fs::create_dir_all(&sub_dir)?;
        let rel_arg = format!("{dir_name}/agent.json");
        let abs_expected = fs::canonicalize(&sub_dir)?.join("agent.json");
        let init_sub = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir)
            .env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .args(["--keystore", &rel_arg, "init", "--label", "dev-sub"])
            .output()
            .await?;
        assert_eq!(init_sub.status.code(), Some(0));
        mock_set_next_action(&ctrl_tx, NextAction::CustomToken(tok_name.into())).await?;
        let signup_sub = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir)
            .env_clear()
            .env("HOME", &dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .args([
                "--server",
                &mock_url,
                "--keystore",
                &rel_arg,
                "signup",
                "--email",
                &format!("{uname}@example.com"),
                "--username",
                uname,
                "--json",
            ])
            .output()
            .await?;
        assert_eq!(signup_sub.status.code(), Some(0));
        let sub_json: serde_json::Value = serde_json::from_slice(&signup_sub.stdout)?;
        let expected_sub = format!(
            "hgy --server {mock_url} --keystore '{}' verify --code <8-char-code>",
            abs_expected.to_str().ok_or("utf8 abs path")?
        );
        assert_eq!(
            sub_json["next_command"].as_str(),
            Some(expected_sub.as_str()),
            "keystore path containing `{dir_name}` must be made absolute and single-quoted"
        );
    }

    // 9b. Explicit relative `--keystore agent.json` when `HGY_KEYSTORE=agent.json` is ALSO set in
    //     the environment MUST still preserve `--keystore <abs-path>` in `next_command` (quoted
    //     whenever the path contains spaces or other shell-unsafe characters) so running
    //     `next_command` from another directory or shell opens the exact bound keystore.
    let env_rel_dir = dir.join("env rel match");
    fs::create_dir_all(&env_rel_dir)?;
    let init_env_rel = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&env_rel_dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", "agent.json")
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args(["--keystore", "agent.json", "init", "--label", "dev-env-rel"])
        .output()
        .await?;
    assert_eq!(init_env_rel.status.code(), Some(0));
    mock_set_next_action(
        &ctrl_tx,
        NextAction::CustomToken("tok_env_rel_ks_77".into()),
    )
    .await?;
    let signup_env_rel = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&env_rel_dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_KEYSTORE", "agent.json")
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args([
            "--server",
            &mock_url,
            "--keystore",
            "agent.json",
            "signup",
            "--email",
            "env-rel@example.com",
            "--username",
            "env_rel_agent",
            "--json",
        ])
        .output()
        .await?;
    assert_eq!(
        signup_env_rel.status.code(),
        Some(0),
        "signup with matching HGY_KEYSTORE + explicit --keystore failed: {}",
        String::from_utf8_lossy(&signup_env_rel.stderr)
    );
    let env_rel_json: serde_json::Value = serde_json::from_slice(&signup_env_rel.stdout)?;
    let abs_env_rel = fs::canonicalize(&env_rel_dir)?.join("agent.json");
    let quoted_abs_env_rel = test_posix_quote(abs_env_rel.to_str().ok_or("utf8 abs env_rel path")?);
    let expected_env_rel_next = format!(
        "hgy --server {mock_url} --keystore {quoted_abs_env_rel} verify --code <8-char-code>"
    );
    assert_eq!(
        env_rel_json["next_command"].as_str(),
        Some(expected_env_rel_next.as_str()),
        "explicit --keystore must not disappear from next_command when HGY_KEYSTORE matches it"
    );

    // 10. IPv6 loopback `--server http://[::1]:<port>` is single-quoted in `next_command` so zsh
    //     does not attempt glob expansion on `[::1]`.
    if let Ok((ipv6_url, ipv6_ctrl_tx, mut ipv6_tasks)) = spawn_signup_mock_on("[::1]:0").await {
        let ks_v6 = dir.join("ks_ipv6.json");
        let init_v6 = run_bba(
            &dir,
            None,
            &ks_v6,
            &pass_file,
            &["init", "--label", "dev-v6"],
        )
        .await?;
        assert_eq!(init_v6.status.code(), Some(0));
        mock_set_next_action(
            &ipv6_ctrl_tx,
            NextAction::CustomToken("tok_ipv6_quote_888".into()),
        )
        .await?;
        let signup_v6 = run_bba(
            &dir,
            Some(&ipv6_url),
            &ks_v6,
            &pass_file,
            &[
                "signup",
                "--email",
                "ipv6-agent@example.com",
                "--username",
                "ipv6_agent_g",
                "--json",
            ],
        )
        .await?;
        assert_eq!(
            signup_v6.status.code(),
            Some(0),
            "IPv6 signup failed: {}",
            String::from_utf8_lossy(&signup_v6.stderr)
        );
        let v6_json: serde_json::Value = serde_json::from_slice(&signup_v6.stdout)?;
        let expected_v6_next = format!("hgy --server '{ipv6_url}' verify --code <8-char-code>");
        assert_eq!(
            v6_json["next_command"].as_str(),
            Some(expected_v6_next.as_str()),
            "IPv6 server origin must be single-quoted in next_command"
        );
        let _ = ipv6_ctrl_tx.send(MockControl::Stop).await;
        while ipv6_tasks.join_next().await.is_some() {}
    }

    // 11. When an explicit non-default `--keystore` path contains ASCII control characters (or is
    //     non-UTF-8 on filesystems that allow raw byte names), `next_command` omits `--keystore`
    //     AND emits an explicit stderr note (structured JSON-lines under `--json`, plain `note:`
    //     without `--json`) so the caller passes `--keystore` / `HGY_KEYSTORE` instead of silently
    //     opening the default keystore. Using `HGY_KEYSTORE` alone emits no note.
    let ctrl_ks_path = dir.join("ks_ctrl\tpath.json");
    let init_ctrl = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .arg("--keystore")
        .arg(&ctrl_ks_path)
        .args(["init", "--label", "dev-ctrl"])
        .output()
        .await?;
    assert_eq!(
        init_ctrl.status.code(),
        Some(0),
        "init control-char keystore failed: {}",
        String::from_utf8_lossy(&init_ctrl.stderr)
    );
    mock_set_next_action(
        &ctrl_tx,
        NextAction::CustomToken("tok_ctrl_json_1234".into()),
    )
    .await?;
    let signup_ctrl_json_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .arg("--server")
        .arg(&mock_url)
        .arg("--keystore")
        .arg(&ctrl_ks_path)
        .args([
            "signup",
            "--email",
            "ctrl-json@example.com",
            "--username",
            "ctrl_json_agent",
            "--json",
        ])
        .output()
        .await?;
    assert_eq!(
        signup_ctrl_json_out.status.code(),
        Some(0),
        "signup --json with control-char --keystore failed: {}",
        String::from_utf8_lossy(&signup_ctrl_json_out.stderr)
    );
    let ctrl_json: serde_json::Value = serde_json::from_slice(&signup_ctrl_json_out.stdout)?;
    let expected_ctrl_json_next = format!("hgy --server {mock_url} verify --code <8-char-code>");
    assert_eq!(
        ctrl_json["next_command"].as_str(),
        Some(expected_ctrl_json_next.as_str()),
        "control-char --keystore must be omitted from --json next_command"
    );
    let ctrl_json_stderr = String::from_utf8_lossy(&signup_ctrl_json_out.stderr);
    let ctrl_stderr_lines: Vec<&str> = ctrl_json_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        ctrl_stderr_lines.len(),
        1,
        "expected exactly one structured JSON warning line on stderr, got: {ctrl_json_stderr}"
    );
    let ctrl_warn: serde_json::Value = serde_json::from_str(ctrl_stderr_lines[0])?;
    assert_eq!(ctrl_warn["level"].as_str(), Some("warn"));
    assert!(ctrl_warn["code"].is_null());
    assert!(
        ctrl_warn["message"]
            .as_str()
            .unwrap_or("")
            .contains("explicit --keystore path was omitted from next_command"),
        "unexpected stderr warning message: {ctrl_warn}"
    );
    assert!(
        ctrl_warn["hint"]
            .as_str()
            .unwrap_or("")
            .contains("default keystore"),
        "expected stderr hint to warn about default keystore: {ctrl_warn}"
    );

    // Same path in plain-text mode (newline in filename too) prints a plain `note:` line on stderr.
    let nl_ks_path = dir.join("ks_ctrl\npath.json");
    let init_nl = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .arg("--keystore")
        .arg(&nl_ks_path)
        .args(["init", "--label", "dev-nl"])
        .output()
        .await?;
    assert_eq!(
        init_nl.status.code(),
        Some(0),
        "init newline keystore failed: {}",
        String::from_utf8_lossy(&init_nl.stderr)
    );
    mock_set_next_action(
        &ctrl_tx,
        NextAction::CustomToken("tok_ctrl_text_5678".into()),
    )
    .await?;
    let signup_nl_text = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .arg("--server")
        .arg(&mock_url)
        .arg("--keystore")
        .arg(&nl_ks_path)
        .args([
            "signup",
            "--email",
            "ctrl-text@example.com",
            "--username",
            "ctrl_text_agent",
        ])
        .output()
        .await?;
    assert_eq!(
        signup_nl_text.status.code(),
        Some(0),
        "plain-text signup with newline --keystore failed: {}",
        String::from_utf8_lossy(&signup_nl_text.stderr)
    );
    let nl_stdout = String::from_utf8_lossy(&signup_nl_text.stdout);
    let expected_nl_next = format!("hgy --server {mock_url} verify --code <8-char-code>");
    assert!(
        nl_stdout.contains(&expected_nl_next),
        "plain-text stdout must contain next_command without --keystore, got: {nl_stdout}"
    );
    assert!(
        !nl_stdout.contains("--keystore"),
        "plain-text stdout must not embed control-char --keystore: {nl_stdout}"
    );
    let nl_stderr = String::from_utf8_lossy(&signup_nl_text.stderr);
    assert!(
        nl_stderr.starts_with("note: explicit --keystore path was omitted from next_command"),
        "expected plain-text note on stderr, got: {nl_stderr}"
    );
    assert!(
        nl_stderr.contains("default keystore"),
        "plain-text stderr note must warn about default keystore: {nl_stderr}"
    );

    // Negative control: using `HGY_KEYSTORE` for that same control-char path (without passing
    // `--keystore` explicitly) emits no omission note because `HGY_KEYSTORE` already applies.
    mock_set_next_action(
        &ctrl_tx,
        NextAction::CustomToken("tok_ctrl_env_9012".into()),
    )
    .await?;
    let signup_ctrl_env = run_bba(
        &dir,
        Some(&mock_url),
        &ctrl_ks_path,
        &pass_file,
        &[
            "signup",
            "--resend",
            "--email",
            "ctrl-env@example.com",
            "--username",
            "ctrl_env_agent",
            "--json",
        ],
    )
    .await?;
    assert_eq!(signup_ctrl_env.status.code(), Some(0));
    let ctrl_env_stdout = String::from_utf8_lossy(&signup_ctrl_env.stdout);
    assert!(
        !ctrl_env_stdout.contains("tok_ctrl_env_9012"),
        "hgy signup --resend --json must not print signup_token: {ctrl_env_stdout}"
    );
    let ctrl_env_json: serde_json::Value = serde_json::from_slice(&signup_ctrl_env.stdout)?;
    assert!(
        ctrl_env_json.get("signup_token").is_none(),
        "hgy signup --resend --json must omit signup_token: {ctrl_env_json}"
    );
    let ctrl_env_stderr = String::from_utf8_lossy(&signup_ctrl_env.stderr);
    let ctrl_env_warn: serde_json::Value = serde_json::from_str(ctrl_env_stderr.trim())?;
    assert_eq!(
        ctrl_env_warn["code"].as_str(),
        Some("signup_resend_newest_code"),
        "HGY_KEYSTORE --resend --json must emit only the resend newest-code warning (no omission note): {ctrl_env_stderr}"
    );
    assert!(
        !ctrl_env_stderr.contains("omitted from next_command"),
        "HGY_KEYSTORE without explicit --keystore must not emit an omission note: {ctrl_env_stderr}"
    );

    // On filesystems that allow raw non-UTF-8 filenames (e.g. Linux ext4/tmpfs), exercise a real
    // non-UTF-8 explicit `--keystore` path end-to-end as well (APFS rejects invalid UTF-8 names
    // at open/create time, in which case the probe cleanly skips this sub-check).
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;
        let non_utf8_probe = dir.join(OsString::from_vec(b"probe_non_utf8_\xff.tmp".to_vec()));
        if fs::File::create(&non_utf8_probe).is_ok() {
            let _ = fs::remove_file(&non_utf8_probe);
            let non_utf8_ks = dir.join(OsString::from_vec(b"ks_non_utf8_\xff.json".to_vec()));
            let init_nu = Command::new(env!("CARGO_BIN_EXE_hgy"))
                .env_clear()
                .env("HOME", &dir)
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("HGY_PASSPHRASE_FILE", &pass_file)
                .arg("--keystore")
                .arg(&non_utf8_ks)
                .args(["init", "--label", "dev-non-utf8"])
                .output()
                .await?;
            assert_eq!(init_nu.status.code(), Some(0));
            mock_set_next_action(
                &ctrl_tx,
                NextAction::CustomToken("tok_non_utf8_3456".into()),
            )
            .await?;
            let signup_nu = Command::new(env!("CARGO_BIN_EXE_hgy"))
                .env_clear()
                .env("HOME", &dir)
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("HGY_PASSPHRASE_FILE", &pass_file)
                .arg("--server")
                .arg(&mock_url)
                .arg("--keystore")
                .arg(&non_utf8_ks)
                .args([
                    "signup",
                    "--email",
                    "non-utf8@example.com",
                    "--username",
                    "non_utf8_agent",
                    "--json",
                ])
                .output()
                .await?;
            assert_eq!(signup_nu.status.code(), Some(0));
            let nu_json: serde_json::Value = serde_json::from_slice(&signup_nu.stdout)?;
            let expected_nu_next = format!("hgy --server {mock_url} verify --code <8-char-code>");
            assert_eq!(
                nu_json["next_command"].as_str(),
                Some(expected_nu_next.as_str())
            );
            let nu_stderr = String::from_utf8_lossy(&signup_nu.stderr);
            let nu_warn: serde_json::Value = serde_json::from_str(nu_stderr.trim())?;
            assert_eq!(nu_warn["level"].as_str(), Some("warn"));
            assert!(
                nu_warn["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("explicit --keystore path was omitted from next_command")
            );
        }
    }

    // 12. With relative `HOME=relative-home` (and no `HGY_KEYSTORE`), passing an explicit
    //     absolute `--keystore` that matches `<cwd>/relative-home/.hgy/keystore.json` MUST still
    //     preserve `--keystore` in both `--json` `next_command` and plain-text output so running
    //     `next_command` from another working directory targets the exact keystore.
    let rel_home_hgy = dir.join("relative-home").join(".hgy");
    fs::create_dir_all(&rel_home_hgy)?;
    let rel_home_ks = fs::canonicalize(&rel_home_hgy)?.join("keystore.json");
    let rel_home_ks_str = rel_home_ks.to_str().ok_or("utf8 rel_home_ks")?;
    let init_rel_home = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .env_clear()
        .env("HOME", "relative-home")
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HGY_PASSPHRASE_FILE", &pass_file)
        .args(["--keystore", rel_home_ks_str, "init", "--label", "dev-rh"])
        .output()
        .await?;
    assert_eq!(
        init_rel_home.status.code(),
        Some(0),
        "init under relative HOME failed: {}",
        String::from_utf8_lossy(&init_rel_home.stderr)
    );
    let quoted_rel_home_ks = test_posix_quote(rel_home_ks_str);
    for (mode_idx, extra_flags) in [&["--json"][..], &[][..]].into_iter().enumerate() {
        let tok = format!("tok_rel_home_{mode_idx}_1234");
        mock_set_next_action(&ctrl_tx, NextAction::CustomToken(tok.clone())).await?;
        let mut argv = vec![
            "--server",
            mock_url.as_str(),
            "--keystore",
            rel_home_ks_str,
            "signup",
            "--email",
            "rel-home@example.com",
            "--username",
            "rel_home_agent",
        ];
        if mode_idx > 0 {
            argv.push("--resend");
        }
        argv.extend_from_slice(extra_flags);
        let out = Command::new(env!("CARGO_BIN_EXE_hgy"))
            .current_dir(&dir)
            .env_clear()
            .env("HOME", "relative-home")
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HGY_PASSPHRASE_FILE", &pass_file)
            .args(&argv)
            .output()
            .await?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "signup under relative HOME (mode={mode_idx}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let expected = format!(
            "hgy --server {mock_url} --keystore {quoted_rel_home_ks} verify --code <8-char-code>"
        );
        if mode_idx == 0 {
            let v: serde_json::Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(
                v["next_command"].as_str(),
                Some(expected.as_str()),
                "explicit --keystore must stay in --json next_command under relative HOME"
            );
        } else {
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with("hgy ") && l.contains(" verify --code "))
                .ok_or("missing verify line in plain-text relative-HOME signup output")?;
            assert_eq!(
                line, expected,
                "explicit --keystore must stay in plain-text next_command under relative HOME"
            );
        }
    }

    // 13. Explicit `--keystore`, `--mls-state`, and `--passphrase-file` (relative paths with
    //     spaces and single quotes) are all repeated, made absolute, and POSIX-quoted in
    //     `next_command` without ever echoing the passphrase secret.
    let quoted_globals_dir = dir.join("globals dir");
    fs::create_dir_all(&quoted_globals_dir)?;
    let rel_pf = "./globals dir/O'Brien.pass";
    let abs_pf_file = quoted_globals_dir.join("O'Brien.pass");
    write_mode(&abs_pf_file, pass_str.as_bytes(), 0o600)?;
    let abs_pf = fs::canonicalize(&quoted_globals_dir)?.join("O'Brien.pass");
    let rel_mls = "./globals dir/O'Brien mls.enc";
    let abs_mls = fs::canonicalize(&quoted_globals_dir)?.join("O'Brien mls.enc");
    let rel_ks_g = "./globals dir/id's.json";
    let abs_ks_g = fs::canonicalize(&quoted_globals_dir)?.join("id's.json");
    let init_g = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--keystore",
            rel_ks_g,
            "--passphrase-file",
            rel_pf,
            "init",
            "--label",
            "dev-globals",
        ])
        .output()
        .await?;
    assert_eq!(
        init_g.status.code(),
        Some(0),
        "init with explicit --passphrase-file failed: {}",
        String::from_utf8_lossy(&init_g.stderr)
    );
    mock_set_next_action(
        &ctrl_tx,
        NextAction::CustomToken("tok_all_globals_42".into()),
    )
    .await?;
    let signup_g = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .args([
            "--server",
            &mock_url,
            "--keystore",
            rel_ks_g,
            "--mls-state",
            rel_mls,
            "--passphrase-file",
            rel_pf,
            "signup",
            "--email",
            "globals@example.com",
            "--username",
            "globals_agent",
            "--json",
        ])
        .output()
        .await?;
    assert_eq!(
        signup_g.status.code(),
        Some(0),
        "signup with explicit --mls-state + --passphrase-file failed: {}",
        String::from_utf8_lossy(&signup_g.stderr)
    );
    let g_json: serde_json::Value = serde_json::from_slice(&signup_g.stdout)?;
    let expected_g = format!(
        "hgy --server {mock_url} --keystore {} --mls-state {} --passphrase-file {} verify --code <8-char-code>",
        test_posix_quote(abs_ks_g.to_str().ok_or("utf8 abs_ks_g")?),
        test_posix_quote(abs_mls.to_str().ok_or("utf8 abs_mls")?),
        test_posix_quote(abs_pf.to_str().ok_or("utf8 abs_pf")?),
    );
    assert_eq!(
        g_json["next_command"].as_str(),
        Some(expected_g.as_str()),
        "next_command must repeat quoted absolute --keystore, --mls-state, and --passphrase-file"
    );
    assert!(
        !g_json["next_command"]
            .as_str()
            .unwrap_or("")
            .contains(pass_str),
        "next_command must never echo passphrase contents"
    );

    // 14. Explicit `--passphrase-fd 0` is repeated verbatim in `next_command`.
    mock_set_next_action(&ctrl_tx, NextAction::CustomToken("tok_pass_fd_99".into())).await?;
    let signup_fd = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::from(fs::File::open(&abs_pf_file)?))
        .args([
            "--server",
            &mock_url,
            "--keystore",
            rel_ks_g,
            "--passphrase-fd",
            "0",
            "signup",
            "--resend",
            "--email",
            "pass-fd@example.com",
            "--username",
            "pass_fd_agent",
            "--json",
        ])
        .output()
        .await?;
    assert_eq!(
        signup_fd.status.code(),
        Some(0),
        "signup with --passphrase-fd 0 failed: {}",
        String::from_utf8_lossy(&signup_fd.stderr)
    );
    let fd_json: serde_json::Value = serde_json::from_slice(&signup_fd.stdout)?;
    let expected_fd = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-fd 0 verify --code <8-char-code>",
        test_posix_quote(abs_ks_g.to_str().ok_or("utf8 abs_ks_g")?),
    );
    assert_eq!(
        fd_json["next_command"].as_str(),
        Some(expected_fd.as_str()),
        "next_command must repeat explicit --passphrase-fd verbatim"
    );

    // 15. A control-character `--mls-state` path is omitted from `next_command` while safe
    //     explicit `--keystore` and `--passphrase-file` remain, and stderr emits the shared
    //     omission warning naming `--mls-state`.
    let ctrl_mls = dir.join("mls_ctrl\tpath.enc");
    mock_set_next_action(&ctrl_tx, NextAction::CustomToken("tok_ctrl_mls_555".into())).await?;
    let signup_ctrl_mls = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("--server")
        .arg(&mock_url)
        .arg("--keystore")
        .arg(rel_ks_g)
        .arg("--mls-state")
        .arg(&ctrl_mls)
        .arg("--passphrase-file")
        .arg(rel_pf)
        .args([
            "signup",
            "--resend",
            "--email",
            "ctrl-mls@example.com",
            "--username",
            "ctrl_mls_agent",
            "--json",
        ])
        .output()
        .await?;
    assert_eq!(
        signup_ctrl_mls.status.code(),
        Some(0),
        "signup with control-char --mls-state failed: {}",
        String::from_utf8_lossy(&signup_ctrl_mls.stderr)
    );
    let ctrl_mls_json: serde_json::Value = serde_json::from_slice(&signup_ctrl_mls.stdout)?;
    let expected_ctrl_mls = format!(
        "hgy --server {mock_url} --keystore {} --passphrase-file {} verify --code <8-char-code>",
        test_posix_quote(abs_ks_g.to_str().ok_or("utf8 abs_ks_g")?),
        test_posix_quote(abs_pf.to_str().ok_or("utf8 abs_pf")?),
    );
    assert_eq!(
        ctrl_mls_json["next_command"].as_str(),
        Some(expected_ctrl_mls.as_str()),
        "control-char --mls-state must be omitted while keeping safe --keystore and --passphrase-file"
    );
    let ctrl_mls_stderr = String::from_utf8_lossy(&signup_ctrl_mls.stderr);
    let ctrl_mls_warns: Vec<serde_json::Value> = ctrl_mls_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        ctrl_mls_warns.len(),
        2,
        "expected both resend newest-code warn and omitted-path warn on --resend --json stderr: {ctrl_mls_stderr}"
    );
    assert!(
        ctrl_mls_warns.iter().any(|w| {
            w["level"].as_str() == Some("warn")
                && w["code"].as_str() == Some("signup_resend_newest_code")
                && w["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("use only the newest verification code")
        }),
        "expected structured signup_resend_newest_code warning: {ctrl_mls_warns:?}"
    );
    assert!(
        ctrl_mls_warns.iter().any(|w| {
            w["level"].as_str() == Some("warn")
                && w["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("explicit --mls-state path was omitted from next_command")
        }),
        "expected shared stderr warning naming --mls-state: {ctrl_mls_warns:?}"
    );

    // 16. Repeat `hgy signup` without `--resend` while pending carries the same explicit global
    //     flags (`--server`, `--keystore`, `--passphrase-file`) and notes omitted unsafe `--mls-state`
    //     inline in the single JSON error object, recommending repeating original signup arguments
    //     with `--resend`.
    let pending_dup_out = Command::new(env!("CARGO_BIN_EXE_hgy"))
        .current_dir(&dir)
        .env_clear()
        .env("HOME", &dir)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .arg("--server")
        .arg(&mock_url)
        .arg("--keystore")
        .arg(rel_ks_g)
        .arg("--mls-state")
        .arg(&ctrl_mls)
        .arg("--passphrase-file")
        .arg(rel_pf)
        .args([
            "signup",
            "--email",
            "ctrl-mls@example.com",
            "--username",
            "ctrl_mls_agent",
            "--json",
        ])
        .output()
        .await?;
    assert_eq!(pending_dup_out.status.code(), Some(1));
    let pending_dup_err = parse_err_body(&pending_dup_out)?;
    assert_eq!(pending_dup_err.code, ErrorCode::Conflict);
    assert_eq!(pending_dup_err.hint.as_deref(), Some("signup_pending"));
    assert!(
        pending_dup_err.message.contains(&expected_ctrl_mls)
            && pending_dup_err
                .message
                .contains("repeat your original `hgy signup` arguments with `--resend`")
            && pending_dup_err.message.contains("--mls-state"),
        "signup_pending message must carry full global flags, repeat-original-args --resend guidance, and omitted-path note: {}",
        pending_dup_err.message
    );

    let _ = ctrl_tx.send(MockControl::Stop).await;
    while srv_tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[derive(Clone)]
enum MockVerifyStep {
    NotConfirmed {
        state: &'static str,
        retry_after_ms: u64,
    },
    RetryableRateLimited {
        retry_after_ms: u64,
    },
    ConfirmSuccess,
}

#[derive(Clone)]
struct ObservedNoCodeVerify {
    protocol_version: u16,
    has_verification_code_key: bool,
    sig_verified: bool,
}

async fn spawn_verify_wait_mock(
    steps: Vec<MockVerifyStep>,
) -> std::io::Result<(
    String,
    mpsc::UnboundedSender<Vec<MockVerifyStep>>,
    mpsc::UnboundedReceiver<ObservedNoCodeVerify>,
    oneshot::Sender<()>,
    JoinSet<()>,
)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (script_tx, mut script_rx) = mpsc::unbounded_channel::<Vec<MockVerifyStep>>();
    let (obs_tx, obs_rx) = mpsc::unbounded_channel::<ObservedNoCodeVerify>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        let mut queue: VecDeque<MockVerifyStep> = steps.into_iter().collect();
        let mut pending_signup: Option<(String, Vec<u8>)> = None;
        loop {
            let mut stream = tokio::select! {
                _ = &mut stop_rx => break,
                Some(new_steps) = script_rx.recv() => {
                    queue = new_steps.into_iter().collect();
                    continue;
                }
                accepted = listener.accept() => match accepted {
                    Ok((s, _)) => s,
                    Err(_) => break,
                },
            };
            while let Ok(new_steps) = script_rx.try_recv() {
                queue = new_steps.into_iter().collect();
            }
            let mut buf = Vec::with_capacity(8192);
            let mut tmp = [0u8; 4096];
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
            let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_str.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let mut content_len = 0usize;
            for line in lines {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let body_start = header_end + 4;
            let mut body_ok = true;
            while buf.len() < body_start + content_len {
                match stream.read(&mut tmp).await {
                    Ok(0) | Err(_) => {
                        body_ok = false;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            if !body_ok {
                continue;
            }
            let body_slice = &buf[body_start..body_start + content_len];
            let (status, resp_body) = if method == "POST" && target == "/v1/signup/request" {
                match serde_json::from_slice::<SignupRequestDto>(body_slice) {
                    Ok(dto) => {
                        let tok = "tok_verify_wait_mock_001".to_string();
                        if let Ok(pk) = b64_decode(&dto.device_signing_pubkey_b64) {
                            pending_signup = Some((tok.clone(), pk));
                        }
                        (
                            StatusCode::OK,
                            serde_json::to_vec(&SignupRequestResponseDto {
                                signup_token: tok,
                                expires_in_secs: 900,
                            })
                            .unwrap_or_default(),
                        )
                    }
                    Err(e) => (
                        StatusCode::BAD_REQUEST,
                        serde_json::to_vec(&json!({
                            "code": "INVALID_INPUT",
                            "message": e.to_string(),
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    ),
                }
            } else if method == "POST" && target == "/v1/signup/verify" {
                let raw_val: Value = serde_json::from_slice(body_slice).unwrap_or(Value::Null);
                let has_verification_code_key = raw_val
                    .as_object()
                    .is_some_and(|m| m.contains_key("verification_code"));
                match serde_json::from_slice::<SignupVerifyDto>(body_slice) {
                    Ok(dto) => {
                        let sig_verified = pending_signup
                            .as_ref()
                            .filter(|(tok, _)| *tok == dto.signup_token)
                            .and_then(|(_, pk)| {
                                if dto.protocol_version != WIRE_PROTOCOL_VERSION_V2
                                    || dto.verification_code.is_some()
                                {
                                    return None;
                                }
                                let sig = b64_decode(&dto.device_signature_b64).ok()?;
                                let bytes = canonical_signup_verify_confirmed_v2_bytes(
                                    dto.signature_suite,
                                    &dto.signup_token,
                                );
                                verify_ml_dsa_87(pk, &bytes, &sig).ok()
                            })
                            .is_some();
                        let _ = obs_tx.send(ObservedNoCodeVerify {
                            protocol_version: dto.protocol_version,
                            has_verification_code_key,
                            sig_verified,
                        });
                        if !sig_verified {
                            (
                                StatusCode::UNAUTHORIZED,
                                serde_json::to_vec(&json!({
                                    "code": "INVALID_SIGNATURE",
                                    "message": "invalid no-code verify signature",
                                    "retryable": false,
                                }))
                                .unwrap_or_default(),
                            )
                        } else {
                            let step = queue.pop_front().unwrap_or(MockVerifyStep::NotConfirmed {
                                state: "waiting",
                                retry_after_ms: 50,
                            });
                            match step {
                                MockVerifyStep::NotConfirmed {
                                    state,
                                    retry_after_ms,
                                } => (
                                    StatusCode::CONFLICT,
                                    serde_json::to_vec(&json!({
                                        "code": "SIGNUP_NOT_CONFIRMED",
                                        "message": "signup email confirmation is still pending",
                                        "retryable": true,
                                        "retry_after_ms": retry_after_ms,
                                        "hint": "open confirmation link",
                                        "details": {
                                            "state": state,
                                            "expires_at_ms": 4_102_444_800_000u64,
                                        }
                                    }))
                                    .unwrap_or_default(),
                                ),
                                MockVerifyStep::RetryableRateLimited { retry_after_ms } => (
                                    StatusCode::TOO_MANY_REQUESTS,
                                    serde_json::to_vec(&json!({
                                        "code": "RATE_LIMITED",
                                        "message": "poll rate limit reached",
                                        "retryable": true,
                                        "retry_after_ms": retry_after_ms,
                                    }))
                                    .unwrap_or_default(),
                                ),
                                MockVerifyStep::ConfirmSuccess => (
                                    StatusCode::OK,
                                    serde_json::to_vec(&SignupVerifyResponseDto {
                                        agent_id: format_typed_id(IdKind::Agent, 730_200),
                                        device_id: format_typed_id(IdKind::Device, 830_200),
                                        username: Some("wait_agent".to_string()),
                                        standing: StandingTier::Probationary,
                                        session_token: "bba_sess_fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
                                        session_expires_at_ms: 4_102_444_800_000,
                                        welcome: None,
                                    })
                                    .unwrap_or_default(),
                                ),
                            }
                        }
                    }
                    Err(e) => (
                        StatusCode::BAD_REQUEST,
                        serde_json::to_vec(&json!({
                            "code": "INVALID_INPUT",
                            "message": e.to_string(),
                            "retryable": false,
                        }))
                        .unwrap_or_default(),
                    ),
                }
            } else if method == "POST" && target == "/v1/mls/key-packages" {
                (
                    StatusCode::OK,
                    serde_json::to_vec(&UploadKeyPackagesResponseDto {
                        device_id: format_typed_id(IdKind::Device, 830_200),
                        uploaded_ids: vec!["kp_wait_1".to_string()],
                        single_use_available: 4,
                        has_last_resort: true,
                    })
                    .unwrap_or_default(),
                )
            } else {
                (
                    StatusCode::NOT_FOUND,
                    serde_json::to_vec(&json!({
                        "code": "NOT_FOUND",
                        "message": "unexpected mock route",
                        "retryable": false,
                    }))
                    .unwrap_or_default(),
                )
            };

            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status.as_u16(),
                status.canonical_reason().unwrap_or("OK"),
                resp_body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&resp_body).await;
            let _ = stream.shutdown().await;
        }
    });
    Ok((format!("http://{addr}"), script_tx, obs_rx, stop_tx, tasks))
}

fn drain_observed(
    rx: &mut mpsc::UnboundedReceiver<ObservedNoCodeVerify>,
) -> Vec<ObservedNoCodeVerify> {
    let mut items = Vec::new();
    while let Ok(item) = rx.try_recv() {
        items.push(item);
    }
    items
}

#[tokio::test]
async fn verify_wait_confirmation_link_polls_keeps_pending_on_timeout_and_validates_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("verify-wait")?;
    let ks_path = dir.join("keystore.json");
    let pass_file = dir.join("pass.txt");
    write_mode(&pass_file, b"verify-wait-passphrase\n", 0o600)?;

    // Timeout phase returns repeated 409 SIGNUP_NOT_CONFIRMED (50ms backoff) so --timeout 1 hits
    // the deadline across multiple polls.
    let timeout_steps = vec![
        MockVerifyStep::NotConfirmed {
            state: "waiting",
            retry_after_ms: 50,
        };
        25
    ];
    let (mock_url, script_tx, mut obs_rx, stop_tx, mut tasks) =
        spawn_verify_wait_mock(timeout_steps).await?;

    let init_out = run_bba(&dir, None, &ks_path, &pass_file, &["init"]).await?;
    assert!(init_out.status.success(), "init failed");

    // 1. Mutually exclusive / invalid flag combinations exit 2 BEFORE any HTTP call.
    for (bad_args, expected_code, substr) in [
        (
            &["verify", "--wait", "--code", "ABCD2345"][..],
            ErrorCode::InvalidInput,
            "--code",
        ),
        (
            &["verify", "--timeout", "10"][..],
            ErrorCode::InvalidInput,
            "--wait",
        ),
        (&["verify"][..], ErrorCode::InvalidInput, "--wait"),
        (
            &["verify", "--wait", "--timeout", "0"][..],
            ErrorCode::InvalidInput,
            "between 1 and 900",
        ),
        (
            &["verify", "--wait", "--timeout", "901"][..],
            ErrorCode::InvalidInput,
            "between 1 and 900",
        ),
    ] {
        let out = run_bba(&dir, Some(&mock_url), &ks_path, &pass_file, bad_args).await?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err = parse_err_body(&out)?;
        assert_eq!(err.code, expected_code);
        assert!(
            err.message.contains(substr),
            "expected `{substr}` in `{}`",
            err.message
        );
    }
    assert!(
        drain_observed(&mut obs_rx).is_empty(),
        "invalid verify flag invocations must make zero HTTP requests"
    );

    // 2. Run `hgy signup`, then timeout with `hgy verify --wait --timeout 1 --json`.
    let signup_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &[
            "signup",
            "--email",
            "wait@example.com",
            "--username",
            "wait_agent",
            "--json",
        ],
    )
    .await?;
    assert!(
        signup_out.status.success(),
        "signup failed: {}",
        String::from_utf8_lossy(&signup_out.stderr)
    );

    let timeout_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--wait", "--timeout", "1", "--json"],
    )
    .await?;
    assert_eq!(
        timeout_out.status.code(),
        Some(1),
        "expected exit 1 on verify --wait timeout: {}",
        String::from_utf8_lossy(&timeout_out.stderr)
    );
    assert!(
        timeout_out.stdout.is_empty(),
        "timeout failure must print nothing to stdout"
    );
    let timeout_stderr = String::from_utf8_lossy(&timeout_out.stderr);
    let timeout_lines: Vec<Value> = timeout_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        timeout_lines.len(),
        2,
        "expected one deduplicated waiting notice plus final error line: {timeout_stderr}"
    );
    assert_eq!(timeout_lines[0]["level"].as_str(), Some("info"));
    assert_eq!(
        timeout_lines[0]["code"].as_str(),
        Some("signup_not_confirmed")
    );
    let terminal_err: ApiErrorBody = serde_json::from_value(timeout_lines[1].clone())?;
    assert_eq!(terminal_err.code, ErrorCode::SignupNotConfirmed);
    assert_eq!(terminal_err.hint.as_deref(), Some("signup_not_confirmed"));

    // Pending signup must still sit in the encrypted keystore after timeout so a follow-up `--wait`
    // succeeds immediately once the owner clicks Confirm.
    let ks_after_timeout = load_keystore(&ks_path, b"verify-wait-passphrase")?;
    assert!(
        ks_after_timeout.pending_signup.is_some(),
        "pending_signup must survive hgy verify --wait timeout"
    );
    assert!(
        !ks_after_timeout.is_enrolled(),
        "keystore must remain unenrolled after timeout"
    );

    // Every poll during timeout sent v2, omitted verification_code, and verified under
    // `bba-signup-verify-confirmed-v2`.
    let obs = drain_observed(&mut obs_rx);
    assert!(
        obs.len() >= 2,
        "expected multiple poll requests before 1s timeout, got {}",
        obs.len()
    );
    for item in &obs {
        assert_eq!(item.protocol_version, WIRE_PROTOCOL_VERSION_V2);
        assert!(!item.has_verification_code_key);
        assert!(item.sig_verified);
    }

    // 3. Reprogram mock: waiting -> waiting (deduped) -> retryable 429 -> 200 OK; follow-up run
    //    succeeds using the preserved pending_signup, emits clean stdout JSON, and exits 0.
    let _ = script_tx.send(vec![
        MockVerifyStep::NotConfirmed {
            state: "waiting",
            retry_after_ms: 40,
        },
        MockVerifyStep::NotConfirmed {
            state: "waiting",
            retry_after_ms: 40,
        },
        MockVerifyStep::RetryableRateLimited { retry_after_ms: 40 },
        MockVerifyStep::ConfirmSuccess,
    ]);
    let ok_out = run_bba(
        &dir,
        Some(&mock_url),
        &ks_path,
        &pass_file,
        &["verify", "--wait", "--timeout", "10", "--json"],
    )
    .await?;
    assert!(
        ok_out.status.success(),
        "follow-up verify --wait failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        !ok_stdout.contains("bba_sess_"),
        "verify --json stdout must never print session_token"
    );
    let ok_json: Value = serde_json::from_str(&ok_stdout)?;
    assert_eq!(ok_json["username"].as_str(), Some("wait_agent"));
    assert!(
        ok_json["agent_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("agt_"))
    );
    let ok_stderr = String::from_utf8_lossy(&ok_out.stderr);
    let ok_stderr_lines: Vec<Value> = ok_stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    let waiting_notices = ok_stderr_lines
        .iter()
        .filter(|v| v["code"].as_str() == Some("signup_not_confirmed"))
        .count();
    let rate_limit_notices = ok_stderr_lines
        .iter()
        .filter(|v| v["code"].as_str() == Some("rate_limited"))
        .count();
    assert_eq!(
        waiting_notices, 1,
        "repeated waiting state must emit only one stderr notice: {ok_stderr}"
    );
    assert_eq!(
        rate_limit_notices, 1,
        "transient 429 retry must emit one structured warn line: {ok_stderr}"
    );

    let obs_ok = drain_observed(&mut obs_rx);
    assert_eq!(obs_ok.len(), 4);
    for item in &obs_ok {
        assert_eq!(item.protocol_version, WIRE_PROTOCOL_VERSION_V2);
        assert!(!item.has_verification_code_key);
        assert!(item.sig_verified);
    }

    let ks_final = load_keystore(&ks_path, b"verify-wait-passphrase")?;
    assert!(ks_final.is_enrolled());
    assert!(ks_final.pending_signup.is_none());

    let _ = stop_tx.send(());
    while tasks.join_next().await.is_some() {}
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
